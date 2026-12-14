"""Привилегированная часть SynoVPN: wireguard-go, TUN, адреса, iptables.

Модуль импортируется и helper'ом (root), и тестами. Все внешние команды
запускаются списком аргументов, без shell, только с валидированными значениями.
"""
import base64
import ipaddress
import logging
import json
import os
import re
import shutil
import signal
import stat
import socket
import subprocess
import time
from pathlib import Path

import validate

APP = Path(__file__).resolve().parent
PKG = APP.parent
BIN = str(PKG / "bin" / "wireguard-go")
VAR = Path(os.environ.get("SYNOPKG_PKGVAR") or (PKG / "var"))
RUN = Path("/var/run/wireguard")
FWD_CHAIN = "SYNOVPN-FWD"
NAT_CHAIN = "SYNOVPN-NAT"
FWD_COMMENT = "synovpn-fwd"
NAT_COMMENT = "synovpn-nat"
IFIACE_RE = re.compile(r"^synovpn[0-9]*$")
LOG = logging.getLogger("synovpn.wgcore")


class ApplyError(Exception):
    def __init__(self, code, message, rollback=None, details=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.rollback = rollback
        self.details = details or {}


def hx(b64):
    return base64.b64decode(b64).hex()


def run(cmd, check=True, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if check:
            raise RuntimeError(f"{' '.join(cmd)}: {exc}")
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {(r.stderr or r.stdout).strip()}")
    return r


def ip(*args, check=True, timeout=15):
    return run(["ip", *args], check=check, timeout=timeout)


def ipt(args, table=None, check=False, timeout=15):
    cmd = ["iptables", "-w", "5"]
    if table:
        cmd += ["-t", table]
    cmd += list(args)
    return run(cmd, check=check, timeout=timeout)


def log_tail(path, lines=15):
    try:
        data = Path(path).read_text(errors="replace").splitlines()
        return "\n".join(data[-lines:])
    except OSError:
        return ""


def default_iface():
    r = ip("route", "show", "default", check=False)
    m = re.search(r"default .* dev (\S+)", r.stdout)
    return m.group(1) if m else ""


def ensure_tun():
    """/dev/net/tun не переживает reboot DSM — создаём узел при старте."""
    path = Path("/dev/net/tun")
    if path.exists():
        return
    try:
        Path("/dev/net").mkdir(parents=True, exist_ok=True)
        os.mknod(str(path), 0o600 | stat.S_IFCHR, os.makedev(10, 200))
        os.chmod(str(path), 0o600)
    except OSError as exc:
        raise ApplyError("tun", f"не удалось создать /dev/net/tun: {exc}")
    if not path.exists():
        raise ApplyError("tun", "/dev/net/tun отсутствует и не создан")


def wireguard_version():
    if not os.path.isfile(BIN) or not os.access(BIN, os.X_OK):
        return ""
    r = run([BIN, "--version"], check=False, timeout=5)
    return (r.stdout or r.stderr).strip()


def sock(iface):
    return RUN / f"{iface}.sock"


def normalize_snapshot(snap):
    """Allowlist полей снимка. Лишние поля отбрасываются, значения проверяются."""
    if not isinstance(snap, dict):
        raise ApplyError("bad_snapshot", "Снимок конфигурации не является объектом")
    iface = snap.get("iface")
    if not isinstance(iface, dict):
        raise ApplyError("bad_snapshot", "В снимке нет iface")
    name = validate.iface(iface.get("name") or "synovpn0")
    net = validate.network(iface.get("subnet"))
    address = validate.address_in(iface.get("address"), net)
    port = validate.port(iface.get("port"))
    private_key = validate.key32(iface.get("private_key"), "private_key")
    import wg  # локальный импорт: helper не тянет лишнее до валидации
    public_key = wg.pubkey(private_key)
    if iface.get("public_key") and validate.key32(iface.get("public_key"), "public_key") != public_key:
        raise ApplyError("bad_snapshot", "Публичный ключ сервера не соответствует приватному")
    peers = []
    seen = set()
    for p in snap.get("peers") or []:
        if not isinstance(p, dict):
            raise ApplyError("bad_snapshot", "Повреждён список пиров")
        ip = validate.ipv4(p.get("ip"))
        if ip not in net or ip in (net.network_address, net.broadcast_address) or ip == address:
            raise ApplyError("bad_snapshot", f"IP пира {ip} вне подсети или занят сервером")
        pub = validate.key32(p.get("public_key"), "public_key")
        if pub in seen:
            raise ApplyError("bad_snapshot", "Дубликат публичного ключа пира")
        seen.add(pub)
        peers.append({
            "public_key": pub,
            "psk": validate.key32(p.get("psk"), "psk", allow_empty=True) if p.get("psk") else "",
            "ip": str(ip),
            "allowed_ips": validate.cidr_list(p.get("allowed_ips")),
            "keepalive": validate.keepalive(p.get("keepalive")),
        })
    return {
        "rev": int(snap.get("rev") or 0),
        "running": bool(snap.get("running")),
        "iface": {
            "name": name, "port": port, "subnet": str(net), "address": str(address),
            "mtu": validate.mtu(iface.get("mtu")),
            "private_key": private_key, "public_key": public_key,
            "nat": bool(iface.get("nat", True)),
            "lan_routes": validate.cidr_list(iface.get("lan_routes")),
            "keepalive": validate.keepalive(iface.get("keepalive")),
            "wan": str(iface.get("wan") or ""),
        },
        "peers": peers,
    }


def uapi_set(iface, snap):
    iface_cfg = snap["iface"]
    lines = ["set=1", f"private_key={hx(iface_cfg['private_key'])}",
             f"listen_port={iface_cfg['port']}", "replace_peers=true"]
    for p in snap["peers"]:
        lines.append(f"public_key={hx(p['public_key'])}")
        if p["psk"]:
            lines.append(f"preshared_key={hx(p['psk'])}")
        for net in dict.fromkeys([f"{p['ip']}/32", *p["allowed_ips"]]):
            lines.append(f"allowed_ip={net}")
        if p["keepalive"]:
            lines.append(f"persistent_keepalive_interval={p['keepalive']}")
    msg = ("\n".join(lines) + "\n\n").encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(str(sock(iface)))
        s.sendall(msg)
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    resp = data.decode(errors="replace")
    if "errno=0" not in resp:
        raise ApplyError("uapi", "wireguard-go отклонил конфигурацию: " + resp.strip())


def uapi_get(iface):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(str(sock(iface)))
        s.sendall(b"get=1\n\n")
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
            if data.endswith(b"\n\n") or b"errno=" in data:
                break
    finally:
        s.close()
    out = {"peers": {}}
    cur = None
    for line in data.decode(errors="replace").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k == "public_key":
            cur = v
            out["peers"][cur] = {}
        elif k == "allowed_ip" and cur:
            out["peers"][cur].setdefault("allowed_ips", []).append(v)
        elif cur:
            out["peers"][cur][k] = v
        else:
            out[k] = v
    return out


def _chain_exists(chain, table=None):
    return ipt(["-n", "-L", chain], table=table).returncode == 0


def _ensure_chain(chain, table=None):
    if not _chain_exists(chain, table=table):
        ipt(["-N", chain], table=table)
    ipt(["-F", chain], table=table)


def _delete_chain(chain, table=None):
    if not _chain_exists(chain, table=table):
        return
    ipt(["-F", chain], table=table)
    ipt(["-X", chain], table=table)


def _saved_rules(table=None):
    cmd = ["iptables-save"]
    if table:
        cmd += ["-t", table]
    return run(cmd, check=False).stdout or ""


def _jump_exists(parent, table, chain):
    if parent == "FORWARD":
        out = _saved_rules("filter")
        return ("-A FORWARD -j DEFAULT_FORWARD" in out
                and f"-A DEFAULT_FORWARD -j {chain}" in out)
    if parent == "POSTROUTING":
        return f"-A DEFAULT_POSTROUTING -j {chain}" in _saved_rules("nat")
    return ipt(["-C", parent, "-j", chain], table=table, check=False).returncode == 0


def _remove_jump(parent, table, chain):
    # xt_comment в DSM нет, поэтому маркер — уникальное имя цепочки.
    for _ in range(10):
        if not _jump_exists(parent, table, chain):
            return
        if ipt(["-D", parent, "-j", chain], table=table, check=False).returncode != 0:
            return


def _ensure_jump(parent, table, chain):
    if _jump_exists(parent, table, chain):
        return True
    if parent == "FORWARD" and not _chain_exists(chain):
        ipt(["-N", chain], check=False)
    ipt(["-I", parent, "1", "-j", chain], table=table, check=False)
    return _jump_exists(parent, table, chain)


def network_up(snap):
    iface_cfg = snap["iface"]
    wan = iface_cfg.get("wan") or default_iface()
    iface_cfg["wan"] = wan
    _ensure_chain(FWD_CHAIN)
    # MSS clamp должен идти ДО ACCEPT, иначе правило недостижимо.
    ipt(["-A", FWD_CHAIN, "-i", iface_cfg["name"], "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
         "-j", "TCPMSS", "--clamp-mss-to-pmtu"], check=False)
    ipt(["-A", FWD_CHAIN, "-i", iface_cfg["name"], "-j", "ACCEPT"], check=False)
    ipt(["-A", FWD_CHAIN, "-o", iface_cfg["name"], "-m", "conntrack",
         "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"], check=False)
    _ensure_jump("FORWARD", None, FWD_CHAIN)
    _ensure_chain(NAT_CHAIN, table="nat")
    if iface_cfg.get("nat") and wan:
        args = ["-A", NAT_CHAIN, "-s", iface_cfg["subnet"], "-o", wan]
        for net in iface_cfg.get("lan_routes") or []:
            args += ["!", "-d", net]
        args += ["-j", "MASQUERADE"]
        ipt(args, table="nat", check=False)
        _ensure_jump("POSTROUTING", "nat", NAT_CHAIN)
    try:
        with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
            f.write("1")
    except OSError:
        run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=False)
    return wan


def ensure_jumps(snap):
    if _chain_exists(FWD_CHAIN):
        _ensure_jump("FORWARD", None, FWD_CHAIN)
    if _chain_exists(NAT_CHAIN, table="nat"):
        _ensure_jump("POSTROUTING", "nat", NAT_CHAIN)


def network_down():
    _remove_jump("FORWARD", None, FWD_CHAIN)
    _remove_jump("POSTROUTING", "nat", NAT_CHAIN)
    _delete_chain(FWD_CHAIN)
    _delete_chain(NAT_CHAIN, table="nat")
    _delete_chain(NAT_CHAIN)


def network_present():
    return _chain_exists(FWD_CHAIN) or _chain_exists(NAT_CHAIN, table="nat")


class Server:
    def __init__(self, snap, log_path=None):
        self.snap = normalize_snapshot(snap)
        self.iface = self.snap["iface"]["name"]
        self.var = VAR
        self.log = Path(log_path or (VAR / "wireguard.log"))
        self.pidfile = VAR / "wireguard.pid"
        self.statefile = VAR / "net-state.json"

    # ── состояние процесса ────────────────────────────────────────────
    def link_exists(self):
        return ip("link", "show", "dev", self.iface, check=False).returncode == 0

    def running(self):
        return self.link_exists() and sock(self.iface).exists()

    def _pids(self):
        out = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmd = (entry / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if len(cmd) >= 2 and cmd[0].decode(errors="replace") == BIN and cmd[1].decode(errors="replace") == self.iface:
                out.append(int(entry.name))
        return out

    def _start_process(self):
        # wireguard-go оставляет UAPI-сокет после падения; иначе новый процесс
        # не сможет занять адрес и упадёт с "unix socket in use".
        try:
            sock(self.iface).unlink()
        except OSError:
            pass
        self.log.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["LOG_LEVEL"] = "error"
        with open(self.log, "ab", buffering=0) as lf:
            proc = subprocess.Popen([BIN, self.iface], stdout=lf, stderr=lf,
                                    env=env, start_new_session=True, close_fds=True)
        self.pidfile.write_text(str(proc.pid))
        for _ in range(80):
            if sock(self.iface).exists() and self.link_exists():
                return
            if proc.poll() is not None:
                raise ApplyError("wg_start", "wireguard-go завершился при запуске: " + log_tail(self.log))
            time.sleep(0.1)
        raise ApplyError("wg_start", "wireguard-go не создал TUN за 8 секунд: " + log_tail(self.log))

    def _kill_process(self):
        pids = set(self._pids())
        try:
            pids.add(int(self.pidfile.read_text().strip()))
        except (OSError, ValueError):
            pass
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.time() + 5
        while time.time() < deadline and any(pid in set(self._pids()) for pid in pids):
            time.sleep(0.1)
        for pid in pids & set(self._pids()):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        self.pidfile.unlink(missing_ok=True)
        try:
            sock(self.iface).unlink(missing_ok=True)
        except OSError:
            pass

    def start(self):
        ensure_tun()
        if self.link_exists() and not sock(self.iface).exists():
            ip("link", "del", self.iface, check=False)
            self._kill_process()
        if not self.link_exists():
            self._start_process()
        if not self.link_exists():
            raise ApplyError("wg_start", "TUN-интерфейс не появился")
        return True

    def stop(self):
        if self.link_exists():
            ip("link", "del", self.iface, check=False)
        self._kill_process()
        network_down()
        self.statefile.unlink(missing_ok=True)
        return True

    # ── применение конфигурации ───────────────────────────────────────
    def _apply(self, snap=None):
        snap = snap or self.snap
        self.start()
        uapi_set(self.iface, snap)
        prefix = ipaddress.ip_network(snap["iface"]["subnet"], strict=False).prefixlen
        ip("addr", "flush", "dev", self.iface, check=False)
        ip("addr", "add", f"{snap['iface']['address']}/{prefix}", "dev", self.iface)
        ip("link", "set", "mtu", str(snap["iface"]["mtu"]), "up", "dev", self.iface)
        network_up(snap)
        # DSM перестраивает FORWARD при событии интерфейса и может снять hook;
        # через секунду возвращаем свои jump-правила.
        time.sleep(1.0)
        ensure_jumps(snap)
        self._verify(snap)
        self._write_state(snap)

    def _verify(self, snap):
        try:
            u = uapi_get(self.iface)
        except (OSError, socket.timeout) as exc:
            raise ApplyError("verify", f"не удалось прочитать UAPI: {exc}")
        if str(u.get("listen_port")) != str(snap["iface"]["port"]):
            raise ApplyError("verify", f"порт в UAPI {u.get('listen_port')} вместо {snap['iface']['port']}")
        want = {hx(p["public_key"]) for p in snap["peers"]}
        got = set(u.get("peers") or {})
        if want != got:
            raise ApplyError("verify", f"набор пиров в UAPI не совпал (ожидалось {len(want)}, получено {len(got)})")
        for p in snap["peers"]:
            key = hx(p["public_key"])
            allowed = set(u["peers"][key].get("allowed_ips") or [])
            expected = set(dict.fromkeys([f"{p['ip']}/32", *p["allowed_ips"]]))
            if allowed != expected:
                raise ApplyError("verify", f"AllowedIPs пира {p['ip']} не совпали с UAPI")
        addr = ip("-4", "addr", "show", "dev", self.iface, check=False).stdout
        if f"{snap['iface']['address']}/" not in addr:
            raise ApplyError("verify", f"адрес {snap['iface']['address']} не назначен интерфейсу")

    def _write_state(self, snap):
        tmp = self.statefile.with_suffix(".tmp")
        data = dict(snap)
        data["applied_at"] = int(time.time())
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(data, ensure_ascii=False).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.statefile)

    def _read_state(self):
        try:
            return json.loads(self.statefile.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def apply(self):
        if not self.snap["running"]:
            self.stop()
            return {"running": False}
        prev = self._read_state()
        if prev and self.snap["rev"] < int(prev.get("rev") or 0):
            raise ApplyError("stale_rev", "Снимок конфигурации устарел (rev меньше применённого)")
        try:
            self._apply(self.snap)
        except Exception as exc:
            rollback = "не требуется"
            if prev:
                try:
                    Server(prev).stop()
                    Server(prev)._apply(prev)
                    rollback = "выполнен откат к предыдущей конфигурации"
                except Exception as rexc:
                    rollback = f"откат не удался: {rexc}"
            if isinstance(exc, ApplyError):
                exc.rollback = rollback
                raise
            raise ApplyError("apply", str(exc), rollback=rollback)
        return {"running": True, "rev": self.snap["rev"], "wan": self.snap["iface"].get("wan") or default_iface()}

    # ── статус и диагностика ──────────────────────────────────────────
    def status(self):
        st = {"running": False, "iface": self.iface, "peers": {}, "listen_port": None}
        if not self.running():
            return st
        try:
            u = uapi_get(self.iface)
        except (OSError, socket.timeout) as exc:
            st["error"] = str(exc)
            return st
        st["running"] = True
        st["listen_port"] = int(u.get("listen_port") or 0)
        st["public_key"] = u.get("public_key") or self.snap["iface"]["public_key"]
        started = 0
        try:
            started = int(self.pidfile.stat().st_mtime)
        except OSError:
            pass
        st["started_at"] = started
        for key, p in (u.get("peers") or {}).items():
            st["peers"][key] = {
                "rx_bytes": int(p.get("rx_bytes") or 0),
                "tx_bytes": int(p.get("tx_bytes") or 0),
                "last_handshake_time_sec": int(p.get("last_handshake_time_sec") or 0),
                "last_handshake_time_nsec": int(p.get("last_handshake_time_nsec") or 0),
                "endpoint": p.get("endpoint") or "",
                "allowed_ips": p.get("allowed_ips") or [],
                "persistent_keepalive_interval": int(p.get("persistent_keepalive_interval") or 0),
            }
        return st


def cleanup_all():
    """Идемпотентная уборка: интерфейс synovpn*, свои цепочки и сокеты."""
    for link in Path("/sys/class/net").glob("synovpn*"):
        name = link.name
        if IFIACE_RE.match(name):
            ip("link", "del", name, check=False)
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if len(cmd) >= 2 and cmd[0].decode(errors="replace") == BIN and IFIACE_RE.match(cmd[1].decode(errors="replace")):
            try:
                os.kill(int(entry.name), signal.SIGTERM)
            except OSError:
                pass
    for f in (RUN.glob("synovpn*.sock") if RUN.exists() else []):
        try:
            f.unlink()
        except OSError:
            pass
    network_down()
    (VAR / "wireguard.pid").unlink(missing_ok=True)
    (VAR / "net-state.json").unlink(missing_ok=True)
    return True


def diagnose(snap=None):
    checks = []

    def add(cid, ok, detail=""):
        checks.append({"id": cid, "ok": bool(ok), "detail": detail})

    name = (snap or {}).get("iface", {}).get("name") or "synovpn0"
    add("wg_binary", os.path.isfile(BIN) and os.access(BIN, os.X_OK), wireguard_version() or "не найден")
    try:
        ensure_tun()
        fd = os.open("/dev/net/tun", os.O_RDWR)
        os.close(fd)
        add("tun", True, "/dev/net/tun доступен")
    except OSError as exc:
        add("tun", False, f"/dev/net/tun: {exc}")
    try:
        fwd = open("/proc/sys/net/ipv4/ip_forward").read().strip()
    except OSError:
        fwd = "?"
    add("ip_forward", fwd == "1", f"net.ipv4.ip_forward={fwd}")
    add("iptables", shutil.which("iptables") is not None, "iptables найден" if shutil.which("iptables") else "iptables не найден")
    add("fwd_chain", _chain_exists(FWD_CHAIN), f"цепочка {FWD_CHAIN}")
    add("nat_chain", _chain_exists(NAT_CHAIN, table="nat"), f"цепочка {NAT_CHAIN}")
    add("fwd_jump", _jump_exists("FORWARD", None, FWD_CHAIN), "правило FORWARD")
    link = ip("link", "show", "dev", name, check=False)
    add("iface", link.returncode == 0, f"интерфейс {name}")
    if link.returncode == 0:
        mtu = re.search(r"mtu (\d+)", link.stdout)
        add("mtu", bool(mtu), (mtu.group(1) + " (MTU)") if mtu else "MTU не прочитан")
    add("uapi_socket", sock(name).exists(), str(sock(name)))
    wan = default_iface()
    add("default_route", bool(wan), wan or "маршрут по умолчанию не найден")
    try:
        st = os.statvfs(str(VAR))
        free_mb = st.f_bavail * st.f_frsize // (1024 * 1024)
        add("disk", free_mb > 200, f"{free_mb} МБ свободно")
    except OSError:
        add("disk", False, "не удалось проверить место")
    return checks


def status_uptime(started_at):
    return max(0, int(time.time()) - int(started_at or 0)) if started_at else 0
