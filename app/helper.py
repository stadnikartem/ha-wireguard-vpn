#!/usr/bin/env python3
"""Root-помощник WireGuard VPN.

Слушает Unix-сокет, проверяет SO_PEERCRED (только пакетный пользователь
WireGuard VPN или root), принимает фиксированный набор команд, применяет только
валидированный снимок var/apply.json и пишет аудит каждого вызова.
"""
import grp
import json
import logging
import logging.handlers
import os
import pwd
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

APP = Path(__file__).resolve().parent
PKG = APP.parent
sys.path.insert(0, str(APP))
import wgcore  # noqa: E402

VAR = Path(os.environ.get("WGVPN_DATA") or (PKG / "var"))
SOCK = VAR / "helper.sock"
APPLY = VAR / "apply.json"
AUDIT = VAR / "helper-audit.log"
LOG = logging.getLogger("wireguard-helper")
MAX_REQ = 64 * 1024
ZERO_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ALLOWED_CMDS = {"ping", "status", "apply", "start", "stop", "restart", "diagnose", "self-exit",
                "service-restart", "shutdown", "guard", "autostart"}
VERSION = "1.1.1"
RATE_WINDOW = 60
RATE_LIMIT = 120
_apply_lock = threading.Lock()
_rl = {}
_rl_lock = threading.Lock()


def setup_logging():
    VAR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    fh = logging.handlers.RotatingFileHandler(VAR / "helper.log", maxBytes=1_000_000, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    LOG.setLevel(logging.INFO)
    LOG.addHandler(fh)
    LOG.addHandler(sh)
    for path, mode in ((VAR / "helper.log", 0o640), (AUDIT, 0o640)):
        try:
            os.chmod(path, mode)
            os.chown(path, 0, group_id())
        except OSError:
            pass


def group_id():
    try:
        return grp.getgrnam("WireGuard VPN").gr_gid
    except KeyError:
        return 0


def pkg_uid():
    try:
        return pwd.getpwnam("WireGuard VPN").pw_uid
    except KeyError:
        return -1


def audit(uid, pid, cmd, ok, detail=""):
    rec = {"ts": int(time.time()), "uid": uid, "pid": pid, "cmd": cmd, "ok": bool(ok),
           "detail": str(detail)[:500]}
    try:
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        try:
            os.chmod(AUDIT, 0o640)
            os.chown(AUDIT, 0, group_id())
        except OSError:
            pass
        if AUDIT.stat().st_size > 2_000_000:
            os.replace(AUDIT, AUDIT.with_suffix(".1"))
    except OSError:
        pass


def rate_ok(uid):
    now = time.time()
    with _rl_lock:
        bucket = _rl.setdefault(uid, [])
        bucket[:] = [t for t in bucket if now - t < RATE_WINDOW]
        if len(bucket) >= RATE_LIMIT:
            return False
        bucket.append(now)
        return True


def read_snapshot(require_owner=True):
    try:
        st = APPLY.stat()
    except OSError:
        raise wgcore.ApplyError("no_snapshot", "Снимок конфигурации ещё не создан")
    if st.st_size > 256 * 1024:
        raise wgcore.ApplyError("bad_snapshot", "Снимок конфигурации слишком большой")
    uid = pkg_uid()
    if require_owner and uid >= 0 and st.st_uid != uid:
        raise wgcore.ApplyError("bad_snapshot", "Снимок конфигурации принадлежит не пакетному пользователю")
    if st.st_mode & 0o077:
        raise wgcore.ApplyError("bad_snapshot", "Снимок конфигурации доступен другим пользователям")
    try:
        data = json.loads(APPLY.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise wgcore.ApplyError("bad_snapshot", f"Не удалось прочитать снимок: {exc}")
    return wgcore.normalize_snapshot(data)


def default_snapshot():
    return {"rev": 0, "running": False,
            "iface": {"name": "wgvpn0", "port": 51821, "subnet": "10.41.41.0/24",
                      "address": "10.41.41.1", "mtu": 1420, "private_key": ZERO_KEY,
                      "nat": True, "lan_routes": [], "keepalive": 25},
            "peers": []}


def handle(req, uid, pid):
    cmd = str(req.get("cmd") or "")
    if cmd not in ALLOWED_CMDS:
        return {"ok": False, "error": "unknown command", "code": "unknown_command"}
    if not rate_ok(uid):
        return {"ok": False, "error": "слишком много запросов", "code": "rate_limited"}
    if cmd == "ping":
        return {"ok": True, "version": VERSION, "pid": os.getpid(), "uid": os.geteuid()}
    if cmd == "self-exit":
        threading.Timer(0.3, lambda: os._exit(0)).start()
        return {"ok": True, "bye": True}
    if cmd == "service-restart":
        # Новый код пакета уже распакован; systemd перезапустит helper.
        subprocess.Popen(["systemctl", "restart", "wireguard-vpn-helper.service"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        return {"ok": True, "restarting": True}
    if cmd == "shutdown":
        # Удаление пакета: убрать сеть, отключить и остановить unit.
        try:
            subprocess.run(["systemctl", "disable", "wireguard-vpn-helper.service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
        wgcore.cleanup_all()
        try:
            SOCK.unlink()
        except OSError:
            pass
        threading.Timer(0.5, lambda: subprocess.Popen(
            ["systemctl", "stop", "wireguard-vpn-helper.service"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)).start()
        threading.Timer(2.0, lambda: os._exit(0)).start()
        return {"ok": True, "shutdown": True}
    if cmd == "autostart":
        # Home Assistant создаёт /var/packages/<pkg>/enabled при ручном старте и удаляет
        # при остановке. Восстанавливаем маркер автозапуска после установки.
        try:
            flag = PKG.parent / "enabled"
            flag.touch(exist_ok=True)
            os.chmod(flag, 0o644)
            return {"ok": True, "enabled": True}
        except OSError as exc:
            return {"ok": False, "error": str(exc), "code": "autostart"}
    if cmd == "guard":
        try:
            snap = read_snapshot(require_owner=False)
        except wgcore.ApplyError:
            return {"ok": True, "jumps": False}
        if snap.get("running"):
            with _apply_lock:
                # Home Assistant при загрузке/событии интерфейса может пересоздать
                # iptables; возвращаем свои цепочки, NAT и jump-правила.
                wgcore.network_up(snap)
                wgcore.ensure_jumps(snap)
            return {"ok": True, "jumps": True}
        return {"ok": True, "jumps": False}
    if cmd == "diagnose":
        snap = None
        try:
            snap = read_snapshot(require_owner=False)
        except wgcore.ApplyError:
            pass
        return {"ok": True, "checks": wgcore.diagnose(snap)}
    if cmd == "status":
        try:
            snap = read_snapshot(require_owner=False)
        except wgcore.ApplyError:
            snap = dict(default_snapshot())
        srv = wgcore.Server(snap)
        st = srv.status()
        st["uptime"] = wgcore.status_uptime(st.get("started_at"))
        st["applied_rev"] = snap.get("rev", 0)
        return {"ok": True, "status": st}
    with _apply_lock:
        if cmd == "stop":
            try:
                snap = read_snapshot(require_owner=False)
            except wgcore.ApplyError:
                snap = dict(default_snapshot())
            snap["running"] = False
            wgcore.Server(snap).stop()
            return {"ok": True, "running": False}
        snap = read_snapshot()
        if cmd == "start":
            snap["running"] = True
        elif cmd == "apply":
            pass
        elif cmd == "restart":
            snap["running"] = True
            wgcore.Server(snap).stop()
        result = wgcore.Server(snap).apply()
        return {"ok": True, "running": result.get("running", True), "rev": snap["rev"],
                "wan": result.get("wan") or wgcore.default_iface()}


def serve_conn(conn, addr):
    uid = pid = -1
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", creds)
        allowed_uid = pkg_uid()
        if uid not in (0, allowed_uid) or (uid != 0 and gid not in (group_id(), 999)):
            conn.sendall(b'{"ok":false,"error":"forbidden peer","code":"peercred"}\n')
            LOG.warning("отклонено подключение uid=%s gid=%s pid=%s", uid, gid, pid)
            audit(uid, pid, "-", False, "peercred")
            return
        conn.settimeout(30)
        data = b""
        while not data.endswith(b"\n") and len(data) < MAX_REQ:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        if len(data) >= MAX_REQ:
            raise ValueError("request too large")
        req = json.loads(data.decode("utf-8") or "{}")
        if not isinstance(req, dict):
            raise ValueError("bad request")
        resp = handle(req, uid, pid)
    except (ValueError, UnicodeDecodeError) as exc:
        resp = {"ok": False, "error": "bad request", "code": "bad_request", "detail": str(exc)}
    except wgcore.ApplyError as exc:
        resp = {"ok": False, "error": exc.message, "code": exc.code,
                "rollback": getattr(exc, "rollback", None), "details": exc.details}
    except Exception as exc:  # noqa: BLE001 — helper не должен падать из-за запроса
        LOG.exception("ошибка обработки команды")
        resp = {"ok": False, "error": str(exc), "code": "internal"}
    try:
        conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode())
    except OSError:
        pass
    audit(uid, pid, req.get("cmd", "-") if isinstance(locals().get("req"), dict) else "-",
          resp.get("ok"), resp.get("code") or resp.get("error") or "")
    conn.close()


def main():
    os.umask(0o027)
    setup_logging()
    if "--cleanup" in sys.argv:
        LOG.info("уборка сети WireGuard VPN")
        wgcore.cleanup_all()
        return 0
    VAR.mkdir(parents=True, exist_ok=True)
    try:
        SOCK.unlink()
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(SOCK))
    os.chmod(SOCK, 0o660)
    try:
        os.chown(SOCK, 0, group_id())
    except OSError:
        pass
    s.listen(16)
    LOG.info("helper слушает %s", SOCK)

    def shutdown(*_):
        LOG.info("helper завершается")
        try:
            s.close()
        except OSError:
            pass
        os._exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    while True:
        try:
            conn, addr = s.accept()
        except OSError:
            break
        threading.Thread(target=serve_conn, args=(conn, addr), daemon=True).start()
    return 0


if __name__ == "__main__":
    sys.exit(main())
