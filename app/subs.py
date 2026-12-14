"""
WireGuard VPN Subscriptions — агрегатор подписок VPN внутри WireGuard VPN (на основе SynoSubs).

  подписки провайдеров ──► панель: скачать (свой User-Agent и HWID), разобрать, проверить каждый сервер
                                   реальным запросом через Xray ──► живые серверы
  /sub/<токен> ──► список ссылок на живые серверы (base64) — Happ, v2rayNG, Streisand…
  ?format=plain ──► тот же список текстом.

  • Проверка идёт временным Xray с HTTP-входами на 127.0.0.1 — наружу ничего не открывается.
  • Пакет слушает только loopback; наружу его отдаёт nginx Home Assistant (см. nginx/synosubs.conf).
"""
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

_HERE = os.path.dirname(os.path.abspath(__file__))
XRAY_BIN = os.environ.get("XRAY_BIN_PATH") or os.path.join(os.path.dirname(_HERE), "bin", "xray")
PROBE_URL = os.environ.get("SUBS_PROBE_URL", "https://www.gstatic.com/generate_204")
INTERVAL = int(os.environ.get("SUBS_INTERVAL") or 15 * 60)
MAX_SOURCES = 20
MAX_LINKS = 50
MAX_NODES = 300                # всего серверов после склейки
MAX_BODY = 5 * 1024 * 1024
BATCH = 50
PROBE_TIMEOUT = 8
PROBE_WORKERS = 16
_ACTIVE = set()
_ACTIVE_LOCK = threading.Lock()


def kill_checks():
    """Останавливает временные Xray-процессы при выключении сервера."""
    with _ACTIVE_LOCK:
        procs = list(_ACTIVE)
    for p in procs:
        if p.poll() is None:
            p.terminate()

UA_PRESETS = ["Happ/3.8.1", "v2rayNG/1.10.5", "v2RayTun/5.17", "Streisand/1.6.48", "v2rayN/7.15.4"]
DEFAULT_UA = UA_PRESETS[0]
HWID_RE = re.compile(r"^[A-Za-z0-9=-]{10,64}$")
UA_RE = re.compile(r"^[\x20-\x7e]{1,200}$")
HDR_RE = re.compile(r"^[\x20-\x7e]{0,64}$")
NAME_RE = re.compile(r"^[^\x00-\x1f]{1,40}$")

PROTOS = ("vless", "vmess", "trojan", "shadowsocks")
NETWORKS = ("tcp", "ws", "grpc", "httpupgrade", "xhttp")
SS_METHODS = ("aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
              "xchacha20-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
              "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305")
VMESS_SEC = ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero")
HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]{1,253}$")
# проверка полей узла: то, что попадёт в конфиг Xray
CHECKS = {
    "uuid": r"^[A-Za-z0-9-]{0,64}$",
    "password": r"^[\x21-\x7e]{0,200}$",
    "encryption": r"^[A-Za-z0-9._+-]{0,600}$",
    "sni": r"^[A-Za-z0-9.-]{0,253}$",
    "fp": r"^[a-z0-9_]{0,32}$",
    "pbk": r"^[A-Za-z0-9_=+/-]{0,100}$",
    "sid": r"^[0-9a-fA-F]{0,16}$",
    "spx": r"^[\x21-\x7e]{0,200}$",
    "flow": r"^[a-z0-9-]{0,40}$",
    "path": r"^(/[\x21-\x7e]{0,200})?$",
    "host": r"^[A-Za-z0-9.-]{0,253}$",
    "service": r"^[A-Za-z0-9._/-]{0,200}$",
    "mode": r"^(|auto|packet-up|stream-up|stream-one)$",
    "alpn": r"^[a-z0-9/.,-]{0,100}$",
}
FIELDS = ["proto", "address", "port", "uuid", "password", "method", "vmsec", "security", "network"] + \
    [k for k in CHECKS if k not in ("uuid", "password")]


# ───────────────────────────── разбор ссылок ─────────────────────────────

def _b64(s):
    s = re.sub(r"\s+", "", str(s))
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_")).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise ValueError("не base64")


def _label(v):
    return "".join(ch for ch in str(v or "") if ch.isprintable()).strip()[:80]


def _net(t):
    t = (t or "tcp").lower()
    return {"raw": "tcp", "": "tcp", "splithttp": "xhttp"}.get(t, t)


def clean_node(n):
    """Проверка и нормализация: всё, что попадёт в конфиг Xray. Ошибка — ValueError."""
    out = {k: n.get(k, "") for k in FIELDS}
    for k in FIELDS:
        if k != "port":
            out[k] = "" if out[k] is None else str(out[k])
    try:
        out["port"] = int(n.get("port"))
    except (TypeError, ValueError):
        raise ValueError("неверный порт")
    if not 0 < out["port"] < 65536:
        raise ValueError("неверный порт")
    out["address"] = out["address"].strip("[]")
    if not HOST_RE.match(out["address"]):
        raise ValueError("неверный адрес")
    if out["proto"] not in PROTOS:
        raise ValueError(f"протокол {out['proto']} не поддерживается")
    out["security"] = out["security"] or "none"
    out["network"] = _net(out["network"])
    if out["security"] not in ("none", "tls", "reality"):
        raise ValueError(f"security={out['security']} не поддерживается")
    if out["network"] not in NETWORKS:
        raise ValueError(f"транспорт {out['network']} не поддерживается")
    for k, rx in CHECKS.items():
        if not re.match(rx, out[k]):
            raise ValueError(f"недопустимое значение {k}")
    p = out["proto"]
    if p in ("vless", "vmess") and not re.match(r"^[A-Za-z0-9-]{1,64}$", out["uuid"]):
        raise ValueError("нет UUID")
    if p in ("trojan", "shadowsocks") and not out["password"]:
        raise ValueError("нет пароля")
    if p == "vless":
        out["encryption"] = out["encryption"] or "none"
    if p == "vmess" and (out["vmsec"] or "auto") not in VMESS_SEC:
        raise ValueError(f"шифрование vmess {out['vmsec']} не поддерживается")
    if p == "vmess":
        out["vmsec"] = out["vmsec"] or "auto"
    if p == "shadowsocks":
        if out["method"] not in SS_METHODS:
            raise ValueError(f"шифр shadowsocks {out['method'] or '—'} не поддерживается")
        out["security"], out["network"] = "none", "tcp"
    if out["security"] == "reality" and not out["pbk"]:
        raise ValueError("для REALITY нужен pbk")
    if out["security"] == "reality" and p not in ("vless", "trojan"):
        raise ValueError("REALITY — только vless и trojan")
    if p != "vless":
        out["flow"] = out["encryption"] = ""
    if p not in ("trojan", "shadowsocks"):
        out["password"] = ""
    if p != "shadowsocks":
        out["method"] = ""
    if p != "vmess":
        out["vmsec"] = ""
    if out["security"] == "none":
        out["sni"] = out["fp"] = out["pbk"] = out["sid"] = out["spx"] = out["alpn"] = ""
    elif out["security"] == "tls":
        out["pbk"] = out["sid"] = out["spx"] = ""
        out["fp"] = out["fp"] or "chrome"
    else:
        out["alpn"] = ""
        out["fp"] = out["fp"] or "chrome"
    if out["network"] != "grpc":
        out["service"] = ""
    if out["network"] != "xhttp":
        out["mode"] = ""
    if out["network"] in ("tcp", "grpc"):
        out["path"] = out["host"] = ""
    return out


def node_key(n):
    s = json.dumps([n[k] for k in FIELDS], ensure_ascii=False)
    return hashlib.sha1(s.encode()).hexdigest()[:12]


def _query_node(proto, u, q):
    return {
        "proto": proto, "address": u.hostname or "", "port": u.port,
        "security": q.get("security") or ("tls" if proto == "trojan" else "none"),
        "network": q.get("type") or "tcp",
        "sni": q.get("sni") or q.get("peer") or "", "fp": q.get("fp") or "",
        "pbk": q.get("pbk") or "", "sid": q.get("sid") or "", "spx": q.get("spx") or "",
        "flow": q.get("flow") or "", "path": q.get("path") or "", "host": q.get("host") or "",
        "service": q.get("serviceName") or "", "mode": q.get("mode") or "", "alpn": q.get("alpn") or "",
        "encryption": q.get("encryption") or "",
    }


def parse_link(link):
    """Одна ссылка -> (узел, метка). ValueError — не поддерживается или с ошибкой."""
    link = str(link or "").strip()
    if len(link) > 8000 or any(ord(ch) < 0x20 for ch in link):
        raise ValueError("слишком длинная ссылка")
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vmess":
        try:
            d = json.loads(_b64(link[8:].split("#", 1)[0]))
        except ValueError:
            raise ValueError("vmess: не JSON")
        if not isinstance(d, dict):
            raise ValueError("vmess: не JSON")
        if str(d.get("type") or "none") not in ("none", ""):
            raise ValueError(f"vmess: маскировка {d.get('type')} не поддерживается")
        net = _net(d.get("net"))
        n = {"proto": "vmess", "address": d.get("add"), "port": d.get("port"), "uuid": d.get("id"),
             "vmsec": d.get("scy") or "auto", "security": "tls" if d.get("tls") == "tls" else "none",
             "network": net, "sni": d.get("sni") or "", "fp": d.get("fp") or "", "alpn": d.get("alpn") or "",
             "host": d.get("host") or "", "path": "" if net == "grpc" else (d.get("path") or ""),
             "service": (d.get("path") or "") if net == "grpc" else ""}
        return clean_node(n), _label(d.get("ps"))
    u = urlparse(link)
    try:
        u.port
    except ValueError:
        raise ValueError("неверный порт")
    label = _label(unquote(u.fragment or ""))
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    if scheme in ("vless", "trojan"):
        if q.get("headerType") not in (None, "", "none"):
            raise ValueError(f"маскировка {q['headerType']} не поддерживается")
        n = _query_node(scheme, u, q)
        n["uuid" if scheme == "vless" else "password"] = unquote(u.netloc.rpartition("@")[0])
        return clean_node(n), label
    if scheme == "ss":
        if q.get("plugin"):
            raise ValueError("shadowsocks с плагином не поддерживается")
        if "@" in u.netloc:
            info = unquote(u.netloc.rpartition("@")[0])
            if ":" not in info:
                info = _b64(info)
            host, port = u.hostname, u.port
        else:                                   # старый вид: ss://base64(метод:пароль@адрес:порт)
            raw = _b64(u.netloc)
            info, _, hp = raw.rpartition("@")
            hu = urlparse("//" + hp)
            host, port = hu.hostname, hu.port
        method, _, password = info.partition(":")
        return clean_node({"proto": "shadowsocks", "address": host, "port": port, "method": method.lower(),
                           "password": password}), label
    raise ValueError(f"{scheme}:// не поддерживается")


def _from_xray_outbound(o):
    """Исходящее подключение Xray (подписка в формате JSON) -> узел."""
    p, st = o.get("protocol"), o.get("streamSettings") or {}
    s = o.get("settings") or {}
    net = _net(st.get("network"))
    sec = st.get("security") or "none"
    n = {"proto": p, "network": net, "security": sec}
    if p in ("vless", "vmess"):
        v = (s.get("vnext") or [{}])[0]
        usr = (v.get("users") or [{}])[0]
        n.update(address=v.get("address"), port=v.get("port"), uuid=usr.get("id"),
                 encryption=usr.get("encryption") or "", flow=usr.get("flow") or "",
                 vmsec=usr.get("security") or "auto")
    elif p in ("trojan", "shadowsocks"):
        v = (s.get("servers") or [{}])[0]
        n.update(address=v.get("address"), port=v.get("port"), password=v.get("password"),
                 method=str(v.get("method") or "").lower())
    else:
        raise ValueError(f"протокол {p} не поддерживается")
    if sec == "reality":
        r = st.get("realitySettings") or {}
        n.update(sni=r.get("serverName") or "", fp=r.get("fingerprint") or "", pbk=r.get("publicKey") or "",
                 sid=r.get("shortId") or "", spx=r.get("spiderX") or "")
    elif sec == "tls":
        t = st.get("tlsSettings") or {}
        n.update(sni=t.get("serverName") or "", fp=t.get("fingerprint") or "", alpn=",".join(t.get("alpn") or []))
    tr = (st.get(net + "Settings") if net in ("ws", "httpupgrade", "xhttp", "grpc") else None) or {}
    if net == "grpc":
        n["service"] = tr.get("serviceName") or ""
    elif net in ("ws", "httpupgrade", "xhttp"):
        n.update(path=tr.get("path") or "", host=tr.get("host") or (tr.get("headers") or {}).get("Host") or "",
                 mode=tr.get("mode") or "")
    elif net == "tcp" and ((st.get("tcpSettings") or st.get("rawSettings") or {}).get("header") or {}).get("type") \
            not in (None, "none"):
        raise ValueError("маскировка tcp не поддерживается")
    return clean_node(n)


def parse_body(text):
    """Тело подписки -> (узлы [(узел, метка)], пропущено, причины пропуска)."""
    t = (text or "").lstrip("﻿").strip()
    if not t:
        raise ValueError("подписка пустая")
    if t.startswith("<"):
        raise ValueError("вместо подписки пришла HTML-страница — проверь ссылку, User-Agent и HWID")
    if t[0] in "[{":
        try:
            d = json.loads(t)
        except ValueError:
            raise ValueError("ответ похож на JSON, но не разбирается")
        return _parse_json(d)
    if re.search(r"^(proxies|proxy-groups|mixed-port|port|outbounds)\s*:", t, re.M):
        raise ValueError("пришёл конфиг Clash/sing-box (YAML) — выбери User-Agent Happ или v2rayNG")
    if "://" not in t:
        try:
            t = _b64(t)
        except ValueError:
            raise ValueError("не удалось разобрать подписку: не base64 и не список ссылок")
    out, skipped, why = [], 0, {}
    for line in t.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        try:
            out.append(parse_link(line))
        except ValueError as e:
            skipped += 1
            why[str(e)] = why.get(str(e), 0) + 1
    if not out and not skipped:
        raise ValueError("в подписке нет ни одной ссылки на сервер")
    return out, skipped, why


def _parse_json(d):
    confs = d if isinstance(d, list) else [d]
    out, skipped, why = [], 0, {}
    for c in confs[:1000]:
        if not isinstance(c, dict):
            continue
        label = _label(c.get("remarks") or c.get("tag") or "")
        for o in c.get("outbounds") or []:
            if not isinstance(o, dict) or o.get("protocol") in ("freedom", "blackhole", "dns", None):
                continue
            try:
                out.append((_from_xray_outbound(o), label or _label(o.get("tag"))))
            except (ValueError, TypeError, AttributeError, IndexError) as e:
                skipped += 1
                why[str(e)] = why.get(str(e), 0) + 1
            break                               # в конфиге клиента прокси — первый исходящий
    if not out and not skipped:
        raise ValueError("в JSON нет серверов")
    return out, skipped, why


# ───────────────────────────── ссылки из узлов ─────────────────────────────

def _host(a):
    try:
        if ipaddress.ip_address(a).version == 6:
            return f"[{a}]"
    except ValueError:
        pass
    return a


def build_link(n, label):
    p = n["proto"]
    if p == "vmess":
        d = {"v": "2", "ps": label, "add": n["address"], "port": str(n["port"]), "id": n["uuid"], "aid": "0",
             "scy": n["vmsec"], "net": n["network"], "type": "none", "host": n["host"],
             "path": n["service"] if n["network"] == "grpc" else n["path"],
             "tls": "tls" if n["security"] == "tls" else "", "sni": n["sni"], "alpn": n["alpn"], "fp": n["fp"]}
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    frag = "#" + quote(label, safe="")
    if p == "shadowsocks":
        info = f"{n['method']}:{n['password']}"
        user = quote(info, safe="") if n["method"].startswith("2022-") else \
            base64.urlsafe_b64encode(info.encode()).decode().rstrip("=")
        return f"ss://{user}@{_host(n['address'])}:{n['port']}{frag}"
    q = {"type": n["network"], "security": n["security"]}
    if p == "vless":
        q["encryption"] = n["encryption"] or "none"
    for k, name in (("flow", "flow"), ("sni", "sni"), ("fp", "fp"), ("pbk", "pbk"), ("sid", "sid"),
                    ("spx", "spx"), ("alpn", "alpn"), ("path", "path"), ("host", "host"),
                    ("service", "serviceName"), ("mode", "mode")):
        if n[k]:
            q[name] = n[k]
    user = quote(n["uuid"] if p == "vless" else n["password"], safe="")
    return f"{p}://{user}@{_host(n['address'])}:{n['port']}?{urlencode(q, quote_via=quote)}{frag}"


# ───────────────────────────── конфиг Xray для узла ─────────────────────────────

def stream_settings(n):
    net = n["network"]
    s = {"network": net}
    if net == "ws":
        s["wsSettings"] = {"path": n["path"] or "/", "host": n["host"]}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": n["service"]}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": n["path"] or "/", "host": n["host"]}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": n["path"] or "/", "host": n["host"], "mode": n["mode"] or "auto"}
    if n["security"] == "reality":
        s["security"] = "reality"
        s["realitySettings"] = {"serverName": n["sni"], "fingerprint": n["fp"] or "chrome",
                                "publicKey": n["pbk"], "shortId": n["sid"], "spiderX": n["spx"]}
    elif n["security"] == "tls":
        tls = {"serverName": n["sni"] or n["address"], "fingerprint": n["fp"] or "chrome"}
        if n["alpn"]:
            tls["alpn"] = [a for a in n["alpn"].split(",") if a]
        s["security"] = "tls"
        s["tlsSettings"] = tls
    return s


def outbound(n, tag):
    p = n["proto"]
    if p in ("vless", "vmess"):
        user = {"id": n["uuid"]}
        if p == "vless":
            user["encryption"] = n["encryption"] or "none"
            if n["flow"]:
                user["flow"] = n["flow"]
        else:
            user["security"] = n["vmsec"] or "auto"
        settings = {"vnext": [{"address": n["address"], "port": n["port"], "users": [user]}]}
    elif p == "trojan":
        settings = {"servers": [{"address": n["address"], "port": n["port"], "password": n["password"]}]}
    else:
        settings = {"servers": [{"address": n["address"], "port": n["port"], "method": n["method"],
                                 "password": n["password"]}]}
    return {"tag": tag, "protocol": p, "settings": settings, "streamSettings": stream_settings(n)}


# ───────────────────────────── скачивание подписки ─────────────────────────────

def new_hwid():
    return secrets.token_hex(16)


def clean_source(d, old=None):
    old = old or {}
    name = str(d.get("name", old.get("name", "")) or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("имя: до 40 символов")
    url = str(d.get("url", old.get("url", "")) or "").strip()
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname or len(url) > 2000 or any(ord(c) < 0x21 for c in url):
        raise ValueError("ссылка подписки: нужен адрес вида https://…")
    ua = str(d.get("ua", old.get("ua", DEFAULT_UA)) or DEFAULT_UA).strip()
    if not UA_RE.match(ua):
        raise ValueError("User-Agent: латиница, до 200 символов")
    hwid = str(d.get("hwid", old.get("hwid", "")) or "").strip() or old.get("hwid") or new_hwid()
    if not HWID_RE.match(hwid):
        raise ValueError("HWID: 10–64 символа — латиница, цифры, = и -")
    out = {"id": old.get("id") or secrets.token_hex(4), "name": name, "url": url, "ua": ua, "hwid": hwid,
           "enabled": bool(d.get("enabled", old.get("enabled", True)))}
    for k, default in (("os", "Android"), ("osver", "14"), ("model", "WireGuard VPN")):
        v = d.get(k, old.get(k))
        v = str(v).strip() if v is not None else default
        if not HDR_RE.match(v):
            raise ValueError(f"{k}: латиница, до 64 символов")
        out[k] = v
    return out


def _userinfo(h):
    """subscription-userinfo: upload=…; download=…; total=…; expire=…"""
    out = {}
    for part in (h or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k in ("upload", "download", "total", "expire") and v.strip().isdigit():
            out[k] = int(v.strip())
    return out


def fetch(src):
    headers = {"User-Agent": src["ua"], "Accept": "*/*", "x-hwid": src["hwid"],
               "x-device-os": src.get("os") or "Android", "x-ver-os": src.get("osver") or "14",
               "x-device-model": src.get("model") or "WireGuard VPN", "Accept-Language": "ru-RU,ru;q=0.9"}
    req = urllib.request.Request(src["url"], headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=25) as r:
            data = r.read(MAX_BODY + 1)
            hdr = r.headers
    except urllib.error.HTTPError as e:
        hint = ""
        if e.headers.get("x-hwid-not-supported"):
            hint = " — провайдер не принял HWID"
        elif e.headers.get("x-hwid-limit") or e.headers.get("x-hwid-max-devices-reached"):
            hint = " — превышен лимит устройств (HWID): впиши HWID одного из своих устройств"
        elif e.code in (403, 404):
            hint = " — ссылка неверна, подписка закончилась или провайдер требует другой User-Agent/HWID"
        raise ValueError(f"HTTP {e.code}{hint}")
    except (urllib.error.URLError, OSError) as e:
        raise ValueError(f"нет ответа: {getattr(e, 'reason', e)}")
    if len(data) > MAX_BODY:
        raise ValueError("подписка больше 5 МБ")
    title = hdr.get("profile-title") or ""
    if title.startswith("base64:"):
        try:
            title = _b64(title[7:])
        except ValueError:
            title = ""
    return data.decode("utf-8", errors="replace"), {"userinfo": _userinfo(hdr.get("subscription-userinfo")),
                                                    "title": _label(title)}


def port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


# ───────────────────────────── проверка серверов ─────────────────────────────

def _free_ports(n):
    socks, ports = [], []
    try:
        for _ in range(n):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
            ports.append(s.getsockname()[1])
    finally:
        for s in socks:
            s.close()
    return ports


def _probe(port):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}))
    best = None
    for _ in range(2):
        t = time.monotonic()
        try:
            with opener.open(urllib.request.Request(PROBE_URL, headers={"User-Agent": "Mozilla/5.0"}),
                             timeout=PROBE_TIMEOUT) as r:
                r.read(1024)
                if r.status in (200, 204):
                    ms = int((time.monotonic() - t) * 1000)
                    best = ms if best is None else min(best, ms)
                    if best < 1500:
                        break
        except urllib.error.HTTPError as e:
            if e.code in (200, 204):
                best = int((time.monotonic() - t) * 1000)
                break
        except (OSError, ValueError):
            pass
    return best


def _run_batch(nodes, workdir):
    """{индекс: мс или None}; None вместо словаря — Xray не принял конфиг."""
    ports = _free_ports(len(nodes))
    conf = {"log": {"loglevel": "none"},
            "inbounds": [{"tag": f"in{i}", "listen": "127.0.0.1", "port": p, "protocol": "http"}
                         for i, p in enumerate(ports)],
            "outbounds": [{"tag": "block", "protocol": "blackhole"}] +
                         [outbound(n, f"out{i}") for i, n in enumerate(nodes)],
            "routing": {"rules": [{"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"}
                                  for i in range(len(nodes))]}}
    fd, path = tempfile.mkstemp(dir=workdir, prefix="check-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(conf, f)
    proc = None
    try:
        proc = subprocess.Popen([XRAY_BIN, "run", "-config", path], stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, cwd=workdir, start_new_session=True)
        with _ACTIVE_LOCK:
            _ACTIVE.add(proc)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return None
            if all(port_open(p) for p in ports[-1:] + ports[:1]):
                break
            time.sleep(0.15)
        else:
            return None
        with concurrent.futures.ThreadPoolExecutor(PROBE_WORKERS) as ex:
            res = list(ex.map(_probe, ports))
        return dict(enumerate(res))
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if proc:
            with _ACTIVE_LOCK:
                _ACTIVE.discard(proc)
        os.unlink(path)


def _check_group(nodes, workdir, out):
    if not nodes:
        return
    r = _run_batch([n for _, n in nodes], workdir)
    if r is not None:
        for i, (key, _) in enumerate(nodes):
            out[key] = r.get(i)
        return
    if len(nodes) == 1:
        out[nodes[0][0]] = "config"            # Xray не принял именно этот сервер
        return
    mid = len(nodes) // 2
    _check_group(nodes[:mid], workdir, out)
    _check_group(nodes[mid:], workdir, out)


def check_nodes(nodes, workdir):
    """[(ключ, узел)] -> {ключ: мс | None (не отвечает) | "config" (Xray не принял)}."""
    if not os.access(XRAY_BIN, os.X_OK):
        raise ValueError("Xray не найден — переустановите WireGuard VPN")
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    out = {}
    for i in range(0, len(nodes), BATCH):
        _check_group(nodes[i:i + BATCH], workdir, out)
    return out


# ───────────────────────────── состояние ─────────────────────────────

class Subs:
    """Настройки (источники, ссылки) и последний результат проверки — в meta."""

    def __init__(self, store, data_dir):
        self.store = store
        self.workdir = str(data_dir / "subs-check")
        self.lock = threading.Lock()
        self.running = False
        self.progress = ""
        self.conf = self._load("subs_conf", {"sources": [], "links": []})
        self.state = self._load("subs_state", {"nodes": [], "sources": {}, "checked": 0, "error": None})

    def _load(self, key, default):
        try:
            v = json.loads(self.store.get_meta(key, "", secret=True) or "null")
            if isinstance(v, dict):
                return {**default, **v}
        except ValueError:
            pass
        return default

    def save_conf(self):
        self.store.set_meta("subs_conf", json.dumps(self.conf, ensure_ascii=False), secret=True)

    def save_state(self):
        self.store.set_meta("subs_state", json.dumps(self.state, ensure_ascii=False), secret=True)

    # ── обновление: скачать, склеить, проверить (в потоке)
    def refresh(self):
        with self.lock:
            if self.running:
                return False
            self.running = True
        try:
            self._refresh()
        except Exception as e:                  # noqa: BLE001 — состояние для админа, панель живёт дальше
            self.state["error"] = str(e)
            self.save_state()
        finally:
            self.running = False
            self.progress = ""
        return True

    def _refresh(self):
        old = {n["key"]: n for n in self.state.get("nodes", [])}
        nodes, seen, src_state = [], {}, {}
        for src in self.conf["sources"]:
            if not src.get("enabled", True):
                continue
            self.progress = f"Скачиваю «{src['name']}»"
            st = {"fetched": int(time.time()), "error": None}
            try:
                text, meta = fetch(src)
                st["via"] = "напрямую"
                parsed, skipped, why = parse_body(text)
                st.update(meta, count=len(parsed), skipped=skipped,
                          why=sorted(why.items(), key=lambda x: -x[1])[:5])
            except ValueError as e:
                # провайдер недоступен — его серверы из прошлой проверки остаются (из кэша)
                st["error"] = str(e)
                prev = self.state.get("sources", {}).get(src["id"], {})
                st.update({k: prev.get(k) for k in ("userinfo", "title", "count") if prev.get(k) is not None})
                parsed = [(o["node"], o["label"]) for o in old.values() if src["id"] in o["src"]]
                st["cached"] = True
            src_state[src["id"]] = st
            for node, label in parsed:
                k = node_key(node)
                if k in seen:
                    if src["id"] not in seen[k]["src"]:
                        seen[k]["src"].append(src["id"])
                    continue
                if len(nodes) >= MAX_NODES:
                    break
                e = {"key": k, "node": node, "label": label or f"{node['address']}:{node['port']}",
                     "src": [src["id"]], "ms": None, "alive": None, "fail": 0,
                     "first": old.get(k, {}).get("first") or int(time.time())}
                seen[k] = e
                nodes.append(e)
        self.progress = f"Проверяю {len(nodes)} серверов"
        res = check_nodes([(n["key"], n["node"]) for n in nodes], self.workdir) if nodes else {}
        now = int(time.time())
        for n in nodes:
            r = res.get(n["key"])
            n["checked"] = now
            if r == "config":
                n.update(alive=False, ms=None, error="Xray не принял параметры сервера")
            elif r is None:
                n.update(alive=False, ms=None, fail=old.get(n["key"], {}).get("fail", 0) + 1)
            else:
                n.update(alive=True, ms=r, fail=0, last_ok=now)
            if r is None and old.get(n["key"], {}).get("last_ok"):
                n["last_ok"] = old[n["key"]]["last_ok"]
        nodes.sort(key=lambda n: (not n["alive"], n["ms"] or 0))
        self.state = {"nodes": nodes, "sources": src_state, "checked": now, "error": None}
        self.save_state()

    # ── что отдаём по ссылке
    def alive(self):
        return [n for n in self.state.get("nodes", []) if n.get("alive")]

    def link_by_token(self, token):
        return next((l for l in self.conf["links"] if secrets.compare_digest(l["token"], token)), None)

    def render(self, link):
        """Тело подписки: base64-список живых серверов; None — отдавать нечего."""
        alive = self.alive()
        if not alive:
            return None
        used, lines = set(), []
        for n in alive:
            label, suffix = n["label"], 2
            while label in used:
                label = f"{n['label']} ({suffix})"
                suffix += 1
            used.add(label)
            lines.append(build_link(n["node"], label))
        return base64.b64encode("\n".join(lines).encode()).decode(), "text/plain"

    def public(self):
        """Для админки."""
        names = {s["id"]: s["name"] for s in self.conf["sources"]}
        nodes = [{"key": n["key"], "label": n["label"], "proto": n["node"]["proto"],
                  "address": n["node"]["address"], "port": n["node"]["port"],
                  "network": n["node"]["network"], "security": n["node"]["security"],
                  "src": [names.get(s, "?") for s in n["src"]], "alive": n.get("alive"), "ms": n.get("ms"),
                  "error": n.get("error"), "last_ok": n.get("last_ok")} for n in self.state.get("nodes", [])]
        return {"sources": self.conf["sources"], "links": self.conf["links"],
                "state": {k: v for k, v in self.state.items() if k != "nodes"}, "nodes": nodes,
                "running": self.running, "progress": self.progress, "ua_presets": UA_PRESETS,
                "interval": INTERVAL}


def new_link(d, old=None):
    old = old or {}
    name = str(d.get("name", old.get("name", "")) or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("имя: до 40 символов")
    return {"id": old.get("id") or secrets.token_hex(4), "name": name,
            "enabled": bool(d.get("enabled", old.get("enabled", True))),
            "token": old.get("token") or secrets.token_urlsafe(24),
            "created": old.get("created") or int(time.time())}
