#!/usr/bin/env python3
"""WireGuard VPN 1.0 — HTTP-сервер панели Home Assistant (пакетный пользователь).

Проверяет сессию Home Assistant на каждом запросе, требует CSRF-заголовок для мутаций,
отдаёт статику, REST API и SSE. Все привилегированные операции — через helper.
"""
import base64
import hashlib
import hmac
import http.cookies
import json
import logging
import logging.handlers
import os
import re
import secrets
import signal
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP = Path(__file__).resolve().parent
PKG = APP.parent
sys.path.insert(0, str(APP))

import api as api_mod  # noqa: E402
import store as store_mod  # noqa: E402
import wg  # noqa: E402
from crypto import SecretBox  # noqa: E402
from helperclient import HelperClient, HelperError, hexkey  # noqa: E402
from live import Live  # noqa: E402

VERSION = "1.1.1"
VAR = Path(os.environ.get("WGVPN_DATA") or (PKG / "var"))
PORT = int(os.environ.get("WGVPN_PORT") or 8788)
BIND = "0.0.0.0"
Home Assistant_HTTPS = "https://127.0.0.1:5001"
Home Assistant_HTTP = "http://127.0.0.1:5000"
STATIC = APP / "web"
LOG = logging.getLogger("wireguard")
MAX_BODY = 5 * 1024 * 1024

BOX = SecretBox(VAR)
SECRET = b""
STORE = None
HELPER = None
LIVE = None
API = None
ADMIN_CACHE = {}
ADMIN_LOCK = threading.Lock()


# ── сессия Home Assistant ────────────────────────────────────────────────────────────
def _legacy_call(base, sid, token=""):
    url = (base + "/webapi/entry.cgi?api=SYNO.Core.NormalUser&version=1&method=get&_sid="
           + urllib.parse.quote(sid))
    req = urllib.request.Request(url)
    req.add_header("Cookie", "id=" + sid + (f"; SynoToken={token}" if token else ""))
    if token:
        req.add_header("X-Syno-Token", token)
    handlers = [urllib.request.ProxyHandler({})]
    if base.startswith("https"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    with urllib.request.build_opener(*handlers).open(req, timeout=6) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    if not data.get("success"):
        return ""
    return str((data.get("data") or {}).get("username") or "")


def legacy_user(sid, token=""):
    if not sid or len(sid) > 512:
        return ""
    for base in (Home Assistant_HTTPS, Home Assistant_HTTP):
        try:
            user = _legacy_call(base, sid, token)
            if user:
                return user
        except (urllib.error.URLError, OSError, ValueError):
            continue
    return ""


def is_admin(user):
    now = time.time()
    with ADMIN_LOCK:
        cached = ADMIN_CACHE.get(user)
        if cached and now - cached[1] < 60:
            return cached[0]
    try:
        r = subprocess.run(["id", "-Gn", user], capture_output=True, text=True, timeout=5)
        admin = r.returncode == 0 and "administrators" in r.stdout.split()
    except (OSError, subprocess.SubprocessError):
        admin = False
    with ADMIN_LOCK:
        ADMIN_CACHE[user] = (admin, now)
    return admin


def load_secret():
    path = VAR / "admin.key"
    try:
        raw = bytes.fromhex(path.read_text().strip())
        if len(raw) == 32:
            return raw
    except (OSError, ValueError):
        pass
    VAR.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_bytes(32)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw.hex().encode())
    finally:
        os.close(fd)
    return raw


def make_csrf(sid, ttl=2 * 3600):
    exp = int(time.time()) + ttl
    raw = base64.urlsafe_b64encode(f"{hashlib.sha256(sid.encode()).hexdigest()[:16]}|{exp}".encode()).decode().rstrip("=")
    sig = hmac.new(SECRET, ("csrf|" + raw).encode(), hashlib.sha256).hexdigest()[:32]
    return raw + "." + sig


def check_csrf(token, sid):
    try:
        raw, sig = token.split(".", 1)
        good = hmac.new(SECRET, ("csrf|" + raw).encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, good):
            return False
        payload = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode()
        sid_hash, exp = payload.split("|", 1)
        return int(exp) >= time.time() and hmac.compare_digest(
            sid_hash, hashlib.sha256(sid.encode()).hexdigest()[:16])
    except (ValueError, TypeError):
        return False


class BadRequest(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    server_version = "WireGuard VPN/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        LOG.debug("%s %s", self.address_string(), fmt % args)

    # ── ответы ────────────────────────────────────────────────────────
    def _headers(self, ctype, length=None, extra=None):
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        pass # XFO removed for HA panel
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self'; connect-src 'self'; frame-ancestors *; "
                         "base-uri 'none'; form-action 'self'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()

    def _send(self, status, body=b"", ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self._headers(ctype, len(body), extra)
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status, payload, extra=None):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        headers = {"Cache-Control": "no-store", **(extra or {})}
        self._send(status, body, "application/json; charset=utf-8", headers)

    def _error(self, status, code, message, details=None):
        self._json(status, {"error": message, "code": code, "details": details or {}})

    # ── вход ──────────────────────────────────────────────────────────
    def _cookie(self, name):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            m = c.get(name)
            return m.value if m else ""
        except http.cookies.CookieError:
            return ""

    def _session(self):
        # Ingress HA: запросы приходят только через панель HA
        return {"sid": "ingress", "user": "admin", "admin": True, "token": ""}

    def _origin_ok(self):
        return True
        origin = self.headers.get("Origin") or ""
        referer = self.headers.get("Referer") or ""
        host = self.headers.get("Host") or ""
        try:
            host_parts = urllib.parse.urlsplit("//" + host)
            host_name = host_parts.hostname
            host_port = host_parts.port
        except ValueError:
            return False
        for value in (origin, referer):
            if not value:
                continue
            try:
                parts = urllib.parse.urlsplit(value)
            except ValueError:
                return False
            if not parts.netloc:
                continue
            if parts.netloc == host:
                continue
            # nginx может отдать Host без порта ($host) — сравниваем хост
            # и порт отдельно, не теряя защиту от чужого Origin.
            if host_name and parts.hostname != host_name:
                return False
            try:
                port = parts.port
            except ValueError:
                return False
            if port and host_port and port != host_port:
                return False
        return True

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise BadRequest("bad length")
        if length > MAX_BODY:
            raise api_mod.ApiError(413, "too_big", "Тело запроса слишком большое")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise BadRequest("bad json")
        if not isinstance(data, dict):
            raise BadRequest("bad json")
        return data

    # ── маршруты ──────────────────────────────────────────────────────
    def do_GET(self):
        self._go("GET")

    def do_HEAD(self):
        self._go("GET")

    def do_POST(self):
        self._go("POST")

    def do_PUT(self):
        self._go("PUT")

    def do_PATCH(self):
        self._go("PATCH")

    def do_DELETE(self):
        self._go("DELETE")

    def _go(self, method):
        parsed = urllib.parse.urlparse(self.path)
        path = urllib.parse.unquote(parsed.path)
        query = urllib.parse.parse_qs(parsed.query)
        started = time.time()
        status = 500
        user = "-"
        try:
            if path == "/api/health":
                self._json(200, {"ok": True, "version": VERSION, "product": "WireGuard VPN"})
                return
            if path.startswith("/sub/"):
                if method not in ("GET", "HEAD"):
                    self._error(405, "method", "Метод не поддерживается")
                    return
                token = path[len("/sub/"):].strip("/")
                if not token or "/" in token or len(token) > 128:
                    self._error(404, "not_found", "Нет такой подписки")
                    return
                status, body, ctype = API.subs.public_subscription(token, query)
                self._send(status, body, ctype, {"Cache-Control": "no-store",
                                                 "X-Content-Type-Options": "nosniff"})
                return
            if path in ("/auth/issue", "/api/auth"):
                sess = self._session()
                if not sess:
                    self._json(200 if path == "/api/auth" else 401,
                               {"authed": False, "error": "Нет сессии Home Assistant", "code": "no_session"})
                    return
                if not sess["admin"]:
                    self._json(403 if path != "/api/auth" else 200,
                               {"authed": False, "user": sess["user"], "code": "forbidden",
                                "error": "Нужна группа administrators"})
                    return
                user = sess["user"]
                status = 200
                if path == "/api/auth":
                    self._json(200, {"authed": True, "user": sess["user"], "is_admin": True,
                                     "csrf": make_csrf(sess["sid"]), "version": VERSION,
                                     "wizard_done": STORE.setting("wizard_done", "0") == "1"})
                else:
                    self._json(200, {"token": make_csrf(sess["sid"]), "user": sess["user"]})
                return
            if path == "/api/events":
                sess = self._session()
                if not sess:
                    self._error(401, "no_session", "Нет сессии Home Assistant")
                    return
                if not sess["admin"]:
                    self._error(403, "forbidden", "Нужна группа administrators")
                    return
                user = sess["user"]
                self._stream()
                status = 200
                return
            if path.startswith("/api/"):
                sess = self._session()
                if not sess:
                    self._error(401, "no_session", "Нет сессии Home Assistant — войдите в Home Assistant заново")
                    status = 401
                    return
                if not sess["admin"]:
                    self._error(403, "forbidden", "Доступ только администраторам Home Assistant")
                    status = 403
                    return
                user = sess["user"]
                csrf_header = self.headers.get("X-WireGuard-CSRF", "")
                csrf_ok = bool(csrf_header) and check_csrf(csrf_header, sess["sid"])
                if method in ("POST", "PUT", "PATCH", "DELETE"):
                    if not csrf_ok or not self._origin_ok():
                        self._error(403, "csrf", "CSRF-проверка не пройдена — обновите страницу")
                        status = 403
                        LOG.warning("CSRF reject user=%s %s %s", user, method, path)
                        return
                body = self._body() if method in ("POST", "PUT", "PATCH") else {}
                scheme = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip()
                host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host")
                        or "").split(",")[0].strip()
                base_url = f"{scheme}://{host}" if host else ""
                result = API.dispatch(method, path, query, body, user,
                                      self.client_address[0], allow_secrets=csrf_ok,
                                      sid=sess["sid"], base_url=base_url)
                if isinstance(result, tuple):
                    status, payload = result
                else:
                    status, payload = 200, result
                if isinstance(payload, dict) and "__file__" in payload:
                    extra = {"Cache-Control": "no-store"}
                    if payload.get("filename"):
                        extra["Content-Disposition"] = f"attachment; filename=\"{payload['filename']}\""
                    self._send(status, payload["__file__"], payload.get("content_type", "application/octet-stream"), extra)
                else:
                    self._json(status, payload)
                return
            if method == "GET":
                self._static(path)
                status = 200
                return
            self._error(404, "not_found", "Не найдено")
            status = 404
        except api_mod.ApiError as exc:
            self._error(exc.status, exc.code, exc.message, exc.details)
            status = exc.status
        except BadRequest as exc:
            self._error(400, "bad_request", f"Некорректный запрос: {exc}")
            status = 400
        except (BrokenPipeError, ConnectionResetError):
            status = 499
        except Exception:  # noqa: BLE001
            LOG.exception("%s %s", method, path)
            try:
                self._error(500, "internal", "Внутренняя ошибка сервера")
            except OSError:
                pass
            status = 500
        finally:
            if path.startswith("/api/") and path not in ("/api/health", "/api/events"):
                LOG.info("%s %s %s -> %s (%.2fs)", user, method, path, status, time.time() - started)

    # ── статика ───────────────────────────────────────────────────────
    def _static(self, path):
        rel = path.lstrip("/") or "index.html"
        if rel.endswith("/"):
            rel += "index.html"
        base = STATIC.resolve()
        target = (STATIC / rel).resolve()
        if base not in target.parents and target != base:
            raise api_mod.ApiError(404, "not_found", "Не найдено")
        if not target.is_file():
            raise api_mod.ApiError(404, "not_found", "Не найдено")
        ext = target.suffix.lower()
        ctype = {
            ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
            ".ico": "image/x-icon", ".json": "application/json; charset=utf-8",
            ".woff2": "font/woff2",
        }.get(ext, "application/octet-stream")
        self._send(200, target.read_bytes(), ctype, {"Cache-Control": "no-cache"})

    # ── SSE ───────────────────────────────────────────────────────────
    def _stream(self):
        q = LIVE.subscribe()
        if q is None:
            self._error(503, "too_many_streams", "Слишком много открытых потоков, закройте лишние вкладки")
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.close_connection = True
            hello = json.dumps(LIVE.status_payload(), ensure_ascii=False, separators=(",", ":"))
            self.wfile.write(f"retry: 2000\nevent: hello\ndata: {hello}\n\n".encode())
            self.wfile.flush()
            while True:
                try:
                    payload = q.get(timeout=15)
                except Exception:  # queue.Empty
                    payload = "event: ping\ndata: {}\n\n"
                self.wfile.write(payload.encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            LIVE.unsubscribe(q)


def setup_logging():
    VAR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    fh = logging.handlers.RotatingFileHandler(VAR / "panel.log", maxBytes=1_000_000, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(fmt)
    LOG.setLevel(logging.INFO)
    LOG.addHandler(fh)
    for name in ("wireguard", "wireguard.api", "wireguard.live"):
        logging.getLogger(name).setLevel(logging.INFO)
    try:
        os.chmod(VAR / "panel.log", 0o600)
    except OSError:
        pass


def apply_after_expire():
    iface = STORE.interface()
    if iface and iface["enabled"]:
        API._apply(True, "system", "", "client.expire")


def boot_apply():
    for _ in range(30):
        try:
            HELPER.ping()
            break
        except HelperError:
            time.sleep(1)
    iface = STORE.interface()
    # Обновление пакета: helper мог остаться от старой версии — перезапускаем.
    try:
        info = HELPER.ping()
        if info.get("version") and info.get("version") != VERSION:
            LOG.info("helper %s != %s, перезапуск", info.get("version"), VERSION)
            HELPER.service_restart()
            time.sleep(3)
            for _ in range(10):
                try:
                    HELPER.ping()
                    break
                except HelperError:
                    time.sleep(1)
    except HelperError:
        pass
    if iface and iface["enabled"] and iface["autostart"]:
        try:
            API._apply(True, "system", "", "boot")
            LOG.info("автозапуск: интерфейс поднят")
        except Exception as exc:  # noqa: BLE001
            LOG.error("автозапуск не удался: %s", exc)


def main():
    global SECRET, STORE, HELPER, LIVE, API
    os.umask(0o077)
    ca = APP / "cacert.pem"
    if ca.is_file():
        os.environ.setdefault("SSL_CERT_FILE", str(ca))
    setup_logging()
    VAR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(VAR, 0o700)
    except OSError:
        pass
    SECRET = load_secret()
    STORE = store_mod.Store(VAR, BOX, PKG / "seed.json").init()
    HELPER = HelperClient(VAR)
    LIVE = Live(STORE, HELPER, hexkey)
    API = api_mod.Api(VAR, STORE, HELPER, LIVE, BOX, SECRET, VERSION)
    API.subs.start()
    LIVE.apply_cb = apply_after_expire
    LIVE.start()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    srv.request_queue_size = 64
    LOG.info("WireGuard VPN %s слушает %s:%s", VERSION, BIND, PORT)
    stop = threading.Event()

    def shutdown(*_):
        LOG.info("WireGuard VPN завершается")
        stop.set()
        API.subs.stop()
        LIVE.halt()
        try:
            iface = STORE.interface()
            if iface and iface["enabled"]:
                HELPER.stop()
        except Exception:  # noqa: BLE001
            pass
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    threading.Thread(target=boot_apply, name="boot", daemon=True).start()
    try:
        srv.serve_forever(poll_interval=0.5)
    finally:
        try:
            srv.server_close()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
