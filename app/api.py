"""REST API WireGuard VPN: клиенты, сервер, статистика, диагностика, бэкап."""
import base64
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

import qr
import subscriptions
import validate
import wg
import wgconf
import wgcore
from helperclient import HelperError, hexkey
from store import Conflict, jdump

LOG = logging.getLogger("wireguard.api")

RANGES = {"1h": 3600, "24h": 86400, "7d": 604800, "30d": 2592000}


class ApiError(Exception):
    def __init__(self, status, code, message, details=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}


def checksum(data):
    clean = {k: v for k, v in data.items() if k != "checksum"}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def parse_ts(value):
    if value in (None, "", 0, "0"):
        return None
    if isinstance(value, str) and not value.isdigit():
        try:
            return int(time.mktime(time.strptime(value[:10], "%Y-%m-%d")))
        except ValueError:
            pass
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise ApiError(400, "bad_expiry", "Некорректная дата истечения")
    return v if v > 0 else None


def mask_config(text):
    return re.sub(r"(?m)^PrivateKey\s*=\s*.*$", "PrivateKey = <скрыт>", text)


class Api:
    def __init__(self, var, store, helper, live, box, secret, version="1.0.0"):
        self.var = Path(var)
        self.store = store
        self.helper = helper
        self.live = live
        self.box = box
        self.secret = secret
        self.version = version
        self.apply_lock = threading.RLock()
        self.rate = {}
        self.rate_lock = threading.Lock()
        self._tls = threading.local()
        self.subs = subscriptions.SubscriptionService(store, box, var, version)

    def _sid(self):
        return getattr(self._tls, "sid", "")

    # ── служебное ─────────────────────────────────────────────────────
    def audit(self, user, action, obj="", result="ok", details=None, remote=""):
        row_id = self.store.audit(user, action, obj, result, details, remote)
        self.live.publish("audit.append", {"id": row_id, "ts": int(time.time()), "user": user,
                                           "action": action, "object": obj, "result": result})

    def _rate(self, user):
        now = time.time()
        with self.rate_lock:
            bucket = [t for t in self.rate.get(user, []) if now - t < 60]
            if len(bucket) >= 120:
                raise ApiError(429, "rate_limited", "Слишком много запросов, попробуйте через минуту")
            bucket.append(now)
            self.rate[user] = bucket

    def _iface(self):
        iface = self.store.interface()
        if not iface:
            raise ApiError(500, "no_interface", "Интерфейс не инициализирован")
        return iface

    def _client(self, cid):
        c = self.store.client(cid)
        if not c:
            raise ApiError(404, "not_found", "Клиент не найден")
        return c

    def _running(self):
        return bool(self.live.server.get("running"))

    def _srv(self):
        return self.store.interface_public()

    # ── снимок и применение ───────────────────────────────────────────
    def _build_snapshot(self, running):
        iface = self.store.interface()
        private = self.store.server_private_key()
        peers = []
        for c in self.store.clients():
            if not c["enabled"]:
                continue
            if c.get("expires_at") and c["expires_at"] <= int(time.time()):
                continue
            psk = self.store.client_secret(c["id"], "psk")
            peers.append({"public_key": c["public_key"], "psk": psk, "ip": c["ip"],
                          "allowed_ips": c.get("allowed_ips") or [], "keepalive": c.get("keepalive") or 25})
        rev = int(self.store.setting("apply_rev", "0") or 0) + 1
        return {
            "rev": rev,
            "running": bool(running),
            "iface": {
                "name": iface["name"], "port": iface["port"], "subnet": iface["subnet"],
                "address": iface["address"], "mtu": iface["mtu"], "private_key": private,
                "public_key": iface["public_key"], "nat": bool(iface["nat"]),
                "lan_routes": json.loads(iface["lan_routes"] or "[]"),
                "keepalive": iface["keepalive"], "wan": "",
            },
            "peers": peers,
        }

    def _apply(self, running, user, remote, action="server.apply"):
        with self.apply_lock:
            try:
                snap = self._build_snapshot(running)
            except (ValueError, KeyError) as exc:
                raise ApiError(400, "bad_config", f"Некорректная конфигурация: {exc}")
            try:
                self.helper.apply_snapshot(snap, "apply")
            except HelperError as exc:
                msg = exc.message + (f" ({exc.rollback})" if exc.rollback else "")
                self.store.set_setting("last_apply_error", f"{exc.code}: {msg}"[:1000])
                self.store.set_setting("last_apply_at", str(int(time.time())))
                self.audit(user, action, "", "error", {"code": exc.code, "error": msg, "rollback": exc.rollback}, remote)
                self.live.refresh_now()
                raise ApiError(502, exc.code, msg, {"rollback": exc.rollback, "details": exc.details})
            self.store.update_interface({"enabled": 1 if running else 0})
            self.store.set_setting("apply_rev", str(snap["rev"]))
            self.store.set_setting("last_apply_at", str(int(time.time())))
            self.store.set_setting("last_apply_error", "")
            self.store.set_setting("apply_pending", "0")
            try:
                self.helper.autostart()
            except HelperError:
                pass
            self.audit(user, action, "", "ok", {"rev": snap["rev"], "running": running,
                                                "peers": len(snap["peers"])}, remote)
            self.live.refresh_now()
            return snap

    def _maybe_apply(self, user, remote, action):
        if self._running():
            self._apply(True, user, remote, action)

    def _mark_stale(self, reason):
        self.store.stale_all()
        self.audit("system", "server.config_changed", "", "ok", {"reason": reason})

    # ── маршрутизация ─────────────────────────────────────────────────
    def dispatch(self, method, path, query, body, user, remote, allow_secrets=False, sid="",
                 base_url=""):
        self._tls.sid = sid
        self._tls.base_url = base_url or "http://127.0.0.1:8788/"
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            self._rate(user)
        parts = [p for p in path.split("/") if p]
        if not parts or parts[0] != "api":
            raise ApiError(404, "not_found", "Нет метода")
        try:
            return self._route(method, parts[1:], query, body or {}, user, remote, allow_secrets)
        except Conflict as exc:
            raise ApiError(409, exc.code, exc.message, {"field": exc.field} if exc.field else {})
        except validate.ValidationError as exc:
            raise ApiError(400, exc.code, exc.message, {"field": exc.field} if exc.field else {})
        except wgconf.ConfigUnavailable as exc:
            raise ApiError(409, exc.code, exc.message)

    def _route(self, method, parts, query, body, user, remote, allow_secrets):
        head = parts[0] if parts else ""
        if head == "subs":
            return self._subs_route(method, parts[1:], query, body, user, remote)
        if head == "status" and method == "GET":
            out = self.live.status_payload()
            out["version"] = self.version
            return 200, out
        if head == "settings" and method == "GET":
            return 200, self._settings_payload()
        if head == "settings" and method == "PUT":
            return 200, self._save_settings(body, user, remote)
        if head == "server" and len(parts) >= 2 and method == "POST":
            return 200, self._server_op(parts[1], body, user, remote)
        if head == "clients":
            return self._clients_route(method, parts[1:], query, body, user, remote)
        if head == "audit" and method == "GET":
            limit = min(int(query.get("limit", ["200"])[0] or 200), 1000)
            offset = max(int(query.get("offset", ["0"])[0] or 0), 0)
            action = (query.get("action") or [""])[0]
            return 200, {"items": self.store.audit_list(limit, offset, action),
                         "total": len(self.store.audit_list(1000))}
        if head == "diagnostics" and method == "GET":
            return 200, self._diagnostics()
        if head == "network" and method == "GET":
            return 200, self._network()
        if head == "logs" and method == "GET":
            return 200, self._logs(query)
        if head == "export" and method == "GET":
            fmt = (query.get("format") or ["json"])[0]
            keys = allow_secrets and (query.get("keys") or ["0"])[0] == "1"
            return 200, self._export(fmt, keys)
        if head == "import" and method == "POST":
            return 200, self._import(body, user, remote)
        if head == "backup" and method in ("GET", "POST"):
            keys = allow_secrets and (body.get("include_secrets") if method == "POST"
                                      else (query.get("keys") or ["0"])[0] == "1")
            data = self.store.export(include_secrets=keys)
            data["checksum"] = checksum(data)
            self.audit(user, "backup.create", "", "ok", {"secrets": bool(keys)}, remote)
            return 200, data
        if head == "restore" and method == "POST":
            return 200, self._restore(body, user, remote)
        if head == "factory-reset" and method == "POST":
            return 200, self._factory_reset(body, user, remote)
        if head == "wizard" and method == "POST":
            self.store.set_setting("wizard_done", "1" if body.get("done", True) else "0")
            self.audit(user, "wizard.done", "", "ok", {}, remote)
            return 200, {"ok": True}
        raise ApiError(404, "not_found", "Нет метода")

    def _clients_route(self, method, parts, query, body, user, remote):
        if not parts:
            if method == "GET":
                return 200, {"clients": self._clients_live(), "summary": self.live.status_payload()["summary"]}
            if method == "POST":
                return 200, self._create_client(body, user, remote)
            raise ApiError(405, "method", "Метод не поддерживается")
        if parts[0] == "bulk" and method == "POST":
            return 200, self._bulk(body, user, remote)
        cid = parts[0]
        if len(parts) == 1:
            if method == "GET":
                return 200, {"client": self._client_live(cid)}
            if method == "PATCH":
                return 200, self._patch_client(cid, body, user, remote)
            if method == "DELETE":
                return 200, self._delete_client(cid, user, remote)
            raise ApiError(405, "method", "Метод не поддерживается")
        sub = parts[1]
        if sub == "rotate" and method == "POST":
            return 200, self._rotate(cid, body, user, remote)
        if sub == "duplicate" and method == "POST":
            return 200, self._duplicate(cid, body, user, remote)
        if sub == "reveal" and method == "POST":
            return 200, self._reveal(cid, user, remote)
        if sub == "config" and method == "GET":
            return 200, self._config_masked(cid)
        if sub == "config.conf" and method == "GET":
            return 200, self._config_file(cid, query, user, remote)
        if sub in ("qr.png", "qr.svg") and method == "GET":
            return 200, self._qr(cid, sub.endswith("svg"), query, user, remote)
        if sub == "stats" and method == "GET":
            return 200, self._stats(cid, (query.get("range") or ["24h"])[0])
        if sub == "key" and method == "POST":
            return 200, self._import_key(cid, body, user, remote)
        raise ApiError(404, "not_found", "Нет метода")

    # ── подписки ─────────────────────────────────────────────────────
    def _subs_route(self, method, parts, query, body, user, remote):
        try:
            if not parts:
                if method != "GET":
                    raise ApiError(405, "method", "Метод не поддерживается")
                return 200, self.subs.payload((getattr(self._tls, "base_url", "") or "").rstrip("/"))
            head = parts[0]
            if head == "refresh" and method == "POST":
                if not self.subs.subs.conf.get("sources"):
                    raise ApiError(400, "no_sources", "Сначала добавьте подписку")
                self.subs.request_refresh()
                self.audit(user, "subs.refresh", "", "ok", {}, remote)
                return 200, {"ok": True}
            if head == "import" and method == "POST":
                out = self.subs.import_auto() if (body or {}).get("auto") else self.subs.import_state(body or {})
                self.audit(user, "subs.import", "", "ok",
                           {"sources": out.get("imported_sources"), "links": out.get("imported_links")}, remote)
                return 200, out
            if head == "settings":
                if method == "GET":
                    return 200, {"settings": self.subs.settings()}
                if method in ("PUT", "POST"):
                    out = self.subs.save_settings(body or {})
                    self.audit(user, "subs.settings", "", "ok", {}, remote)
                    return 200, {"ok": True, **out}
                raise ApiError(405, "method", "Метод не поддерживается")
            if head == "sources":
                if len(parts) == 1:
                    if method != "POST":
                        raise ApiError(405, "method", "Метод не поддерживается")
                    out = self.subs.add_source(body or {})
                    self.audit(user, "subs.source.create", out.get("id", ""), "ok", {}, remote)
                    return 200, out
                if parts[1] == "test" and len(parts) == 2 and method == "POST":
                    out = self.subs.test_source(body or {})
                    self.audit(user, "subs.source.test", "", "ok", {"count": out.get("count")}, remote)
                    return 200, out
                sid = parts[1]
                if len(parts) != 2:
                    raise ApiError(404, "not_found", "Нет метода")
                if method in ("PUT", "PATCH", "POST"):
                    out = self.subs.update_source(sid, body or {})
                    self.audit(user, "subs.source.update", sid, "ok", {}, remote)
                    return 200, out
                if method == "DELETE":
                    out = self.subs.delete_source(sid)
                    self.audit(user, "subs.source.delete", sid, "ok", {}, remote)
                    return 200, out
                raise ApiError(405, "method", "Метод не поддерживается")
            if head == "links":
                if len(parts) == 1:
                    if method != "POST":
                        raise ApiError(405, "method", "Метод не поддерживается")
                    out = self.subs.add_link(body or {})
                    self.audit(user, "subs.link.create", out.get("id", ""), "ok", {}, remote)
                    return 200, out
                lid = parts[1]
                if len(parts) >= 3 and parts[2] == "qr.png" and method == "GET":
                    link = next((l for l in self.subs.subs.conf["links"] if l.get("id") == lid), None)
                    if not link:
                        raise ApiError(404, "not_found", "Ссылка не найдена")
                    base = (self.subs.settings().get("public_base_url")
                            or getattr(self._tls, "base_url", "") or "").rstrip("/")
                    data = qr.png(self.subs.link_url(base, link["token"]), scale=8)
                    return 200, {"__file__": data, "content_type": "image/png",
                                 "filename": "subscription.qr.png"}
                if len(parts) == 3 and parts[2] == "token" and method in ("POST", "PUT"):
                    out = self.subs.rotate_link(lid)
                    self.audit(user, "subs.link.rotate", lid, "ok", {}, remote)
                    return 200, out
                if len(parts) != 2:
                    raise ApiError(404, "not_found", "Нет метода")
                if method in ("PUT", "PATCH", "POST"):
                    out = self.subs.update_link(lid, body or {})
                    self.audit(user, "subs.link.update", lid, "ok", {}, remote)
                    return 200, out
                if method == "DELETE":
                    out = self.subs.delete_link(lid)
                    self.audit(user, "subs.link.delete", lid, "ok", {}, remote)
                    return 200, out
                raise ApiError(405, "method", "Метод не поддерживается")
            raise ApiError(404, "not_found", "Нет метода")
        except subscriptions.SubscriptionError as exc:
            raise ApiError(400, "subs", str(exc))
        except ValueError as exc:
            raise ApiError(400, "subs", str(exc))

    # ── настройки ─────────────────────────────────────────────────────
    def _settings_payload(self):
        iface = self._srv()
        settings = self.store.settings()
        return {
            "server": iface,
            "app": {
                "online_threshold": int(settings.get("online_threshold", "180") or 180),
                "retention_days": int(settings.get("retention_days", "30") or 30),
                "raw_hours": int(settings.get("raw_hours", "26") or 26),
                "wizard_done": settings.get("wizard_done", "0") == "1",
                "lang": settings.get("lang", "auto"),
                "theme": settings.get("theme", "auto"),
                "ipv6": settings.get("ipv6", "0") == "1",
                "migration_notes": json.loads(settings.get("migration_notes", "[]") or "[]"),
                "last_apply_error": settings.get("last_apply_error", ""),
                "last_apply_at": int(settings.get("last_apply_at", "0") or 0),
            },
            "helper": self._helper_state(),
        }

    def _helper_state(self):
        try:
            p = self.helper.ping()
            return {"ok": True, "pid": p.get("pid")}
        except HelperError as exc:
            return {"ok": False, "error": exc.message}

    def _save_settings(self, body, user, remote):
        src = body.get("server") if isinstance(body.get("server"), dict) else body
        app = body.get("app") if isinstance(body.get("app"), dict) else {}
        iface = self._iface()
        before = self.store.interface_public()
        fields = {}
        if "name" in src:
            fields["name"] = validate.iface(src["name"])
        if "port" in src:
            fields["port"] = validate.port(src["port"])
        if "subnet" in src or "address" in src:
            net = validate.network(src.get("subnet", before["subnet"]))
            addr = validate.address_in(src.get("address", before["address"]), net)
            fields["subnet"] = str(net)
            fields["address"] = str(addr)
        if "mtu" in src:
            fields["mtu"] = validate.mtu(src["mtu"])
        if "dns" in src:
            fields["dns"] = validate.dns_list(src["dns"])
        if "endpoint" in src:
            fields["endpoint"] = validate.hostname(src["endpoint"])
        if "nat" in src:
            fields["nat"] = bool(src["nat"])
        if "autostart" in src:
            fields["autostart"] = bool(src["autostart"])
        if "keepalive" in src:
            fields["keepalive"] = validate.keepalive(src["keepalive"])
        if "lan_routes" in src:
            fields["lan_routes"] = validate.cidr_list(src["lan_routes"])
        # проверки
        if fields.get("subnet"):
            net = ipaddress.ip_network(fields["subnet"])
            bad = []
            for c in self.store.clients():
                if ipaddress.ip_address(c["ip"]) not in net:
                    bad.append(c["name"])
            if bad:
                raise ApiError(409, "clients_outside", "В новой подсети не окажутся клиенты: " + ", ".join(bad[:5]),
                               {"clients": bad[:20]})
            overlap = self._lan_overlap(fields["subnet"])
            if overlap:
                raise ApiError(409, "subnet_overlap", "Подсеть пересекается с локальной сетью: " + ", ".join(overlap),
                               {"networks": overlap})
        if fields.get("port") and not self._running() and self._port_busy(fields["port"]):
            raise ApiError(409, "port_busy", f"UDP-порт {fields['port']} уже занят")
        self.store.update_interface(fields)
        config_changed = any(k in fields for k in ("port", "subnet", "address", "endpoint", "keepalive"))
        if config_changed:
            self._mark_stale("настройки сервера")
        if fields:
            self.store.set_setting("apply_pending", "1")
        if app:
            def _num(key, lo, hi, default):
                try:
                    value = int(app.get(key, default))
                except (TypeError, ValueError):
                    raise ApiError(400, "bad_number", f"Некорректное значение {key}")
                return max(lo, min(value, hi))
            if "online_threshold" in app:
                self.store.set_setting("online_threshold", str(_num("online_threshold", 30, 3600, 180)))
            if "retention_days" in app:
                self.store.set_setting("retention_days", str(_num("retention_days", 1, 365, 30)))
            if "raw_hours" in app:
                self.store.set_setting("raw_hours", str(_num("raw_hours", 2, 720, 26)))
            for key in ("lang", "theme"):
                if key in app:
                    self.store.set_setting(key, str(app[key])[:20])
            if "ipv6" in app:
                self.store.set_setting("ipv6", "1" if app["ipv6"] else "0")
        self.audit(user, "settings.save", "", "ok", {"fields": sorted(fields)}, remote)
        return self._settings_payload()

    # ── операции сервера ─────────────────────────────────────────────
    def _server_op(self, op, body, user, remote):
        iface = self._iface()
        if op == "start":
            if not self._running() and self._port_busy(iface["port"]):
                raise ApiError(409, "port_busy", f"UDP-порт {iface['port']} уже занят другим процессом")
            snap = self._apply(True, user, remote, "server.start")
            return {"ok": True, "running": True, "rev": snap["rev"]}
        if op == "stop":
            self.store.update_interface({"enabled": 0})
            try:
                self.helper.stop()
            except HelperError as exc:
                self.store.update_interface({"enabled": 1})
                raise ApiError(502, exc.code, exc.message)
            self.store.set_setting("last_apply_error", "")
            self.audit(user, "server.stop", "", "ok", {}, remote)
            self.live.refresh_now()
            return {"ok": True, "running": False}
        if op == "restart":
            try:
                snap = self._build_snapshot(True)
            except (ValueError, KeyError) as exc:
                raise ApiError(400, "bad_config", str(exc))
            try:
                self.helper.stop()
                self.helper.apply_snapshot(snap, "start")
            except HelperError as exc:
                self.store.set_setting("last_apply_error", f"{exc.code}: {exc.message}"[:1000])
                self.audit(user, "server.restart", "", "error", {"code": exc.code}, remote)
                raise ApiError(502, exc.code, exc.message, {"rollback": exc.rollback})
            self.store.update_interface({"enabled": 1})
            self.store.set_setting("apply_rev", str(snap["rev"]))
            self.store.set_setting("last_apply_error", "")
            self.audit(user, "server.restart", "", "ok", {"rev": snap["rev"]}, remote)
            self.live.refresh_now()
            return {"ok": True, "running": True, "rev": snap["rev"]}
        if op == "apply":
            snap = self._apply(bool(iface["enabled"]), user, remote, "server.apply")
            return {"ok": True, "running": bool(iface["enabled"]), "rev": snap["rev"]}
        if op == "rotate-key":
            priv, pub = wg.gen_keypair()
            self.store.set_server_key(priv, pub)
            self.store.set_setting("apply_pending", "1")
            self.audit(user, "server.rotate_key", "", "ok", {}, remote)
            return {"ok": True, "public_key": pub, "applied": False,
                    "warning": "Все клиентские конфиги нужно выдать заново"}
        if op == "restart-helper":
            try:
                self.helper.service_restart()
            except HelperError:
                try:
                    self.helper.self_exit()
                except HelperError:
                    pass
            time.sleep(3)
            last = None
            for _ in range(10):
                try:
                    self.helper.ping()
                    last = None
                    break
                except HelperError as exc:
                    last = exc
                    time.sleep(1)
            if last:
                raise ApiError(502, "helper_unavailable", last.message)
            self.audit(user, "helper.restart", "", "ok", {}, remote)
            if iface["enabled"]:
                self._apply(True, user, remote, "server.apply")
            return {"ok": True}
        raise ApiError(404, "not_found", "Неизвестная операция")

    # ── клиенты ───────────────────────────────────────────────────────
    def _clients_live(self):
        payload = self.live.status_payload()
        return payload["clients"]

    def _client_live(self, cid):
        for c in self._clients_live():
            if c["id"] == cid:
                return c
        raise ApiError(404, "not_found", "Клиент не найден")

    def _client_secrets(self, cid):
        return self.store.client_secret(cid, "private"), self.store.client_secret(cid, "psk")

    def _prepare_new(self, data):
        mode = data.get("mode") or "server"
        private = ""
        public = str(data.get("public_key") or "")
        if mode == "client":
            public = validate.key32(public)
        elif data.get("private_key"):
            private = validate.key32(data["private_key"])
            derived = wg.pubkey(private)
            if public and validate.key32(public) != derived:
                raise ApiError(400, "key_mismatch", "Приватный ключ не соответствует публичному")
            public = derived
        else:
            private, public = wg.gen_keypair()
        psk = data.get("psk")
        if psk is True or psk == "generate":
            psk = wg.gen_psk()
        elif psk:
            psk = validate.key32(psk)
        else:
            psk = ""
        return mode, private, public, psk

    def _create_client(self, data, user, remote):
        mode, private, public, psk = self._prepare_new(data)
        payload = dict(data)
        payload["public_key"] = public
        client = self.store.create_client(payload, private_key=private or None, psk=psk or None)
        try:
            self._maybe_apply(user, remote, "client.create")
        except ApiError:
            try:
                self.store.delete_client(client["id"])
            except Conflict:
                pass
            self.audit(user, "client.create", client["id"], "error", {"name": client["name"]}, remote)
            raise
        self.audit(user, "client.create", client["id"], "ok",
                   {"name": client["name"], "ip": client["ip"], "mode": mode}, remote)
        return {"client": self._client_live(client["id"])}

    def _patch_client(self, cid, data, user, remote):
        client = self._client(cid)
        data = dict(data)
        if "psk" in data:
            psk = data.pop("psk")
            if psk is True or psk == "generate":
                psk = wg.gen_psk()
            elif psk:
                psk = validate.key32(psk)
            else:
                psk = ""
            self.store.set_client_secrets(cid, psk=psk)
        if "private_key" in data:
            private = validate.key32(data.pop("private_key"))
            public = wg.pubkey(private)
            if public != client["public_key"]:
                raise ApiError(400, "key_mismatch", "Приватный ключ не соответствует публичному ключу клиента")
            self.store.set_client_secrets(cid, private_key=private)
        client = self.store.update_client(cid, data)
        self._maybe_apply(user, remote, "client.update")
        self.audit(user, "client.update", cid, "ok", {"fields": sorted(data)}, remote)
        return {"client": self._client_live(cid)}

    def _delete_client(self, cid, user, remote):
        client = self._client(cid)
        self.store.delete_client(cid)
        self._maybe_apply(user, remote, "client.delete")
        self.audit(user, "client.delete", cid, "ok", {"name": client["name"]}, remote)
        return {"ok": True}

    def _rotate(self, cid, body, user, remote):
        client = self._client(cid)
        private, public = wg.gen_keypair()
        psk = wg.gen_psk() if (client.get("has_psk") or body.get("psk")) else ""
        self.store.rotate_client(cid, private, public, psk)
        self._maybe_apply(user, remote, "client.rotate")
        self.audit(user, "client.rotate", cid, "ok", {"name": client["name"]}, remote)
        return {"client": self._client_live(cid)}

    def _duplicate(self, cid, body, user, remote):
        src = self._client(cid)
        name = validate.name(body.get("name") or f"{src['name']} copy")
        base = name
        n = 2
        while any(c["name"] == name for c in self.store.clients()):
            name = f"{base} {n}"
            n += 1
        private, public = wg.gen_keypair()
        psk = wg.gen_psk() if src.get("has_psk") else ""
        data = {"name": name, "public_key": public, "allowed_ips": src.get("allowed_ips") or [],
                "config_mode": src.get("config_mode") or "full", "config_allowed": src.get("config_allowed") or [],
                "dns": src.get("dns") or [], "keepalive": src.get("keepalive") or 25,
                "note": src.get("note") or ""}
        client = self.store.create_client(data, private_key=private, psk=psk or None)
        self._maybe_apply(user, remote, "client.duplicate")
        self.audit(user, "client.duplicate", client["id"], "ok", {"from": cid}, remote)
        return {"client": self._client_live(client["id"])}

    def _import_key(self, cid, body, user, remote):
        client = self._client(cid)
        private = validate.key32(body.get("private_key"))
        public = wg.pubkey(private)
        if public != client["public_key"]:
            raise ApiError(400, "key_mismatch", "Ключ не соответствует публичному ключу клиента")
        self.store.set_client_secrets(cid, private_key=private)
        if body.get("psk") is not None:
            psk = validate.key32(body["psk"]) if body.get("psk") else ""
            self.store.set_client_secrets(cid, psk=psk)
        self.store.mark_config_fresh(cid)
        self.audit(user, "client.import_key", cid, "ok", {}, remote)
        return {"client": self._client_live(cid)}

    def _bulk(self, body, user, remote):
        action = body.get("action")
        ids = body.get("ids") or []
        if action not in ("enable", "disable", "delete") or not isinstance(ids, list):
            raise ApiError(400, "bad_bulk", "Некорректная массовая операция")
        done = 0
        errors = []
        for cid in ids[:500]:
            try:
                if action == "delete":
                    self.store.delete_client(cid)
                else:
                    self.store.update_client(cid, {"enabled": action == "enable"})
                done += 1
            except (Conflict, ApiError, validate.ValidationError) as exc:
                errors.append({"id": cid, "error": str(exc)})
        if action != "delete":
            self._maybe_apply(user, remote, "client.bulk")
        else:
            self._maybe_apply(user, remote, "client.bulk")
        self.audit(user, f"client.bulk_{action}", "", "ok", {"done": done, "errors": len(errors)}, remote)
        return {"ok": True, "done": done, "errors": errors}

    # ── конфиг, QR, статистика ───────────────────────────────────────
    def _full_config(self, cid):
        client = self._client(cid)
        private, psk = self._client_secrets(cid)
        text = wgconf.client_config(self._srv(), client, private, psk,
                                    mode=client.get("config_mode"), custom=client.get("config_allowed"))
        return client, text

    def _config_masked(self, cid):
        client = self._client(cid)
        if not client.get("has_private"):
            return {"available": False, "code": "no_private_key", "client": client,
                    "message": "Приватный ключ клиента не хранится на NAS. Импортируйте ключ или выполните ротацию."}
        try:
            _, text = self._full_config(cid)
        except wgconf.ConfigUnavailable as exc:
            return {"available": False, "code": exc.code, "client": client, "message": exc.message}
        return {"available": True, "masked": True, "config": mask_config(text), "client": client}

    def _reveal_token(self, cid, sid, ttl=180):
        payload = {"c": cid, "s": hashlib.sha256(sid.encode()).hexdigest()[:16], "e": int(time.time()) + ttl}
        raw = base64.urlsafe_b64encode(jdump(payload).encode()).decode().rstrip("=")
        sig = hmac.new(self.secret, raw.encode(), hashlib.sha256).hexdigest()[:32]
        return raw + "." + sig

    def _verify_reveal(self, token, cid, sid):
        try:
            raw, sig = token.split(".", 1)
            good = hmac.new(self.secret, raw.encode(), hashlib.sha256).hexdigest()[:32]
            if not hmac.compare_digest(sig, good):
                raise ValueError("sig")
            payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
            if payload["e"] < time.time() or payload["c"] != cid:
                raise ValueError("exp")
            if payload["s"] != hashlib.sha256(sid.encode()).hexdigest()[:16]:
                raise ValueError("sid")
            return True
        except (ValueError, KeyError, TypeError):
            raise ApiError(403, "bad_token", "Ссылка устарела — откройте конфиг заново")

    def _reveal(self, cid, user, remote):
        client, text = self._full_config(cid)
        self.store.mark_config_fresh(cid)
        token = self._reveal_token(cid, self._sid())
        self.audit(user, "config.reveal", cid, "ok", {"name": client["name"]}, remote)
        return {"config": text, "token": token, "expires": int(time.time()) + 180,
                "filename": f"{self._iface()['name']}-{validate.slug(client['name'])}.conf",
                "client": client}

    def _config_file(self, cid, query, user, remote):
        token = (query.get("token") or [""])[0]
        self._verify_reveal(token, cid, self._sid())
        client, text = self._full_config(cid)
        self.audit(user, "config.download", cid, "ok", {"name": client["name"]}, remote)
        return {"__file__": text.encode("utf-8"),
                "content_type": "text/plain; charset=utf-8",
                "filename": f"{self._iface()['name']}-{validate.slug(client['name'])}.conf"}

    def _qr(self, cid, svg, query, user, remote):
        token = (query.get("token") or [""])[0]
        self._verify_reveal(token, cid, self._sid())
        client, text = self._full_config(cid)
        data = qr.svg(text) if svg else qr.png(text)
        self.audit(user, "config.qr", cid, "ok", {"format": "svg" if svg else "png"}, remote)
        return {"__file__": data, "content_type": "image/svg+xml" if svg else "image/png",
                "filename": f"{validate.slug(client['name'])}.qr.{'svg' if svg else 'png'}"}

    def _stats(self, cid, rng):
        self._client(cid)
        span = RANGES.get(rng)
        if not span:
            raise ApiError(400, "bad_range", "Диапазон: 1h, 24h, 7d, 30d")
        now = int(time.time())
        since = now - span
        rows = self.store.history(cid, since)
        step = max(60, span // 240)
        points = []
        if rows:
            prev_rx, prev_tx = rows[0][1], rows[0][2]
            bucket = None
            acc_rx = acc_tx = 0
            for ts, rx, tx in rows[1:]:
                drx, dtx = max(0, rx - prev_rx), max(0, tx - prev_tx)
                prev_rx, prev_tx = rx, tx
                b = ts - ts % step
                if bucket is None:
                    bucket = b
                if b != bucket:
                    points.append({"ts": bucket, "rx": acc_rx, "tx": acc_tx})
                    bucket, acc_rx, acc_tx = b, 0, 0
                acc_rx += drx
                acc_tx += dtx
            if bucket is not None:
                points.append({"ts": bucket, "rx": acc_rx, "tx": acc_tx})
        total = self.store.totals(cid)
        return {"range": rng, "step": step, "points": points,
                "totals": {"rx": total.get("rx", 0), "tx": total.get("tx", 0)},
                "series": {"rx": [p["rx"] for p in points], "tx": [p["tx"] for p in points]}}

    # ── экспорт / импорт / бэкап ─────────────────────────────────────
    def _export(self, fmt, keys):
        clients = []
        for c in self.store.clients():
            item = {k: c.get(k) for k in ("name", "ip", "public_key", "allowed_ips", "config_mode",
                                          "config_allowed", "dns", "keepalive", "enabled", "expires_at", "note")}
            if keys:
                item["private_key"] = self.store.client_secret(c["id"], "private")
                item["psk"] = self.store.client_secret(c["id"], "psk")
            clients.append(item)
        if fmt == "csv":
            out = io.StringIO()
            fields = ["name", "ip", "public_key", "private_key", "psk", "allowed_ips", "dns", "keepalive",
                      "enabled", "expires_at", "note"]
            w = csv.DictWriter(out, fieldnames=fields, lineterminator="\n")
            w.writeheader()
            for c in clients:
                row = {k: c.get(k, "") for k in fields}
                for k in ("allowed_ips", "dns"):
                    row[k] = ",".join(row[k] or [])
                w.writerow(row)
            return {"__file__": out.getvalue().encode("utf-8-sig"), "content_type": "text/csv; charset=utf-8",
                    "filename": "wireguard-clients.csv"}
        data = {"format": "wireguard-export", "version": 1, "created_at": int(time.time()),
                "server": self._srv(), "clients": clients, "include_secrets": bool(keys)}
        data["checksum"] = checksum(data)
        return data

    def _import(self, body, user, remote):
        fmt = (body.get("format") or "json").lower()
        raw = body.get("data")
        records = []
        if fmt == "csv" or (isinstance(raw, str) and raw.lstrip().startswith("name,")):
            if not isinstance(raw, str):
                raise ApiError(400, "bad_import", "Ожидается CSV-текст")
            reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff")))
            for row in reader:
                for k in ("allowed_ips", "dns"):
                    if row.get(k):
                        row[k] = [x.strip() for x in row[k].replace(";", ",").split(",") if x.strip()]
                records.append(row)
        else:
            try:
                data = raw if isinstance(raw, (dict, list)) else json.loads(raw or "[]")
            except ValueError:
                raise ApiError(400, "bad_import", "Некорректный JSON")
            if isinstance(data, dict):
                records = data.get("clients") or []
            elif isinstance(data, list):
                records = data
            else:
                raise ApiError(400, "bad_import", "Некорректный JSON")
        created, skipped, errors = 0, 0, []
        for row in records[:500]:
            try:
                name = validate.name(row.get("name"))
                if any(c["name"] == name for c in self.store.clients()):
                    skipped += 1
                    continue
                private = row.get("private_key") or ""
                public = row.get("public_key") or ""
                if private:
                    private = validate.key32(private)
                    derived = wg.pubkey(private)
                    if public and validate.key32(public) != derived:
                        raise ApiError(400, "key_mismatch", "Ключи не совпадают")
                    public = derived
                else:
                    private = ""
                    public = validate.key32(public)
                psk = row.get("psk") or ""
                if psk:
                    psk = validate.key32(psk)
                data = {"name": name, "public_key": public, "ip": row.get("ip") or None,
                        "allowed_ips": row.get("allowed_ips") or [], "config_mode": row.get("config_mode") or "full",
                        "config_allowed": row.get("config_allowed") or [], "dns": row.get("dns") or [],
                        "keepalive": row.get("keepalive") or 25, "enabled": str(row.get("enabled", "1")) not in ("0", "false", "False"),
                        "expires_at": parse_ts(row.get("expires_at")), "note": row.get("note") or ""}
                self.store.create_client(data, private_key=private or None, psk=psk or None)
                created += 1
            except (ApiError, Conflict, validate.ValidationError) as exc:
                errors.append({"name": row.get("name"), "error": str(exc)})
        if created:
            self._maybe_apply(user, remote, "client.import")
        self.audit(user, "clients.import", "", "ok" if not errors else "partial",
                   {"created": created, "skipped": skipped, "errors": len(errors)}, remote)
        return {"created": created, "skipped": skipped, "errors": errors}

    def _restore(self, body, user, remote):
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        if not isinstance(data, dict) or data.get("format") not in ("synovpn-backup", "wireguard-backup"):
            raise ApiError(400, "bad_backup", "Это не файл резервной копии WireGuard VPN")
        if data.get("checksum") and not hmac.compare_digest(str(data["checksum"]), checksum(data)):
            raise ApiError(400, "bad_checksum", "Контрольная сумма бэкапа не совпала — файл повреждён")
        try:
            self.helper.stop()
        except HelperError:
            pass
        iface = self.store.import_backup(data)
        self.audit(user, "backup.restore", "", "ok",
                   {"clients": len(data.get("clients") or []), "secrets": bool(data.get("include_secrets"))}, remote)
        self._apply(bool(iface["enabled"]), user, remote, "backup.apply")
        return {"ok": True, "interface": iface}

    def _factory_reset(self, body, user, remote):
        if body.get("confirm") != "RESET":
            raise ApiError(400, "confirm_required", "Для сброса введите RESET")
        try:
            self.helper.stop()
        except HelperError:
            pass
        private, public = wg.gen_keypair()
        iface = self.store.factory_reset(private, public)
        self.audit(user, "factory.reset", "", "ok", {}, remote)
        self.live.refresh_now()
        return {"ok": True, "interface": iface}

    # ── диагностика и логи ────────────────────────────────────────────
    def _lan_overlap(self, subnet):
        wanted = ipaddress.ip_network(subnet)
        found = []
        try:
            out = subprocess.run(["ip", "-4", "route", "show"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return found
        for line in out.splitlines():
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+/\d+)\s", line)
            if not m:
                continue
            dev = re.search(r"\bdev (\S+)", line)
            if dev and dev.group(1).startswith("wgvpn"):
                continue
            try:
                net = ipaddress.ip_network(m.group(1), strict=False)
            except ValueError:
                continue
            if local_own(net):
                continue
            if net.overlaps(wanted) and str(net) not in found:
                found.append(str(net))
        return found

    def _port_busy(self, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("0.0.0.0", int(port)))
            return False
        except OSError:
            return True
        finally:
            s.close()

    def _network(self):
        networks = []
        wan = wgcore.default_iface()
        try:
            out = subprocess.run(["ip", "-4", "route", "show"], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+/\d+)\s", line)
                if not m:
                    continue
                dev = re.search(r"\bdev (\S+)", line)
                name = dev.group(1) if dev else ""
                net = ipaddress.ip_network(m.group(1), strict=False)
                if name.startswith("wgvpn") or name in ("lo", "docker0") or name.startswith("docker"):
                    continue
                if net in (ipaddress.ip_network("169.254.0.0/16"),):
                    continue
                networks.append({"network": str(net), "dev": name})
        except (OSError, subprocess.SubprocessError):
            pass
        return {"wan": wan, "networks": networks,
                "listen": self._srv()}

    def _diagnostics(self):
        checks = []
        try:
            self.helper.ping()
            checks.append({"id": "helper", "ok": True, "level": "error", "detail": "помощник отвечает"})
        except HelperError as exc:
            checks.append({"id": "helper", "ok": False, "level": "error", "detail": exc.message})
        try:
            checks.extend(self.helper.diagnose())
        except HelperError as exc:
            checks.append({"id": "helper_diag", "ok": False, "level": "warning", "detail": exc.message})
        iface = self._srv() or {}
        try:
            r = self.store.conn().execute("PRAGMA quick_check").fetchone()
            checks.append({"id": "db", "ok": r and r[0] == "ok", "level": "error",
                           "detail": "SQLite в порядке" if r and r[0] == "ok" else "повреждение БД"})
        except Exception as exc:  # noqa: BLE001
            checks.append({"id": "db", "ok": False, "level": "error", "detail": str(exc)})
        endpoint = iface.get("endpoint") or ""
        if endpoint:
            try:
                infos = socket.getaddrinfo(endpoint, iface.get("port") or 51821)
                addrs = sorted({i[4][0] for i in infos})
                checks.append({"id": "endpoint", "ok": True, "level": "warning", "detail": ", ".join(addrs[:4])})
            except OSError as exc:
                checks.append({"id": "endpoint", "ok": False, "level": "error", "detail": str(exc)})
        else:
            checks.append({"id": "endpoint", "ok": False, "level": "warning",
                           "detail": "endpoint не задан — конфиги клиентов не выдаются"})
        if not self._running() and iface:
            checks.append({"id": "port", "ok": not self._port_busy(iface["port"]), "level": "error",
                           "detail": f"UDP {iface['port']}: {'занят' if self._port_busy(iface['port']) else 'свободен'}"})
        if iface:
            overlap = self._lan_overlap(iface["subnet"])
            checks.append({"id": "subnet_overlap", "ok": not overlap, "level": "error",
                           "detail": ", ".join(overlap) if overlap else "пересечений нет"})
            bad = []
            for c in self.store.clients():
                try:
                    validate.ipv4(c["ip"])
                    validate.key32(c["public_key"])
                except validate.ValidationError:
                    bad.append(c["name"])
            checks.append({"id": "clients", "ok": not bad, "level": "error",
                           "detail": ", ".join(bad) if bad else f"клиентов: {len(self.store.clients())}"})
        try:
            st = os.statvfs(str(self.var))
            free = st.f_bavail * st.f_frsize // (1024 * 1024)
            checks.append({"id": "disk", "ok": free > 200, "level": "warning", "detail": f"{free} МБ"})
        except OSError as exc:
            checks.append({"id": "disk", "ok": False, "level": "warning", "detail": str(exc)})
        return {"checks": checks, "ok": all(c["ok"] for c in checks if c.get("level") == "error"),
                "helper": self._helper_state()}

    def _logs(self, query):
        source = (query.get("source") or ["server"])[0]
        try:
            lines = min(int((query.get("lines") or ["200"])[0] or 200), 2000)
        except (TypeError, ValueError):
            lines = 200
        needle = (query.get("q") or [""])[0].lower()
        files = {"server": self.var / "panel.log", "helper": self.var / "helper.log",
                 "wireguard": self.var / "wireguard.log", "audit": self.var / "helper-audit.log"}
        path = files.get(source)
        if not path:
            raise ApiError(400, "bad_source", "Источник: server, helper, wireguard, audit")
        try:
            data = path.read_text(errors="replace").splitlines()
        except OSError as exc:
            raise ApiError(404, "no_log", f"Лог недоступен: {exc}")
        if needle:
            data = [x for x in data if needle in x.lower()]
        data = [redact(x) for x in data[-lines:]]
        return {"source": source, "lines": data}

    # ── SSE ───────────────────────────────────────────────────────────
    def events_initial(self):
        return self.live.status_payload()


def local_own(net):
    """Служебные сети, которые не считаем конфликтом (docker/lo).
    Намеренно узко: VPN-подсеть пользователя сюда не попадает."""
    return net.is_loopback or str(net) in ("172.17.0.0/16",)


KEY_RE = re.compile(r"(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/=]{20,}")


def redact(line):
    return KEY_RE.sub(lambda m: m.group(0).split("=")[0] + "= <redacted>", line)
