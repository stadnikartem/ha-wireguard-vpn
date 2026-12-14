"""Подписки VPN в WireGuard VPN: источники, проверка Xray и публичная ссылка.

Ядро разбора/проверки — `subs.py` . Настройки и кэш
хранятся в SQLite в зашифрованном виде (settings + SecretBox), а не в JSON.
"""
import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import subs

LOG = logging.getLogger("wireguard.subs")

MAX_BASE = 500


class SubscriptionError(Exception):
    pass


class EncryptedMetaStore:
    """Адаптер под интерфейс subs.Subs: get_meta/set_meta через Store."""

    PREFIX = "subs."

    def __init__(self, store, box):
        self.store = store
        self.box = box

    def get_meta(self, key, default="", secret=False):
        raw = self.store.setting(self.PREFIX + key, "")
        if not raw:
            return default
        if not secret:
            return raw
        try:
            value = self.box.decrypt(raw)
        except Exception:  # noqa: BLE001 — повреждённый/старый ключ не должен ронять панель
            LOG.warning("не удалось расшифровать %s", key)
            return default
        return value if value else default

    def set_meta(self, key, value, secret=False):
        if secret:
            value = self.box.encrypt(str(value)) or ""
        self.store.set_setting(self.PREFIX + key, str(value))


def clean_base_url(value):
    value = str(value or "").strip().rstrip("/")
    if not value:
        return ""
    if len(value) > MAX_BASE or any(ord(c) < 0x21 for c in value):
        raise ValueError("публичный адрес: слишком длинный или содержит пробелы")
    u = urlparse(value)
    if u.scheme not in ("http", "https") or not u.netloc or u.query or u.fragment:
        raise ValueError("публичный адрес: нужен http(s)://хост[/путь] без query")
    return value


class SubscriptionService:
    def __init__(self, store, box, var, version="1.0.0"):
        self.var = Path(var)
        self.store = store
        self.version = version
        self.meta = EncryptedMetaStore(store, box)
        self.subs = subs.Subs(self.meta, self.var)
        # После удаления источника/обновления не держим осиротевшие узлы.
        if not self.subs.conf.get("sources") and (self.subs.state.get("nodes")
                                                  or self.subs.state.get("checked")):
            self.subs.state = {"nodes": [], "sources": {}, "checked": 0, "error": None}
            self.subs.save_state()
        self.lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None

    # ── фоновая проверка ─────────────────────────────────────────────
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="subs-refresh", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        subs.kill_checks()

    def _loop(self):
        # Даём серверу подняться; затем проверяем, если кэш устарел.
        self._stop.wait(20)
        while not self._stop.is_set():
            try:
                if self.subs.conf.get("sources"):
                    self.subs.refresh()
            except Exception:  # noqa: BLE001 — фоновая проверка не должна убивать сервер
                LOG.exception("фоновая проверка подписок")
            self._wake.wait(min(subs.INTERVAL, 900))
            self._wake.clear()

    def request_refresh(self):
        if not self.subs.conf.get("sources"):
            raise SubscriptionError("сначала добавьте подписку")
        if self.subs.running:
            return {"ok": True, "running": True}
        self._wake.set()
        return {"ok": True, "running": self.subs.running}

    def refresh_now(self):
        """Синхронная проверка — для тестов/диагностики."""
        if not self.subs.conf.get("sources"):
            raise SubscriptionError("сначала добавьте подписку")
        return self.subs.refresh()

    # ── чтение/настройки ────────────────────────────────────────────
    def settings(self):
        return {"public_base_url": self.store.setting("subs.public_base", "")}

    def payload(self, base_url=""):
        out = self.subs.public()
        base = (self.settings()["public_base_url"] or base_url or "").rstrip("/")
        for link in out["links"]:
            link["url"] = self.link_url(base, link["token"])
        out["settings"] = self.settings()
        out["base_url"] = base
        out["xray"] = {"ok": os.access(subs.XRAY_BIN, os.X_OK), "path": subs.XRAY_BIN}
        out["version"] = self.version
        out["interval"] = subs.INTERVAL
        out["limits"] = {"sources": subs.MAX_SOURCES, "links": subs.MAX_LINKS, "nodes": subs.MAX_NODES}
        return out

    @staticmethod
    def link_url(base, token):
        return (base.rstrip("/") + "/sub/" + token) if base else "/sub/" + token

    def save_settings(self, body):
        base = clean_base_url(body.get("public_base_url", ""))
        with self.lock:
            self.store.set_setting("subs.public_base", base)
        return {"public_base_url": base}

    # ── источники ───────────────────────────────────────────────────
    def _find_source(self, sid):
        src = next((s for s in self.subs.conf["sources"] if s.get("id") == sid), None)
        if not src:
            raise SubscriptionError("подписка не найдена — обновите страницу")
        return src

    def add_source(self, data):
        with self.lock:
            if len(self.subs.conf["sources"]) >= subs.MAX_SOURCES:
                raise SubscriptionError(f"не больше {subs.MAX_SOURCES} подписок")
            src = subs.clean_source(data)
            if any(s.get("url") == src["url"] for s in self.subs.conf["sources"]):
                raise SubscriptionError("такая ссылка уже добавлена")
            self.subs.conf["sources"].append(src)
            self.subs.save_conf()
        self._wake.set()
        return {"ok": True, "id": src["id"]}

    def update_source(self, sid, data):
        with self.lock:
            old = self._find_source(sid)
            src = subs.clean_source(data, old)
            src["id"] = old["id"]
            self.subs.conf["sources"][self.subs.conf["sources"].index(old)] = src
            self.subs.save_conf()
        self._wake.set()
        return {"ok": True, "id": src["id"]}

    def delete_source(self, sid):
        with self.lock:
            old = self._find_source(sid)
            self.subs.conf["sources"].remove(old)
            self.subs.state.get("sources", {}).pop(sid, None)
            nodes = []
            for node in self.subs.state.get("nodes", []):
                srcs = [x for x in node.get("src", []) if x != sid]
                if srcs:
                    node["src"] = srcs
                    nodes.append(node)
            self.subs.state["nodes"] = nodes
            if not self.subs.conf["sources"]:
                self.subs.state.update({"nodes": [], "sources": {}, "checked": 0, "error": None})
            self.subs.save_conf()
            self.subs.save_state()
        self._wake.set()
        return {"ok": True}

    def test_source(self, data):
        old = None
        if data.get("id"):
            old = next((s for s in self.subs.conf["sources"] if s.get("id") == data["id"]), None)
        src = subs.clean_source(data, old)
        text, meta = subs.fetch(src)
        parsed, skipped, why = subs.parse_body(text)
        return {"ok": True, "count": len(parsed), "skipped": skipped,
                "why": sorted(why.items(), key=lambda x: -x[1])[:5],
                "sample": [label for _, label in parsed[:8]], **meta}

    # ── ссылки ──────────────────────────────────────────────────────
    def _find_link(self, lid):
        link = next((l for l in self.subs.conf["links"] if l.get("id") == lid), None)
        if not link:
            raise SubscriptionError("ссылка не найдена — обновите страницу")
        return link

    def add_link(self, data):
        with self.lock:
            if len(self.subs.conf["links"]) >= subs.MAX_LINKS:
                raise SubscriptionError(f"не больше {subs.MAX_LINKS} ссылок")
            link = subs.new_link(data)
            self.subs.conf["links"].append(link)
            self.subs.save_conf()
        return {"ok": True, "id": link["id"], "token": link["token"]}

    def update_link(self, lid, data):
        with self.lock:
            old = self._find_link(lid)
            link = subs.new_link(data, old)
            link["id"] = old["id"]
            self.subs.conf["links"][self.subs.conf["links"].index(old)] = link
            self.subs.save_conf()
        return {"ok": True, "id": link["id"]}

    def delete_link(self, lid):
        with self.lock:
            old = self._find_link(lid)
            self.subs.conf["links"].remove(old)
            self.subs.save_conf()
        return {"ok": True}

    def rotate_link(self, lid):
        with self.lock:
            link = self._find_link(lid)
            link["token"] = secrets.token_urlsafe(24)
            self.subs.save_conf()
        return {"ok": True, "token": link["token"]}

    def public_subscription(self, token, query):
        link = self.subs.link_by_token(token)
        if not link or not link.get("enabled", True):
            return 404, b"no such subscription", "text/plain; charset=utf-8"
        try:
            result = self.subs.render(link)
        except ValueError as exc:
            return 422, str(exc).encode(), "text/plain; charset=utf-8"
        if result is None:
            return 503, "живых серверов пока нет — подписка ещё проверяется".encode(), "text/plain; charset=utf-8"
        text, ctype = result
        if (query.get("status") or [""])[0] == "1":
            alive = self.subs.alive()
            return 200, self._json_bytes({
                "name": link["name"], "updated": self.subs.state.get("checked"),
                "nodes": [{"label": n["label"], "ms": n.get("ms"), "proto": n["node"]["proto"],
                           "address": n["node"]["address"], "port": n["node"]["port"]}
                          for n in alive]}), "application/json; charset=utf-8"
        if (query.get("format") or [""])[0] == "plain":
            import base64
            try:
                text = base64.b64decode(text).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                pass
            ctype = "text/plain; charset=utf-8"
        return 200, text.encode(), ctype

    @staticmethod
    def _json_bytes(obj):
        import json
        return json.dumps(obj, ensure_ascii=False).encode("utf-8")
