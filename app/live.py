"""Сэмплер WireGuard и шина событий SSE для WireGuard VPN."""
import json
import logging
import queue
import threading
import time

LOG = logging.getLogger("wireguard.live")


def empty_live():
    return {"online": False, "handshake": 0, "endpoint": "", "rx": 0, "tx": 0,
            "rx_rate": 0.0, "tx_rate": 0.0, "seen": 0}


class Live:
    def __init__(self, store, helper, helper_key, apply_cb=None):
        self.store = store
        self.helper = helper
        self.helper_key = helper_key
        self.apply_cb = apply_cb
        self.lock = threading.RLock()
        self.subs = set()
        self.stop = threading.Event()
        self.thread = None
        self.clients = {}
        self.totals = store.totals_all()
        self.server = {"running": False, "helper_ok": False, "iface": "wgvpn0", "uptime": 0,
                       "listen_port": None, "started_at": 0, "error": ""}
        self.last_audit_id = 0
        self.last_persist = 0
        self.last_agg = 0
        self.last_prune = 0
        self.last_expire = 0
        self._last_handshake = {}
        self._last_online = {}
        self._last_server_sig = None
        self.need_recover = False
        self.last_recover = 0
        self.last_guard = 0

    # ── подписки ──────────────────────────────────────────────────────
    def subscribe(self):
        with self.lock:
            if len(self.subs) >= 8:
                return None
            q = queue.Queue(maxsize=100)
            self.subs.add(q)
            return q

    def unsubscribe(self, q):
        with self.lock:
            self.subs.discard(q)

    def publish(self, event, data):
        payload = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n"
        dead = []
        with self.lock:
            for q in self.subs:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self.subs.discard(q)

    # ── события аудита ────────────────────────────────────────────────
    def audit_event(self, row):
        if not row:
            return
        with self.lock:
            self.last_audit_id = max(self.last_audit_id, int(row.get("id") or 0))
        self.publish("audit.append", {"id": row.get("id"), "ts": row.get("ts"), "user": row.get("user"),
                                      "action": row.get("action"), "object": row.get("object"),
                                      "result": row.get("result")})

    # ── снимок статуса для API ────────────────────────────────────────
    def status_payload(self):
        iface = self.store.interface_public() or {}
        threshold = int(self.store.setting("online_threshold", "180") or 180)
        now = int(time.time())
        with self.lock:
            state = {cid: dict(v) for cid, v in self.clients.items()}
            totals = dict(self.totals)
            server = dict(self.server)
        clients = []
        online = 0
        rx_total = tx_total = 0
        rx_rate = tx_rate = 0.0
        for c in self.store.clients():
            live = state.get(c["id"], empty_live())
            hs = int(live.get("handshake") or 0)
            is_online = hs > 0 and (now - hs) <= threshold and c["enabled"]
            if is_online:
                online += 1
            total = totals.get(c["id"], {})
            rx = int(total.get("rx", live.get("rx", 0)))
            tx = int(total.get("tx", live.get("tx", 0)))
            rx_total += rx
            tx_total += tx
            rx_rate += float(live.get("rx_rate") or 0)
            tx_rate += float(live.get("tx_rate") or 0)
            clients.append({
                **c,
                "live": {"online": is_online, "handshake": hs, "endpoint": live.get("endpoint", ""),
                         "rx": rx, "tx": tx, "rx_rate": round(float(live.get("rx_rate") or 0), 1),
                         "tx_rate": round(float(live.get("tx_rate") or 0), 1)},
            })
        return {
            "version": "1.0.0",
            "server": {
                "running": bool(server.get("running")), "iface": server.get("iface", iface.get("name")),
                "uptime": server.get("uptime", 0), "listen_port": server.get("listen_port"),
                "helper_ok": bool(server.get("helper_ok")), "error": server.get("error", ""),
                "endpoint": iface.get("endpoint", ""), "port": iface.get("port"),
                "subnet": iface.get("subnet", ""), "address": iface.get("address", ""),
                "public_key": iface.get("public_key", ""), "enabled": iface.get("enabled", False),
                "autostart": iface.get("autostart", False), "nat": iface.get("nat", False),
                "mtu": iface.get("mtu"), "dns": iface.get("dns", []), "lan_routes": iface.get("lan_routes", []),
                "last_apply_error": self.store.setting("last_apply_error", ""),
                "last_apply_at": int(self.store.setting("last_apply_at", "0") or 0),
                "pending_apply": self.store.setting("apply_pending", "0") == "1",
            },
            "summary": {"clients": len(clients), "online": online, "rx": rx_total, "tx": tx_total,
                        "rx_rate": round(rx_rate, 1), "tx_rate": round(tx_rate, 1)},
            "clients": clients,
            "wizard_done": self.store.setting("wizard_done", "0") == "1",
            "ts": now,
        }

    # ── сэмплер ───────────────────────────────────────────────────────
    def _poll(self, now):
        try:
            resp = self.helper.call("status", timeout=4)
            st = resp.get("status") or {}
        except Exception as exc:  # noqa: BLE001
            with self.lock:
                self.need_recover = True
                if self.server.get("helper_ok") or self.server.get("running"):
                    self.publish("server.state", {"helper_ok": False, "running": False, "error": str(exc)[:200]})
                self.server.update({"helper_ok": False, "running": False, "error": str(exc)[:200], "uptime": 0})
                for cid in self.clients:
                    self.clients[cid] = empty_live()
            return False
        if self.need_recover:
            self.need_recover = False
            if self.apply_cb:
                threading.Thread(target=self._recover, name="recover", daemon=True).start()
        iface = self.store.interface()
        if (iface and iface["enabled"] and not st.get("running")
                and now - self.last_recover > 5 and self.apply_cb):
            self.last_recover = now
            threading.Thread(target=self._recover, name="autostart", daemon=True).start()
        threshold = int(self.store.setting("online_threshold", "180") or 180)
        peers = {k: v for k, v in (st.get("peers") or {}).items()}
        clients = self.store.clients()
        by_key = {self.helper_key(c["public_key"]): c for c in clients}
        new_state = {}
        expire = []
        for key, p in peers.items():
            c = by_key.get(key)
            if not c:
                continue
            rx = int(p.get("rx_bytes") or 0)
            tx = int(p.get("tx_bytes") or 0)
            prev = self.clients.get(c["id"]) or empty_live()
            dt = max(1, now - int(prev.get("seen") or now))
            if prev.get("seen") and (rx < int(prev.get("rx") or 0) or tx < int(prev.get("tx") or 0)):
                t = self.totals.setdefault(c["id"], {"rx": 0, "tx": 0, "base_rx": 0, "base_tx": 0})
                t["base_rx"] = int(t.get("base_rx") or 0) + int(prev.get("rx") or 0)
                t["base_tx"] = int(t.get("base_tx") or 0) + int(prev.get("tx") or 0)
            total = self.totals.setdefault(c["id"], {"rx": 0, "tx": 0, "base_rx": 0, "base_tx": 0})
            total["rx"] = int(total.get("base_rx") or 0) + rx
            total["tx"] = int(total.get("base_tx") or 0) + tx
            hs = int(p.get("last_handshake_time_sec") or 0)
            live = {
                "online": hs > 0 and now - hs <= threshold,
                "handshake": hs, "endpoint": p.get("endpoint") or "",
                "rx": rx, "tx": tx,
                "rx_rate": max(0.0, (rx - int(prev.get("rx") or 0)) / dt) if prev.get("seen") else 0.0,
                "tx_rate": max(0.0, (tx - int(prev.get("tx") or 0)) / dt) if prev.get("seen") else 0.0,
                "seen": now,
            }
            new_state[c["id"]] = live
            if self._last_handshake.get(c["id"]) != hs or self._last_online.get(c["id"]) != live["online"]:
                self._last_handshake[c["id"]] = hs
                self._last_online[c["id"]] = live["online"]
                self.publish("peer.update", {"id": c["id"], **{k: live[k] for k in
                                                              ("online", "handshake", "endpoint", "rx", "tx")}})
        for c in clients:
            if c["id"] not in new_state:
                new_state[c["id"]] = empty_live()
        with self.lock:
            self.clients = new_state
            prev_running = self.server.get("running")
            self.server.update({
                "running": bool(st.get("running")), "helper_ok": True,
                "iface": st.get("iface") or self.server.get("iface"),
                "uptime": int(st.get("uptime") or 0), "listen_port": st.get("listen_port"),
                "started_at": st.get("started_at") or 0, "error": "",
            })
            sig = (self.server["running"], self.server["listen_port"])
            if sig != self._last_server_sig:
                self._last_server_sig = sig
                self.publish("server.state", {k: self.server[k] for k in
                                              ("running", "iface", "uptime", "listen_port", "helper_ok")})
            if prev_running != self.server["running"]:
                LOG.info("состояние сервера: %s", "запущен" if self.server["running"] else "остановлен")
        if st.get("running") and now - self.last_guard >= 5:
            self.last_guard = now
            try:
                self.helper.call("guard", timeout=6)
            except Exception:  # noqa: BLE001
                LOG.debug("guard не выполнен", exc_info=True)
        return True

    def _expire(self, now):
        expired = []
        for c in self.store.clients():
            if c.get("expires_at") and c["expires_at"] <= now and c["enabled"]:
                try:
                    self.store.update_client(c["id"], {"enabled": False})
                    self.store.audit("-", "client.expired", c["id"], "ok", {"name": c["name"]})
                    expired.append(c["id"])
                except Exception:  # noqa: BLE001
                    LOG.exception("не удалось отключить истёкшего клиента %s", c["id"])
        if expired and self.apply_cb:
            try:
                self.apply_cb()
            except Exception as exc:  # noqa: BLE001
                LOG.error("применение после истечения срока: %s", exc)

    def _recover(self):
        try:
            self.apply_cb()
        except Exception:  # noqa: BLE001
            self.last_recover = time.time() + 25
            LOG.exception("не удалось автоматически применить конфигурацию")

    def tick(self):
        now = int(time.time())
        ok = self._poll(now)
        if ok and now - self.last_persist >= 10:
            self.last_persist = now
            with self.lock:
                state = {cid: dict(v) for cid, v in self.clients.items()}
                totals = {cid: dict(v) for cid, v in self.totals.items()}
            for cid, total in totals.items():
                self.store.record_traffic(cid, total.get("rx", 0), total.get("tx", 0), now)
                self.store.set_totals(cid, total.get("rx", 0), total.get("tx", 0),
                                      total.get("base_rx", 0), total.get("base_tx", 0))
        if ok and now - self.last_agg >= 60:
            self.last_agg = now
            try:
                self.store.aggregate(now)
            except Exception:  # noqa: BLE001
                LOG.exception("агрегация трафика")
        if now - self.last_prune >= 600:
            self.last_prune = now
            try:
                self.store.prune()
            except Exception:  # noqa: BLE001
                LOG.exception("очистка истории")
        if now - self.last_expire >= 30:
            self.last_expire = now
            try:
                self._expire(now)
            except Exception:  # noqa: BLE001
                LOG.exception("проверка сроков")
        self.publish("stats.tick", {
            "ts": now,
            "server": {"running": self.server["running"], "helper_ok": self.server["helper_ok"],
                       "uptime": self.server["uptime"], "listen_port": self.server["listen_port"]},
            "peers": {cid: {k: v[k] for k in ("online", "handshake", "rx", "tx", "rx_rate", "tx_rate")}
                      for cid, v in self.clients.items()},
        })

    def run(self):
        self.last_audit_id = 0
        while not self.stop.is_set():
            started = time.time()
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                LOG.exception("сэмплер")
            elapsed = time.time() - started
            self.stop.wait(max(0.2, 1.0 - elapsed))

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop.clear()
        self.thread = threading.Thread(target=self.run, name="sampler", daemon=True)
        self.thread.start()

    def halt(self):
        self.stop.set()

    def refresh_now(self):
        try:
            self.tick()
        except Exception:  # noqa: BLE001
            LOG.exception("принудительный тик")
