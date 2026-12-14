"""SQLite-хранилище WireGuard VPN: единственный источник истины.

Схема версионируется, миграции идемпотентны. Старый config.json (0.1.x)
импортируется транзакционно один раз, исходник сохраняется как config.json.bak.
"""
import ipaddress
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path

import validate
import wg

SCHEMA_VERSION = 1

DEFAULT_SETTINGS = {
    "online_threshold": "180",
    "retention_days": "30",
    "raw_hours": "26",
    "wizard_done": "0",
    "lang": "auto",
    "theme": "auto",
    "ipv6": "0",
    "last_apply_error": "",
    "last_apply_at": "0",
    "migration_notes": "[]",
    "installed_at": "0",
}


def now():
    return int(time.time())


def jdump(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def jload(value, default):
    try:
        return json.loads(value) if value else default
    except (TypeError, ValueError):
        return default


class Conflict(Exception):
    def __init__(self, code, message, field=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field


class Store:
    def __init__(self, var_dir, box=None, seed_path=None):
        self.var = Path(var_dir)
        self.box = box
        self.seed_path = Path(seed_path) if seed_path else None
        self.db_path = self.var / "wireguard.db"
        self._local = threading.local()
        self.write_lock = threading.RLock()

    # ── низкий уровень ────────────────────────────────────────────────
    def conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            self.var.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(str(self.db_path), timeout=10)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA busy_timeout=8000")
            self._local.conn = c
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        return c

    def close(self):
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def _row(self, sql, args=()):
        return self.conn().execute(sql, args).fetchone()

    def _rows(self, sql, args=()):
        return self.conn().execute(sql, args).fetchall()

    # ── инициализация ─────────────────────────────────────────────────
    def init(self, keypair=None):
        c = self.conn()
        with self.write_lock, c:
            c.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL)")
            row = c.execute("SELECT version FROM schema_version").fetchone()
            if row is None:
                c.execute("INSERT INTO schema_version(version) VALUES (?)", (SCHEMA_VERSION,))
            elif row["version"] < SCHEMA_VERSION:
                self._migrate(row["version"])
                c.execute("UPDATE schema_version SET version=?", (SCHEMA_VERSION,))
        self._create_tables()
        if not self.interface():
            self._bootstrap(keypair)
        self._ensure_settings()
        return self

    def _create_tables(self):
        c = self.conn()
        with self.write_lock, c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS interfaces(
              id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, port INTEGER NOT NULL,
              subnet TEXT NOT NULL, address TEXT NOT NULL, mtu INTEGER NOT NULL,
              dns TEXT NOT NULL DEFAULT '[]', endpoint TEXT NOT NULL DEFAULT '',
              nat INTEGER NOT NULL DEFAULT 1, autostart INTEGER NOT NULL DEFAULT 1,
              keepalive INTEGER NOT NULL DEFAULT 25, lan_routes TEXT NOT NULL DEFAULT '[]',
              private_key_enc TEXT, public_key TEXT NOT NULL,
              enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER, updated_at INTEGER);
            CREATE TABLE IF NOT EXISTS clients(
              id TEXT PRIMARY KEY, iface_id TEXT NOT NULL REFERENCES interfaces(id) ON DELETE CASCADE,
              name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE,
              private_key_enc TEXT, psk_enc TEXT, ip TEXT NOT NULL,
              allowed_ips TEXT NOT NULL DEFAULT '[]', config_mode TEXT NOT NULL DEFAULT 'full',
              config_allowed TEXT NOT NULL DEFAULT '[]', dns TEXT NOT NULL DEFAULT '[]',
              keepalive INTEGER NOT NULL DEFAULT 25, enabled INTEGER NOT NULL DEFAULT 1,
              expires_at INTEGER, note TEXT NOT NULL DEFAULT '', stale INTEGER NOT NULL DEFAULT 0,
              imported INTEGER NOT NULL DEFAULT 0, created_at INTEGER, updated_at INTEGER);
            CREATE UNIQUE INDEX IF NOT EXISTS clients_iface_name ON clients(iface_id, name);
            CREATE UNIQUE INDEX IF NOT EXISTS clients_iface_ip ON clients(iface_id, ip);
            CREATE TABLE IF NOT EXISTS traffic(
              client_id TEXT NOT NULL, ts INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
              PRIMARY KEY(client_id, ts)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS traffic_ts ON traffic(ts);
            CREATE TABLE IF NOT EXISTS traffic_agg(
              client_id TEXT NOT NULL, ts INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
              PRIMARY KEY(client_id, ts)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS traffic_agg_ts ON traffic_agg(ts);
            CREATE TABLE IF NOT EXISTS totals(
              client_id TEXT PRIMARY KEY, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,
              base_rx INTEGER NOT NULL DEFAULT 0, base_tx INTEGER NOT NULL DEFAULT 0,
              updated_at INTEGER);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user TEXT NOT NULL,
              action TEXT NOT NULL, object TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '',
              details TEXT NOT NULL DEFAULT '', remote TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
            """)

    def _migrate(self, version):
        # v1 — первая версия 1.0; будущие шаги добавляются сюда
        pass

    def _ensure_settings(self):
        c = self.conn()
        with self.write_lock, c:
            for k, v in DEFAULT_SETTINGS.items():
                c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))
            c.execute("UPDATE settings SET value=? WHERE key='installed_at' AND value='0'", (str(now()),))

    def _bootstrap(self, keypair):
        legacy = self.var / "config.json"
        source = None
        if legacy.exists():
            source = legacy
        elif self.seed_path and self.seed_path.exists():
            source = self.seed_path
        if source:
            try:
                cfg = json.loads(source.read_text(encoding="utf-8"))
                self._import_legacy(cfg, keypair)
                if legacy.exists():
                    backup = self.var / "config.json.bak"
                    if not backup.exists():
                        legacy.replace(backup)
                    else:
                        legacy.unlink()
                return
            except (ValueError, OSError) as exc:
                raise RuntimeError(f"не удалось импортировать {source}: {exc}")
        if not keypair:
            keypair = wg.gen_keypair()
        self._create_default_interface(*keypair)

    def _create_default_interface(self, private_key, public_key):
        with self.write_lock, self.conn():
            self.conn().execute(
                "INSERT INTO interfaces(id,name,port,subnet,address,mtu,dns,endpoint,nat,autostart,"
                "keepalive,lan_routes,private_key_enc,public_key,enabled,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wg0", "wgvpn0", 51821, "10.41.41.0/24", "10.41.41.1", 1420, "[]", "", 1, 1, 25,
                 "[]", self.box.encrypt(private_key, b"interface/wg0") if self.box else private_key,
                 public_key, 0, now(), now()))

    def _import_legacy(self, cfg, keypair):
        server = dict(cfg.get("server") or {})
        clients = list(cfg.get("clients") or [])
        notes = []
        subnet = validate.network(server.get("subnet") or "10.41.41.0/24")
        client_ips = []
        for c in clients:
            try:
                client_ips.append(ipaddress.ip_address(str(c.get("ip"))))
            except ValueError:
                notes.append(f"клиент {c.get('name')}: некорректный IP {c.get('ip')}")
        outside = [ip for ip in client_ips if ip not in subnet]
        if outside:
            # Сохраняем выданные клиентам адреса: подбираем подсеть под них.
            candidate = ipaddress.ip_network(f"{outside[0]}/24", strict=False)
            if all(ip in candidate for ip in client_ips):
                subnet = candidate
                notes.append(f"подсеть сервера исправлена с {server.get('subnet')} на {subnet} "
                             f"(клиенты уже имеют адреса в ней)")
            else:
                notes.append("адреса клиентов не входят в подсеть сервера — проверьте настройки")
        try:
            address = validate.address_in(server.get("address"), subnet)
        except validate.ValidationError:
            address = next((h for h in subnet.hosts() if h not in client_ips), subnet.network_address + 1)
            notes.append(f"адрес сервера исправлен на {address}")
        private_key = str(server.get("private_key") or "")
        public_key = str(server.get("public_key") or (keypair[1] if keypair else ""))
        if private_key:
            try:
                derived = wg.pubkey(private_key)
                if public_key and derived != public_key:
                    notes.append("публичный ключ сервера не совпадал с приватным — исправлен")
                public_key = derived
            except (ValueError, KeyError):
                notes.append("приватный ключ сервера повреждён — сгенерирован новый")
                private_key, public_key = wg.gen_keypair()
        elif keypair:
            private_key, public_key = keypair
        iface_id = str(server.get("id") or "wg0")
        enc = (lambda v, aad: self.box.encrypt(v, aad) if self.box else v)
        with self.write_lock, self.conn():
            c = self.conn()
            c.execute(
                "INSERT INTO interfaces(id,name,port,subnet,address,mtu,dns,endpoint,nat,autostart,"
                "keepalive,lan_routes,private_key_enc,public_key,enabled,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (iface_id, validate.iface(server.get("interface") or "wgvpn0"),
                 int(server.get("port") or 51821), str(subnet), str(address),
                 int(server.get("mtu") or 1420), jdump(validate.dns_list(server.get("dns"))),
                 str(server.get("endpoint") or ""), 1, 1, 25, "[]",
                 enc(private_key, f"interface/{iface_id}".encode()), public_key,
                 1 if server.get("enabled") else 0, now(), now()))
            for src in clients:
                cid = str(src.get("id") or uuid.uuid4().hex[:12])
                pub = str(src.get("public_key") or "")
                try:
                    pub = validate.key32(pub)
                except validate.ValidationError:
                    notes.append(f"клиент {src.get('name')}: некорректный публичный ключ сохранён как есть")
                priv = str(src.get("private_key") or "")
                if priv:
                    try:
                        if wg.pubkey(priv) != pub:
                            notes.append(f"клиент {src.get('name')}: приватный ключ не соответствует публичному")
                    except (ValueError, KeyError):
                        priv = ""
                        notes.append(f"клиент {src.get('name')}: приватный ключ повреждён")
                psk = str(src.get("psk") or "")
                ip = str(src.get("ip") or "")
                routes = validate.cidr_list(src.get("routes") or [])
                c.execute(
                    "INSERT INTO clients(id,iface_id,name,public_key,private_key_enc,psk_enc,ip,"
                    "allowed_ips,config_mode,config_allowed,dns,keepalive,enabled,expires_at,note,"
                    "stale,imported,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cid, iface_id, validate.name(src.get("name") or cid), pub,
                     enc(priv, f"client/{cid}/priv".encode()) if priv else None,
                     enc(psk, f"client/{cid}/psk".encode()) if psk else None,
                     ip, jdump(routes), "full", "[]",
                     jdump(validate.dns_list(src.get("dns"))), 25, 1, None,
                     "Импортирован из Thin Web", 0, 1, now(), now()))
            self.conn().execute("INSERT INTO settings(key,value) VALUES ('migration_notes',?) "
                                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (jdump(notes),))

    # ── настройки ─────────────────────────────────────────────────────
    def setting(self, key, default=""):
        row = self._row("SELECT value FROM settings WHERE key=?", (key,))
        return row["value"] if row else default

    def settings(self):
        return {r["key"]: r["value"] for r in self._rows("SELECT key,value FROM settings")}

    def set_setting(self, key, value):
        with self.write_lock, self.conn():
            self.conn().execute("INSERT INTO settings(key,value) VALUES (?,?) "
                                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))

    # ── интерфейс ─────────────────────────────────────────────────────
    def interface(self):
        row = self._row("SELECT * FROM interfaces ORDER BY created_at LIMIT 1")
        return dict(row) if row else None

    def interface_public(self):
        i = self.interface()
        if not i:
            return None
        return {
            "id": i["id"], "name": i["name"], "port": i["port"], "subnet": i["subnet"],
            "address": i["address"], "mtu": i["mtu"], "dns": jload(i["dns"], []),
            "endpoint": i["endpoint"], "nat": bool(i["nat"]), "autostart": bool(i["autostart"]),
            "keepalive": i["keepalive"], "lan_routes": jload(i["lan_routes"], []),
            "public_key": i["public_key"], "enabled": bool(i["enabled"]),
            "created_at": i["created_at"], "updated_at": i["updated_at"],
        }

    def server_private_key(self):
        i = self.interface()
        if not i or not i["private_key_enc"]:
            return ""
        if self.box:
            return self.box.decrypt(i["private_key_enc"], f"interface/{i['id']}".encode())
        return i["private_key_enc"]

    def update_interface(self, fields):
        allowed = ("name", "port", "subnet", "address", "mtu", "dns", "endpoint", "nat",
                   "autostart", "keepalive", "lan_routes", "enabled")
        sets, args = [], []
        for key in allowed:
            if key in fields:
                value = fields[key]
                if key in ("dns", "lan_routes"):
                    value = jdump(value)
                elif key in ("nat", "autostart", "enabled"):
                    value = 1 if value else 0
                sets.append(f"{key}=?")
                args.append(value)
        if not sets:
            return
        sets.append("updated_at=?")
        args.append(now())
        args.append(self.interface()["id"])
        with self.write_lock, self.conn():
            self.conn().execute(f"UPDATE interfaces SET {', '.join(sets)} WHERE id=?", args)

    def set_server_key(self, private_key, public_key):
        iface = self.interface()
        enc = self.box.encrypt(private_key, f"interface/{iface['id']}".encode()) if self.box else private_key
        with self.write_lock, self.conn():
            self.conn().execute("UPDATE interfaces SET private_key_enc=?, public_key=?, updated_at=? WHERE id=?",
                                (enc, public_key, now(), iface["id"]))
            self.conn().execute("UPDATE clients SET stale=1")

    # ── клиенты ───────────────────────────────────────────────────────
    def _client_public(self, row):
        if not row:
            return None
        d = {k: row[k] for k in row.keys() if k not in ("private_key_enc", "psk_enc")}
        d["allowed_ips"] = jload(d.get("allowed_ips"), [])
        d["config_allowed"] = jload(d.get("config_allowed"), [])
        d["dns"] = jload(d.get("dns"), [])
        d["enabled"] = bool(d.get("enabled"))
        d["stale"] = bool(d.get("stale"))
        d["has_private"] = bool(row["private_key_enc"])
        d["has_psk"] = bool(row["psk_enc"])
        return d

    def clients(self):
        return [self._client_public(r) for r in self._rows("SELECT * FROM clients ORDER BY created_at, name")]

    def client(self, cid):
        return self._client_public(self._row("SELECT * FROM clients WHERE id=?", (cid,)))

    def client_secret(self, cid, kind="private"):
        row = self._row("SELECT * FROM clients WHERE id=?", (cid,))
        if not row:
            return ""
        enc = row["private_key_enc"] if kind == "private" else row["psk_enc"]
        if not enc:
            return ""
        if self.box:
            return self.box.decrypt(enc, f"client/{cid}/{'priv' if kind == 'private' else 'psk'}".encode())
        return enc

    def allocate_ip(self, requested=None):
        iface = self.interface()
        net = ipaddress.ip_network(iface["subnet"], strict=False)
        used = {r["ip"] for r in self._rows("SELECT ip FROM clients")} | {iface["address"], str(net.network_address),
                                                                        str(net.broadcast_address)}
        if requested:
            ip = validate.ipv4(requested)
            if ip not in net or str(ip) in used:
                raise Conflict("ip_taken", "Этот IP уже занят или вне подсети", "ip")
            return str(ip)
        for host in net.hosts():
            if str(host) not in used:
                return str(host)
        raise Conflict("pool_empty", "В пуле нет свободных адресов", "ip")

    def create_client(self, data, private_key=None, psk=None):
        iface = self.interface()
        cid = uuid.uuid4().hex[:12]
        name = validate.name(data.get("name"))
        if self._row("SELECT 1 FROM clients WHERE iface_id=? AND name=?", (iface["id"], name)):
            raise Conflict("name_taken", "Клиент с таким именем уже есть", "name")
        pub = validate.key32(data["public_key"])
        if self._row("SELECT 1 FROM clients WHERE public_key=?", (pub,)):
            raise Conflict("key_taken", "Этот публичный ключ уже используется", "public_key")
        ip = self.allocate_ip(data.get("ip"))
        enc = (lambda v, aad: self.box.encrypt(v, aad) if self.box else v)
        with self.write_lock, self.conn():
            self.conn().execute(
                "INSERT INTO clients(id,iface_id,name,public_key,private_key_enc,psk_enc,ip,allowed_ips,"
                "config_mode,config_allowed,dns,keepalive,enabled,expires_at,note,stale,imported,"
                "created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (cid, iface["id"], name, pub,
                 enc(private_key, f"client/{cid}/priv".encode()) if private_key else None,
                 enc(psk, f"client/{cid}/psk".encode()) if psk else None,
                 ip, jdump(validate.cidr_list(data.get("allowed_ips"))),
                 data.get("config_mode") or "full", jdump(validate.cidr_list(data.get("config_allowed"))),
                 jdump(validate.dns_list(data.get("dns"))), validate.keepalive(data.get("keepalive")),
                 1 if data.get("enabled", True) else 0, validate.expires_at(data.get("expires_at")),
                 str(data.get("note") or "")[:500], 0, 0, now(), now()))
        return self.client(cid)

    def update_client(self, cid, data):
        if not self.client(cid):
            raise Conflict("not_found", "Клиент не найден")
        iface = self.interface()
        fields, args = [], []
        if "name" in data:
            name = validate.name(data["name"])
            dup = self._row("SELECT id FROM clients WHERE iface_id=? AND name=? AND id<>?", (iface["id"], name, cid))
            if dup:
                raise Conflict("name_taken", "Клиент с таким именем уже есть", "name")
            fields.append("name=?")
            args.append(name)
        if "ip" in data:
            ip = self.allocate_ip(data["ip"])
            fields.append("ip=?")
            args.append(ip)
        if "allowed_ips" in data:
            fields.append("allowed_ips=?")
            args.append(jdump(validate.cidr_list(data["allowed_ips"])))
        if "config_mode" in data:
            if data["config_mode"] not in ("full", "split", "custom"):
                raise Conflict("bad_mode", "Режим конфига: full, split или custom")
            fields.append("config_mode=?")
            args.append(data["config_mode"])
        if "config_allowed" in data:
            fields.append("config_allowed=?")
            args.append(jdump(validate.cidr_list(data["config_allowed"])))
        if "dns" in data:
            fields.append("dns=?")
            args.append(jdump(validate.dns_list(data["dns"])))
        if "keepalive" in data:
            fields.append("keepalive=?")
            args.append(validate.keepalive(data["keepalive"]))
        if "enabled" in data:
            fields.append("enabled=?")
            args.append(1 if data["enabled"] else 0)
        if "expires_at" in data:
            fields.append("expires_at=?")
            args.append(validate.expires_at(data["expires_at"]))
        if "note" in data:
            fields.append("note=?")
            args.append(str(data["note"] or "")[:500])
        if not fields:
            return self.client(cid)
        if any(k in data for k in ("ip", "allowed_ips", "config_mode", "config_allowed", "dns", "keepalive")):
            fields.append("stale=1")
        fields.append("updated_at=?")
        args.append(now())
        args.append(cid)
        with self.write_lock, self.conn():
            self.conn().execute(f"UPDATE clients SET {', '.join(fields)} WHERE id=?", args)
        return self.client(cid)

    def rotate_client(self, cid, private_key, public_key, psk):
        enc = (lambda v, aad: self.box.encrypt(v, aad) if self.box else v)
        with self.write_lock, self.conn():
            self.conn().execute(
                "UPDATE clients SET public_key=?, private_key_enc=?, psk_enc=?, stale=1, updated_at=? WHERE id=?",
                (public_key, enc(private_key, f"client/{cid}/priv".encode()),
                 enc(psk, f"client/{cid}/psk".encode()) if psk else None, now(), cid))

    def set_client_secrets(self, cid, private_key=None, psk=None):
        enc = (lambda v, aad: self.box.encrypt(v, aad) if self.box else v)
        sets, args = [], []
        if private_key is not None:
            sets.append("private_key_enc=?")
            args.append(enc(private_key, f"client/{cid}/priv".encode()) if private_key else None)
        if psk is not None:
            sets.append("psk_enc=?")
            args.append(enc(psk, f"client/{cid}/psk".encode()) if psk else None)
        if not sets:
            return
        sets.append("updated_at=?")
        args += [now(), cid]
        with self.write_lock, self.conn():
            self.conn().execute(f"UPDATE clients SET {', '.join(sets)} WHERE id=?", args)

    def delete_client(self, cid):
        with self.write_lock, self.conn():
            cur = self.conn().execute("DELETE FROM clients WHERE id=?", (cid,))
            if cur.rowcount == 0:
                raise Conflict("not_found", "Клиент не найден")
            self.conn().execute("DELETE FROM totals WHERE client_id=?", (cid,))
            self.conn().execute("DELETE FROM traffic WHERE client_id=?", (cid,))
            self.conn().execute("DELETE FROM traffic_agg WHERE client_id=?", (cid,))

    def mark_config_fresh(self, cid):
        with self.write_lock, self.conn():
            self.conn().execute("UPDATE clients SET stale=0 WHERE id=?", (cid,))

    def stale_all(self):
        with self.write_lock, self.conn():
            self.conn().execute("UPDATE clients SET stale=1")

    # ── трафик ────────────────────────────────────────────────────────
    def record_traffic(self, client_id, rx, tx, ts=None):
        ts = ts or now()
        with self.write_lock, self.conn():
            self.conn().execute("INSERT OR REPLACE INTO traffic(client_id,ts,rx,tx) VALUES (?,?,?,?)",
                                (client_id, ts, int(rx), int(tx)))

    def set_totals(self, client_id, rx, tx, base_rx, base_tx):
        with self.write_lock, self.conn():
            self.conn().execute(
                "INSERT INTO totals(client_id,rx,tx,base_rx,base_tx,updated_at) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(client_id) DO UPDATE SET rx=excluded.rx,tx=excluded.tx,"
                "base_rx=excluded.base_rx,base_tx=excluded.base_tx,updated_at=excluded.updated_at",
                (client_id, int(rx), int(tx), int(base_rx), int(base_tx), now()))

    def totals(self, client_id):
        row = self._row("SELECT * FROM totals WHERE client_id=?", (client_id,))
        return dict(row) if row else {"client_id": client_id, "rx": 0, "tx": 0, "base_rx": 0, "base_tx": 0}

    def totals_all(self):
        return {r["client_id"]: dict(r) for r in self._rows("SELECT * FROM totals")}

    def aggregate(self, ts=None):
        ts = ts or now()
        bucket = ts - ts % 300
        with self.write_lock, self.conn():
            rows = self._rows("""SELECT t.client_id, t.rx, t.tx FROM traffic t
                JOIN (SELECT client_id, MAX(ts) AS mts FROM traffic WHERE ts<=? GROUP BY client_id) m
                ON t.client_id=m.client_id AND t.ts=m.mts""", (bucket,))
            for r in rows:
                self.conn().execute("INSERT OR REPLACE INTO traffic_agg(client_id,ts,rx,tx) VALUES (?,?,?,?)",
                                    (r["client_id"], bucket, r["rx"], r["tx"]))

    def prune(self):
        raw_hours = int(self.setting("raw_hours", "26") or 26)
        days = int(self.setting("retention_days", "30") or 30)
        t = now()
        with self.write_lock, self.conn():
            self.conn().execute("DELETE FROM traffic WHERE ts<?", (t - raw_hours * 3600,))
            self.conn().execute("DELETE FROM traffic_agg WHERE ts<?", (t - max(days, 1) * 86400,))
            self.conn().execute("DELETE FROM audit WHERE ts<?", (t - 365 * 86400,))

    def history(self, client_id, since):
        raw_hours = int(self.setting("raw_hours", "26") or 26)
        use_agg = since < now() - raw_hours * 3600
        table = "traffic_agg" if use_agg else "traffic"
        rows = self._rows(f"SELECT ts,rx,tx FROM {table} WHERE client_id=? AND ts>=? ORDER BY ts",
                          (client_id, since))
        return [(r["ts"], r["rx"], r["tx"]) for r in rows]

    # ── аудит ─────────────────────────────────────────────────────────
    def audit(self, user, action, obj="", result="ok", details=None, remote=""):
        with self.write_lock, self.conn():
            self.conn().execute("INSERT INTO audit(ts,user,action,object,result,details,remote) VALUES (?,?,?,?,?,?,?)",
                                (now(), user or "-", action, obj or "", result,
                                 jdump(details or {}), remote or ""))
            row = self.conn().execute("SELECT last_insert_rowid() AS id").fetchone()
            return row["id"]

    def audit_list(self, limit=200, offset=0, action="", user=""):
        q = "SELECT * FROM audit WHERE 1=1"
        args = []
        if action:
            q += " AND action LIKE ?"
            args.append(action + "%")
        if user:
            q += " AND user=?"
            args.append(user)
        q += " ORDER BY id DESC LIMIT ? OFFSET ?"
        args += [int(limit), int(offset)]
        out = []
        for r in self._rows(q, args):
            d = dict(r)
            d["details"] = jload(d["details"], {})
            out.append(d)
        return out

    # ── бэкап ─────────────────────────────────────────────────────────
    def export(self, include_secrets=False):
        iface = self.interface_public()
        clients = []
        for c in self.clients():
            item = {k: c[k] for k in ("id", "name", "public_key", "ip", "allowed_ips", "config_mode",
                                      "config_allowed", "dns", "keepalive", "enabled", "expires_at",
                                      "note", "created_at", "updated_at")}
            if include_secrets:
                item["private_key"] = self.client_secret(c["id"], "private")
                item["psk"] = self.client_secret(c["id"], "psk")
            clients.append(item)
        data = {
            "format": "wireguard-backup", "version": 1, "schema": SCHEMA_VERSION,
            "created_at": now(), "interface": iface, "clients": clients,
            "settings": {k: v for k, v in self.settings().items() if k not in
                         ("last_apply_error", "last_apply_at", "installed_at")},
            "include_secrets": bool(include_secrets),
        }
        if include_secrets:
            data["server_private_key"] = self.server_private_key()
        return data

    def import_backup(self, data, private_key=None, psk_map=None):
        if data.get("format") not in ("synovpn-backup", "wireguard-backup") or not isinstance(data.get("interface"), dict):
            raise Conflict("bad_backup", "Это не файл резервной копии WireGuard VPN")
        iface = data["interface"]
        old_private = self.server_private_key()
        subnet = validate.network(iface.get("subnet"))
        address = validate.address_in(iface.get("address"), subnet)
        name = validate.iface(iface.get("name"))
        clients = data.get("clients") or []
        if not isinstance(clients, list):
            raise Conflict("bad_backup", "Повреждён список клиентов")
        seen_ip, seen_name, seen_key = set(), set(), set()
        prepared = []
        for c in clients:
            cname = validate.name(c.get("name"))
            ip_obj = validate.ipv4(c.get("ip"))
            ip = str(ip_obj)
            pub = validate.key32(c.get("public_key"))
            if ip_obj not in subnet or ip in seen_ip or cname in seen_name or pub in seen_key:
                raise Conflict("bad_backup", f"Конфликт в клиенте {cname}")
            seen_ip.add(ip)
            seen_name.add(cname)
            seen_key.add(pub)
            priv = (private_key or {}).get(c.get("id")) if private_key else c.get("private_key")
            psk = (psk_map or {}).get(c.get("id")) if psk_map else c.get("psk")
            prepared.append((c, ip, pub, priv, psk))
        enc = (lambda v, aad: self.box.encrypt(v, aad) if self.box else v)
        server_priv = data.get("server_private_key") or old_private or wg.gen_keypair()[0]
        server_pub = wg.pubkey(server_priv)
        key_changed = server_pub != iface.get("public_key")
        with self.write_lock, self.conn():
            c = self.conn()
            c.execute("DELETE FROM clients")
            c.execute("DELETE FROM traffic")
            c.execute("DELETE FROM traffic_agg")
            c.execute("DELETE FROM totals")
            c.execute("DELETE FROM interfaces")
            c.execute(
                "INSERT INTO interfaces(id,name,port,subnet,address,mtu,dns,endpoint,nat,autostart,"
                "keepalive,lan_routes,private_key_enc,public_key,enabled,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wg0", name, validate.port(iface.get("port")), str(subnet), str(address),
                 validate.mtu(iface.get("mtu")), jdump(validate.dns_list(iface.get("dns"))),
                 validate.hostname(iface.get("endpoint")), 1 if iface.get("nat") else 0,
                 1 if iface.get("autostart") else 0, validate.keepalive(iface.get("keepalive")),
                 jdump(validate.cidr_list(iface.get("lan_routes"))),
                 enc(server_priv, b"interface/wg0"), server_pub,
                 1 if iface.get("enabled") else 0, now(), now()))
            for src, ip, pub, priv, psk in prepared:
                cid = str(src.get("id") or uuid.uuid4().hex[:12])
                c.execute(
                    "INSERT INTO clients(id,iface_id,name,public_key,private_key_enc,psk_enc,ip,"
                    "allowed_ips,config_mode,config_allowed,dns,keepalive,enabled,expires_at,note,"
                    "stale,imported,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cid, "wg0", validate.name(src.get("name")), pub,
                     enc(priv, f"client/{cid}/priv".encode()) if priv else None,
                     enc(psk, f"client/{cid}/psk".encode()) if psk else None,
                     ip, jdump(validate.cidr_list(src.get("allowed_ips"))),
                     src.get("config_mode") if src.get("config_mode") in ("full", "split", "custom") else "full",
                     jdump(validate.cidr_list(src.get("config_allowed"))),
                     jdump(validate.dns_list(src.get("dns"))), validate.keepalive(src.get("keepalive")),
                     1 if src.get("enabled", True) else 0, validate.expires_at(src.get("expires_at")),
                     str(src.get("note") or "")[:500], 1 if key_changed else 0, 1, now(), now()))
        for k, v in (data.get("settings") or {}).items():
            if k in DEFAULT_SETTINGS and k not in ("last_apply_error", "last_apply_at"):
                self.set_setting(k, v)
        return self.interface_public()

    def factory_reset(self, private_key, public_key):
        with self.write_lock, self.conn():
            c = self.conn()
            for table in ("clients", "traffic", "traffic_agg", "totals", "audit", "interfaces"):
                c.execute(f"DELETE FROM {table}")
            c.execute("DELETE FROM settings WHERE key IN ('last_apply_error','last_apply_at','migration_notes')")
            c.execute(
                "INSERT INTO interfaces(id,name,port,subnet,address,mtu,dns,endpoint,nat,autostart,"
                "keepalive,lan_routes,private_key_enc,public_key,enabled,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wg0", "wgvpn0", 51821, "10.41.41.0/24", "10.41.41.1", 1420, "[]", "", 1, 1, 25,
                 "[]", (self.box.encrypt(private_key, b"interface/wg0") if self.box else private_key),
                 public_key, 0, now(), now()))
        self.set_setting("wizard_done", "0")
        self.set_setting("last_apply_error", "")
        return self.interface_public()
