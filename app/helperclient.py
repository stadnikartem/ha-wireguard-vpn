"""Клиент Unix-сокета helper'а, работает от пакетного пользователя."""
import base64
import json
import os
import socket
from pathlib import Path


class HelperError(Exception):
    def __init__(self, code, message, details=None, rollback=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}
        self.rollback = rollback


def hexkey(b64):
    return base64.b64decode(b64).hex()


class HelperClient:
    def __init__(self, var_dir):
        self.var = Path(var_dir)
        self.path = self.var / "helper.sock"
        self.apply_path = self.var / "apply.json"

    def call(self, cmd, timeout=10, **fields):
        req = {"cmd": cmd, **fields}
        data = (json.dumps(req, ensure_ascii=False) + "\n").encode()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(str(self.path))
            s.sendall(data)
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        except (OSError, socket.timeout) as exc:
            raise HelperError("helper_unavailable", f"Помощник недоступен: {exc}")
        finally:
            s.close()
        if not buf:
            raise HelperError("helper_empty", "Помощник закрыл соединение без ответа")
        try:
            resp = json.loads(buf.decode())
        except ValueError:
            raise HelperError("helper_bad", "Некорректный ответ помощника")
        if not resp.get("ok"):
            raise HelperError(resp.get("code") or "helper_error", resp.get("error") or "Ошибка помощника",
                              resp.get("details"), resp.get("rollback"))
        return resp

    def ping(self):
        return self.call("ping", timeout=2)

    def status(self):
        return self.call("status", timeout=4).get("status") or {}

    def diagnose(self):
        return self.call("diagnose", timeout=8).get("checks") or []

    def stop(self):
        return self.call("stop", timeout=20)

    def start(self):
        return self.call("start", timeout=40)

    def restart(self):
        return self.call("restart", timeout=45)

    def self_exit(self):
        return self.call("self-exit", timeout=5)

    def autostart(self):
        return self.call("autostart", timeout=5)

    def service_restart(self):
        return self.call("service-restart", timeout=10)

    def shutdown(self):
        return self.call("shutdown", timeout=30)

    def write_snapshot(self, snapshot):
        payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode()
        if len(payload) > 256 * 1024:
            raise HelperError("snapshot_too_big", "Снимок конфигурации слишком большой")
        tmp = self.apply_path.with_name("apply.json.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.apply_path)

    def apply_snapshot(self, snapshot, cmd="apply"):
        self.write_snapshot(snapshot)
        return self.call(cmd, timeout=45, rev=snapshot.get("rev", 0))
