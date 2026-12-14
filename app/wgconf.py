"""Генерация клиентских конфигов wg-quick (чистые функции, без root)."""
import ipaddress

import validate


class ConfigUnavailable(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def endpoint_host(host):
    try:
        ip = ipaddress.ip_address(host)
        return f"[{host}]" if ip.version == 6 else host
    except ValueError:
        return host


def client_config(server, client, private_key, psk="", mode=None, custom=None, dns_override=None):
    """Возвращает текст wg-quick-конфига (LF, UTF-8, без BOM)."""
    if not private_key:
        raise ConfigUnavailable(
            "no_private_key",
            "Приватный ключ клиента не хранится на NAS — конфиг с ключом недоступен. "
            "Импортируйте ключ клиента или выполните ротацию.")
    if not server.get("endpoint"):
        raise ConfigUnavailable("no_endpoint", "Не задан внешний endpoint сервера — экспорт конфига заблокирован.")
    mode = mode or client.get("config_mode") or "full"
    allowed = validate.client_config_allowed(server, client, mode=mode, custom=custom)
    if not allowed:
        raise ConfigUnavailable("no_allowed", "Не выбрано ни одной сети для AllowedIPs")
    dns = validate.dns_list(dns_override if dns_override is not None else client.get("dns") or [])
    if not dns:
        dns = validate.dns_list(server.get("dns") or [])
    lines = ["[Interface]", f"PrivateKey = {private_key}",
             f"Address = {client['ip']}/32"]
    if dns:
        lines.append("DNS = " + ", ".join(dns))
    if server.get("mtu"):
        lines.append(f"MTU = {int(server['mtu'])}")
    lines += ["", "[Peer]", f"PublicKey = {server['public_key']}"]
    if psk:
        lines.append(f"PresharedKey = {psk}")
    lines.append(f"Endpoint = {endpoint_host(server['endpoint'])}:{int(server['port'])}")
    lines.append("AllowedIPs = " + ", ".join(allowed))
    keepalive = int(client.get("keepalive") if client.get("keepalive") is not None else server.get("keepalive", 25))
    if keepalive:
        lines.append(f"PersistentKeepalive = {keepalive}")
    return "\n".join(lines) + "\n"
