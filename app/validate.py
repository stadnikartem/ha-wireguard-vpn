"""Валидация пользовательского ввода WireGuard VPN (без внешних зависимостей)."""
import base64
import binascii
import ipaddress
import re

NAME_RE = re.compile(r"^[^\x00-\x1f\x7f<>\"'/\\]{1,64}$")
IFACE_RE = re.compile(r"^[a-z][a-z0-9]{0,14}$")
HOST_LABEL_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


class ValidationError(ValueError):
    def __init__(self, code, message, field=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field


def name(value, field="name"):
    value = str(value or "").strip()
    if not NAME_RE.match(value):
        raise ValidationError("bad_name", "Недопустимое имя (1–64 символа, без управляющих символов)", field)
    return value


def iface(value):
    value = str(value or "").strip()
    if not IFACE_RE.match(value):
        raise ValidationError("bad_iface", "Имя интерфейса: строчные латинские буквы/цифры, до 15 символов", "interface")
    return value


def port(value, field="port"):
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValidationError("bad_port", "Порт должен быть числом 1–65535", field)
    if not 1 <= value <= 65535:
        raise ValidationError("bad_port", "Порт должен быть числом 1–65535", field)
    return value


def mtu(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValidationError("bad_mtu", "MTU должен быть числом 1280–1500", "mtu")
    if not 1280 <= value <= 1500:
        raise ValidationError("bad_mtu", "MTU должен быть числом 1280–1500", "mtu")
    return value


def key32(value, field="key", allow_empty=False):
    if value in (None, "") and allow_empty:
        return ""
    try:
        raw = base64.b64decode(str(value or ""), validate=True)
    except (binascii.Error, ValueError):
        raise ValidationError("bad_key", "Ключ WireGuard должен быть base64 из 32 байт", field)
    if len(raw) != 32:
        raise ValidationError("bad_key", "Ключ WireGuard должен быть base64 из 32 байт", field)
    return base64.b64encode(raw).decode()


def hostname(value, field="endpoint"):
    value = str(value or "").strip()
    if not value:
        return ""
    if len(value) > 253:
        raise ValidationError("bad_host", "Слишком длинное имя хоста", field)
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if value.endswith("."):
        value = value[:-1]
    labels = value.split(".")
    if not labels or any(not HOST_LABEL_RE.match(x) for x in labels):
        raise ValidationError("bad_host", "Некорректное имя хоста или IP", field)
    return value


def network(value, field="subnet"):
    try:
        net = ipaddress.ip_network(str(value or "").strip(), strict=False)
    except ValueError:
        raise ValidationError("bad_cidr", "Некорректная подсеть (CIDR)", field)
    if net.version != 4:
        raise ValidationError("bad_cidr", "В v1.0 поддерживается только IPv4", field)
    if net.prefixlen < 8 or net.prefixlen > 30:
        raise ValidationError("bad_cidr", "Префикс подсети должен быть от /8 до /30", field)
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
        raise ValidationError("bad_cidr", "Эта подсеть не подходит для VPN", field)
    return net


def address_in(value, net, field="address"):
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        raise ValidationError("bad_ip", "Некорректный IP-адрес", field)
    if ip.version != 4 or ip not in net:
        raise ValidationError("ip_outside", "Адрес должен входить в подсеть VPN", field)
    if ip == net.network_address or ip == net.broadcast_address:
        raise ValidationError("bad_ip", "Адрес не может быть адресом сети или широковещательным", field)
    return ip


def ipv4(value, field="ip"):
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        raise ValidationError("bad_ip", "Некорректный IP-адрес", field)
    if ip.version != 4:
        raise ValidationError("bad_ip", "Нужен IPv4-адрес", field)
    return ip


def cidr_list(value, field="allowed_ips", allow_empty=True):
    if value in (None, ""):
        value = []
    if isinstance(value, str):
        value = [x.strip() for x in value.replace(";", ",").split(",") if x.strip()]
    if not isinstance(value, (list, tuple)):
        raise ValidationError("bad_cidr", "Ожидается список сетей CIDR", field)
    out = []
    for item in value:
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            raise ValidationError("bad_cidr", f"Некорректная сеть: {item}", field)
        if net.version != 4:
            continue  # IPv6 в v1.0 не поддерживается
        out.append(str(net))
    if not out and not allow_empty:
        raise ValidationError("bad_cidr", "Нужна хотя бы одна сеть", field)
    return out


def dns_list(value, field="dns"):
    if value in (None, ""):
        return []
    if isinstance(value, str):
        value = [x.strip() for x in value.replace(";", ",").split(",") if x.strip()]
    out = []
    for item in value:
        try:
            ip = ipaddress.ip_address(str(item).strip())
        except ValueError:
            raise ValidationError("bad_dns", f"DNS должен быть IP-адресом: {item}", field)
        if ip.version != 4:
            continue
        out.append(str(ip))
    return out


def keepalive(value):
    try:
        value = int(value if value is not None else 25)
    except (TypeError, ValueError):
        raise ValidationError("bad_keepalive", "Keepalive должен быть 0–3600", "keepalive")
    if not 0 <= value <= 3600:
        raise ValidationError("bad_keepalive", "Keepalive должен быть 0–3600", "keepalive")
    return value


def expires_at(value):
    if value in (None, "", 0, "0"):
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValidationError("bad_expiry", "Некорректная дата истечения", "expires_at")
    if value < 0:
        raise ValidationError("bad_expiry", "Некорректная дата истечения", "expires_at")
    return value


def slug(value):
    value = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(value or "")).strip("-._")
    return value[:48] or "client"


def client_allowed_ips(client, server_subnet):
    """AllowedIPs на сервере для конкретного клиента: его IP + сети за ним."""
    out = [f"{client['ip']}/32"]
    out += cidr_list(client.get("allowed_ips") or [])
    return list(dict.fromkeys(out))


def client_config_allowed(server, client, mode=None, custom=None):
    """AllowedIPs в конфиге клиента: full / split / custom."""
    mode = mode or client.get("config_mode") or "full"
    if mode == "custom":
        return cidr_list(custom if custom is not None else client.get("config_allowed") or [])
    if mode == "split":
        nets = [server["subnet"]] + cidr_list(server.get("lan_routes") or []) + cidr_list(client.get("allowed_ips") or [])
        return list(dict.fromkeys(nets))
    return ["0.0.0.0/0"]
