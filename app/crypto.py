"""AES-256-GCM и хранилище секретов WireGuard VPN.

Стандартная библиотека Python не содержит AES, а pip-зависимостей в пакете
быть не должно, поэтому здесь компактная, но полная реализация AES-256-GCM.
Корректность проверяется тестами на векторах NIST (tests/test_crypto.py).
Шифрование используется только для приватных ключей клиентов в SQLite:
файл ключа (var/secret.key, 0400) лежит рядом с БД и принадлежит пакетному
пользователю, поэтому это защита от утечки бэкапа/копии БД, а не от root.
"""
import base64
import hmac
import os
import secrets
from pathlib import Path

R = 0xE1 << 120


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sbox():
    sbox = [0] * 256
    inv = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    for i, v in enumerate(sbox):
        inv[v] = i
    return bytes(sbox), bytes(inv)


SBOX, INV_SBOX = _build_sbox()
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _sub_word(w):
    return ((SBOX[(w >> 24) & 0xFF] << 24) | (SBOX[(w >> 16) & 0xFF] << 16)
            | (SBOX[(w >> 8) & 0xFF] << 8) | SBOX[w & 0xFF])


def _expand_key(key):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w = [int.from_bytes(key[i:i + 4], "big") for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            t = _sub_word(((t << 8) | (t >> 24)) & 0xFFFFFFFF) ^ (RCON[i // 8 - 1] << 24)
        elif i % 8 == 4:
            t = _sub_word(t)
        w.append(w[i - 8] ^ t)
    return w


def _add_round_key(s, w, rnd):
    for c in range(4):
        v = w[rnd * 4 + c]
        s[4 * c] ^= (v >> 24) & 0xFF
        s[4 * c + 1] ^= (v >> 16) & 0xFF
        s[4 * c + 2] ^= (v >> 8) & 0xFF
        s[4 * c + 3] ^= v & 0xFF


def _mix_columns(s):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        s[i] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
        s[i + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
        s[i + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
        s[i + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)


def _inv_mix_columns(s):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        s[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
        s[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
        s[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
        s[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)


def _shift_rows(s):
    t = s[:]
    for r in range(1, 4):
        for c in range(4):
            s[4 * c + r] = t[4 * ((c + r) % 4) + r]


def _inv_shift_rows(s):
    t = s[:]
    for r in range(1, 4):
        for c in range(4):
            s[4 * c + r] = t[4 * ((c - r) % 4) + r]


def encrypt_block(block, round_keys):
    s = list(block)
    _add_round_key(s, round_keys, 0)
    for rnd in range(1, 14):
        for i in range(16):
            s[i] = SBOX[s[i]]
        _shift_rows(s)
        _mix_columns(s)
        _add_round_key(s, round_keys, rnd)
    for i in range(16):
        s[i] = SBOX[s[i]]
    _shift_rows(s)
    _add_round_key(s, round_keys, 14)
    return bytes(s)


def decrypt_block(block, round_keys):
    s = list(block)
    _add_round_key(s, round_keys, 14)
    for rnd in range(13, 0, -1):
        _inv_shift_rows(s)
        for i in range(16):
            s[i] = INV_SBOX[s[i]]
        _add_round_key(s, round_keys, rnd)
        _inv_mix_columns(s)
    _inv_shift_rows(s)
    for i in range(16):
        s[i] = INV_SBOX[s[i]]
    _add_round_key(s, round_keys, 0)
    return bytes(s)


def _gf128_mul(x, y):
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z


def _ghash(h, data):
    x = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        if len(block) < 16:
            block += b"\x00" * (16 - len(block))
        x = _gf128_mul(x ^ int.from_bytes(block, "big"), h)
    return x


def _gcm_tag(rk, h, j0, aad, ct):
    def pad(b):
        return b + b"\x00" * ((16 - len(b) % 16) % 16)

    lens = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = _ghash(h, pad(aad) + pad(ct) + lens)
    mask = int.from_bytes(encrypt_block(j0, rk), "big")
    return (s ^ mask).to_bytes(16, "big")


def _ctr(key, j0, data):
    rk = _expand_key(key)
    out = bytearray()
    ctr = int.from_bytes(j0, "big")
    for i in range(0, len(data), 16):
        ctr = (ctr + 1) & ((1 << 128) - 1)
        block = ctr.to_bytes(16, "big")
        ks = encrypt_block(block, rk)
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def aes_gcm_encrypt(key, plaintext, aad=b"", nonce=None):
    """Возвращает nonce(12) + ciphertext + tag(16)."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    nonce = nonce or secrets.token_bytes(12)
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    rk = _expand_key(key)
    h = int.from_bytes(encrypt_block(b"\x00" * 16, rk), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = _ctr(key, j0, plaintext)
    tag = _gcm_tag(rk, h, j0, aad, ct)
    return nonce + ct + tag


def aes_gcm_decrypt(key, blob, aad=b""):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    if len(blob) < 28:
        raise ValueError("ciphertext too short")
    nonce, ct, tag = blob[:12], blob[12:-16], blob[-16:]
    rk = _expand_key(key)
    h = int.from_bytes(encrypt_block(b"\x00" * 16, rk), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    if not hmac.compare_digest(_gcm_tag(rk, h, j0, aad, ct), tag):
        raise ValueError("bad authentication tag")
    return _ctr(key, j0, ct)


class SecretBox:
    """AES-256-GCM с ключом в отдельном файле 0400."""

    def __init__(self, var_dir):
        self.var = Path(var_dir)
        self.path = self.var / "secret.key"
        self._key = self._load_or_create()

    def _load_or_create(self):
        try:
            raw = self.path.read_bytes()
            if len(raw) == 32:
                return raw
        except FileNotFoundError:
            pass
        self.var.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
        try:
            os.write(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(str(self.path), 0o400)
        except OSError:
            pass
        return key

    def encrypt(self, value, aad=b"wireguard/1"):
        if not isinstance(value, str) or not value:
            return None
        return base64.b64encode(aes_gcm_encrypt(self._key, value.encode(), aad)).decode()

    def decrypt(self, token, aad=b"wireguard/1"):
        if not token:
            return None
        return aes_gcm_decrypt(self._key, base64.b64decode(token), aad).decode()
