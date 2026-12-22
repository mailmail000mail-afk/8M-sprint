"""Режимы работы блочного шифра."""
from typing import Optional

from .cbc import decrypt_cbc, encrypt_cbc
from .cfb import decrypt_cfb, encrypt_cfb
from .ctr import decrypt_ctr, encrypt_ctr
from .ecb import decrypt_ecb, encrypt_ecb
from .gcm import GCM
from .ofb import decrypt_ofb, encrypt_ofb


ENCRYPTORS = {
    "cbc": encrypt_cbc,
    "cfb": encrypt_cfb,
    "ofb": encrypt_ofb,
    "ctr": encrypt_ctr,
}

DECRYPTORS = {
    "cbc": decrypt_cbc,
    "cfb": decrypt_cfb,
    "ofb": decrypt_ofb,
    "ctr": decrypt_ctr,
}


__all__ = ["GCM", "encrypt_mode", "decrypt_mode"]


def encrypt_mode(data: bytes, key: bytes, mode: str, iv: Optional[bytes] = None) -> bytes:
    """Зашифровать данные режимом MODE без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        mode: точная строка ecb cbc cfb ofb ctr; GCM использовать через GCM.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        GCM вызывается через класс GCM, не через encrypt_mode. Кроме GCM, режимы не аутентифицированы.
    """
    if mode == "ecb":
        return encrypt_ecb(data, key)
    if iv is None:
        raise ValueError(f"для режима {mode.upper()} требуется IV")
    try:
        return ENCRYPTORS[mode](data, key, iv)
    except KeyError as error:
        raise ValueError(f"неподдерживаемый режим: {mode}") from error


def decrypt_mode(data: bytes, key: bytes, mode: str, iv: Optional[bytes] = None) -> bytes:
    """Расшифровать данные режимом MODE без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        mode: точная строка ecb cbc cfb ofb ctr; GCM использовать через GCM.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        GCM вызывается через класс GCM, не через encrypt_mode. Кроме GCM, режимы не аутентифицированы.
    """
    if mode == "ecb":
        return decrypt_ecb(data, key)
    if iv is None:
        raise ValueError(f"для режима {mode.upper()} требуется IV")
    try:
        return DECRYPTORS[mode](data, key, iv)
    except KeyError as error:
        raise ValueError(f"неподдерживаемый режим: {mode}") from error
