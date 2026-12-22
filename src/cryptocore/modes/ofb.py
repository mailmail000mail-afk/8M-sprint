"""OFB."""

from .common import BLOCK_SIZE, new_aes_primitive, validate_iv, xor_bytes


def process_ofb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Обработать данные режимом OFB без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        IV 16 байт; не повторять пару ключ IV; padding отсутствует.
    """
    validate_iv(iv)
    cipher = new_aes_primitive(key)
    feedback = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset : offset + BLOCK_SIZE]
        feedback = cipher.encrypt(feedback)
        result.extend(xor_bytes(block, feedback[: len(block)]))

    return bytes(result)


def encrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Зашифровать данные режимом OFB без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        IV 16 байт; не повторять пару ключ IV; padding отсутствует.
    """
    return process_ofb(data, key, iv)


def decrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Расшифровать данные режимом OFB без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        IV 16 байт; не повторять пару ключ IV; padding отсутствует.
    """
    return process_ofb(data, key, iv)
