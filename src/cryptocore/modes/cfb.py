"""CFB с сегментом 128 бит."""

from .common import BLOCK_SIZE, new_aes_primitive, validate_iv, xor_bytes


def encrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Зашифровать данные режимом CFB без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Не CFB8. IV 16 байт; padding отсутствует.
    """
    validate_iv(iv)
    cipher = new_aes_primitive(key)
    feedback = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset : offset + BLOCK_SIZE]
        keystream = cipher.encrypt(feedback)
        encrypted = xor_bytes(block, keystream[: len(block)])
        result.extend(encrypted)
        feedback = encrypted

    return bytes(result)


def decrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Расшифровать данные режимом CFB без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Не CFB8. IV 16 байт; padding отсутствует.
    """
    validate_iv(iv)
    cipher = new_aes_primitive(key)
    feedback = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset : offset + BLOCK_SIZE]
        keystream = cipher.encrypt(feedback)
        result.extend(xor_bytes(block, keystream[: len(block)]))
        feedback = block

    return bytes(result)
