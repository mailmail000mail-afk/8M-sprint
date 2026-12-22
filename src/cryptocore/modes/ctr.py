"""CTR с 128-битным big endian счётчиком."""

from .common import BLOCK_SIZE, new_aes_primitive, validate_iv, xor_bytes


COUNTER_MODULUS = 1 << (BLOCK_SIZE * 8)


def process_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Обработать данные режимом CTR без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Не повторять диапазон счётчика с тем же ключом. Переполнение отвергается.
    """
    validate_iv(iv)
    cipher = new_aes_primitive(key)
    counter = int.from_bytes(iv, byteorder="big")
    block_count = (len(data) + BLOCK_SIZE - 1) // BLOCK_SIZE
    if counter + block_count > COUNTER_MODULUS:
        raise ValueError("счётчик CTR переполняется; требуется другой IV")
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset : offset + BLOCK_SIZE]
        counter_block = counter.to_bytes(BLOCK_SIZE, byteorder="big")
        keystream = cipher.encrypt(counter_block)
        result.extend(xor_bytes(block, keystream[: len(block)]))
        counter = (counter + 1) % COUNTER_MODULUS

    return bytes(result)


def encrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Зашифровать данные режимом CTR без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Не повторять диапазон счётчика с тем же ключом. Переполнение отвергается.
    """
    return process_ctr(data, key, iv)


def decrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Расшифровать данные режимом CTR без дополнения и вернуть bytes.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Не повторять диапазон счётчика с тем же ключом. Переполнение отвергается.
    """
    return process_ctr(data, key, iv)
