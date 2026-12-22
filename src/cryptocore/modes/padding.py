"""PKCS7 для 16-байтных блоков."""

from .common import BLOCK_SIZE


def pkcs7_pad(data: bytes) -> bytes:
    """Добавить PKCS7 до границы 16 байт, включая полный блок при кратной длине.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Дополнение всегда добавляется, даже для полного последнего блока.
    """
    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_length]) * padding_length


def pkcs7_unpad(data: bytes) -> bytes:
    """Проверить все байты PKCS7 и удалить дополнение.

    Args:
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Дополнение всегда добавляется, даже для полного последнего блока.
    """
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("некорректная длина зашифрованных данных")

    padding_length = data[-1]
    if padding_length < 1 or padding_length > BLOCK_SIZE:
        raise ValueError("неверное дополнение PKCS#7")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("неверное дополнение PKCS#7")

    return data[:-padding_length]
