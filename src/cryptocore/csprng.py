"""Cryptographically secure random bytes for keys and IVs."""

import os
from typing import Optional


class CSPRNGError(RuntimeError):
    """The operating system could not provide secure random bytes."""


def generate_random_bytes(num_bytes: int) -> bytes:
    """Вернуть запрошенное число случайных байтов из системного CSPRNG.

    Args:
        num_bytes: int >=0, bool запрещён; число байтов системного генератора.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        CSPRNGError, TypeError, ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Используется os.urandom; weak_key_reason является эвристикой, не оценкой энтропии.
    """
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
        raise TypeError("размер случайной последовательности должен быть целым числом")
    if num_bytes < 0:
        raise ValueError("размер случайной последовательности не может быть отрицательным")

    try:
        random_bytes = os.urandom(num_bytes)
    except OSError as error:
        raise CSPRNGError(
            f"операционная система не смогла предоставить случайные данные: {error}"
        ) from error

    if len(random_bytes) != num_bytes:
        raise CSPRNGError(
            "операционная система вернула неверное количество случайных байтов"
        )
    return random_bytes


def weak_key_reason(key: bytes) -> Optional[str]:
    """Вернуть текст предупреждения для простого слабого ключа или None.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        Optional[str]; см. контракт метода в docs/API.md.

    Security:
        Используется os.urandom; weak_key_reason является эвристикой, не оценкой энтропии.
    """
    if len(set(key)) == 1:
        return "все байты ключа одинаковы"
    if key == bytes(range(16)) or key == bytes(range(15, -1, -1)):
        return "байты ключа образуют последовательность"
    return None
