"""Общий AES-128 примитив для режимов шифрования и AES-CMAC."""

from Crypto.Cipher import AES


BLOCK_SIZE = 16


def validate_key(key: bytes) -> None:
    """Проверить длину ключа AES-128; вернуть None или ValueError.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        None; операция выполняется на месте.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Используется только AES.MODE_ECB как примитив; режимы реализованы самостоятельно.
    """
    if len(key) != BLOCK_SIZE:
        raise ValueError("ключ AES-128 должен иметь длину 16 байт")


def new_aes_primitive(key: bytes) -> object:
    """Создать PyCryptodome ECB-примитив для обработки отдельных AES-блоков.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        object; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Используется только AES.MODE_ECB как примитив; режимы реализованы самостоятельно.
    """
    validate_key(key)
    return AES.new(key, AES.MODE_ECB)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """Выполнить побайтовый XOR двух последовательностей одинаковой длины.

    Args:
        left: байты левой последовательности; для XOR длины должны совпадать.
        right: байты правой последовательности; compare_digest допускает разные длины.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Используется только AES.MODE_ECB как примитив; режимы реализованы самостоятельно.
    """
    if len(left) != len(right):
        raise ValueError("для XOR требуются последовательности одинаковой длины")
    return bytes(a ^ b for a, b in zip(left, right))
