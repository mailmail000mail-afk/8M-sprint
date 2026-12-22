"""PBKDF2-HMAC-SHA256 по RFC 8018."""

import string
from typing import Optional, Union

from ..csprng import generate_random_bytes
from ..mac import HMACSHA256


BytesLike = Union[bytes, bytearray, memoryview]
HASH_SIZE = 32
SALT_SIZE = 16
MAX_BLOCK_INDEX = (1 << 32) - 1


def _password_buffer(password: BytesLike) -> bytearray:
    if isinstance(password, str):
        raise TypeError("пароль должен передаваться как изменяемый байтовый буфер")
    try:
        return bytearray(password)
    except TypeError as error:
        raise TypeError("пароль должен быть bytes-like объектом") from error


def _wipe(buffer: bytearray) -> None:
    for index in range(len(buffer)):
        buffer[index] = 0


def _salt_bytes(salt: Union[str, BytesLike]) -> bytes:
    if not isinstance(salt, str):
        return bytes(salt)
    is_hex = len(salt) % 2 == 0 and all(char in string.hexdigits for char in salt)
    return bytes.fromhex(salt) if is_hex else salt.encode("utf-8")


def _prf(template: HMACSHA256, data: bytes) -> bytes:
    mac = template.copy()
    try:
        mac.update(data)
        return mac.digest()
    finally:
        mac.clear()


def pbkdf2_hmac_sha256(
    password: BytesLike,
    salt: Union[str, BytesLike],
    iterations: int,
    dklen: int,
) -> bytes:
    """Получить dklen байт PBKDF2-HMAC-SHA256 с заданной солью и числом итераций.

    Args:
        password: bytes/bytearray/memoryview; str отвергается в KDF; вызывающая сторона очищает свой буфер.
        salt: bytes-like; в pbkdf2 также str: строгий чётный hex декодируется, иначе UTF-8; None разрешён только derive_password_key.
        iterations: int >=1, bool запрещён; значение по умолчанию derive_password_key 100000.
        dklen: int от 1 до 32*(2**32-1), bool запрещён; очень большие запросы требуют соответствующей памяти.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Соль сохраняется с ключом; её секретность не требуется. Входной буфер вызывающей стороны остаётся её ответственностью.
    """
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError("число итераций PBKDF2 должно быть положительным")
    if isinstance(dklen, bool) or not isinstance(dklen, int) or dklen < 1:
        raise ValueError("длина производного ключа должна быть положительной")

    blocks_needed = (dklen + HASH_SIZE - 1) // HASH_SIZE
    if blocks_needed > MAX_BLOCK_INDEX:
        raise ValueError("запрошенная длина ключа превышает предел PBKDF2")

    salt_value = _salt_bytes(salt)
    password_value = _password_buffer(password)
    try:
        template = HMACSHA256(password_value)
    finally:
        _wipe(password_value)
    derived = bytearray()
    try:
        for block_index in range(1, blocks_needed + 1):
            current = _prf(template, salt_value + block_index.to_bytes(4, "big"))
            combined = int.from_bytes(current, "big")
            for _ in range(1, iterations):
                current = _prf(template, current)
                combined ^= int.from_bytes(current, "big")
            derived.extend(combined.to_bytes(HASH_SIZE, "big"))

        return bytes(derived[:dklen])
    finally:
        template.clear()
        _wipe(derived)


def derive_password_key(
    password: BytesLike,
    salt: Optional[BytesLike] = None,
    iterations: int = 100_000,
    length: int = 32,
) -> tuple[bytes, bytes]:
    """Получить ключ PBKDF2 и фактическую соль; без соли создать случайные 16 байт.

    Args:
        password: bytes/bytearray/memoryview; str отвергается в KDF; вызывающая сторона очищает свой буфер.
        salt: bytes-like; в pbkdf2 также str: строгий чётный hex декодируется, иначе UTF-8; None разрешён только derive_password_key.
        iterations: int >=1, bool запрещён; значение по умолчанию derive_password_key 100000.
        length: int от 1 до 32*(2**32-1), bool запрещён; по умолчанию 32.

    Returns:
        tuple[bytes, bytes]; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Соль сохраняется с ключом; её секретность не требуется. Входной буфер вызывающей стороны остаётся её ответственностью.
    """
    actual_salt = generate_random_bytes(SALT_SIZE) if salt is None else bytes(salt)
    key = pbkdf2_hmac_sha256(password, actual_salt, iterations, length)
    return key, actual_salt
