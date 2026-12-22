"""Учебная HMAC-схема для построения иерархии ключей."""

from typing import Union

from ..mac import HMACSHA256


BytesLike = Union[bytes, bytearray, memoryview]
HASH_SIZE = 32
MAX_BLOCK_INDEX = (1 << 32) - 1


def derive_key(
    master_key: BytesLike,
    context: Union[str, BytesLike],
    length: int = 32,
) -> bytes:
    """Получить независимый по контексту ключ HMAC(master, context||counter_be32).

    Args:
        master_key: непустой байтовый мастер-ключ; разные назначения разделяются контекстом.
        context: непустой str в UTF-8 или bytes-like; фиксированная метка назначения ключа.
        length: int от 1 до 32*(2**32-1), bool запрещён; по умолчанию 32.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        HMAC(master, UTF8(context)||counter_be32). Это не Extract/Expand из RFC5869.
    """
    if not master_key:
        raise ValueError("мастер-ключ не может быть пустым")
    context_value = context.encode("utf-8") if isinstance(context, str) else bytes(context)
    if not context_value:
        raise ValueError("контекст назначения ключа не может быть пустым")
    if isinstance(length, bool) or not isinstance(length, int) or length < 1:
        raise ValueError("длина производного ключа должна быть положительной")

    blocks_needed = (length + HASH_SIZE - 1) // HASH_SIZE
    if blocks_needed > MAX_BLOCK_INDEX:
        raise ValueError("запрошенная длина ключа превышает предел счётчика")

    master = bytearray(master_key)
    try:
        template = HMACSHA256(master)
    finally:
        for index in range(len(master)):
            master[index] = 0
    derived = bytearray()
    try:
        for counter in range(1, blocks_needed + 1):
            mac = template.copy()
            try:
                mac.update(context_value + counter.to_bytes(4, "big"))
                derived.extend(mac.digest())
            finally:
                mac.clear()
        return bytes(derived[:length])
    finally:
        template.clear()
        for index in range(len(derived)):
            derived[index] = 0
