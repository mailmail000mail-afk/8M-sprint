"""Общие проверки режимов."""

from ..block_cipher import BLOCK_SIZE, new_aes_primitive, validate_key, xor_bytes


def validate_iv(iv: bytes) -> None:
    """Проверить, что IV содержит ровно 16 байт.

    Args:
        iv: 16 байт для CBC/CFB/OFB/CTR и EncryptThenMAC; None создаёт случайный IV только в EncryptThenMAC.

    Returns:
        None; операция выполняется на месте.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        AES-128 и IV ровно 16 байт.
    """
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV должен иметь длину 16 байт")


__all__ = [
    "BLOCK_SIZE",
    "new_aes_primitive",
    "validate_iv",
    "validate_key",
    "xor_bytes",
]
