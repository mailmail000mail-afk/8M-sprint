"""Публичные функции AES-128 для одного блока без дополнения."""

from .block_cipher import BLOCK_SIZE, new_aes_primitive, validate_key


def encrypt_block(key: bytes, plaintext: bytes) -> bytes:
    """Зашифровать ровно один 16-байтный блок AES-128 и вернуть 16 байт ciphertext.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        plaintext: бинарный открытый текст; для aes.encrypt_block ровно 16 байт.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        AES без режима не обеспечивает защиту файла. Блок и ключ ровно 16 байт.
    """
    validate_key(key)
    if len(plaintext) != BLOCK_SIZE:
        raise ValueError("блок AES должен иметь длину 16 байт")
    return new_aes_primitive(key).encrypt(plaintext)


def decrypt_block(key: bytes, ciphertext: bytes) -> bytes:
    """Расшифровать ровно один 16-байтный блок AES-128 и вернуть 16 байт plaintext.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        ciphertext: бинарный шифротекст; для aes.decrypt_block ровно 16 байт.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        AES без режима не обеспечивает защиту файла. Блок и ключ ровно 16 байт.
    """
    validate_key(key)
    if len(ciphertext) != BLOCK_SIZE:
        raise ValueError("блок AES должен иметь длину 16 байт")
    return new_aes_primitive(key).decrypt(ciphertext)
