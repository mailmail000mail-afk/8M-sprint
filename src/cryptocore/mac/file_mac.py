"""Потоковое вычисление и проверка MAC для файлов."""

from hmac import compare_digest
from pathlib import Path
from typing import BinaryIO, Protocol

from .cmac import AESCMAC
from .hmac_sha256 import HMACSHA256


DEFAULT_CHUNK_SIZE = 8192


class MacOperationError(Exception):
    """Ошибка чтения данных для MAC."""


class MacLike(Protocol):
    """Минимальный интерфейс потокового MAC."""

    def update(self, data: bytes) -> object:
        """Добавить байтовые данные в потоковое состояние и вернуть self.

        Args:
            data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

        Returns:
            object; см. контракт метода в docs/API.md.

        Security:
            compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
        """
        ...

    def hexdigest(self) -> str:
        """Вернуть digest в нижнем регистре hex, не изменяя исходное состояние.

        Returns:
            str; см. контракт метода в docs/API.md.

        Security:
            compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
        """
        ...


def create_hmac(key: bytes) -> MacLike:
    """Создать потоковый HMACSHA256 с переданным ключом.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        MacLike; см. контракт метода в docs/API.md.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    return HMACSHA256(key)


def create_cmac(key: bytes) -> MacLike:
    """Создать потоковый AESCMAC с переданным 16-байтным ключом.

    Args:
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        MacLike; см. контракт метода в docs/API.md.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    return AESCMAC(key)


def _mac_stream(
    input_stream: BinaryIO,
    mac: MacLike,
    chunk_size: int,
) -> str:
    if chunk_size <= 0:
        raise ValueError("размер блока чтения должен быть положительным")

    while True:
        chunk = input_stream.read(chunk_size)
        if not chunk:
            break
        mac.update(chunk)
    return mac.hexdigest()


def hmac_stream(
    input_stream: BinaryIO,
    key: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Потоково вычислить HMAC-SHA256 и вернуть hex-тег.

    Args:
        input_stream: BinaryIO с методом read(n), возвращающим bytes и b'' на EOF; поток не закрывается.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        chunk_size: положительное число байтов одного чтения; по умолчанию 8192.

    Returns:
        str; см. контракт метода в docs/API.md.

    Raises:
        OSError, ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    mac = create_hmac(key)
    try:
        return _mac_stream(input_stream, mac, chunk_size)
    finally:
        clear = getattr(mac, "clear", None)
        if clear is not None:
            clear()


def cmac_stream(
    input_stream: BinaryIO,
    key: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Потоково вычислить AES-CMAC и вернуть hex-тег.

    Args:
        input_stream: BinaryIO с методом read(n), возвращающим bytes и b'' на EOF; поток не закрывается.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
        chunk_size: положительное число байтов одного чтения; по умолчанию 8192.

    Returns:
        str; см. контракт метода в docs/API.md.

    Raises:
        OSError, ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    mac = create_cmac(key)
    try:
        return _mac_stream(input_stream, mac, chunk_size)
    finally:
        mac.clear()


def hmac_file(path: Path, key: bytes) -> str:
    """Потоково вычислить HMAC-SHA256 и вернуть hex-тег.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        str; см. контракт метода в docs/API.md.

    Raises:
        MacOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    try:
        with path.open("rb") as input_file:
            return hmac_stream(input_file, key)
    except OSError as error:
        raise MacOperationError(f"не удалось прочитать файл '{path}': {error}") from error


def cmac_file(path: Path, key: bytes) -> str:
    """Потоково вычислить AES-CMAC и вернуть hex-тег.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.
        key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.

    Returns:
        str; см. контракт метода в docs/API.md.

    Raises:
        MacOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    try:
        with path.open("rb") as input_file:
            return cmac_stream(input_file, key)
    except OSError as error:
        raise MacOperationError(f"не удалось прочитать файл '{path}': {error}") from error


def _read_expected_mac(path: Path, hex_length: int, name: str) -> bytes:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise MacOperationError(
            f"не удалось прочитать файл {name} '{path}': {error}"
        ) from error

    parts = content.split()
    if not parts:
        raise MacOperationError(f"файл {name} '{path}' пуст")

    value = parts[0]
    if len(value) != hex_length:
        raise MacOperationError(
            f"ожидаемый {name} должен содержать {hex_length} hex-символа"
        )
    try:
        return bytes.fromhex(value)
    except ValueError as error:
        raise MacOperationError(
            f"ожидаемый {name} должен быть шестнадцатеричной строкой"
        ) from error


def read_expected_hmac(path: Path) -> bytes:
    """Прочитать первый hex-токен файла с ожидаемым тегом и проверить его формат/длину.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        MacOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    return _read_expected_mac(path, 64, "HMAC")


def read_expected_cmac(path: Path) -> bytes:
    """Прочитать первый hex-токен файла с ожидаемым тегом и проверить его формат/длину.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        MacOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    return _read_expected_mac(path, 32, "CMAC")


def constant_time_equal(left: bytes, right: bytes) -> bool:
    """Сравнить байтовые значения стандартным compare_digest и вернуть bool.

    Args:
        left: байты левой последовательности; для XOR длины должны совпадать.
        right: байты правой последовательности; compare_digest допускает разные длины.

    Returns:
        bool; см. контракт метода в docs/API.md.

    Security:
        compare_digest сравнивает байтовые теги без раннего выхода по их содержимому. Длина не скрывается.
    """
    return compare_digest(left, right)
