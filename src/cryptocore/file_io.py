"""Бинарное чтение и запись."""

from pathlib import Path


class FileOperationError(Exception):
    """Ошибка чтения или записи файла."""


def read_binary(path: Path) -> bytes:
    """Прочитать целый файл как bytes, сохранив нулевые и не-UTF8 байты.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.

    Returns:
        bytes; см. контракт метода в docs/API.md.

    Raises:
        FileOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Шифрование CLI читает целый файл; write_binary перезаписывает указанный файл.
    """
    try:
        with path.open("rb") as input_file:
            return input_file.read()
    except OSError as error:
        raise FileOperationError(f"не удалось прочитать файл '{path}': {error}") from error


def write_binary(path: Path, data: bytes) -> None:
    """Перезаписать файл переданными бинарными данными.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.
        data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

    Returns:
        None; операция выполняется на месте.

    Raises:
        FileOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Шифрование CLI читает целый файл; write_binary перезаписывает указанный файл.
    """
    try:
        with path.open("wb") as output_file:
            output_file.write(data)
    except OSError as error:
        raise FileOperationError(f"не удалось записать файл '{path}': {error}") from error
