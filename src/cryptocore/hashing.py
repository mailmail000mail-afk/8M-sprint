"""Потоковое вычисление хеша для файлов и стандартного ввода."""

from pathlib import Path
from typing import BinaryIO, Protocol

from .hashes import SHA256, SHA3_256


DEFAULT_CHUNK_SIZE = 8192


class HashOperationError(Exception):
    """Ошибка чтения входа или записи результата хеширования."""


class Hasher(Protocol):
    """Минимальный интерфейс потокового хеша."""

    def update(self, data: bytes) -> object:
        """Добавить байтовые данные в потоковое состояние и вернуть self.

        Args:
            data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

        Returns:
            object; см. контракт метода в docs/API.md.

        Security:
            Файлы читаются по 8192 байта. Путь должен быть pathlib.Path.
        """
        ...

    def hexdigest(self) -> str:
        """Вернуть digest в нижнем регистре hex, не изменяя исходное состояние.

        Returns:
            str; см. контракт метода в docs/API.md.

        Security:
            Файлы читаются по 8192 байта. Путь должен быть pathlib.Path.
        """
        ...


def create_hasher(algorithm: str) -> Hasher:
    """Создать собственный потоковый SHA256 или SHA3_256 по имени алгоритма.

    Args:
        algorithm: точная строка sha256 или sha3-256.

    Returns:
        Hasher; см. контракт метода в docs/API.md.

    Raises:
        ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файлы читаются по 8192 байта. Путь должен быть pathlib.Path.
    """
    if algorithm == "sha256":
        return SHA256()
    if algorithm == "sha3-256":
        return SHA3_256()
    raise ValueError(f"неподдерживаемый алгоритм хеширования: {algorithm}")


def hash_stream(
    input_stream: BinaryIO,
    algorithm: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Прочитать бинарный поток блоками и вернуть 64-символьный hex хеш.

    Args:
        input_stream: BinaryIO с методом read(n), возвращающим bytes и b'' на EOF; поток не закрывается.
        algorithm: точная строка sha256 или sha3-256.
        chunk_size: положительное число байтов одного чтения; по умолчанию 8192.

    Returns:
        str; см. контракт метода в docs/API.md.

    Raises:
        OSError, ValueError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файлы читаются по 8192 байта. Путь должен быть pathlib.Path.
    """
    if chunk_size <= 0:
        raise ValueError("размер блока чтения должен быть положительным")

    hasher = create_hasher(algorithm)
    while True:
        chunk = input_stream.read(chunk_size)
        if not chunk:
            break
        hasher.update(chunk)
    return hasher.hexdigest()


def hash_file(path: Path, algorithm: str) -> str:
    """Прочитать файл потоково и вернуть 64-символьный hex хеш.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.
        algorithm: точная строка sha256 или sha3-256.

    Returns:
        str; см. контракт метода в docs/API.md.

    Raises:
        HashOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файлы читаются по 8192 байта. Путь должен быть pathlib.Path.
    """
    try:
        with path.open("rb") as input_file:
            return hash_stream(input_file, algorithm)
    except OSError as error:
        raise HashOperationError(f"не удалось прочитать файл '{path}': {error}") from error


def write_digest_line(path: Path, line: str) -> None:
    """Записать строку результата UTF-8 с завершающим LF, перезаписав файл.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.
        line: строка результата, например hex + пробел + имя файла.

    Returns:
        None; операция выполняется на месте.

    Raises:
        HashOperationError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файлы читаются по 8192 байта. Путь должен быть pathlib.Path.
    """
    try:
        with path.open("w", encoding="utf-8", newline="\n") as output_file:
            output_file.write(line + "\n")
    except OSError as error:
        raise HashOperationError(f"не удалось записать файл '{path}': {error}") from error
