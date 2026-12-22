"""Безопасное получение пароля в изменяемый буфер."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Optional, Union


MAX_PASSWORD_SIZE = 1024 * 1024


class PasswordSourceError(ValueError):
    """Ошибка чтения выбранного источника пароля."""


def wipe_bytearray(buffer: bytearray) -> None:
    """Затереть переданный bytearray нулями, не меняя его длину.

    Args:
        buffer: bytearray, обнуляется на месте без удаления.

    Returns:
        None; операция выполняется на месте.

    Security:
        Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
    """
    for index in range(len(buffer)):
        buffer[index] = 0


class PasswordBuffer:
    """Контекстный владелец изменяемого буфера пароля."""

    def __init__(self, data: bytearray) -> None:
        """Создать PasswordBuffer с начальным состоянием и проверить входные параметры.

        Args:
            data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

        Returns:
            None; операция выполняется на месте.

        Security:
            Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
        """
        self._data = data
        self._closed = False

    @property
    def data(self) -> bytearray:
        """Вернуть принадлежащий владельцу bytearray; после clear вызвать RuntimeError.

        Returns:
            bytearray; см. контракт метода в docs/API.md.

        Raises:
            RuntimeError: неверный формат/состояние или ошибка ввода-вывода.

        Security:
            Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
        """
        if self._closed:
            raise RuntimeError("буфер пароля уже очищен")
        return self._data

    @property
    def cleared(self) -> bool:
        """Вернуть True, если владелец уже очистил буфер.

        Returns:
            bool; см. контракт метода в docs/API.md.

        Security:
            Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
        """
        return self._closed

    def clear(self) -> None:
        """Обнулить собственные изменяемые буферы; после очистки объект следует отбросить.

        Returns:
            None; операция выполняется на месте.

        Security:
            Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
        """
        if not self._closed:
            wipe_bytearray(self._data)
            self._closed = True

    def __enter__(self) -> "PasswordBuffer":
        """Вернуть владельца пароля для использования в with.

        Returns:
            'PasswordBuffer'; см. контракт метода в docs/API.md.

        Security:
            Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
        """
        return self

    def __exit__(self, exc_type: Optional[type], exc_value: Optional[BaseException],
                 traceback: Optional[object]) -> None:
        """Очистить пароль при выходе из with, включая исключения.

        Args:
            exc_type: тип исключения либо None при нормальном выходе.
            exc_value: объект исключения либо None.
            traceback: traceback либо None.

        Returns:
            None; операция выполняется на месте.

        Security:
            Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
        """
        self.clear()


def _trim_one_line_ending(buffer: bytearray) -> None:
    if buffer and buffer[-1] == 0x0A:
        buffer[-1] = 0
        del buffer[-1]
        if buffer and buffer[-1] == 0x0D:
            buffer[-1] = 0
            del buffer[-1]


def password_from_file(path: Union[str, Path]) -> PasswordBuffer:
    """Прочитать пароль в bytearray через readinto и удалить один конечный LF или CRLF.

    Args:
        path: путь pathlib.Path; password_from_file также принимает str.

    Returns:
        PasswordBuffer; см. контракт метода в docs/API.md.

    Raises:
        PasswordSourceError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
    """
    source = Path(path)
    data = bytearray()
    try:
        with source.open("rb", buffering=0) as stream:
            size = os.fstat(stream.fileno()).st_size
            if size > MAX_PASSWORD_SIZE:
                raise PasswordSourceError(
                    f"файл пароля превышает предел {MAX_PASSWORD_SIZE} байт"
                )
            data = bytearray(size)
            view = memoryview(data)
            try:
                total = 0
                while total < size:
                    count = stream.readinto(view[total:])
                    if not count:
                        break
                    total += count
            finally:
                view.release()
            if total < size:
                del data[total:]
    except PasswordSourceError:
        wipe_bytearray(data)
        raise
    except OSError as error:
        wipe_bytearray(data)
        raise PasswordSourceError(
            f"не удалось прочитать файл пароля {source}: {error}"
        ) from error

    _trim_one_line_ending(data)
    return PasswordBuffer(data)


def _delete_environment_variable(name: str) -> None:
    try:
        del os.environ[name]
    except KeyError:
        os.unsetenv(name)


def _password_from_windows_environment(name: str) -> bytearray:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_variable = kernel32.GetEnvironmentVariableW
    get_variable.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    get_variable.restype = ctypes.c_uint32
    wide_to_utf8 = kernel32.WideCharToMultiByte
    wide_to_utf8.argtypes = [
        ctypes.c_uint,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    wide_to_utf8.restype = ctypes.c_int

    ctypes.set_last_error(0)
    required = get_variable(name, None, 0)
    if required == 0:
        error_code = ctypes.get_last_error()
        if error_code == 203:
            raise PasswordSourceError(
                f"переменная окружения с паролем не найдена: {name}"
            )
        _delete_environment_variable(name)
        return bytearray()

    wide_buffer = ctypes.create_unicode_buffer(required)
    try:
        length = get_variable(name, ctypes.addressof(wide_buffer), required)
        if length >= required or (length == 0 and ctypes.get_last_error() != 0):
            raise PasswordSourceError(
                f"не удалось прочитать переменную окружения с паролем: {name}"
            )
        byte_count = wide_to_utf8(
            65001,
            0,
            ctypes.addressof(wide_buffer),
            length,
            None,
            0,
            None,
            None,
        )
        if byte_count > MAX_PASSWORD_SIZE:
            raise PasswordSourceError(
                f"пароль превышает предел {MAX_PASSWORD_SIZE} байт"
            )
        data = bytearray(byte_count)
        if byte_count:
            output = (ctypes.c_ubyte * byte_count).from_buffer(data)
            converted = wide_to_utf8(
                65001,
                0,
                ctypes.addressof(wide_buffer),
                length,
                ctypes.addressof(output),
                byte_count,
                None,
                None,
            )
            if converted != byte_count:
                wipe_bytearray(data)
                raise PasswordSourceError("не удалось преобразовать пароль в UTF-8")
        return data
    finally:
        ctypes.memset(
            ctypes.addressof(wide_buffer), 0, ctypes.sizeof(wide_buffer)
        )
        _delete_environment_variable(name)


def _password_from_posix_environment(name: str) -> bytearray:
    library = ctypes.CDLL(None)
    getenv = library.getenv
    getenv.argtypes = [ctypes.c_char_p]
    getenv.restype = ctypes.c_void_p

    encoded_name = os.fsencode(name)
    pointer = getenv(encoded_name)
    if not pointer:
        raise PasswordSourceError(
            f"переменная окружения с паролем не найдена: {name}"
        )

    length = 0
    while ctypes.c_ubyte.from_address(pointer + length).value:
        length += 1
        if length > MAX_PASSWORD_SIZE:
            _delete_environment_variable(name)
            raise PasswordSourceError(
                f"пароль превышает предел {MAX_PASSWORD_SIZE} байт"
            )

    data = bytearray(length)
    try:
        if length:
            destination = (ctypes.c_ubyte * length).from_buffer(data)
            ctypes.memmove(ctypes.addressof(destination), pointer, length)
        return data
    except BaseException:
        wipe_bytearray(data)
        raise
    finally:
        _delete_environment_variable(name)


def password_from_environment(name: str) -> PasswordBuffer:
    """Скопировать значение окружения через native API и удалить переменную из процесса.

    Args:
        name: непустое имя переменной окружения без NUL и '='.

    Returns:
        PasswordBuffer; см. контракт метода в docs/API.md.

    Raises:
        PasswordSourceError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
    """
    if not name or "=" in name or "\x00" in name:
        raise PasswordSourceError("некорректное имя переменной окружения")
    data = (
        _password_from_windows_environment(name)
        if os.name == "nt"
        else _password_from_posix_environment(name)
    )
    return PasswordBuffer(data)


def load_password(
    direct: Optional[bytearray],
    file_path: Optional[Path],
    environment_name: Optional[str],
) -> PasswordBuffer:
    """Выбрать ровно один источник и вернуть контекстного владельца буфера пароля.

    Args:
        direct: bytearray CLI-пароля или None; принимается во владение и очищается владельцем.
        file_path: str/Path файла пароля или None; используется ровно один источник.
        environment_name: имя переменной окружения или None; используется ровно один источник.

    Returns:
        PasswordBuffer; см. контракт метода в docs/API.md.

    Raises:
        PasswordSourceError: неверный формат/состояние или ошибка ввода-вывода.

    Security:
        Файл/окружение предпочтительнее argv. Собственные bytearray очищаются; полное стирание Python/ОС не гарантируется.
    """
    if sum(source is not None for source in (direct, file_path, environment_name)) != 1:
        raise PasswordSourceError("нужно указать ровно один источник пароля")
    if direct is not None:
        return PasswordBuffer(direct)
    if file_path is not None:
        return password_from_file(file_path)
    if environment_name is not None:
        return password_from_environment(environment_name)
    raise PasswordSourceError("источник пароля не задан")
