"""Потоковая реализация HMAC-SHA-256 по RFC 2104."""

from typing import Union

from ..hashes import SHA256


BytesLike = Union[bytes, bytearray, memoryview]
BLOCK_SIZE = 64
INNER_PAD = 0x36
OUTER_PAD = 0x5C


def _wipe(buffer: bytearray) -> None:
    for index in range(len(buffer)):
        buffer[index] = 0


def _xor_with_byte(data: bytearray, value: int) -> bytearray:
    return bytearray(byte ^ value for byte in data)


class HMACSHA256:
    """HMAC с ручной SHA-256 из Sprint 4."""

    block_size = BLOCK_SIZE
    digest_size = 32
    name = "hmac-sha256"

    def __init__(self, key: BytesLike, data: BytesLike = b"") -> None:
        """Создать HMACSHA256 с начальным состоянием и проверить входные параметры.

        Args:
            key: байтовый ключ; AES/CMAC ровно 16 байт, HMAC произвольной длины.
            data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

        Returns:
            None; операция выполняется на месте.

        Security:
            Ключ bytes-like произвольной длины; для работы используйте случайный ключ. После clear объект не использовать.
        """
        processed_key = bytearray(key)
        inner_key = bytearray()
        outer_key = bytearray()
        try:
            if len(processed_key) > BLOCK_SIZE:
                state = SHA256()
                try:
                    state.update(processed_key)
                    hashed_key = state.digest()
                finally:
                    state.clear()
                _wipe(processed_key)
                processed_key = bytearray(hashed_key)
            processed_key.extend(b"\x00" * (BLOCK_SIZE - len(processed_key)))

            inner_key = _xor_with_byte(processed_key, INNER_PAD)
            outer_key = _xor_with_byte(processed_key, OUTER_PAD)
            self._inner = SHA256(inner_key)
            self._outer = SHA256(outer_key)
        finally:
            _wipe(processed_key)
            _wipe(inner_key)
            _wipe(outer_key)
        if data:
            self.update(data)

    def copy(self) -> "HMACSHA256":
        """Создать независимую копию текущего потокового состояния.

        Returns:
            'HMACSHA256'; см. контракт метода в docs/API.md.

        Security:
            Ключ bytes-like произвольной длины; для работы используйте случайный ключ. После clear объект не использовать.
        """
        other = object.__new__(HMACSHA256)
        other._inner = self._inner.copy()
        other._outer = self._outer.copy()
        return other

    def update(self, data: BytesLike) -> "HMACSHA256":
        """Добавить байтовые данные в потоковое состояние и вернуть self.

        Args:
            data: бинарные входные данные; bytes-like где указан BytesLike; не текст str.

        Returns:
            'HMACSHA256'; см. контракт метода в docs/API.md.

        Security:
            Ключ bytes-like произвольной длины; для работы используйте случайный ключ. После clear объект не использовать.
        """
        self._inner.update(data)
        return self

    def digest(self) -> bytes:
        """Вернуть байтовый хеш или тег, не изменяя исходное состояние.

        Returns:
            bytes; см. контракт метода в docs/API.md.

        Security:
            Ключ bytes-like произвольной длины; для работы используйте случайный ключ. После clear объект не использовать.
        """
        outer = self._outer.copy()
        try:
            outer.update(self._inner.digest())
            return outer.digest()
        finally:
            outer.clear()

    def hexdigest(self) -> str:
        """Вернуть digest в нижнем регистре hex, не изменяя исходное состояние.

        Returns:
            str; см. контракт метода в docs/API.md.

        Security:
            Ключ bytes-like произвольной длины; для работы используйте случайный ключ. После clear объект не использовать.
        """
        return self.digest().hex()

    def clear(self) -> None:
        """Обнулить собственные изменяемые буферы; после очистки объект следует отбросить.

        Returns:
            None; операция выполняется на месте.

        Security:
            Ключ bytes-like произвольной длины; для работы используйте случайный ключ. После clear объект не использовать.
        """
        self._inner.clear()
        self._outer.clear()
