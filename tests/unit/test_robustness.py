"""Ошибки API, очистка памяти и границы числовых параметров."""

import argparse
from contextlib import redirect_stderr
import ctypes
from io import BytesIO, StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptocore import aes, hash as hash_api
from cryptocore.aead import EncryptThenMAC
from cryptocore.block_cipher import xor_bytes
from cryptocore.cli_parser import (
    build_parser, parse_args, parse_hex_key, parse_hex_iv, parse_positive_integer,
)
from cryptocore.file_io import FileOperationError, read_binary, write_binary
from cryptocore.hashing import HashOperationError, create_hasher, hash_stream, write_digest_line
from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256
from cryptocore.mac import AESCMAC, HMACSHA256
from cryptocore.mac.file_mac import (
    MacOperationError, cmac_file, hmac_file, read_expected_cmac, read_expected_hmac,
)
from cryptocore.modes import decrypt_mode, encrypt_mode
from cryptocore.modes.cbc import decrypt_cbc
from cryptocore.modes.ctr import encrypt_ctr
from cryptocore.modes.ecb import decrypt_ecb, encrypt_blocks
from cryptocore.modes.gcm import GHASH, GCM, multiply_gf128, update_ghash_from_stream
from cryptocore.modes.padding import pkcs7_unpad
from cryptocore.password_source import (
    PasswordBuffer, PasswordSourceError, load_password, password_from_environment,
    password_from_file, wipe_bytearray,
)
from cryptocore import password_source


class RobustnessTests(unittest.TestCase):
    def test_aes_block_facade_and_validation(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.encrypt_block(key, plain), expected)
        self.assertEqual(aes.decrypt_block(key, expected), plain)
        for function in (aes.encrypt_block, aes.decrypt_block):
            for bad_key, bad_data in ((b"x", plain), (key, b"x")):
                with self.assertRaises(ValueError):
                    function(bad_key, bad_data)
        with self.assertRaises(ValueError):
            xor_bytes(b"x", b"")

    def test_hash_facade_and_invalid_stream(self) -> None:
        self.assertEqual(hash_api.SHA256(b"abc").digest(), create_hasher("sha256").update(b"abc").digest())
        for algorithm, size in (("bad", 8192), ("sha256", 0)):
            with self.assertRaises(ValueError):
                hash_stream(BytesIO(b"x"), algorithm, size)

    def test_filesystem_permission_errors(self) -> None:
        path = Path("blocked.bin")
        with patch.object(Path, "open", side_effect=PermissionError("test access denied")):
            for function, arguments, error in (
                (read_binary, (path,), FileOperationError),
                (write_binary, (path, b"data"), FileOperationError),
                (write_digest_line, (path, "line"), HashOperationError),
                (hmac_file, (path, b"key"), MacOperationError),
                (cmac_file, (path, b"k" * 16), MacOperationError),
            ):
                with self.subTest(function=function.__name__):
                    with self.assertRaises(error):
                        function(*arguments)

    def test_expected_mac_file_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tag.txt"
            for reader in (read_expected_hmac, read_expected_cmac):
                with self.assertRaises(MacOperationError):
                    reader(path)
                for content in (b"", b"123", b"\xff", b"z" * (64 if reader == read_expected_hmac else 32)):
                    path.write_bytes(content)
                    with self.assertRaises(MacOperationError):
                        reader(path)
                path.unlink()

    def test_modes_reject_unknown_missing_iv_and_bad_padding(self) -> None:
        key = b"k" * 16
        for operation in (encrypt_mode, decrypt_mode):
            for mode, iv in (("cbc", None), ("unknown", bytes(16))):
                with self.assertRaises(ValueError):
                    operation(b"data", key, mode, iv)
        for operation, arguments in (
            (encrypt_blocks, (b"x", key)),
            (decrypt_ecb, (b"", key)),
            (decrypt_cbc, (b"x", key, bytes(16))),
            (pkcs7_unpad, (b"",)),
            (pkcs7_unpad, (b"x" * 15 + b"\x00",)),
            (pkcs7_unpad, (b"x" * 15 + b"\x11",)),
        ):
            with self.assertRaises(ValueError):
                operation(*arguments)

    def test_ctr_refuses_counter_wrap(self) -> None:
        key, last_iv = b"k" * 16, b"\xff" * 16
        self.assertEqual(len(encrypt_ctr(bytes(16), key, last_iv)), 16)
        with self.assertRaisesRegex(ValueError, "переполняется"):
            encrypt_ctr(bytes(17), key, last_iv)

    def test_gcm_state_errors_and_length_bounds(self) -> None:
        with self.assertRaises(ValueError):
            multiply_gf128(-1, 0)
        with self.assertRaises(ValueError):
            GHASH(b"x")
        with self.assertRaises(ValueError):
            GCM(b"k" * 16, b"")
        state = GHASH(bytes(16))
        state._aad_length = (1 << 61) - 1
        with self.assertRaises(ValueError):
            state.update_aad(b"x")
        state = GHASH(bytes(16))
        state.update_ciphertext(b"x")
        with self.assertRaises(ValueError):
            state.update_aad(b"x")
        expected = state.digest()
        self.assertEqual(state.digest(), expected)
        with self.assertRaises(ValueError):
            state.update_ciphertext(b"x")
        with self.assertRaises(ValueError):
            update_ghash_from_stream(state, BytesIO(b"x"), aad=True, chunk_size=0)
        fresh = GHASH(bytes(16))
        self.assertEqual(update_ghash_from_stream(fresh, BytesIO(b"x"), aad=False), 1)
        with self.assertRaises(ValueError):
            GCM(b"k" * 16)._gctr(b"x", b"data")
        with self.assertRaises(ValueError):
            GCM(b"k" * 16).decrypt_detached(bytes(16), nonce=b"")

    def test_encrypt_then_mac_invalid_inputs(self) -> None:
        for master, iv in ((b"", None), (b"master", b"x")):
            with self.assertRaises(ValueError):
                EncryptThenMAC(master, iv)
        with self.assertRaises(ValueError):
            EncryptThenMAC(b"master").decrypt(b"x")

    def test_key_derivation_bounds(self) -> None:
        for function, arguments in (
            (derive_key, (b"master", "context", 32 * (1 << 32))),
            (pbkdf2_hmac_sha256, (b"p", b"s", 1, 32 * (1 << 32))),
            (pbkdf2_hmac_sha256, (object(), b"s", 1, 32)),
        ):
            with self.assertRaises((ValueError, TypeError)):
                function(*arguments)

    def test_cmac_and_hmac_own_key_cleanup(self) -> None:
        mac = AESCMAC(b"k" * 16, b"pending")
        owned = (mac._key, mac._k1, mac._k2, mac._buffer)
        mac.clear()
        mac.clear()
        self.assertTrue(all(all(byte == 0 for byte in item) for item in owned))
        for operation in (mac.copy, mac.digest):
            with self.assertRaises(ValueError):
                operation()
        with self.assertRaises(ValueError):
            mac.update(b"x")
        hmac = HMACSHA256(b"secret", b"pending")
        inner, outer = hmac._inner, hmac._outer
        hmac.clear()
        self.assertEqual(inner._hash, [0] * 8)
        self.assertEqual(outer._hash, [0] * 8)
        self.assertFalse(inner._buffer)

    def test_password_sources_constraints_and_lifecycle(self) -> None:
        data = bytearray(b"secret")
        owner = PasswordBuffer(data)
        owner.clear()
        owner.clear()
        with self.assertRaises(RuntimeError):
            _ = owner.data
        self.assertTrue(owner.cleared)
        wipe_bytearray(data)
        for name in ("", "BAD=NAME", "BAD\x00NAME"):
            with self.assertRaises(PasswordSourceError):
                password_from_environment(name)
        with self.assertRaises(PasswordSourceError):
            load_password(None, None, None)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "password"
            for content in (b"secret", b"secret\n", b"secret\r\n", b"", b"binary\x00"):
                path.write_bytes(content)
                with password_from_file(path) as buffer:
                    self.assertEqual(buffer.data, content.rstrip(b"\r\n"))
            with patch("cryptocore.password_source.MAX_PASSWORD_SIZE", 1):
                with self.assertRaises(PasswordSourceError):
                    password_from_file(path)

    def test_posix_environment_reader_with_native_buffer(self) -> None:
        class NativeGetenv:
            def __init__(self, pointer):
                self.pointer = pointer
            def __call__(self, name):
                return self.pointer
        class NativeLibrary:
            def __init__(self, pointer):
                self.getenv = NativeGetenv(pointer)
        native = ctypes.create_string_buffer(b"posix-secret")
        with patch("cryptocore.password_source.ctypes.CDLL", return_value=NativeLibrary(ctypes.addressof(native))):
            with patch("cryptocore.password_source._delete_environment_variable") as delete:
                value = password_source._password_from_posix_environment("SECRET")
                self.assertEqual(value, bytearray(b"posix-secret"))
                delete.assert_called_once_with("SECRET")
        with patch("cryptocore.password_source.ctypes.CDLL", return_value=NativeLibrary(None)):
            with self.assertRaises(PasswordSourceError):
                password_source._password_from_posix_environment("MISSING")

    def test_cli_helper_validation(self) -> None:
        self.assertEqual(build_parser().prog, "cryptocore")
        for function, value in ((parse_hex_key, "z" * 32), (parse_hex_key, "00 " * 10 + "00"), (parse_hex_iv, "zz"), (parse_positive_integer, "abc")):
            with self.assertRaises(argparse.ArgumentTypeError):
                function(value)
        arguments = ["derive", "--password=demo", "--iterations", "1"]
        namespace = parse_args(arguments)
        self.assertEqual(arguments[1], "--password=<cleared>")
        self.assertIsInstance(namespace.password, bytearray)
        wipe_bytearray(namespace.password)

    def test_parse_failure_clears_allocated_password(self) -> None:
        captured = []
        real_action = argparse.ArgumentParser.parse_args
        def parse_with_capture(parser, arguments, namespace):
            namespace.password = bytearray(b"secret")
            captured.append(namespace.password)
            raise SystemExit(2)
        with patch.object(argparse.ArgumentParser, "parse_args", parse_with_capture):
            with self.assertRaises(SystemExit):
                parse_args(["derive", "--password", "secret"])
        self.assertEqual(captured[0], bytearray(6))
