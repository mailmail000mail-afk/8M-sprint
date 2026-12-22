"""Сценарии демонстрации и сохранение результата при ошибке аутентификации."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest

from cryptocore.main import run
from tests.integration import test_openssl_interop as interop


class FinalWorkflowTests(unittest.TestCase):
    def invoke(self, arguments):
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            return run(arguments)

    def test_roundtrip_all_six_modes_text_binary_and_empty(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, encrypted, restored = (root / name for name in ("plain", "cipher", "restored"))
            for data in (b"", "Текст для защиты".encode("utf-8"), bytes(range(256))):
                source.write_bytes(data)
                for mode in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm"):
                    with self.subTest(mode=mode, size=len(data)):
                        base = ["--algorithm", "aes", "--mode", mode, "--key", "19" * 16]
                        self.assertEqual(self.invoke(base + ["--encrypt", "--input", str(source), "--output", str(encrypted)]), 0)
                        self.assertEqual(self.invoke(base + ["--decrypt", "--input", str(encrypted), "--output", str(restored)]), 0)
                        self.assertEqual(restored.read_bytes(), data)

    def test_authentication_failure_preserves_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output = root / "cipher", root / "output"
            source.write_bytes(bytes(28))
            output.write_bytes(b"existing data")
            self.assertEqual(self.invoke([
                "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", "19" * 16,
                "--input", str(source), "--output", str(output),
            ]), 1)
            self.assertEqual(output.read_bytes(), b"existing data")
            source.write_bytes(b"short")
            self.assertEqual(self.invoke([
                "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", "19" * 16,
                "--input", str(source), "--output", str(output),
            ]), 1)

    def test_cmac_io_failure_and_cipher_argument_conflicts(self) -> None:
        self.assertEqual(self.invoke([
            "dgst", "--algorithm", "aes", "--cmac", "--key", "19" * 16,
            "--input", "missing.file",
        ]), 1)
        for arguments in (
            ["dgst", "--algorithm", "aes", "--cmac", "--input", "-"],
            ["dgst", "--algorithm", "aes", "--input", "-"],
            ["dgst", "--algorithm", "sha256", "--input", "-", "--verify", "x"],
            ["--algorithm", "aes", "--mode", "ecb", "--decrypt", "--key", "19" * 16, "--iv", "00" * 16, "--input", "x"],
        ):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                run(arguments)


@unittest.skipUnless(interop.OPENSSL, "OpenSSL не найден")
class EcbInteropTests(unittest.TestCase):
    run_cli = interop.OpenSslInteropTests.run_cli
    run_openssl = interop.OpenSslInteropTests.run_openssl
    def test_ecb_openssl_in_both_directions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plain, encrypted, restored = (root / name for name in ("plain", "cipher", "restored"))
            data = bytes(range(75))
            plain.write_bytes(data)
            key = "19" * 16
            actual = self.run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt", "--key", key, "--input", str(plain), "--output", str(encrypted))
            self.assertEqual(actual.returncode, 0, actual.stderr)
            result = self.run_openssl("-aes-128-ecb", "-d", "-K", key, "-nosalt", "-in", str(encrypted), "-out", str(restored))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(restored.read_bytes(), data)
            result = self.run_openssl("-aes-128-ecb", "-K", key, "-nosalt", "-in", str(plain), "-out", str(encrypted))
            self.assertEqual(result.returncode, 0, result.stderr)
            actual = self.run_cli("--algorithm", "aes", "--mode", "ecb", "--decrypt", "--key", key, "--input", str(encrypted), "--output", str(restored))
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual(restored.read_bytes(), data)
