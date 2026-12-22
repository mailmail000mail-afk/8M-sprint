import argparse
from contextlib import redirect_stderr
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptocore.main import _run_derive
from cryptocore.password_source import (
    password_from_environment,
    password_from_file,
)


class PasswordSourceTests(unittest.TestCase):
    def test_file_buffer_is_cleared_after_context_exit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "password.bin"
            path.write_bytes(b"secret-password\r\n")
            owner = password_from_file(path)
            backing = owner.data
            with owner as active:
                self.assertIs(active.data, backing)
                self.assertEqual(active.data, bytearray(b"secret-password"))
            self.assertTrue(owner.cleared)
            self.assertTrue(all(value == 0 for value in backing))

    def test_file_buffer_is_cleared_when_body_raises(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "password.bin"
            path.write_bytes(b"temporary-secret")
            owner = password_from_file(path)
            backing = owner.data
            with self.assertRaisesRegex(RuntimeError, "expected failure"):
                with owner:
                    raise RuntimeError("expected failure")
            self.assertTrue(all(value == 0 for value in backing))

    def test_environment_is_consumed_and_buffer_is_cleared(self) -> None:
        name = "CRYPTOCORE_PASSWORD_SOURCE_TEST"
        os.environ[name] = "Среда!"
        owner = password_from_environment(name)
        backing = owner.data
        self.assertNotIn(name, os.environ)
        self.assertEqual(backing, bytearray("Среда!", "utf-8"))
        owner.clear()
        self.assertTrue(all(value == 0 for value in backing))

    def test_run_derive_clears_direct_buffer_on_kdf_error(self) -> None:
        source = bytearray(b"direct-secret")
        args = argparse.Namespace(
            password=source,
            password_file=None,
            password_env=None,
            salt=b"salt",
            iterations=1,
            length=32,
            output=None,
        )
        with patch(
            "cryptocore.kdf.derive_password_key",
            side_effect=ValueError("expected failure"),
        ):
            with redirect_stderr(io.StringIO()):
                self.assertEqual(_run_derive(args), 1)
        self.assertIsNone(args.password)
        self.assertTrue(all(value == 0 for value in source))


if __name__ == "__main__":
    unittest.main()
