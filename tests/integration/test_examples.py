"""Run the public example exactly as shown in README."""

import os
from pathlib import Path
import subprocess
import sys
import unittest


class ExampleTests(unittest.TestCase):
    def test_api_demo(self) -> None:
        root = Path(__file__).resolve().parents[2]
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        result = subprocess.run([sys.executable, str(root / "docs/examples/demo.py")], cwd=root,
                                env=env, capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK:", result.stdout)


if __name__ == "__main__":
    unittest.main()
