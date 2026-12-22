"""Запуск всех unit, integration и KAT проверок одной командой."""

import argparse
import os
from pathlib import Path
import shutil
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]


def run_all_tests(with_coverage: bool = False, require_interop: bool = False) -> bool:
    """Вернуть True только при успехе тестов и заданного порога покрытия."""
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT))
    if require_interop:
        openssl = shutil.which("openssl") or (
            str(Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"))
            if Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe").exists()
            else None
        )
        if openssl is None:
            print("Для полной проверки совместимости нужен OpenSSL.", file=sys.stderr)
            return False

    meter = None
    if with_coverage:
        try:
            import coverage
        except ImportError:
            print("Установите зависимости из requirements-dev.txt.", file=sys.stderr)
            return False
        (ROOT / "artifacts").mkdir(exist_ok=True)
        config = str(ROOT / ".coveragerc")
        meter = coverage.Coverage(config_file=config)
        meter.erase()
        os.environ["COVERAGE_PROCESS_START"] = config
        paths = (
            str(ROOT / "tests" / "coverage_bootstrap"),
            str(ROOT / "src"),
            os.environ.get("PYTHONPATH", ""),
        )
        os.environ["PYTHONPATH"] = os.pathsep.join(p for p in paths if p)
        meter.start()

    suite = unittest.defaultTestLoader.discover(
        str(ROOT / "tests"), pattern="test_*.py", top_level_dir=str(ROOT)
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = result.wasSuccessful()
    if meter is not None:
        meter.stop()
        meter.save()
        meter.combine()
        meter.save()
        total = meter.report()
        meter.json_report()
        passed = passed and total > 90
        if total <= 90:
            print("Требуется покрытие строго выше 90%.", file=sys.stderr)
    return passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", action="store_true", help="измерить покрытие ветвей")
    parser.add_argument("--require-interop", action="store_true", help="требовать OpenSSL")
    options = parser.parse_args()
    raise SystemExit(0 if run_all_tests(options.coverage, options.require_interop) else 1)
