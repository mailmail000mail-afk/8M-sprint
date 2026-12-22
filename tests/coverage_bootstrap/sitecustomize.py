"""Включить coverage в дочерних процессах тестового запуска."""

import os

if os.environ.get("COVERAGE_PROCESS_START"):
    import coverage

    coverage.process_startup()
