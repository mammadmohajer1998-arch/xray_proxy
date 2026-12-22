"""Run all test suites in tests/ with one command (works with or without pytest).
Usage: python tests/run_all.py
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = TESTS_DIR.parent


def main() -> int:
    suites = sorted(TESTS_DIR.glob("test_*.py"))
    env = dict(os.environ, PYTHONASYNCIODEBUG="1")
    failed: list[str] = []

    for idx, suite in enumerate(suites, start=1):
        proc = subprocess.run(
            [sys.executable, "-X", "dev", "-B", str(suite)],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        status = "PASS" if proc.returncode == 0 else f"FAIL({proc.returncode})"
        print(f"[{idx:2d}/{len(suites)}] {suite.name:44s} -> {status}")
        if proc.returncode != 0:
            failed.append(suite.name)
            if proc.stdout.strip():
                print("  STDOUT:\n", proc.stdout[-800:])
            if proc.stderr.strip():
                print("  STDERR:\n", proc.stderr[-800:])

    if failed:
        print(f"\nFAILED {len(failed)}/{len(suites)} suite(s): {', '.join(failed)}")
        return 1
    print(f"\nALL {len(suites)}/{len(suites)} TEST SUITES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
