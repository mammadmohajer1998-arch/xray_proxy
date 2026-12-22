"""Pytest configuration for xray_proxy_engine.
Enables running all async `test_*` functions directly with plain `pytest`
without requiring external `pytest-asyncio`, and initializes shared test shims.
"""
from __future__ import annotations

import asyncio
import inspect
import sys
from pathlib import Path
from typing import Any

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from _test_env import setup_test_env

setup_test_env(mock_rich=True)


def pytest_pyfunc_call(pyfuncitem: Any) -> bool | None:
    """Execute `async def test_*` functions via asyncio.run() natively."""
    test_fn = pyfuncitem.obj
    if not inspect.iscoroutinefunction(test_fn):
        return None
    funcargs = getattr(pyfuncitem, "funcargs", {}) or {}
    argnames = getattr(getattr(pyfuncitem, "_fixtureinfo", None), "argnames", ()) or ()
    kwargs = {name: funcargs[name] for name in argnames if name in funcargs}
    asyncio.run(test_fn(**kwargs))
    return True
