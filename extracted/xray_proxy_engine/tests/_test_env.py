"""Shared test bootstrap utilities for xray_proxy_engine tests.
Provides optional dependency shims (orjson, aiosqlite, aiodns) and a quiet Rich mock
so tests run both via `pytest` and standalone `python tests/test_*.py`.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import types
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def ensure_project_root_on_path() -> Path:
    root_str = str(PROJECT_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    return PROJECT_ROOT


def install_optional_dependency_shims() -> None:
    """Install lightweight pure-Python fallbacks only when optional C/async packages are absent."""
    if "orjson" not in sys.modules:
        try:
            import orjson  # noqa: F401
        except ImportError:
            oj = types.ModuleType("orjson")
            oj.OPT_INDENT_2 = 2
            oj.dumps = lambda obj, option=0: json.dumps(obj, ensure_ascii=False).encode("utf-8")
            oj.loads = lambda data: json.loads(
                data.decode("utf-8") if isinstance(data, (bytes, bytearray, memoryview)) else data
            )
            sys.modules["orjson"] = oj

    if "aiosqlite" not in sys.modules:
        try:
            import aiosqlite  # noqa: F401
        except ImportError:
            as_mod = types.ModuleType("aiosqlite")

            class _Cur:
                def __init__(self, c):
                    self._c = c

                @property
                def lastrowid(self):
                    return self._c.lastrowid

                @property
                def rowcount(self):
                    return self._c.rowcount

                async def fetchall(self):
                    return self._c.fetchall()

                async def fetchone(self):
                    return self._c.fetchone()

            class _Conn:
                def __init__(self, c):
                    self._c = c

                async def execute(self, s, p=()):
                    return _Cur(self._c.execute(s, p))

                async def executemany(self, s, seq):
                    return _Cur(self._c.executemany(s, seq))

                async def executescript(self, s):
                    self._c.executescript(s)

                async def commit(self):
                    self._c.commit()

                async def rollback(self):
                    self._c.rollback()

                async def close(self):
                    self._c.close()

            as_mod.Connection = _Conn

            async def _connect(p, timeout=30.0):
                return _Conn(sqlite3.connect(str(p), timeout=timeout))

            as_mod.connect = _connect
            sys.modules["aiosqlite"] = as_mod

    if "aiodns" not in sys.modules:
        try:
            import aiodns  # noqa: F401
        except ImportError:
            ad = types.ModuleType("aiodns")
            ad.DNSResolver = object
            ade = types.ModuleType("aiodns.error")
            ade.DNSError = Exception
            sys.modules["aiodns"] = ad
            sys.modules["aiodns.error"] = ade


def install_rich_mock() -> None:
    """Install a lightweight no-op Rich mock when Rich has not been imported yet."""
    if "rich" in sys.modules:
        return
    rich_mod = types.ModuleType("rich")
    rich_console = types.ModuleType("rich.console")
    rich_panel = types.ModuleType("rich.panel")
    rich_progress = types.ModuleType("rich.progress")
    rich_table = types.ModuleType("rich.table")

    class _DummyConsole:
        def print(self, *a, **kw):
            pass

    class _DummyPanel:
        def __init__(self, *a, **kw):
            pass

    class _DummyTable:
        def __init__(self, *a, **kw):
            pass

        def add_column(self, *a, **kw):
            pass

        def add_row(self, *a, **kw):
            pass

        def add_section(self):
            pass

    class _DummyProgress:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def add_task(self, *a, **kw):
            return 1

        def update(self, *a, **kw):
            pass

    rich_console.Console = _DummyConsole
    rich_panel.Panel = _DummyPanel
    rich_table.Table = _DummyTable
    rich_progress.Progress = _DummyProgress
    for col_name in (
        "BarColumn",
        "MofNCompleteColumn",
        "SpinnerColumn",
        "TaskProgressColumn",
        "TextColumn",
        "TimeElapsedColumn",
        "TimeRemainingColumn",
    ):
        setattr(rich_progress, col_name, lambda *a, **kw: None)

    sys.modules["rich"] = rich_mod
    sys.modules["rich.console"] = rich_console
    sys.modules["rich.panel"] = rich_panel
    sys.modules["rich.progress"] = rich_progress
    sys.modules["rich.table"] = rich_table


def setup_test_env(*, mock_rich: bool = True) -> Path:
    root = ensure_project_root_on_path()
    install_optional_dependency_shims()
    if mock_rich:
        install_rich_mock()
    return root
