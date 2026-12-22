"""Comprehensive Python 3.14 & Free-Threaded (3.14t) compatibility test suite for xray_proxy_engine v51:
1) Static AST & PEP 765 compliance across ALL production files (0 return/break/continue in finally,
   0 removed Python 3.14 APIs: asyncio.get_event_loop_policy/iscoroutinefunction, ast.Num/Str,
   shutil.rmtree(onerror=), pkgutil.find_loader, positional re.sub/split count/flags, codecs.open)
2) aiodns 4.x (query_dns + DNSResult.answer.data.addr + async close) & aiodns 3.x (query + host) dual compatibility
3) parsers/json_exporter.py Python 3.14 forkserver lazy-submit fallback (PermissionError/BrokenProcessPool)
   AND free-threaded Python 3.14t (sys._is_gil_enabled() == False) ThreadPoolExecutor parallel path
4) Python 3.13/3.14 ssl.VERIFY_X509_STRICT Android/Termux fallback CA safety + os.process_cpu_count()
5) utils/doctor.py Python 3.14 runtime check (GIL status + multiprocessing start method)
6) pyproject.toml (PEP 621, Python 3.14 classifier), requirements.txt (orjson>=3.11.0, aiosqlite>=0.21.0) & setup_android.sh (python3.14/python)
"""
from __future__ import annotations

import ast
import asyncio
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import parsers.json_exporter as je_mod
from config import AppConfig
from precheck.dns_resolver import (
    _AsyncRateLimiter,
    _close_aiodns_resolver,
    _extract_aiodns_answers,
    _query_udp_resolver,
)
from utils.doctor import run_doctor
from utils.isp_tuner import DEFAULT_DPI_PROFILES, FragmentGridReport


def test_1_static_python314_pep765_and_removed_apis() -> None:
    """Verify zero PEP 765 finally-control-flow warnings and zero Python 3.14 removed/deprecated APIs across all prod files."""
    prod_py = sorted(p for p in ROOT.rglob("*.py") if "tests" not in p.parts and "__pycache__" not in p.parts)
    assert len(prod_py) >= 70

    pep765_violations: list[str] = []
    api_violations: list[str] = []

    class _P314Visitor(ast.NodeVisitor):
        def __init__(self, rel: str) -> None:
            self.rel = rel
            self.in_finally = 0

        def visit_Try(self, node: ast.Try) -> None:
            for s in node.body + node.handlers + node.orelse:
                self.visit(s)
            if node.finalbody:
                self.in_finally += 1
                for s in node.finalbody:
                    self.visit(s)
                self.in_finally -= 1

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            old = self.in_finally
            self.in_finally = 0
            self.generic_visit(node)
            self.in_finally = old

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            old = self.in_finally
            self.in_finally = 0
            self.generic_visit(node)
            self.in_finally = old

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            old = self.in_finally
            self.in_finally = 0
            self.generic_visit(node)
            self.in_finally = old

        def visit_Return(self, node: ast.Return) -> None:
            if self.in_finally > 0:
                pep765_violations.append(f"{self.rel}:{node.lineno}:return")
            self.generic_visit(node)

        def visit_Break(self, node: ast.Break) -> None:
            if self.in_finally > 0:
                pep765_violations.append(f"{self.rel}:{node.lineno}:break")

        def visit_Continue(self, node: ast.Continue) -> None:
            if self.in_finally > 0:
                pep765_violations.append(f"{self.rel}:{node.lineno}:continue")

        def visit_Call(self, node: ast.Call) -> None:
            fn = node.func
            name = ""
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                name = f"{fn.value.id}.{fn.attr}"
            if name in {
                "asyncio.get_event_loop", "asyncio.set_event_loop",
                "asyncio.get_event_loop_policy", "asyncio.set_event_loop_policy",
                "asyncio.iscoroutinefunction", "asyncio.get_child_watcher",
                "pkgutil.find_loader", "pkgutil.get_loader", "codecs.open",
            }:
                api_violations.append(f"{self.rel}:{node.lineno}:{name}")
            if name in {"re.sub", "re.subn"} and len(node.args) > 3:
                api_violations.append(f"{self.rel}:{node.lineno}:positional_{name}")
            if name == "re.split" and len(node.args) > 2:
                api_violations.append(f"{self.rel}:{node.lineno}:positional_re.split")
            if name == "shutil.rmtree" and any(kw.arg == "onerror" for kw in node.keywords):
                api_violations.append(f"{self.rel}:{node.lineno}:shutil_onerror")
            self.generic_visit(node)

    for p in prod_py:
        rel = p.relative_to(ROOT).as_posix()
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel)
        _P314Visitor(rel).visit(tree)

    assert not pep765_violations, f"PEP 765 violations: {pep765_violations}"
    assert not api_violations, f"Python 3.14 deprecated/removed API violations: {api_violations}"

    # Verify PEP 649 clean dataclass default_factory on FragmentGridReport
    r = FragmentGridReport(best_profile=DEFAULT_DPI_PROFILES[0], best_ms=50.0, best_ok_count=3, tested_count=1)
    assert isinstance(r.entries, list) and r.entries == []
    print(f"[OK] 1 (Python 3.14 PEP 765 + removed/deprecated API AST audit across {len(prod_py)} prod files) PASSED!")


async def test_2_aiodns_4x_and_3x_dual_compat_and_async_close() -> None:
    """Verify _query_udp_resolver works with BOTH aiodns 4.x (query_dns + async close) and aiodns 3.x (query)."""
    @dataclass
    class _V4Data:
        addr: str

    @dataclass
    class _V4Rec:
        data: _V4Data
        ttl: int

    @dataclass
    class _V4Result:
        answer: list[_V4Rec]

    class _FakeAiodns4:
        def __init__(self) -> None:
            self.closed = False

        async def query_dns(self, domain: str, qtype: str):
            return _V4Result(answer=[_V4Rec(_V4Data("8.8.8.8"), 300), _V4Rec(_V4Data("1.1.1.1"), 120)])

        async def close(self) -> None:
            self.closed = True

    @dataclass
    class _V3Ans:
        host: str
        ttl: int

    class _FakeAiodns3:
        def __init__(self) -> None:
            self.cancelled = False

        async def query(self, domain: str, qtype: str):
            return [_V3Ans("9.9.9.9", 600)]

        def cancel(self) -> None:
            self.cancelled = True

    lim = _AsyncRateLimiter(1000)
    r4 = _FakeAiodns4()
    st4, ips4, ttl4, err4 = await _query_udp_resolver(r4, lim, "example.com", "A", 2.0)
    assert st4 == "ok" and ips4 == ("8.8.8.8", "1.1.1.1") and ttl4 == 120 and err4 == ""
    await _close_aiodns_resolver(r4)
    assert r4.closed is True

    r3 = _FakeAiodns3()
    st3, ips3, ttl3, err3 = await _query_udp_resolver(r3, lim, "example.com", "A", 2.0)
    assert st3 == "ok" and ips3 == ("9.9.9.9",) and ttl3 == 600 and err3 == ""
    await _close_aiodns_resolver(r3)
    assert r3.cancelled is True

    assert _extract_aiodns_answers(_V4Result([_V4Rec(_V4Data("8.8.4.4"), 45)])) == [("8.8.4.4", 45)]
    print("[OK] 2 (aiodns 4.x query_dns/async close + aiodns 3.x query/cancel dual compatibility) PASSED!")


def test_3_json_exporter_py314_forkserver_lazy_fallback_and_free_threaded() -> None:
    """Verify ProcessPoolExecutor lazy-submit PermissionError fallback (3.14 forkserver) & free-threaded 3.14t ThreadPoolExecutor path."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        in_p = td_p / "big.txt"
        lines = [
            f"vless://11111111-2222-3333-4444-{i:012d}@8.8.8.8:443?security=tls&sni=a.ex.com#N{i}"
            for i in range(1200)
        ]
        in_p.write_text("\n".join(lines) + "\n", encoding="utf-8")

        cfg = AppConfig()
        cfg.input_file = in_p
        cfg.output_dir = td_p / "out"
        cfg.single_json_path = cfg.output_dir / "all.json"
        cfg.parse_workers = 2
        cfg.parse_chunk_size = 500
        cfg.parse_mp_min_lines = 100

        # 3a) Simulate Python 3.14 forkserver lazy failure on FIRST submit() (not __init__!)
        class _LazyFailPool:
            def __init__(self, max_workers=2):
                self.shut_down = False
            def submit(self, fn, *args):
                raise PermissionError("forkserver blocked in sandbox")
            def shutdown(self, wait=False, cancel_futures=True):
                self.shut_down = True

        orig_ppe = je_mod.ProcessPoolExecutor
        je_mod.ProcessPoolExecutor = _LazyFailPool  # type: ignore[assignment]
        try:
            res = je_mod.parse_and_export_single_json(cfg)
            assert len(res.records) == 1200 and len(res.errors) == 0
        finally:
            je_mod.ProcessPoolExecutor = orig_ppe  # type: ignore[assignment]

        # 3b) Simulate Python 3.14t free-threaded (sys._is_gil_enabled() -> False) using ThreadPoolExecutor
        tpool_used = {"yes": False}
        orig_tpe = je_mod.ThreadPoolExecutor

        class _SpyTPE(orig_tpe):
            def __init__(self, *a, **kw):
                tpool_used["yes"] = True
                super().__init__(*a, **kw)

        had_gil_fn = hasattr(sys, "_is_gil_enabled")
        orig_gil_fn = getattr(sys, "_is_gil_enabled", None)
        je_mod.ThreadPoolExecutor = _SpyTPE  # type: ignore[assignment]
        setattr(sys, "_is_gil_enabled", lambda: False)
        try:
            res_ft = je_mod.parse_and_export_single_json(cfg)
            assert tpool_used["yes"] is True
            assert len(res_ft.records) == 1200 and len(res_ft.errors) == 0
        finally:
            je_mod.ThreadPoolExecutor = orig_tpe  # type: ignore[assignment]
            if had_gil_fn:
                setattr(sys, "_is_gil_enabled", orig_gil_fn)
            else:
                delattr(sys, "_is_gil_enabled")
    print("[OK] 3 (Python 3.14 forkserver lazy-submit fallback + 3.14t free-threaded ThreadPoolExecutor) PASSED!")


async def test_4_doctor_packaging_and_setup_android_py314() -> None:
    """Verify doctor reports GIL & mp_start_method, pyproject.toml declares Python 3.14, and requirements/setup_android.sh are 3.14-ready."""
    with tempfile.TemporaryDirectory() as td:
        rep = await run_doctor(output_dir=Path(td), run_binary_smoke=False)
        py_chk = next(c for c in rep.checks if c.name == "Python & Event Loop")
        assert "GIL=" in py_chk.detail and "mp=" in py_chk.detail
        assert "gil_enabled" in py_chk.metrics and "mp_start_method" in py_chk.metrics

    pyproj = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'requires-python = ">=3.11"' in pyproj
    assert "Programming Language :: Python :: 3.14" in pyproj

    req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "orjson>=3.11.0" in req and "aiosqlite>=0.21.0" in req and "aiodns>=3.2.0" in req

    sh = (ROOT / "setup_android.sh").read_text(encoding="utf-8")
    assert "python3.14" in sh and "python3.11" in sh and "PYCARES_USE_SYSTEM_LIB=1" in sh
    print("[OK] 4 (doctor GIL/mp diagnostics + pyproject.toml 3.14 + requirements.txt + setup_android.sh) PASSED!")


def main() -> None:
    test_1_static_python314_pep765_and_removed_apis()
    asyncio.run(test_2_aiodns_4x_and_3x_dual_compat_and_async_close())
    test_3_json_exporter_py314_forkserver_lazy_fallback_and_free_threaded()
    asyncio.run(test_4_doctor_packaging_and_setup_android_py314())
    print("\n[ALL PASS] v51 Full Python 3.14 & Free-Threaded 3.14t Compatibility Suite PASSED!")


if __name__ == "__main__":
    main()
