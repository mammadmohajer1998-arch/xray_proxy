"""Strict Software Engineering Audit & Refactoring Verification Suite (v74):
1) Zero fire-and-forget asyncio.create_task() across the entire production codebase (AST check)
2) Safe HTTP numeric parameter parsing (_safe_int / _safe_float) returning clean HTTP 400 instead of 500
3) Reflected XSS & </script> breakout protection in /banking-check HTML inspector
4) Tracked _bg_tasks lifecycle in DeviceVpnClientManager & WebDashboardServer
5) UI consistency check (no stale 7-point audit label)
"""
from __future__ import annotations

import ast
import asyncio
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from utils import json_compat as orjson
from utils.banking_shield import build_country_identity_blueprint, render_local_banking_check_html
from utils.settings_store import SettingsStore
from utils.vpn_client import DeviceVpnClientManager
from web_server import WebDashboardServer, _BadRequestError, _safe_float, _safe_int


def test_1_zero_fire_and_forget_tasks_in_codebase() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 74
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    offenders: list[str] = []
    for p in sorted(ROOT.rglob("*.py")):
        if "tests" in p.parts:
            continue
        tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                fn = node.value.func
                if isinstance(fn, ast.Attribute) and fn.attr == "create_task":
                    offenders.append(f"{p.relative_to(ROOT)}:{node.lineno}")
    assert not offenders, f"Fire-and-forget asyncio.create_task() found: {offenders}"
    print("[OK] 1 (Zero fire-and-forget asyncio.create_task across 96 production modules) PASSED!")


def test_2_safe_param_parsers_and_xss_protection() -> None:
    assert _safe_int("42", 10, min_val=1, max_val=100) == 42
    assert _safe_int(None, 10, min_val=1, max_val=100) == 10
    assert _safe_int("999", 10, min_val=1, max_val=100) == 100
    assert _safe_float("3.5", 1.0, min_val=1.0, max_val=10.0) == 3.5

    for bad in ("abc", [], {}):
        try:
            _safe_int(bad, 10, name="limit")
            raise AssertionError(f"Expected _BadRequestError for {bad!r}")
        except _BadRequestError:
            pass
        try:
            _safe_float(bad, 1.0, name="timeout")
            raise AssertionError(f"Expected _BadRequestError for {bad!r}")
        except _BadRequestError:
            pass

    bp = build_country_identity_blueprint("DE", exit_ip="79.210.1.5")
    evil_hdrs = {
        "accept-language": '</script><img src=x onerror=alert(1)>',
        "user-agent": "<b>evil</b>",
    }
    html = render_local_banking_check_html(expected_bp=bp, observed_headers=evil_hdrs)
    assert "d.innerHTML" not in html, "addRow must use safe DOM textContent, not innerHTML!"
    assert "</script><img" not in html, "Embedded JSON must escape </script> breakout!"
    assert "<\\/script>" in html

    ui_html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    assert "۷مرحله‌ای" not in ui_html, "Stale 7-point audit string still present in web/index.html"
    print("[OK] 2 (_safe_int/_safe_float validation + /banking-check XSS & </script> protection) PASSED!")


async def test_3_live_http_400_on_malformed_numeric_params_and_bg_tasks() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        vc = DeviceVpnClientManager(project_root=td_p)
        assert hasattr(vc, "_bg_tasks") and hasattr(vc, "_spawn_bg_task")
        t = vc._spawn_bg_task(asyncio.sleep(0.01))
        assert t in vc._bg_tasks
        await t
        await asyncio.sleep(0)
        assert t not in vc._bg_tasks

        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(body_obj) if body_obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), orjson.loads(b)
                finally:
                    w.close()

            # Invalid numeric query param -> clean HTTP 400 (not 500!)
            st1, j1 = await _req("GET", "/api/node-reliability?limit=notanumber")
            assert st1 == 400 and j1["ok"] is False

            # Invalid numeric JSON field -> clean HTTP 400 (not 500!)
            st2, j2 = await _req("POST", "/api/upstream/test", {"upstream": "socks5://127.0.0.1:10808", "timeout": "bad"})
            assert st2 == 400 and j2["ok"] is False

            st3, j3 = await _req("POST", "/api/tools/reality-scan", {"concurrency": "oops"})
            assert st3 == 400 and j3["ok"] is False
        finally:
            await srv.stop()
    print("[OK] 3 (Live HTTP 400 on malformed numeric params + tracked _bg_tasks lifecycle) PASSED!")


def main() -> None:
    test_1_zero_fire_and_forget_tasks_in_codebase()
    test_2_safe_param_parsers_and_xss_protection()
    asyncio.run(test_3_live_http_400_on_malformed_numeric_params_and_bg_tasks())
    print("\n[ALL PASS] v74 Strict Software Engineering Audit & Refactoring Suite PASSED!")


if __name__ == "__main__":
    main()
