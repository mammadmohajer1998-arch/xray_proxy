"""Deep audit regression test suite for xray_proxy_engine v47:
1) Large-file (>2MB) protection in SettingsStore.read_input_files_with_meta() + save() preserves untouched large proxies.txt
2) Explicit API key clearing removes deleted key from both .env and os.environ
3) WebDashboardServer returns 409 Conflict on /api/import-binary while a scan is actively running + returns files_meta on /api/bootstrap
4) ScanEventBus: dead has_subscribers removed, cumulative healthy preserved across stage transitions, live stage1_sub progress updates sub_summary, and dpi_cut event removes cut proxies
5) Zero undefined non-builtin type annotations across ALL 63 production files (verifying ParsedTarget fix in ip_prober.py)
"""
from __future__ import annotations

import ast
import asyncio
import builtins
import json
import os
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from pipeline.events import ScanEventBus
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_large_file_protection_and_api_key_clearing() -> None:
    """Verify >2MB proxies.txt is flagged truncated and NEVER destroyed by settings save; clearing API key removes it from .env & os.environ."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        big_file = td_p / "proxies.txt"
        big_line = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls#BIGLINE\n"
        # ~2.4 MB file
        big_payload = big_line * 32000
        big_file.write_text(big_payload, encoding="utf-8")
        orig_size = big_file.stat().st_size
        assert orig_size > 2 * 1024 * 1024

        store = SettingsStore(project_root=td_p)
        files, meta = store.read_input_files_with_meta()
        assert meta["proxies_content"]["truncated"] is True
        assert meta["proxies_content"]["size_bytes"] == orig_size
        assert meta["proxies_content"]["line_count"] == 32000
        assert len(files["proxies_content"].encode("utf-8")) <= 256 * 1024 + 16

        # Saving settings without proxies_content MUST preserve full 2.4MB file untouched!
        store.save({"upstream": "socks5://127.0.0.1:10808", "ip2location_key": "TEMP_KEY_V47"})
        assert big_file.stat().st_size == orig_size
        assert os.environ.get("IP2LOCATION_API_KEY") == "TEMP_KEY_V47"
        assert "IP2LOCATION_API_KEY=TEMP_KEY_V47" in (td_p / ".env").read_text(encoding="utf-8")

        # Explicitly clearing ip2location_key MUST remove it from both .env and os.environ!
        store.save({"ip2location_key": ""})
        assert "IP2LOCATION_API_KEY" not in os.environ
        assert "IP2LOCATION_API_KEY=" not in (td_p / ".env").read_text(encoding="utf-8")
    print("[OK] 1 (Large >2MB file protection + explicit API key clearing from .env & os.environ) PASSED!")


def test_2_event_bus_cumulative_healthy_sub_progress_and_dpi_cut() -> None:
    """Verify dead has_subscribers removed, cumulative healthy never regresses, sub progress updates live, dpi_cut removes cut rows."""
    assert not hasattr(ScanEventBus, "has_subscribers"), "Dead property has_subscribers still exists!"

    bus = ScanEventBus()
    bus.emit("progress", stage="stage1_sub", done=3, total=10, sub_ok=2, sub_fail=1, sub_proxies=85)
    snap1 = bus.get_snapshot()
    assert snap1["sub_summary"]["succeeded_urls"] == 2
    assert snap1["sub_summary"]["failed_urls"] == 1
    assert snap1["sub_summary"]["total_urls"] == 10
    assert snap1["sub_summary"]["extracted_proxies"] == 85

    bus.emit("healthy", canonical_hash="h1", uri="vless://a@1.1.1.1:443", exit_ipv4="8.8.4.4", ping_ms=40.0)
    bus.emit("healthy", canonical_hash="h2", uri="vless://b@1.1.1.2:443", exit_ipv4="8.8.4.5", ping_ms=50.0)
    # Local stage progress with healthy=0 MUST NOT wipe cumulative healthy=2!
    bus.emit("progress", stage="stage_l2_cleancf", done=5, total=10, healthy=0, rescued=0)
    assert bus.get_snapshot()["progress"]["healthy"] == 2

    # dpi_cut event MUST remove cut hash from healthy_proxies & decrement healthy count
    bus.emit("dpi_cut", hashes=["h1"])
    snap_after = bus.get_snapshot()
    assert len(snap_after["healthy_proxies"]) == 1 and snap_after["healthy_proxies"][0]["canonical_hash"] == "h2"
    assert snap_after["progress"]["healthy"] == 1 and snap_after["progress"]["dpi_cut"] == 1
    print("[OK] 2 (ScanEventBus: dead prop removed, live sub progress, cumulative healthy, dpi_cut removal) PASSED!")


async def test_3_web_server_files_meta_and_import_lock_during_scan() -> None:
    """Verify /api/bootstrap includes files_meta and /api/import-binary returns 409 while a scan task is active."""
    async def _http_req(port: int, method: str, path: str, body: bytes = b"", ctype: str = "application/json") -> tuple[int, bytes]:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
            w.write(req); await w.drain()
            raw = await r.read()
            hdr, _, b = raw.partition(b"\r\n\r\n")
            return int(hdr.split(b"\r\n", 1)[0].decode("ascii").split(" ")[1]), b
        finally:
            w.close()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            st_bs, bs_b = await _http_req(srv.bound_port, "GET", "/api/bootstrap")
            assert st_bs == 200
            bj = json.loads(bs_b)
            assert str(bj["engine_version"]).startswith("v") and "files_meta" in bj

            # Simulate an active running scan task -> binary import MUST be rejected with 409 Conflict!
            dummy_task = asyncio.create_task(asyncio.sleep(10.0))
            srv._scan_task = dummy_task  # type: ignore[assignment]
            try:
                st_imp, imp_b = await _http_req(
                    srv.bound_port, "POST", "/api/import-binary?core=xray&filename=xray.exe",
                    body=b"fake_xray_binary_payload_bytes", ctype="application/octet-stream",
                )
                assert st_imp == 409 and json.loads(imp_b)["ok"] is False
            finally:
                dummy_task.cancel()
                await asyncio.gather(dummy_task, return_exceptions=True)
                srv._scan_task = None

            # Verify index.html contains v47 hardening markers
            st_h, html_b = await _http_req(srv.bound_port, "GET", "/")
            assert st_h == 200
            for mk in (b"dirtyFiles", b"manualAtHint", b"dpi_cut", b"runDoctorCheck(true)"):
                assert mk in html_b, f"Missing v47 marker {mk!r} in web/index.html"
        finally:
            await srv.stop()
    print("[OK] 3 (WebDashboardServer files_meta + 409 binary import lock during scan + v47 UI markers) PASSED!")


def test_4_zero_undefined_type_annotations_across_codebase() -> None:
    """Confirm 0 undefined non-builtin type annotations across all production .py files."""
    builtin_names = set(dir(builtins)) | {"None", "True", "False"}
    prod_py = sorted(p for p in ROOT.rglob("*.py") if "tests" not in p.parts and "__pycache__" not in p.parts)
    bad: list[str] = []
    for p in prod_py:
        rel = p.relative_to(ROOT).as_posix()
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel)
        defined = set(builtin_names)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    defined.add(a.asname or a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    defined.add(a.asname or a.name)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        defined.add(t.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                defined.add(node.target.id)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                anns = [a.annotation for a in node.args.args + node.args.kwonlyargs if a.annotation]
                if node.returns:
                    anns.append(node.returns)
                for an in anns:
                    for sub in ast.walk(an):
                        if isinstance(sub, ast.Name) and sub.id not in defined:
                            bad.append(f"{rel}:{sub.lineno}:{node.name}:{sub.id}")
    assert bad == [], f"Undefined annotations found: {bad}"
    print(f"[OK] 4 (Zero undefined type annotations across all {len(prod_py)} production files) PASSED!")


def main() -> None:
    test_1_large_file_protection_and_api_key_clearing()
    test_2_event_bus_cumulative_healthy_sub_progress_and_dpi_cut()
    asyncio.run(test_3_web_server_files_meta_and_import_lock_during_scan())
    test_4_zero_undefined_type_annotations_across_codebase()
    print("\n[ALL PASS] v47 Deep Audit Hardening test suite PASSED!")


if __name__ == "__main__":
    main()
