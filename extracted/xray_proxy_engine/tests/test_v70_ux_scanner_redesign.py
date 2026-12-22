"""Comprehensive v70 Scanner Redesign + Smart Save UX + Professional Web Dashboard Test Suite:
1) TargetHealthTracker EWMA latency ordering, exponential cooldown backoff & IpProber adaptive mirror ordering
2) Zero-Wait Overlapping In-Batch Post-Check (fast ALIVE node runs Warm Ping + 64KB concurrently while dead node in same batch times out)
3) SettingsStore.reset_to_defaults(preserve_secrets=True) + live POST /api/settings/reset + refactored _route_sub_discovery_and_cores
4) Web Dashboard v70 UX audit: Floating Save Dock, Dirty-State Tracking, Ctrl+S, Undo/Reset, 4 Quick-Start Presets & zero duplicate IDs
"""
from __future__ import annotations

import asyncio
import collections
import re
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner
from scanner.ip_prober import IpProber, ParsedTarget, ProbeOutcome, TargetHealthTracker
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.port_pool import PortPool
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_ewma_target_health_tracker_and_exponential_cooldown() -> None:
    targets = [
        ParsedTarget("https://slow.mirror.test/file"),
        ParsedTarget("https://fast.mirror.test/file"),
        ParsedTarget("https://broken.mirror.test/file"),
    ]
    tr = TargetHealthTracker(targets, cooldown_sec=10.0)
    tr.report_ok(0, latency_ms=420.0)
    tr.report_ok(1, latency_ms=55.0)
    # 3 consecutive server errors put mirror 2 into cooldown
    tr.report_server_error(2)
    tr.report_server_error(2)
    tr.report_server_error(2)

    order = tr.ordered_indices()
    assert order == [1, 0, 2], f"Expected fastest healthy first & cooling last, got {order}"
    idx, picked = tr.pick_target()
    assert idx == 1 and picked.host == "fast.mirror.test"

    # Second cooldown burst doubles cooldown duration (exponential backoff)
    first_cd = tr._cooldown_until[2]
    tr.report_server_error(2)
    tr.report_server_error(2)
    tr.report_server_error(2)
    assert tr._cooldown_hits[2] == 2 and tr._cooldown_until[2] > first_cd + 5.0

    # Verify IpProber initializes dedicated _speed_health and _rescue_health trackers
    cfg = AppConfig()
    prober = IpProber(cfg)
    assert prober._speed_health is not None and prober._rescue_health is not None
    print("[OK] 1 (EWMA TargetHealthTracker latency ordering + exponential cooldown + IpProber trackers) PASSED!")


async def test_2_zero_wait_overlapping_in_batch_post_check() -> None:
    """Fast ALIVE proxy's post-check MUST start while slow/dead proxy in same batch is still probing!"""
    events_ts: dict[str, float] = {}
    t0 = time.perf_counter()

    class _MockXray(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c): self._c = c
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "v70.db"
        cfg.single_json_path = td_p / "all.json"
        cfg.enable_warm_ping = True
        cfg.enable_anti_dpi_cut_check = True
        cfg.batch_size_per_core = 2
        cfg.xray_instances = 1
        cfg.enable_anti_hammer_shuffle = False

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26", "none")
        live = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", live_json_dir=td_p / "live_j")
        live.open()
        scanner = HealthScanner(
            cfg, db, live, PortPool(31000, 31050), _MockXray(cfg), _NoSb(cfg),
        )

        # Monkeypatch prober methods to observe exact concurrency timestamps
        async def _fake_probe_proxy(*, record, **_kw):
            if record.canonical_hash == "h_fast":
                await asyncio.sleep(0.02)
                events_ts["fast_probe_done"] = time.perf_counter() - t0
                return ProbeOutcome(triage=TriageClass.ALIVE, exit_ipv4="1.2.3.4", country_code="DE", ping_ms=20.0)
            await asyncio.sleep(0.32)
            events_ts["slow_probe_done"] = time.perf_counter() - t0
            return ProbeOutcome(triage=TriageClass.HARD_FAIL, error_message="simulated_dead")

        async def _fake_warm_ping(**_kw):
            events_ts["fast_post_started"] = time.perf_counter() - t0
            await asyncio.sleep(0.03)
            return 18.5

        async def _fake_anti_dpi(**_kw):
            await asyncio.sleep(0.03)
            events_ts["fast_post_done"] = time.perf_counter() - t0
            return "ok", 1450.0

        scanner._prober.probe_proxy = _fake_probe_proxy  # type: ignore[method-assign]
        scanner._prober.probe_warm_ping = _fake_warm_ping  # type: ignore[method-assign]
        scanner._prober.probe_anti_dpi_cut = _fake_anti_dpi  # type: ignore[method-assign]

        r_fast = ProxyRecord("h_fast", "vless://u@1.1.1.1:443#FAST", "vless", "FAST", "1.1.1.1", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_f", "all.json", runtime_outbound={"tag": "p_f"})
        r_slow = ProxyRecord("h_slow", "vless://u@2.2.2.2:443#SLOW", "vless", "SLOW", "2.2.2.2", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_s", "all.json", runtime_outbound={"tag": "p_s"})

        lim = AdaptiveConcurrencyLimiter(initial_limit=10, min_limit=4, max_limit=20)
        out = await scanner.scan_records([r_fast, r_slow], timeout_sec=3.0, limiter=lim, run_in_batch_post_check=True)
        live.close()
        await db.close()

    assert "fast_post_started" in events_ts and "slow_probe_done" in events_ts
    assert events_ts["fast_post_done"] < events_ts["slow_probe_done"] - 0.10, (
        f"In-batch post-check did NOT overlap with slow sibling probe! ts={events_ts}"
    )
    assert "h_fast" in out.post_check_result.passed_hashes
    assert out.post_check_result.warm_ping_updated == 1
    print(f"[OK] 2 (Zero-Wait In-Batch Post-Check finished at {events_ts['fast_post_done']*1000:.0f}ms while dead sibling ended at {events_ts['slow_probe_done']*1000:.0f}ms) PASSED!")


async def test_3_settings_reset_endpoint_preserves_secrets_and_modular_router() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 70 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        assert hasattr(srv, "_route_sub_discovery_and_cores")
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

            st1, j1 = await _req("POST", "/api/settings", {
                "auto_tune_profile": "overdrive",
                "tcp_precheck_timeout_sec": 1.7,
                "ip2location_key": "MY_SECRET_KEY_V70_XYZ",
            })
            assert st1 == 200 and j1["ok"] is True

            # Reset to defaults while preserving secrets!
            st2, j2 = await _req("POST", "/api/settings/reset", {"preserve_secrets": True})
            assert st2 == 200 and j2["ok"] is True
            assert j2["settings"]["auto_tune_profile"] == "balanced"
            assert j2["settings"]["tcp_precheck_timeout_sec"] == AppConfig().tcp_precheck_timeout_sec
            assert j2["secrets_meta"]["ip2location_key"]["configured"] is True
            assert store.load()["ip2location_key"] == "MY_SECRET_KEY_V70_XYZ"
        finally:
            await srv.stop()
    print("[OK] 3 (POST /api/settings/reset preserves API secrets + modular _route_sub_discovery_and_cores) PASSED!")


def test_4_v70_web_ux_save_dock_and_presets_audit() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    id_set = set(ids)

    for rid in (
        "btnSave", "btnSaveLabel", "saveDirtyBadge", "saveDockBar", "saveDockCount",
        "btnSaveDock", "btnDiscardDock", "btnResetDock", "btnSettingsDiscard", "btnSettingsReset",
        "quickPresetsCard", "activePresetPill",
        "preset_balanced", "preset_overdrive", "preset_kyc", "preset_dual10808",
    ):
        assert rid in id_set, f"Missing v70 UI ID: {rid}"

    defined_fns = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", js))
    for fn in (
        "markSettingsCleanSnapshot", "computeDirtySettingsCount", "syncSaveUiState",
        "discardUnsavedSettings", "resetSettingsToDefaults", "applyQuickPreset", "saveAllSettings",
    ):
        assert fn in defined_fns, f"Missing v70 JS function: {fn}"

    assert "fin_ip_quality" in js and "fin_exports" in js
    assert "beforeunload" in js and "/api/settings/reset" in js and "/api/settings/reset" in ws_txt

    called_fns = set(re.findall(r'on(?:click|change|input|dragover|dragleave|drop)=["\']\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(', html))
    missing_fns = sorted(called_fns - defined_fns - {"if", "document", "window", "console", "alert"})
    assert not missing_fns, f"Missing JS functions called by HTML: {missing_fns}"

    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes referenced in JS: {missing_apis}"
    print("[OK] 4 (Web Dashboard v70 Floating Save Dock, Dirty Tracking, Ctrl+S, Undo/Reset & 4 Quick-Start Presets) PASSED!")


def main() -> None:
    test_1_ewma_target_health_tracker_and_exponential_cooldown()
    asyncio.run(test_2_zero_wait_overlapping_in_batch_post_check())
    asyncio.run(test_3_settings_reset_endpoint_preserves_secrets_and_modular_router())
    test_4_v70_web_ux_save_dock_and_presets_audit()
    print("\n[ALL PASS] v70 Scanner Redesign + Smart Save UX + Professional Dashboard Suite PASSED!")


if __name__ == "__main__":
    main()
