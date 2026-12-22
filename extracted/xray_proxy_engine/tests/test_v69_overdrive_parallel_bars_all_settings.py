"""Comprehensive v69 Test Suite:
1) AutoTuner Overdrive/Turbo/Balanced profiles (Windows 11 & Android 16 above-standard utilization + safety guards)
2) True Parallel Layer 2 (CleanCF) || Layer 3 (FinalMask) execution + 2nd-chance CF tail + ScanEventBus `tracks`
3) 100% AppConfig settings coverage audit + live WebDashboardServer /api/bootstrap schema & /api/settings -> AppConfig round-trip
4) Web Dashboard v69 UI audit: explicit Stage 3 TCP Precheck, parallel track progress bars, Overdrive selector & 100% advanced config tab
5) Codebase hygiene: dead function removal & refactored modular helpers in pipeline/stages.py & web_server.py
"""
from __future__ import annotations

import argparse
import ast
import asyncio
import collections
import re
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import ENGINE_VERSION, AppConfig
from models.schemas import CoreEngine, ProxyRecord, ScanRunStats, TransportLayer
from pipeline.context import PipelineDeps, ScanContext
from pipeline.events import ScanEventBus
from pipeline.stages import (
    _db_finalize_reliability_and_subs,
    _export_optional_bundles_parallel,
    _write_core_output_files,
    run_branch_iran_funnel,
)
from scanner.rescue_engine import RescueSummary
from storage.checkpoint import CheckpointManager, CheckpointState
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.advanced_config_registry import (
    ADVANCED_CONFIG_GROUPS,
    ADVANCED_CONFIG_SPECS,
)
from utils.auto_tuner import AutoTuner, SystemSnapshot, thresholds_for_platform
from utils.cf_cleaner import CleanCfEndpoint
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer, _settings_to_cli_namespace


async def test_1_autotuner_overdrive_turbo_balanced_win11_and_android16() -> None:
    snap_high_util = SystemSnapshot(
        cpu_pct=78.0, ram_pct=78.0, ram_avail_mb=3200.0,
        net_kbps=2000.0, net_link_mbps=1000.0, net_util_pct=15.0, cpu_cores=16,
    )
    caps = {}
    actions_at_78pct = {}
    for prof in ("balanced", "turbo", "overdrive"):
        cfg = AppConfig()
        cfg.is_android = False
        cfg.auto_tune_profile = prof
        cfg.xray_instances = 16
        cfg.tcp_precheck_concurrency = 150
        cfg.aimd_initial_concurrency = 200
        cfg.aimd_max_concurrency = 360
        at = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_high_util)
        caps[prof] = (at.max_xray_instances, at.max_tcp_concurrency, at._max_probe, at._max_bs)
        for _ in range(20):
            at.record_probe_outcome("ok", latency_ms=90.0)
        ev = await at.step_once(loop_lag_ms=10.0, now=100.0)
        actions_at_78pct[prof] = ev.action
        telem = at.get_telemetry_summary()
        assert telem["profile"] == prof and telem["ceilings"]["xray_instances"] == at.max_xray_instances

    assert caps["overdrive"][0] > caps["turbo"][0] > caps["balanced"][0], f"Xray ceilings not ordered: {caps}"
    assert caps["overdrive"][1] > caps["turbo"][1] > caps["balanced"][1], f"TCP ceilings not ordered: {caps}"
    assert caps["overdrive"][2] > caps["turbo"][2] > caps["balanced"][2], f"Probe ceilings not ordered: {caps}"
    assert actions_at_78pct["balanced"] == "hold"
    assert actions_at_78pct["overdrive"] == "up"

    snap_crit = SystemSnapshot(cpu_pct=97.0, ram_pct=70.0, ram_avail_mb=4096.0, net_kbps=1000.0, net_link_mbps=1000.0, net_util_pct=5.0, cpu_cores=16)
    cfg_od = AppConfig()
    cfg_od.auto_tune_profile = "overdrive"
    at_od = AutoTuner(cfg_od, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_crit)
    ev_dn = await at_od.step_once(loop_lag_ms=10.0, now=200.0)
    assert ev_dn.action == "down" and ev_dn.bottleneck == "cpu"

    cfg_and = AppConfig()
    cfg_and.is_android = True
    cfg_and.auto_tune_profile = "overdrive"
    cfg_and.xray_instances = 6
    cfg_and.tcp_precheck_concurrency = 100
    snap_and = SystemSnapshot(cpu_pct=45.0, ram_pct=65.0, ram_avail_mb=2400.0, ram_total_mb=8192.0, net_valid=False, cpu_cores=8)
    at_and = AutoTuner(cfg_and, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_and)
    assert at_and.max_xray_instances <= 14 and at_and.max_tcp_concurrency >= 240 and at_and._max_probe >= 280
    ev_and = await at_and.step_once(loop_lag_ms=8.0, now=300.0)
    assert ev_and.action == "up"
    th_and_od = thresholds_for_platform(is_android=True, total_ram_mb=8192.0, profile="overdrive")
    assert th_and_od.scale_up_cpu_max_pct > 70.0
    print("[OK] 1 (AutoTuner Overdrive/Turbo/Balanced Win11 + Android 16 ceilings, headroom & safety guards) PASSED!")


async def test_2_parallel_l2_cleancf_and_l3_finalmask_and_event_tracks() -> None:
    bus = ScanEventBus()
    bus.emit("dns_progress", active=True, parallel=True, done=40, total=100, resolved=35, nxdomain=5, cache_hits=10)
    bus.emit("track_progress", track="tcp_precheck", label="TCP", stage="stage3_tcp", status="running", done=50, total=100, ok=30, failed=20, detail="ok=30", color="amber")
    bus.emit("track_progress", track="l1_scan", label="L1", stage="stage3_tcp_l1", status="running", done=15, total=30, ok=8, failed=7, detail="ok=8", color="green")
    snap = bus.get_snapshot()
    assert set(snap["tracks"].keys()) == {"dns", "tcp_precheck", "l1_scan"}
    assert snap["tracks"]["tcp_precheck"]["done"] == 50 and snap["tracks"]["dns"]["done"] == 40

    overlap = {"now": 0, "peak": 0, "l3_calls": 0, "l3_batches": []}

    class _SpyParallelRescue:
        async def run_clean_cf_revival(self, cands, clean_eps, **kw):
            overlap["now"] += 1
            overlap["peak"] = max(overlap["peak"], overlap["now"])
            cb = kw.get("progress_cb")
            if cb:
                cb(len(cands), len(cands), 0, 0, 10)
            await asyncio.sleep(0.06)
            overlap["now"] -= 1
            return RescueSummary()

        async def run_finalmask_dpi_rescue(self, cands, prof, **kw):
            overlap["l3_calls"] += 1
            overlap["l3_batches"].append([r.canonical_hash for r in cands])
            overlap["now"] += 1
            overlap["peak"] = max(overlap["peak"], overlap["now"])
            tcb = kw.get("tcp_progress_cb")
            if tcb:
                tcb(len(cands), len(cands), 0, 0, 10)
            await asyncio.sleep(0.06)
            overlap["now"] -= 1
            return RescueSummary()

    class _DummyConsole:
        def print(self, *a, **kw): pass

    class _DummyProgress:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def add_task(self, *a, **kw): return 1
        def update(self, *a, **kw): pass

    class _DummyDash:
        console = _DummyConsole()
        def create_progress(self): return _DummyProgress()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "p69.db"
        cfg.checkpoint_file = td_p / ".cp.json"
        cfg.enable_clean_cf_revival = True
        cfg.enable_finalmask_rescue = True
        db = SQLiteManager(cfg)
        await db.initialize()
        rid = await db.start_run("in.txt", "a.json", "26", "1.14")

        r_cf = ProxyRecord("h_cf", "vless://u@104.16.1.1:443?type=ws&security=tls", "vless", "CF", "104.16.1.1", 443, "ws", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_cf", "a.json", is_cloudflare=True)
        r_ncf = ProxyRecord("h_ncf", "vless://u@8.8.8.8:443?type=tcp&security=tls", "vless", "NCF", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_ncf", "a.json", is_cloudflare=False)

        cp_state = CheckpointState(run_id=rid, input_signature="sig69")
        cp_state.mark_stage_done("stage3_tcp_l1")
        cp_state.mark_stage_done("stage_l1_rescue")
        cp_state.failed_source_hashes = ["h_cf", "h_ncf"]

        deps = PipelineDeps(
            build_config=lambda a: (cfg, None), dashboard_cls=_DummyDash,
            xray_runner_cls=object, singbox_runner_cls=object, rescue_engine_cls=object,
            detect_core_versions=lambda c: ("", ""), detect_host_public_ips=lambda *a, **k: None,
            parse_and_export_single_json=lambda *a, **k: None, run_isp_preflight=lambda *a, **k: None,
            find_clean_cloudflare_ips=lambda *a, **k: None, run_dns_precheck=lambda *a, **k: None,
        )
        ctx = ScanContext(
            args=argparse.Namespace(stage="all"), config=cfg, upstream=None, dashboard=_DummyDash(),
            deps=deps, db=db, checkpoint_mgr=CheckpointManager(cfg.checkpoint_file),
            auto_tuner=AutoTuner(cfg, enabled=False), input_source_label="in.txt",
            xray_ver="26", sb_ver="1.14", input_sig="sig69", event_bus=bus,
            cp_state=cp_state, stats=ScanRunStats(run_id=rid),
        )
        ctx.run_id = rid
        ctx.active_records = [r_cf, r_ncf]
        ctx.dns_passed_records = [r_cf, r_ncf]
        ctx.records_by_hash = {r.canonical_hash: r for r in ctx.active_records}
        ctx.clean_cf_endpoints = [CleanCfEndpoint("104.16.99.1", 443, 25.0)]
        ctx.rescue_engine = _SpyParallelRescue()

        await run_branch_iran_funnel(ctx)
        await db.close()

    assert overlap["peak"] == 2, f"Expected parallel L2||L3 overlap peak=2, got {overlap}"
    assert overlap["l3_calls"] == 2 and overlap["l3_batches"] == [["h_ncf"], ["h_cf"]], f"Expected non-CF parallel + CF 2nd-chance tail, got {overlap}"
    snap2 = bus.get_snapshot()
    assert "l2_cleancf" in snap2["tracks"] and "l3_tcp_frag" in snap2["tracks"]
    print("[OK] 2 (Parallel L2 CleanCF || L3 FinalMask peak=2 + 2nd-chance CF tail + ScanEventBus tracks) PASSED!")


async def test_3_100_percent_appconfig_coverage_and_web_roundtrip() -> None:
    cfg_tree = ast.parse((ROOT / "config.py").read_text(encoding="utf-8"))
    app_cls = next(n for n in cfg_tree.body if isinstance(n, ast.ClassDef) and n.name == "AppConfig")
    all_fields = [s.target.id for s in app_cls.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    html_cfg_ids = set(re.findall(r'id="cfg_([a-zA-Z0-9_]+)"', html))
    adv_keys = {s.key for s in ADVANCED_CONFIG_SPECS}

    internal_only = {"platform_name", "is_android", "explicit_resource_bounds", "read_proxy_input_file"}
    direct_aliases = {
        "xray_bin": "xray_path", "singbox_bin": "singbox_path", "single_json_path": "json_out",
        "resume_from_db": "resume", "resume_ttl_hours": "resume_ttl", "enable_anti_hammer_shuffle": "enable_shuffle",
        "enable_isp_preflight": "enable_preflight", "enable_clean_cf_revival": "enable_clean_cf",
        "enable_finalmask_rescue": "enable_finalmask", "enable_anti_dpi_cut_check": "enable_anti_dpi_cut",
        "speedtest_top_n": "speedtest_top", "custom_speed_url": "speed_url", "upstream_url": "upstream",
        "fetch_subscriptions": "fetch_subs", "sub_fetch_concurrency": "sub_concurrency",
        "sub_fetch_timeout_sec": "sub_timeout", "tcp_precheck_concurrency": "tcp_concurrency",
        "enable_subnet_24_quarantine": "enable_subnet_quarantine", "batch_size_per_core": "batch_size",
        "require_verified_exit_ip": "require_verified_ip", "sqlite_retain_runs": "retain_runs",
        "auto_tune_interval_sec": "auto_tune_interval", "enable_ip_quality_check": "enable_ip_quality",
        "ip2location_api_key": "ip2location_key", "proxycheck_api_key": "proxycheck_key",
        "ipapi_is_api_key": "ipapi_key", "abuseipdb_api_key": "abuseipdb_key",
        "ip_quality_keyless": "ip_check_keyless", "ip_quality_accept_basic_clean": "accept_basic_clean",
        "ip_quality_cache_days": "ip_cache_days", "ip_quality_api_delay_sec": "ip_api_delay",
        "ip_quality_concurrency": "ip_concurrency", "ip_quality_min_clean_score": "min_clean_score",
        "target_healthy_count": "target_healthy", "target_clean_count": "target_clean",
        "cf_scan_mode": "cf_mode", "serial_benchmark_top_n": "serial_benchmark_top",
        "serial_benchmark_upload": "enable_upload_check", "site_check_targets": "site_check",
        "enable_shodan_internetdb": "enable_shodan_idb", "ipqs_api_key": "ipqs_key",
        "scamalytics_api_key": "scamalytics_key", "kyc_audit_top_n": "kyc_audit_top",
    }

    uncovered = []
    for f in all_fields:
        if f in internal_only:
            continue
        if f in adv_keys or f in html_cfg_ids or direct_aliases.get(f, "") in html_cfg_ids:
            continue
        uncovered.append(f)
    assert not uncovered, f"AppConfig fields NOT configurable in Web Panel: {uncovered}"

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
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

            st_bs, j_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200 and j_bs["engine_version"] == ENGINE_VERSION
            sch = j_bs["advanced_config_schema"]
            assert len(sch["groups"]) == len(ADVANCED_CONFIG_GROUPS) == 8
            assert len(sch["fields"]) == len(ADVANCED_CONFIG_SPECS)

            custom_patch = {
                "auto_tune_profile": "overdrive",
                "tcp_precheck_timeout_sec": 1.9,
                "aimd_max_concurrency": 520,
                "go_mem_limit": "128MiB",
                "core_port_range_start": 23000,
                "core_port_range_end": 28000,
                "doh_endpoints": "https://1.1.1.1/dns-query, https://dns.google/resolve",
                "dns_use_upstream": False,
                "anti_dpi_cut_bytes": 131072,
            }
            st_sv, j_sv = await _req("POST", "/api/settings", custom_patch)
            assert st_sv == 200 and j_sv["ok"] is True

            loaded = store.load()
            ns = _settings_to_cli_namespace(loaded, td_p)
            built_cfg, _ = main_mod._build_config(ns)
            assert built_cfg.auto_tune_profile == "overdrive"
            assert built_cfg.tcp_precheck_timeout_sec == 1.9
            assert built_cfg.aimd_max_concurrency == 520
            assert built_cfg.go_mem_limit == "128MiB"
            assert built_cfg.core_port_range_start == 23000 and built_cfg.core_port_range_end == 28000
            assert built_cfg.doh_endpoints == ("https://1.1.1.1/dns-query", "https://dns.google/resolve")
            assert built_cfg.dns_use_upstream is False
            assert built_cfg.anti_dpi_cut_bytes == 131072
        finally:
            await srv.stop()
    print(f"[OK] 3 (100% of {len(all_fields) - len(internal_only)} AppConfig settings exposed & round-tripped via Web API -> AppConfig) PASSED!")


def test_4_web_ui_v69_controls_and_refactored_helpers() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    for token in (
        "id:'stage3_tcp'",
        'id="parallelTracksWrap"',
        'id="parallelTracksGrid"',
        'id="atProfilePill"',
        'id="cfg_auto_tune_profile"',
        'id="stAdvancedAll"',
        'id="advCfgSearch"',
        'id="advConfigContainer"',
        "function renderParallelTracks(",
        "function updateTrackProgressUI(",
        "function renderAdvancedConfigUI(",
        "function filterAdvancedConfigFields(",
        "track_progress",
    ):
        assert token in html, f"Missing v69 UI token: {token}"

    import utils.relay_and_reliability as rr_mod
    assert not hasattr(rr_mod, "format_relay_badge")
    assert callable(_write_core_output_files)
    assert callable(_export_optional_bundles_parallel)
    assert callable(_db_finalize_reliability_and_subs)
    assert hasattr(WebDashboardServer, "_route_warp_and_security")
    print("[OK] 4 (Web UI v69 Stage 3 TCP + parallel track bars + 100% settings tab + modular helpers) PASSED!")


def main() -> None:
    asyncio.run(test_1_autotuner_overdrive_turbo_balanced_win11_and_android16())
    asyncio.run(test_2_parallel_l2_cleancf_and_l3_finalmask_and_event_tracks())
    asyncio.run(test_3_100_percent_appconfig_coverage_and_web_roundtrip())
    test_4_web_ui_v69_controls_and_refactored_helpers()
    print("\n[ALL PASS] v69 Overdrive AutoTuner + Parallel Track Bars + 100% Web Config Suite PASSED!")


if __name__ == "__main__":
    main()
