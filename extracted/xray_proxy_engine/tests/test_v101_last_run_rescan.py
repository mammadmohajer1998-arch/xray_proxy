"""Regression Test Suite for Last-Run Targeted Rescan (Healthy / Failed / Both) — v101.

Covers:
1) SQLiteManager.get_last_run_rescan_summary() & load_run_proxy_uris() (healthy, failed, both, failure_stages, exclude_run_id, dedup)
2) CLI flags (--rescan-last, --rescan-run-id, --rescan-failure-stages) -> AppConfig & SettingsStore/AdvancedConfigRegistry parity
3) End-to-End pipeline execution in healthy / failed / both / stage-filtered modes WITHOUT proxies.txt or sub.txt on disk
4) Live WebDashboardServer routes (/api/bootstrap last_run_pool, GET /api/scan/last-run-pool, POST /api/scan/rescan-last ephemeral settings)
5) Web Dashboard UI & CSS integrity (all #wLastRunRescan controls, JS handlers, 0 duplicate IDs)
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ScanFailureRecord,
    ScanRunStats,
)
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer

U_H1 = "vless://11111111-2222-3333-4444-555555555501@8.8.8.8:443?security=tls&sni=h1.ex.com#H1"
U_H2 = "vless://11111111-2222-3333-4444-555555555502@8.8.4.4:443?security=tls&sni=h2.ex.com#H2"
U_F1 = "vless://11111111-2222-3333-4444-555555555503@1.1.1.1:443?security=tls&sni=f1.ex.com#F1_TCP"
U_F2 = "vless://11111111-2222-3333-4444-555555555504@1.0.0.1:443?security=tls&sni=f2.ex.com#F2_TIMEOUT"
U_F3 = "vless://11111111-2222-3333-4444-555555555505@9.9.9.9:443?security=tls&sni=f3.ex.com#F3_DNS"


async def _seed_last_run_db(db_path: Path) -> int:
    cfg = AppConfig()
    cfg.db_path = db_path
    cfg.enable_sqlite_async_writer = False
    db = SQLiteManager(cfg)
    await db.initialize()
    try:
        rid = await db.start_run("proxies.txt", "all_proxies.json", "Xray 26.11.9", "1.14")
        for idx, (ch, uri, host, ping) in enumerate(
            [("ch_h1", U_H1, "8.8.8.8", 80.0), ("ch_h2", U_H2, "8.8.4.4", 120.0)], start=1
        ):
            await db.add_healthy(
                HealthyProxyRecord(
                    canonical_hash=ch, raw_uri=uri, working_uri=uri, protocol="vless", remark=f"H{idx}",
                    server_host=host, resolved_ip=host, server_port=443, transport="tcp", security="tls",
                    allow_insecure=False, core_engine="xray", json_filename="all.json", outbound_tag=f"p_h{idx}",
                    exit_ipv4="93.184.216.34", country_code="DE", colo="FRA", tcp_ms=25.0, ping_ms=ping,
                    warm_ping_ms=ping, probe_source="trace", rescue_pass=0,
                )
            )
        await db.add_failures_bulk(
            [
                ScanFailureRecord(
                    canonical_hash="ch_f1", raw_uri=U_F1, protocol="vless", json_filename="all.json",
                    failure_stage=FailureStage.TCP_PRECHECK.value, triage_reason="tcp_timeout",
                    attempts=1, last_error="tcp_timeout_3.2s",
                ),
                ScanFailureRecord(
                    canonical_hash="ch_f2", raw_uri=U_F2, protocol="vless", json_filename="all.json",
                    failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="timeout",
                    attempts=2, last_error="timeout",
                ),
                ScanFailureRecord(
                    canonical_hash="ch_f3", raw_uri=U_F3, protocol="vless", json_filename="all.json",
                    failure_stage=FailureStage.DNS.value, triage_reason="nxdomain",
                    attempts=1, last_error="nxdomain",
                ),
                # Duplicate hash that already succeeded in healthy_proxies -> must not double count in summary/both!
                ScanFailureRecord(
                    canonical_hash="ch_h1", raw_uri=U_H1, protocol="vless", json_filename="all.json",
                    failure_stage=FailureStage.POST_HANDSHAKE_CUT.value, triage_reason="dpi_cut",
                    attempts=1, last_error="cut",
                ),
            ]
        )
        await db.flush_all()
        await db.update_run_stats(ScanRunStats(run_id=rid, iran_healthy_count=2, final_failed_count=3), finished=True)
        return rid
    finally:
        await db.close()


async def test_1_sqlite_rescan_summary_and_loader() -> None:
    with tempfile.TemporaryDirectory() as td:
        db_p = Path(td) / "rescan.db"
        rid = await _seed_last_run_db(db_p)

        cfg = AppConfig()
        cfg.db_path = db_p
        cfg.enable_sqlite_async_writer = False
        db = SQLiteManager(cfg)
        await db.initialize()
        try:
            summ = await db.get_last_run_rescan_summary()
            assert summ["has_run"] is True and summ["run_id"] == rid
            assert summ["healthy_count"] == 2
            assert summ["failed_count"] == 3, f"Expected 3 unique non-healthy failures, got {summ}"
            assert summ["retryable_failed_count"] == 2  # tcp_precheck + rescue_timeout (excludes dns)
            assert summ["both_count"] == 5
            assert summ["failure_stages"] == {"dns": 1, "rescue_timeout": 1, "tcp_precheck": 1}
            assert len(summ["recent_runs"]) == 1

            # 1) healthy only
            r_h = await db.load_run_proxy_uris("healthy")
            assert r_h["uris"] == [U_H1, U_H2] and r_h["healthy_count"] == 2 and r_h["failed_count"] == 0

            # 2) failed only
            r_f = await db.load_run_proxy_uris("failed")
            assert set(r_f["uris"]) == {U_F1, U_F2, U_F3, U_H1}  # U_H1 also had a failure row in failed-only mode

            # 3) failed with stage filter (tcp_precheck + rescue_timeout only -> excludes dns & cut)
            r_ff = await db.load_run_proxy_uris("failed", failure_stages=["tcp_precheck", "rescue_timeout"])
            assert r_ff["uris"] == [U_F1, U_F2] and r_ff["failed_count"] == 2

            # 4) both (healthy first, then non-overlapping failed -> 5 unique URIs, zero duplicates!)
            r_b = await db.load_run_proxy_uris("both")
            assert r_b["uris"] == [U_H1, U_H2, U_F1, U_F2, U_F3]
            assert r_b["healthy_count"] == 2 and r_b["failed_count"] == 3 and r_b["total_count"] == 5

            # 5) exclude_run_id (simulates current newly started run_id #2 reading previous run #1)
            rid2 = await db.start_run("rescan", "all.json", "26", "1.14")
            r_prev = await db.load_run_proxy_uris("both", exclude_run_id=rid2)
            assert r_prev["run_id"] == rid and r_prev["total_count"] == 5
        finally:
            await db.close()
    print("[OK] 1 (SQLite get_last_run_rescan_summary & load_run_proxy_uris healthy/failed/both/stages/exclude_run_id) PASSED!")


def test_2_cli_build_config_and_settings_parity() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        ns = argparse.Namespace(
            input=None, sub=None, sub_concurrency=None, sub_timeout=None,
            output_dir=td_p / "out", json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=True, db=None,
            xray=td_p / "xray", singbox=td_p / "sb", platform="auto", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=True,
            no_subnet_quarantine=True, resume=True, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0,
            rescan_last="both", rescan_run_id=7, rescan_failure_stages="tcp_precheck,rescue_timeout",
            smart_order=False, auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False, no_warm_ping=True,
            batch_size=None, xray_instances=2, singbox_instances=1, tcp_concurrency=None,
            strict_anti_leak=False, require_verified_ip=False,
        )
        cfg, _ = main_mod._build_config(ns)
        assert cfg.rescan_last_run == "both"
        assert cfg.rescan_run_id == 7
        assert cfg.rescan_failure_stages == "tcp_precheck,rescue_timeout"
        assert cfg.read_proxy_input_file is False
        assert cfg.sub_file is None
        assert cfg.resume_from_db is False

        defs = SettingsStore(project_root=td_p).default_settings()
        assert defs["rescan_last_run"] == "" and defs["rescan_run_id"] == 0 and defs["rescan_failure_stages"] == ""
    print("[OK] 2 (CLI --rescan-last / --rescan-run-id / --rescan-failure-stages -> AppConfig & SettingsStore) PASSED!")


async def test_3_e2e_pipeline_rescan_without_input_files() -> None:
    """Run full pipeline ONLY on last-run proxies (healthy, failed+stages, both) with NO proxies.txt/sub.txt on disk."""
    scanned_hosts_per_run: list[list[str]] = []

    async def mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            body = b"ip=93.184.216.34\nloc=DE\ncolo=FRA\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    px_srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    px_port = px_srv.sockets[0].getsockname()[1]

    class _MX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c): self._c = c
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            scanned_hosts_per_run[-1].extend(r.server_host for r, _ in items)
            return CoreInstanceHandle(CoreEngine.XRAY, px_port, pw, None)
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
        out_dir = td_p / "output"
        out_dir.mkdir(parents=True)
        fake_xr = td_p / "xray.exe"
        fake_xr.write_bytes(b"mock")
        seed_rid = await _seed_last_run_db(out_dir / "proxy_scanner.db")

        o_xr, o_sb, o_ver, o_hip, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _ok_hip

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.enable_tcp_precheck = False
            c.enable_ip_quality_check = False
            c.enable_tiered_funnel = False
            c.enable_multi_export = False
            c.enable_regional_batches = False
            c.enable_cf_multi_edge_failover = False
            c.export_fragment_client_bundle = False
            c.enable_isp_survival_profiler = False
            c.enable_circadian_radar = False
            c.enable_edge_harvester = False
            c.enable_sqlite_async_writer = False
            return c, up
        main_mod._build_config = _cbc

        def _mk_ns(scope: str, stages: str = "", rid_target: int = 0) -> argparse.Namespace:
            return argparse.Namespace(
                input=td_p / "DOES_NOT_EXIST_proxies.txt",
                sub=None, sub_concurrency=4, sub_timeout=5.0,
                output_dir=out_dir, json_out=None, live_json_dir=None,
                show_live_healthy=False, quiet_live=True, db=None,
                xray=fake_xr, singbox=td_p / "no_sb.exe", stage="all",
                dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
                upstream_concurrency=None, clean_cf_file=None,
                no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=True,
                no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
                resume_mode="all", resume_ttl=24.0,
                rescan_last=scope, rescan_run_id=rid_target, rescan_failure_stages=stages,
                smart_order=False, auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
                retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
                no_streaming=True, no_parallel_dns=True, no_tcp_precheck=True, no_dual_core=True,
                no_warm_ping=True, batch_size=10, xray_instances=2, singbox_instances=1,
                tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            )

        try:
            # Run A: rescan ONLY healthy from seed_rid -> must scan ONLY 8.8.8.8 & 8.8.4.4
            scanned_hosts_per_run.append([])
            rc_h = await main_mod.run_pipeline(_mk_ns("healthy", rid_target=seed_rid))
            assert rc_h == 0 and set(scanned_hosts_per_run[-1]) == {"8.8.8.8", "8.8.4.4"}

            # Run B: rescan ONLY retryable failed (tcp_precheck,rescue_timeout) from seed_rid -> must scan ONLY 1.1.1.1 & 1.0.0.1
            scanned_hosts_per_run.append([])
            rc_f = await main_mod.run_pipeline(_mk_ns("failed", stages="tcp_precheck,rescue_timeout", rid_target=seed_rid))
            assert rc_f == 0 and set(scanned_hosts_per_run[-1]) == {"1.1.1.1", "1.0.0.1"}

            # Run C: rescan BOTH healthy + failed from seed_rid -> must scan all 5 unique proxies!
            scanned_hosts_per_run.append([])
            rc_b = await main_mod.run_pipeline(_mk_ns("both", rid_target=seed_rid))
            assert rc_b == 0 and set(scanned_hosts_per_run[-1]) == {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}

            conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
            runs = conn.execute("SELECT run_id, input_file, healthy_count FROM scan_runs ORDER BY run_id ASC").fetchall()
            conn.close()
            assert len(runs) == 4
            assert "rescan-last-run" in runs[-1][1] and runs[-1][2] == 5
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            px_srv.close()
            await px_srv.wait_closed()
    print("[OK] 3 (E2E pipeline rescan healthy / failed+stages / both without proxies.txt or sub.txt) PASSED!")


async def test_4_live_web_api_rescan_routes_and_ephemeral_settings() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "output"
        out_dir.mkdir(parents=True)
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

            # Before any scan: empty pool -> POST /api/scan/rescan-last returns 400 cleanly
            st0, j0 = await _req("GET", "/api/scan/last-run-pool")
            assert st0 == 200 and j0["ok"] is True and j0["pool"]["has_run"] is False
            st_e, j_e = await _req("POST", "/api/scan/rescan-last", {"scope": "both"})
            assert st_e == 400 and j_e["ok"] is False

            # Invalid scope -> 400
            st_inv, _ = await _req("POST", "/api/scan/rescan-last", {"scope": "invalid_xyz"})
            assert st_inv == 400

            # Seed SQLite DB with a previous run
            rid = await _seed_last_run_db(out_dir / "proxy_scanner.db")
            st1, j1 = await _req("GET", "/api/scan/last-run-pool")
            assert st1 == 200 and j1["pool"]["run_id"] == rid
            assert j1["pool"]["healthy_count"] == 2 and j1["pool"]["failed_count"] == 3 and j1["pool"]["both_count"] == 5

            st_bs, j_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200 and j_bs["last_run_pool"]["both_count"] == 5

            # Spy _start_scan_task to confirm ephemeral_overrides are passed and web_settings.json is NOT polluted!
            captured: dict = {}

            async def _spy_start(s_in, *, ephemeral_overrides=None):
                captured["settings"] = dict(s_in)
                captured["ephemeral"] = dict(ephemeral_overrides or {})
                return True, "started"

            srv._start_scan_task = _spy_start  # type: ignore[method-assign]
            st2, j2 = await _req(
                "POST",
                "/api/scan/rescan-last",
                {"scope": "failed", "run_id": rid, "failure_stages": ["tcp_precheck", "rescue_timeout"], "settings": {"upstream_mode": "dual"}},
            )
            assert st2 == 200 and j2["ok"] is True and j2["target_count"] == 2 and j2["scope"] == "failed"
            assert captured["ephemeral"]["rescan_last_run"] == "failed"
            assert captured["ephemeral"]["rescan_run_id"] == rid
            assert captured["ephemeral"]["rescan_failure_stages"] == "tcp_precheck,rescue_timeout"
            assert store.load()["rescan_last_run"] == "", "rescan_last_run must stay ephemeral and not pollute saved settings"
        finally:
            await srv.stop()
    print("[OK] 4 (Live WebDashboardServer /api/scan/last-run-pool + /api/scan/rescan-last + ephemeral settings) PASSED!")


def test_5_web_ui_and_css_controls() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    for tok in (
        'data-live-subtab="ltRescan"',
        'id="lvCntRescan"',
        'id="wLastRunRescan"',
        'id="lastRunRescanCard"',
        'id="lrrRunBadge"',
        'id="lrrRunSelect"',
        'id="lrrScope_both"',
        'id="lrrScope_healthy"',
        'id="lrrScope_failed"',
        'id="lrrFailStageWrap"',
        'id="lrrStageChecks"',
        'id="btnStartRescanLast"',
        "function renderLastRunRescanUI(",
        "function selectLastRunRescanScope(",
        "function toggleLastRunRetryableOnly(",
        "async function refreshLastRunPool(",
        "async function startLastRunRescan(",
        "/api/scan/last-run-pool",
        "/api/scan/rescan-last",
    ):
        assert tok in html, f"Missing UI token: {tok}"

    assert '#mtLive.lv-focused #ltRescan #wLastRunRescan' in css
    print("[OK] 5 (Web UI #wLastRunRescan controls, JS handlers, CSS rule & 0 dup IDs) PASSED!")


def main() -> None:
    asyncio.run(test_1_sqlite_rescan_summary_and_loader())
    test_2_cli_build_config_and_settings_parity()
    asyncio.run(test_3_e2e_pipeline_rescan_without_input_files())
    asyncio.run(test_4_live_web_api_rescan_routes_and_ephemeral_settings())
    test_5_web_ui_and_css_controls()
    print("\n[ALL PASS] v101 Last-Run Targeted Rescan (Healthy / Failed / Both) Regression Suite PASSED!")


if __name__ == "__main__":
    main()
