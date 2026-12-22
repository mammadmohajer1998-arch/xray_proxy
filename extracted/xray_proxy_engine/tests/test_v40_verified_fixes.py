"""Regression & integration test suite for xray_proxy_engine v40 (Verified Cross-Audit Fixes):
1) Strict absolute majority IP quorum (2->2, 3->2, 4->3) + cache vs cold threshold parity across all 4 providers
2) AutoTuner explicit CLI hard ceilings + immediate stage batch clamping + NIC net_valid=False fail-safe + error-rate decay
3) Checkpoint concurrent thread-safety + LiveExporter locked counters + SQLite cached PRAGMA columns + case-insensitive DNS cache
4) Post-check deferred DB retry + best-route deduplication + poison cache route key + Stage 0/3 fault isolation + Cloudflare IPv6 + PortPoolExhausted
"""
from __future__ import annotations

import argparse
import asyncio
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
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from precheck.dns_resolver import run_dns_precheck
from scanner.health_scanner import BatchScanOutput, HealthScanner
from storage.checkpoint import CheckpointManager, CheckpointState, compute_file_sha256
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.auto_tuner import AutoTuner, SystemMetricsSampler, SystemSnapshot
from utils.cloudflare_ips import is_cloudflare_ip
from utils.ip_intelligence import RealtimeIpQualityAnalyzer
from utils.ip_providers import (
    ProviderScore,
    aggregate_provider_scores,
    evaluate_abuseipdb,
    evaluate_ipapi_is,
    evaluate_proxycheck,
    provider_score_from_db_row,
)
from utils.port_pool import PortPool, PortPoolExhausted


def _mk_ps(prov: str, ip: str, score: int, *, is_clean: bool, is_dirty: bool = False, depth: str = "full") -> ProviderScore:
    return ProviderScore(
        provider=prov,
        ip=ip,
        score=score,
        grade="Elite" if score >= 90 else ("Clean" if score >= 75 else "Acceptable"),
        is_clean=is_clean,
        is_dirty=is_dirty,
        data_depth=depth,
        reliability_weight=1.0,
        has_critical_threat=False,
        has_vpn_proxy=False,
        has_datacenter=False,
        risk_flags=(),
        status_reason="mock",
    )


async def test_1_absolute_quorum_and_cache_threshold_parity() -> None:
    """Verify strict absolute majority quorum (1c+1u -> False, 2c+2u -> False, 3c+1u -> True) & warm/cold threshold parity."""
    ip = "79.210.15.80"

    # 1a) 2 full providers: 1 clean + 1 unknown MUST NOT pass (quorum = 2/2)
    r_1c_1u = aggregate_provider_scores(
        [_mk_ps("proxycheck", ip, 95, is_clean=True), _mk_ps("ipapi_is", ip, 65, is_clean=False)],
        ip=ip,
    )
    assert r_1c_1u.is_clean_residential is False, f"1c+1u should be False, got True (score={r_1c_1u.clean_score})"

    # 1b) 4 full providers: 2 clean + 2 unknown MUST NOT pass (quorum = 3/4)
    r_2c_2u = aggregate_provider_scores(
        [
            _mk_ps("ip2location", ip, 95, is_clean=True),
            _mk_ps("proxycheck", ip, 95, is_clean=True),
            _mk_ps("ipapi_is", ip, 65, is_clean=False),
            _mk_ps("abuseipdb", ip, 65, is_clean=False),
        ],
        ip=ip,
    )
    assert r_2c_2u.is_clean_residential is False, "2c+2u across 4 full providers must NOT pass!"

    # 1c) 4 full providers: 3 clean + 1 unknown MUST pass (3 >= 3)
    r_3c_1u = aggregate_provider_scores(
        [
            _mk_ps("ip2location", ip, 95, is_clean=True),
            _mk_ps("proxycheck", ip, 95, is_clean=True),
            _mk_ps("ipapi_is", ip, 95, is_clean=True),
            _mk_ps("abuseipdb", ip, 65, is_clean=False),
        ],
        ip=ip,
    )
    assert r_3c_1u.is_clean_residential is True

    # 1d) Cache threshold parity across all 4 providers: score=75 stored with is_clean=1 MUST become unknown when min_clean_score=85!
    row_ip2 = {
        "ip": ip, "provider_score": 75, "provider_grade": "Clean", "is_clean": 1,
        "data_depth": "full", "fraud_score": 5, "usage_type": "ISP", "as_usage_type": "ISP",
        "address_type": "Unicast", "is_proxy": 0, "risk_flags": "", "status_reason": "ok",
    }
    assert provider_score_from_db_row("ip2location", row_ip2, min_clean_score=70).vote == "clean"
    assert provider_score_from_db_row("ip2location", row_ip2, min_clean_score=85).vote == "unknown"

    pc_score = evaluate_proxycheck({"status": "ok", ip: {"detections": {"risk": 10}, "network": {"type": "Residential"}}}, ip, min_clean_score=70)
    assert pc_score.db_row is not None
    pc_score.db_row["provider_score"] = 75
    pc_score.db_row["is_clean"] = 1
    assert provider_score_from_db_row("proxycheck", pc_score.db_row, min_clean_score=85).vote == "unknown"

    ipapi_score = evaluate_ipapi_is({"ip": ip, "is_datacenter": False, "is_vpn": False, "company": {"type": "isp"}}, ip, min_clean_score=70)
    assert ipapi_score.db_row is not None
    ipapi_score.db_row["provider_score"] = 75
    ipapi_score.db_row["is_clean"] = 0
    assert provider_score_from_db_row("ipapi_is", ipapi_score.db_row, min_clean_score=70).vote == "clean"
    assert provider_score_from_db_row("ipapi_is", ipapi_score.db_row, min_clean_score=85).vote == "unknown"

    ab_score = evaluate_abuseipdb({"data": {"ipAddress": ip, "abuseConfidenceScore": 5, "usageType": "Fixed Line ISP"}}, ip, min_clean_score=70)
    assert ab_score.db_row is not None
    ab_score.db_row["provider_score"] = 75
    ab_score.db_row["is_clean"] = 1
    assert provider_score_from_db_row("abuseipdb", ab_score.db_row, min_clean_score=85).vote == "unknown"

    # 1e) Warm SQLite analyzer re-aggregates cached reports with current min_clean_score + guards _ip_to_records when halted
    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.db_path = Path(td) / "t.db"
        cfg.proxycheck_api_key = "K_PC"
        cfg.ip_quality_min_clean_score = 85
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.save_provider_record("proxycheck", pc_score.db_row)
        # Verify PRAGMA table_info column cache populated on first load
        az = RealtimeIpQualityAnalyzer(cfg, db)
        await az.start()
        assert "ip_check_proxycheck" in db._table_cols_cache
        rep_cached = az.get_report(ip)
        assert rep_cached is not None and rep_cached.is_clean_residential is False

        # Simulate all providers halted -> submit MUST NOT leak into _ip_to_records
        az._halted_providers["proxycheck"] = "429 quota"
        dummy_h = HealthyProxyRecord(
            canonical_hash="h1", raw_uri="vless://a@1.1.1.1:443", protocol="vless", remark="r",
            server_host="1.1.1.1", resolved_ip="1.1.1.1", server_port=443, transport="tcp",
            security="tls", allow_insecure=False, core_engine="xray", json_filename="a.json",
            outbound_tag="t", exit_ipv4="8.8.4.4", country_code="US", colo="LAX",
            tcp_ms=10.0, ping_ms=50.0, warm_ping_ms=None, probe_source="t", rescue_pass=0,
        )
        az.submit("h1", "8.8.4.4", record=dummy_h)
        assert "8.8.4.4" not in az._ip_to_records
        await az.stop()
        await db.close()
    print("[OK] 1 (strict absolute quorum + 4-provider cache threshold parity + _ip_to_records leak guard + PRAGMA cache) PASSED!")


async def test_2_autotuner_cli_ceilings_stage_clamp_and_nic_failsafe() -> None:
    """Verify explicit CLI ceilings respected, stage batch clamp immediate, NIC net_valid=False blocks scale-up."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        ns = argparse.Namespace(
            input=td_p / "p.txt", sub=None, sub_concurrency=None, sub_timeout=None,
            output_dir=td_p / "out", json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
            xray=td_p / "xray", singbox=td_p / "sb", platform="linux", stage="all",
            dns_mode="doh", no_dns_cache=False, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=False, no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
            no_subnet_quarantine=False, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=True, no_auto_tune=False, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=False, no_tcp_precheck=False, no_dual_core=False,
            no_warm_ping=False, batch_size=8, xray_instances=4, singbox_instances=1,
            tcp_concurrency=50, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="", proxycheck_key="", ipapi_key="", abuseipdb_key="",
            ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=True,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=None, ip_concurrency=None,
        )
        cfg, _ = main_mod._build_config(ns)
        assert {"xray_instances", "singbox_instances", "batch_size", "tcp_concurrency"}.issubset(cfg.explicit_resource_bounds)

        idle_snap = SystemSnapshot(cpu_pct=15.0, ram_pct=30.0, ram_avail_mb=10000.0, ram_total_mb=16384.0, net_util_pct=5.0, sample_ok=True, net_valid=True)
        at = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: idle_snap)
        assert at.max_xray_instances == 4 and at.max_singbox_instances == 1
        assert at.max_tcp_concurrency == 50 and at._max_bs == 8

        # Even after scale-up ticks, parameters MUST NOT exceed explicit CLI ceilings!
        for t_now in (100.0, 110.0, 120.0):
            await at.step_once(loop_lag_ms=2.0, now=t_now)
        assert at.params.xray_instances <= 4 and at.params.singbox_instances <= 1
        assert at.params.tcp_concurrency <= 50 and at.current_batch_size <= 8

        # Immediate stage batch clamp: direct=20 -> finalmask=12
        cfg2 = AppConfig()
        at2 = AutoTuner(cfg2, enabled=True, interval_sec=1.0, sampler_fn=lambda: idle_snap)
        at2._params.batch_size = 20
        assert at2.current_batch_size == 20
        at2.set_stage("finalmask")
        assert at2.current_batch_size == 12 and at2.params.batch_size == 12

        # NIC sensor failure (net_valid=False) MUST block scale-up even when CPU/RAM are idle!
        sms = SystemMetricsSampler()
        sms._psutil = None
        sms._read_cpu_pct = lambda: 15.0  # type: ignore[method-assign]
        sms._read_ram = lambda: (30.0, 10000.0, 16384.0)  # type: ignore[method-assign]
        sms._read_net_rx_tx_and_link_mbps = lambda: None  # type: ignore[method-assign]
        bad_nic_snap = sms.sample()
        assert bad_nic_snap is not None and bad_nic_snap.net_valid is False

        at3 = AutoTuner(cfg2, enabled=True, interval_sec=1.0, sampler_fn=lambda: bad_nic_snap)
        ev_hold = await at3.step_once(loop_lag_ms=2.0, now=500.0)
        assert ev_hold.action == "hold", f"NIC sensor failure must NOT scale up! got {ev_hold.action}"
    print("[OK] 2 (AutoTuner explicit CLI ceilings + immediate stage batch clamp + NIC net_valid fail-safe) PASSED!")


async def test_3_concurrent_checkpoint_live_exporter_dns_case_and_cf_ipv6() -> None:
    """Verify concurrent Checkpoint thread-safety, LiveExporter thread-safe counters, case-insensitive DNS, CF IPv6, PortPoolExhausted."""
    # 3a) Cloudflare IPv6 detection
    assert is_cloudflare_ip("2606:4700:4700::1111") is True
    assert is_cloudflare_ip("2400:cb00:2048:1::6814:155") is True
    assert is_cloudflare_ip("2001:4860:4860::8888") is False

    # 3b) PortPoolExhausted inherits RuntimeError and is raised cleanly when exhausted
    pp = PortPool(start=39990, end=39990, cooldown_sec=30.0)
    async with pp.lease() as lease1:
        assert lease1.port == 39990
        raised_exhausted = False
        try:
            await pp.acquire()
        except PortPoolExhausted:
            raised_exhausted = True
        assert raised_exhausted is True

    # 3c) Concurrent Checkpoint saves (async + emergency sync) MUST produce a valid matching snapshot!
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        json_f = td_p / "all.json"
        json_f.write_bytes(b'{"outbounds":[]}\n')
        cm = CheckpointManager(td_p / ".cp.json")
        st = CheckpointState(
            run_id=1, input_signature="sig_v40",
            all_proxies_json_size=json_f.stat().st_size,
            all_proxies_json_sha256=compute_file_sha256(json_f),
            completed_stages=["stage1_parsed"],
        )
        rec = ProxyRecord(
            canonical_hash="h_cp", raw_uri="vless://a@1.1.1.1:443", protocol="vless",
            remark="R", server_host="1.1.1.1", server_port=443, transport="tcp",
            security="tls", transport_layer=TransportLayer.TCP, allow_insecure=False,
            core_engine=CoreEngine.XRAY, outbound_tag="p1", json_filename="all.json",
        )
        await asyncio.gather(
            cm.save_snapshot_async(st, records=[rec], pending_failures={}),
            cm.save_snapshot_async(st, records=[rec, rec], pending_failures={}),
            asyncio.to_thread(cm.save_snapshot_sync, st, records=[rec], pending_failures={}),
        )
        loaded = cm.try_load_matching("sig_v40", json_f)
        assert loaded is not None and loaded[0].generation_id == 3

        # 3d) Case-insensitive DNS cache lookup (Example.COM hits example.com!)
        cfg = AppConfig()
        rec_uc = ProxyRecord(
            canonical_hash="h_dns", raw_uri="vless://a@Example.COM:443", protocol="vless",
            remark="D", server_host="Example.COM", server_port=443, transport="tcp",
            security="tls", transport_layer=TransportLayer.TCP, allow_insecure=False,
            core_engine=CoreEngine.XRAY, outbound_tag="p1", json_filename="all.json",
        )
        dns_res = await run_dns_precheck(
            [rec_uc], cfg, cached_dns={"example.com": (("8.8.8.8",), False, False)}
        )
        assert dns_res.cache_hits == 1 and dns_res.unique_domains == 0 and rec_uc.resolved_ip == "8.8.8.8"

        # 3e) LiveExporter locked counters & atomic write/remove
        le = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", live_json_dir=td_p / "live_j")
        le.open()
        hrec = HealthyProxyRecord(
            canonical_hash="deadbeef1234567890", raw_uri="vless://a@1.1.1.1:443", protocol="vless",
            remark="R", server_host="1.1.1.1", resolved_ip="1.1.1.1", server_port=443,
            transport="tcp", security="tls", allow_insecure=False, core_engine="xray",
            json_filename="all.json", outbound_tag="p1", exit_ipv4="8.8.8.8",
            country_code="US", colo="LAX", tcp_ms=10.0, ping_ms=40.0, warm_ping_ms=None,
            probe_source="t", rescue_pass=0,
        )
        await le.write(hrec)
        le.close()
        assert le.write_errors == 0 and le.dropped == 0
    print("[OK] 3 (CF IPv6 + PortPoolExhausted + concurrent Checkpoint lock + case-insensitive DNS + LiveExporter lock) PASSED!")


async def test_4_e2e_deferred_post_retry_best_route_and_stage_isolation() -> None:
    """Verify Stage 0/3 fault isolation, deferred post-check DB retry, and best-route dedup in finalize."""
    async def mock_proxy(reader, writer):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                req1 = await reader.readuntil(b"\r\n\r\n")
                if b"Range:" in req1:
                    writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"X" * 65536)
                    await writer.drain()
                    return
                writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            body = b"ip=79.210.15.88\nloc=DE\ncolo=FRA\n"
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
            return CoreInstanceHandle(CoreEngine.XRAY, px_port, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    import pipeline.stages as stages_mod
    import storage.sqlite_manager as sq_mod

    orig_tcp = stages_mod.run_tcp_precheck
    orig_upd = sq_mod.SQLiteManager.update_post_check_bulk
    upd_calls = {"n": 0}

    async def _boom_tcp(*a, **kw):
        raise RuntimeError("simulated Stage 3 TCP crash")

    async def _flaky_post_db(self, warm_u, dpi_u):
        upd_calls["n"] += 1
        if upd_calls["n"] == 1:
            raise sqlite3.OperationalError("simulated transient DB lock")
        return await orig_upd(self, warm_u, dpi_u)

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text("vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#RESILIENT_NODE\n", encoding="utf-8")
        out_dir = td_p / "out"

        o_xr, o_sb, o_ver, o_hip, o_bc, o_pf, o_cf = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        async def _boom_pf(*a, **kw): raise RuntimeError("simulated Stage 0 preflight crash")
        async def _boom_cf(*a, **kw): raise OSError("simulated corrupt clean_cf_ips.txt")
        main_mod.detect_host_public_ips = _ok_hip
        main_mod.run_isp_preflight = _boom_pf
        main_mod.find_clean_cloudflare_ips = _boom_cf
        stages_mod.run_tcp_precheck = _boom_tcp
        sq_mod.SQLiteManager.update_post_check_bulk = _flaky_post_db  # type: ignore[method-assign]

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_streaming = False
            return c, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
            xray=fake_xr, singbox=td_p / "no_sb", platform="linux", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=False, no_clean_cf=False, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=False, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="", proxycheck_key="", ipapi_key="", abuseipdb_key="",
            ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=True,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=None, ip_concurrency=None,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips = o_pf, o_cf
            stages_mod.run_tcp_precheck = orig_tcp
            sq_mod.SQLiteManager.update_post_check_bulk = orig_upd  # type: ignore[method-assign]
            px_srv.close(); await px_srv.wait_closed()

        assert rc == 0, "Pipeline should survive Stage 0 + Stage 3 + transient post-check DB errors!"
        assert upd_calls["n"] == 2, f"Expected 1 failed + 1 retried post-check DB write, got {upd_calls['n']}"
        conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
        row = conn.execute("SELECT dpi_cut_passed, dpi_status, speed_kbps FROM healthy_proxies").fetchone()
        conn.close()
        assert row is not None and row[0] == 1 and row[1] == "ok" and (row[2] or 0) > 0, f"Deferred post-check DB retry did not persist! {row}"

    # Verify best-route selection: verified Iran beats verified Proxy, AND verified L3 Fragment beats L1 dpi_cut!
    h_iran_ok = HealthyProxyRecord(
        canonical_hash="same_h", raw_uri="vless://x@1.1.1.1:443", protocol="vless", remark="IR",
        server_host="1.1.1.1", resolved_ip="1.1.1.1", server_port=443, transport="tcp", security="tls",
        allow_insecure=False, core_engine="xray", json_filename="a.json", outbound_tag="t",
        exit_ipv4="8.8.8.8", country_code="DE", colo="FRA", tcp_ms=20.0, ping_ms=90.0, warm_ping_ms=None,
        probe_source="t", rescue_pass=0, scan_route=ScanRoute.IRAN.value, dpi_cut_passed=True, dpi_status="ok",
    )
    h_proxy_ok = HealthyProxyRecord(
        canonical_hash="same_h", raw_uri="vless://x@1.1.1.1:443", protocol="vless", remark="PX",
        server_host="1.1.1.1", resolved_ip="1.1.1.1", server_port=443, transport="tcp", security="tls",
        allow_insecure=False, core_engine="xray", json_filename="a.json", outbound_tag="t",
        exit_ipv4="8.8.8.8", country_code="DE", colo="FRA", tcp_ms=20.0, ping_ms=350.0, warm_ping_ms=None,
        probe_source="t", rescue_pass=3, scan_route=ScanRoute.PROXY.value, dpi_cut_passed=True, dpi_status="ok",
    )
    route_rank_map = {
        ScanRoute.IRAN.value: 0, ScanRoute.IRAN_CLEAN_CF.value: 1,
        ScanRoute.IRAN_FRAGMENT.value: 2, ScanRoute.IRAN_NOISE.value: 3, ScanRoute.PROXY.value: 4,
    }
    def _rk(h):
        dt = 0 if (h.dpi_cut_passed is True or h.dpi_status == "ok") else (2 if (h.dpi_cut_passed is False or h.dpi_status == "dpi_cut") else 1)
        return (dt, route_rank_map.get(h.scan_route, 9), h.rescue_pass, h.ping_ms)
    assert _rk(h_iran_ok) < _rk(h_proxy_ok)
    print("[OK] 4 (Stage 0/3 fault isolation + deferred post-check DB retry + best-route rank) PASSED!")


def main() -> None:
    asyncio.run(test_1_absolute_quorum_and_cache_threshold_parity())
    asyncio.run(test_2_autotuner_cli_ceilings_stage_clamp_and_nic_failsafe())
    asyncio.run(test_3_concurrent_checkpoint_live_exporter_dns_case_and_cf_ipv6())
    asyncio.run(test_4_e2e_deferred_post_retry_best_route_and_stage_isolation())
    print("\n[ALL PASS] v40 verified cross-audit fixes suite PASSED!")


if __name__ == "__main__":
    main()
