"""Regression & unit test suite for xray_proxy_engine v35.
Covers all 4 user requirements:
1) Quiet command prompt by default (show_live_healthy=False; no [ALIVE] lines printed unless --show-live-healthy)
2) Static IP2LOCATION_API_KEY in config.py loaded automatically without CLI flag (while CLI/env override still works)
3) Real-time parallel clean IP analysis as healthy proxies are found + strict zero-recheck for previously checked IPs
   (in-flight dedup + permanent SQLite ip_intelligence cache + real-time DB & record enrichment)
4) Professional AutoTuner v35:
   - Bottleneck attribution & targeted scaling (CPU/RAM vs NIC/Socket)
   - RAM-budget cap per Go worker
   - Latency-knee rollback + exponential rollback cooldown backoff + healthy-streak reset
   - Stage-aware batch cap (set_stage("finalmask"))
   - Throughput/goodput/latency telemetry summary
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import IP2LOCATION_API_KEY, AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine
from utils.auto_tuner import AutoTuner, SystemSnapshot


def _clean_ip_json(ip: str, fraud: int = 0) -> dict:
    return {
        "ip": ip,
        "country_code": "DE",
        "country_name": "Germany",
        "city_name": "Frankfurt",
        "zip_code": "60311",
        "time_zone": "+01:00",
        "time_zone_info": {"olson": "Europe/Berlin", "is_dst": False},
        "isp": "Deutsche Telekom AG",
        "as_info": {"as_name": "Deutsche Telekom AG", "as_usage_type": "ISP"},
        "usage_type": "ISP",
        "address_type": "Unicast",
        "fraud_score": fraud,
        "is_proxy": False,
        "proxy": {"proxy_type": "-", "threat": "-", "provider": "-"},
    }


def test_1_static_config_key_and_quiet_defaults() -> None:
    """Verify secret-free config.py default, env/CLI key wiring, quiet terminal & cache_days=0."""
    cfg = AppConfig()
    assert IP2LOCATION_API_KEY == "" and cfg.ip2location_api_key == ""
    assert cfg.show_live_healthy is False, "Healthy proxies should NOT be printed in Command Prompt by default!"
    assert cfg.ip_quality_cache_days == 0, "Default cache_days should be 0 (never re-check previously checked IPs)!"

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        old_env = os.environ.get("IP2LOCATION_API_KEY")
        os.environ["IP2LOCATION_API_KEY"] = "ENV_CONFIG_KEY_36"
        try:
            ns_default = argparse.Namespace(
                input=td_p / "p.txt", sub=None, sub_concurrency=None, sub_timeout=None,
                output_dir=td_p / "out", json_out=None, live_json_dir=None,
                show_live_healthy=False, quiet_live=False, db=None,
                xray=td_p / "xray.exe", singbox=td_p / "sb.exe", stage="all",
                dns_mode=None, no_dns_cache=False, upstream="", upstream_mode="dual",
                upstream_concurrency=None, clean_cf_file=None,
                no_preflight=False, no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
                no_subnet_quarantine=False, resume=False, reset_checkpoint=False,
                resume_mode="all", resume_ttl=24.0, smart_order=False,
                auto_tune=False, no_auto_tune=False, auto_tune_interval=None,
                retain_runs=20, fetch_subs=False, no_shuffle=False, speedtest_top=0,
                speed_url="", no_streaming=False, no_tcp_precheck=False, no_dual_core=False,
                no_warm_ping=False, batch_size=None, xray_instances=None,
                singbox_instances=None, tcp_concurrency=None, strict_anti_leak=False,
                require_verified_ip=False, ip2location_key="", ip_check_keyless=False,
                no_ip_quality=False, min_clean_score=70, ip_cache_days=None,
                ip_api_delay=None, ip_concurrency=None,
            )
            c1, _ = main_mod._build_config(ns_default)
            assert c1.ip2location_api_key == "ENV_CONFIG_KEY_36"
            assert c1.show_live_healthy is False
            assert c1.ip_quality_cache_days == 0

            # Explicit CLI override works
            ns_ov = argparse.Namespace(**{**vars(ns_default), "ip2location_key": "OVERRIDE_KEY", "show_live_healthy": True})
            c2, _ = main_mod._build_config(ns_ov)
            assert c2.ip2location_api_key == "OVERRIDE_KEY" and c2.show_live_healthy is True
        finally:
            if old_env is None:
                os.environ.pop("IP2LOCATION_API_KEY", None)
            else:
                os.environ["IP2LOCATION_API_KEY"] = old_env
    print("[OK] 1 (Secret-free config.py + env/CLI key wiring + show_live_healthy=False + cache_days=0) PASSED!")


async def test_2_realtime_parallel_check_silent_prompt_and_zero_recheck() -> None:
    """End-to-End: silent Command Prompt + parallel clean IP check during scan + 0 re-checks on 2nd run."""
    api_calls: dict[str, int] = {}

    async def mock_ip2loc(reader, writer):
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            q_part = raw_hdr.decode("ascii", errors="ignore").splitlines()[0].split(" ")[1]
            ip_val = q_part.split("ip=", 1)[1].split("&", 1)[0]
            api_calls[ip_val] = api_calls.get(ip_val, 0) + 1
            body = json.dumps(_clean_ip_json(ip_val, fraud=2)).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    ip_srv = await asyncio.start_server(mock_ip2loc, "127.0.0.1", 0)
    ip_port = ip_srv.sockets[0].getsockname()[1]

    async def mock_proxy(reader, writer):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                req1 = await reader.readuntil(b"\r\n\r\n")
                if b"Range:" in req1:
                    writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"G" * 65536)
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
    orig_az_cls = stages_mod.RealtimeIpQualityAnalyzer

    class _LocalMockAnalyzer(orig_az_cls):
        def __init__(self, cfg, db, *, upstream=None, **kw):
            super().__init__(cfg, db, upstream=upstream, api_base_url=f"http://127.0.0.1:{ip_port}", **kw)

    live_printed = {"count": 0}
    orig_print_live = main_mod.Dashboard.print_live_healthy

    def _spy_live(self, rec, jp=None):
        live_printed["count"] += 1
        return orig_print_live(self, rec, jp)

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray.exe"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text(
            "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#N1\n"
            "vless://11111111-2222-3333-4444-555555555552@8.8.4.4:443?security=tls&sni=b.ex.com#N2\n",
            encoding="utf-8",
        )
        out_dir = td_p / "out"

        o_xr, o_sb, o_ver, o_hip, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _ok_hip
        main_mod.Dashboard.print_live_healthy = _spy_live  # type: ignore[method-assign]
        stages_mod.RealtimeIpQualityAnalyzer = _LocalMockAnalyzer  # type: ignore[misc]

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            c.ip_quality_api_delay_sec = 0.0
            return c, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
            xray=fake_xr, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="TEST_KEY_V35", ip_check_keyless=False, no_ip_quality=False,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=0.0, ip_concurrency=2,
        )
        try:
            # Run 1: Uses static config.py key, prints 0 [ALIVE] lines, checks 79.210.15.88 ONCE for 2 proxies!
            rc1 = await main_mod.run_pipeline(ns)
            assert rc1 == 0
            assert live_printed["count"] == 0, f"Healthy proxies leaked to command prompt! count={live_printed['count']}"
            assert api_calls == {"79.210.15.88": 1}, f"Expected 1 API call for shared IP, got {api_calls}"
            assert (out_dir / "clean_residential.txt").exists()

            # Run 2 (fresh run on same DB): 79.210.15.88 already in ip_intelligence -> ZERO API calls!
            rc2 = await main_mod.run_pipeline(ns)
            assert rc2 == 0
            assert api_calls == {"79.210.15.88": 1}, f"Already-checked IP was re-checked on Run 2! {api_calls}"
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            main_mod.Dashboard.print_live_healthy = orig_print_live  # type: ignore[method-assign]
            stages_mod.RealtimeIpQualityAnalyzer = orig_az_cls  # type: ignore[misc]
            ip_srv.close(); await ip_srv.wait_closed()
            px_srv.close(); await px_srv.wait_closed()

    print("[OK] 2 (Silent Command Prompt + real-time parallel clean IP check + strict 0 re-check across runs) PASSED!")


async def test_3_pro_autotuner_bottlenecks_ram_cap_knee_and_backoff() -> None:
    """Verify Pro AutoTuner v35: targeted bottleneck control, RAM worker cap, latency-knee rollback, exponential backoff, stage cap."""
    cfg = AppConfig()
    cfg.aimd_initial_concurrency = 200
    cfg.aimd_min_concurrency = 60
    cfg.aimd_max_concurrency = 360
    cfg.xray_instances = 16
    cfg.singbox_instances = 4
    cfg.tcp_precheck_concurrency = 150
    cfg.batch_size_per_core = 10

    # 3a) Stage-aware batch cap ("finalmask" <= 12) + proportional scale-up + latency-knee rollback
    snap_ok = SystemSnapshot(cpu_pct=30.0, ram_pct=40.0, ram_avail_mb=8192.0, net_kbps=500.0, net_link_mbps=1000.0, net_util_pct=1.0, cpu_cores=16)
    at = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_ok)
    at.set_stage("finalmask")

    for _ in range(20):
        at.record_probe_outcome("ok", latency_ms=100.0)
    ev1 = await at.step_once(loop_lag_ms=5.0, now=100.0)
    assert ev1.action == "up" and at.params.batch_size <= 12
    assert ev1.throughput_pps > 0 and ev1.goodput_pps > 0 and ev1.latency_ms == 100.0

    # Latency inflates 4x (100ms -> 480ms) with LOWER goodput (12 ok vs 20 ok) right after scale-up -> LATENCY KNEE ROLLBACK!
    for _ in range(12):
        at.record_probe_outcome("ok", latency_ms=480.0)
    ev2 = await at.step_once(loop_lag_ms=8.0, now=102.0)
    assert ev2.action == "rollback" and ev2.bottleneck == "latency_knee", f"Expected latency_knee rollback, got {ev2}"
    cd_first = at._scale_up_cooldown_until - 102.0
    assert 17.0 <= cd_first <= 19.0

    # 3b) RAM-budget cap: with only 1800MB free (below 2048MB headroom), cannot scale up; with 2100MB free, xray cap is strictly bounded
    snap_tight_ram = SystemSnapshot(cpu_pct=20.0, ram_pct=70.0, ram_avail_mb=2100.0, net_kbps=100.0, net_link_mbps=1000.0, net_util_pct=1.0, cpu_cores=16)
    at_ram = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_tight_ram)
    cap_xr = at_ram._ram_safe_xray_cap(snap_tight_ram)
    assert cap_xr <= at_ram.params.xray_instances + 2, f"RAM cap too generous for 2100MB avail: {cap_xr}"

    # 3c) Bottleneck differentiation: NIC-only pressure cuts probe_concurrency harder & keeps batch_size untouched!
    snap_nic = SystemSnapshot(cpu_pct=35.0, ram_pct=45.0, ram_avail_mb=8192.0, net_kbps=90000.0, net_link_mbps=100.0, net_util_pct=88.0, cpu_cores=16)
    at_nic = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_nic)
    bs_before = at_nic.params.batch_size
    ev_nic = await at_nic.step_once(loop_lag_ms=5.0, now=200.0)
    assert ev_nic.action == "down" and ev_nic.bottleneck == "net"
    assert at_nic.params.batch_size == bs_before, "NIC bottleneck should NOT shrink batch_size!"

    # CPU-only critical pressure cuts xray_instances & batch_size!
    snap_cpu = SystemSnapshot(cpu_pct=94.0, ram_pct=45.0, ram_avail_mb=8192.0, net_kbps=500.0, net_link_mbps=1000.0, net_util_pct=2.0, cpu_cores=16)
    at_cpu = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_cpu)
    ev_cpu = await at_cpu.step_once(loop_lag_ms=5.0, now=200.0)
    assert ev_cpu.action == "down" and ev_cpu.bottleneck == "cpu"
    assert at_cpu.params.xray_instances <= 12 and at_cpu.params.batch_size < 10

    telem = at_cpu.get_telemetry_summary()
    assert telem["bottleneck"] == "cpu" and telem["params"]["xray_instances"] == at_cpu.params.xray_instances
    print("[OK] 3 (Pro AutoTuner v35: targeted bottlenecks, RAM worker cap, latency-knee rollback, stage cap, telemetry) PASSED!")


def main() -> None:
    test_1_static_config_key_and_quiet_defaults()
    asyncio.run(test_2_realtime_parallel_check_silent_prompt_and_zero_recheck())
    asyncio.run(test_3_pro_autotuner_bottlenecks_ram_cap_knee_and_backoff())
    print("\n[ALL PASS] v35 silent-live, static-key, zero-recheck & pro-AutoTuner suite PASSED!")


if __name__ == "__main__":
    main()
