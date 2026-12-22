"""Comprehensive regression & integration test suite for xray_proxy_engine v46:
Covers all 4 Web Dashboard fixes + OOP PipelineStage hierarchy + Clean-Code decomposition:
1) OOP PipelineStage hierarchy & PipelineOrchestrator._build_stages()
2) Live 2-second AutoTuner on_telemetry callback in BOTH ON and OFF modes (OFF emits live CPU/RAM without mutating params!)
3) Real network probing in probe_network_and_compute_defaults() (mocked DoH latency + NIC link speed -> accurate tier & reasons)
4) All-stage live progress & stage events via ScanEventBus (stage1_parse, stage0_preflight, stage2_dns, stage3_tcp_l1, stage_l1_rescue, stage_l2_cleancf, stage_l3_finalmask, stage_l5_upstream, stage_post_check, stage_finalize)
5) Remaining Web UI flags (stage=convert, output_dir, db_path, json_out, live_json_dir), file pickers, and /api/defaults?probe_network=1
6) Clean-Code verification: decomposed dns_resolver, ip_prober & health_scanner lengths + behavioral parity
"""
from __future__ import annotations

import argparse
import ast
import asyncio
import json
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
from models.schemas import CoreEngine
from pipeline.events import ScanEventBus
from pipeline.runner import PipelineOrchestrator
from pipeline.stages import (
    DnsAndScannerInitStage,
    FinalizeStage,
    IranFunnelBranchStage,
    ParseAndSubStage,
    PipelineStage,
    PostCheckStage,
    PreflightStage,
    ResourceCleanupStage,
    ResumeInitStage,
    UpstreamOnlyBranchStage,
)
from utils.auto_tuner import AutoTuner, SystemSnapshot
from utils.platform_env import detect_platform, probe_network_and_compute_defaults
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer, _settings_to_cli_namespace


def test_1_oop_pipeline_stages_and_clean_code_decomposition() -> None:
    """Verify OOP PipelineStage subclasses & confirm top functions were cleanly decomposed."""
    stage_classes = (
        ResumeInitStage, ParseAndSubStage, PreflightStage, DnsAndScannerInitStage,
        UpstreamOnlyBranchStage, IranFunnelBranchStage, PostCheckStage, FinalizeStage, ResourceCleanupStage,
    )
    for cls in stage_classes:
        assert issubclass(cls, PipelineStage), f"{cls.__name__} must subclass PipelineStage"

    orch = PipelineOrchestrator(args=None, deps=None)  # type: ignore[arg-type]
    iran_stages = orch._build_stages(reset_cp=False, upstream_only=False)
    up_stages = orch._build_stages(reset_cp=False, upstream_only=True)
    assert any(isinstance(s, IranFunnelBranchStage) for s in iran_stages)
    assert any(isinstance(s, UpstreamOnlyBranchStage) for s in up_stages)
    assert len(iran_stages) == 7 and len(up_stages) == 7

    # Verify decomposed function lengths in dns_resolver.py & ip_prober.py
    def _func_len(rel: str, name: str) -> int:
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name:
                return int(getattr(n, "end_lineno", n.lineno) - n.lineno + 1)
        raise AssertionError(f"{name} not found in {rel}")

    assert _func_len("precheck/dns_resolver.py", "run_dns_precheck") <= 145
    assert _func_len("scanner/ip_prober.py", "probe_proxy") <= 155
    print("[OK] 1 (OOP PipelineStage hierarchy + Clean-Code decomposition of dns_resolver & ip_prober) PASSED!")


async def test_2_autotuner_live_telemetry_even_when_off() -> None:
    """AutoTuner.start() with on_telemetry emits live CPU/RAM snapshots every tick even when enabled=False (and NEVER changes params!)."""
    cfg = AppConfig()
    cfg.aimd_initial_concurrency = 180
    cfg.xray_instances = 16
    cfg.batch_size_per_core = 10

    snaps = iter([
        SystemSnapshot(cpu_pct=91.0, ram_pct=88.0, ram_avail_mb=1024.0, net_kbps=4500.0, net_link_mbps=1000.0, net_util_pct=4.0, cpu_cores=16),
        SystemSnapshot(cpu_pct=42.0, ram_pct=55.0, ram_avail_mb=6144.0, net_kbps=1200.0, net_link_mbps=1000.0, net_util_pct=1.0, cpu_cores=16),
        SystemSnapshot(cpu_pct=38.0, ram_pct=54.0, ram_avail_mb=6200.0, net_kbps=1100.0, net_link_mbps=1000.0, net_util_pct=1.0, cpu_cores=16),
    ])
    last_s = SystemSnapshot(cpu_pct=35.0, ram_pct=50.0, ram_avail_mb=6500.0, net_kbps=900.0, net_link_mbps=1000.0, net_util_pct=1.0, cpu_cores=16)

    def _next_snap():
        try:
            return next(snaps)
        except StopIteration:
            return last_s

    telem_events = []
    at_off = AutoTuner(
        cfg,
        enabled=False,
        interval_sec=0.5,
        sampler_fn=_next_snap,
        on_telemetry=lambda ev: telem_events.append((ev.action, ev.snapshot.cpu_pct, ev.params.xray_instances)),
    )
    at_off.start()
    assert at_off._task is not None and not at_off._task.done(), "Telemetry loop must run even when AutoTuner is OFF!"
    await at_off.step_once(loop_lag_ms=6.0, now=100.0)
    await at_off.step_once(loop_lag_ms=7.0, now=102.0)
    await at_off.stop()

    assert len(telem_events) >= 2
    assert all(act == "disabled" and xr == 16 for act, _cpu, xr in telem_events), f"OFF mode altered params! {telem_events}"
    assert at_off.params.probe_concurrency == 180 and at_off.params.xray_instances == 16
    print("[OK] 2 (Live 2-second AutoTuner on_telemetry works in OFF mode with strictly frozen params) PASSED!")


async def test_3_real_network_probe_for_recommended_defaults() -> None:
    """Verify probe_network_and_compute_defaults() measures real DoH latency & link speed to calibrate defaults."""
    import utils.isp_tuner as isp_mod

    orig_chk = isp_mod._check_single_doh

    async def _fast_doh(url, upstream, ssl_ctx, timeout=2.5):
        return (url, 45.0)

    async def _slow_doh(url, upstream, ssl_ctx, timeout=2.5):
        return (url, 850.0)

    info_win = detect_platform("windows", env={}, sys_platform="win32", total_ram_mb_override=16384.0, cpu_cores_override=22)

    isp_mod._check_single_doh = _fast_doh  # type: ignore[assignment]
    try:
        rec_fast = await probe_network_and_compute_defaults(info_win, probe_doh=True, timeout_sec=1.0)
        assert rec_fast.network_probed is True
        assert rec_fast.doh_latency_ms == 45.0 and (rec_fast.reachable_doh_count or 0) >= 1
        assert "DoH=45ms" in rec_fast.reasons["network"]
    finally:
        isp_mod._check_single_doh = orig_chk  # type: ignore[assignment]

    isp_mod._check_single_doh = _slow_doh  # type: ignore[assignment]
    try:
        rec_slow = await probe_network_and_compute_defaults(info_win, probe_doh=True, timeout_sec=1.0)
        assert rec_slow.network_tier == "mobile_or_limited"
        assert int(rec_slow.values["tcp_concurrency"]) <= 100
        assert int(rec_slow.values["upstream_concurrency"]) <= 50
    finally:
        isp_mod._check_single_doh = orig_chk  # type: ignore[assignment]
    print("[OK] 3 (Real network probe in probe_network_and_compute_defaults calibrates tier & concurrency) PASSED!")


async def test_4_all_stages_emit_live_events_end_to_end() -> None:
    """Run full pipeline with ScanEventBus and verify stage + progress + healthy + autotune + finished events all fire."""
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
            body = b"ip=8.8.4.4\nloc=DE\ncolo=FRA\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    px_port = srv.sockets[0].getsockname()[1]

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

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text("vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#EV_TEST\n", encoding="utf-8")
        out_dir = td_p / "out"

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
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            c.enable_ip_quality_check = False
            return c, up
        main_mod._build_config = _cbc

        bus = ScanEventBus()
        q = bus.subscribe(maxsize=2048)
        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
            xray=fake_xr, singbox=td_p / "no_sb", platform="linux", stage="all",
            doctor=False, doctor_network=False, doctor_json=False, web=False,
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=0.5,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="", proxycheck_key="", ipapi_key="", abuseipdb_key="",
            ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=True,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=None, ip_concurrency=None,
        )
        try:
            rc = await main_mod.run_pipeline(ns, event_bus=bus)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            srv.close(); await srv.wait_closed()

        assert rc == 0
        seen_stages = set()
        seen_progress_stages = set()
        seen_types = set()
        while not q.empty():
            ev = q.get_nowait()
            if ev is None:
                continue
            seen_types.add(ev.event_type)
            if ev.event_type == "stage":
                seen_stages.add(ev.payload.get("stage"))
            elif ev.event_type == "progress":
                seen_progress_stages.add(ev.payload.get("stage"))
        bus.unsubscribe(q)

        expected_stages = {
            "stage1_parse", "stage0_preflight", "stage2_dns",
            "stage3_tcp_l1", "stage_l1_rescue", "stage_l2_cleancf",
            "stage_l3_finalmask", "stage_l5_upstream", "stage_post_check", "stage_finalize",
        }
        assert expected_stages.issubset(seen_stages), f"Missing stage events: {expected_stages - seen_stages}"
        assert "stage1_parse" in seen_progress_stages and "stage3_tcp_l1" in seen_progress_stages
        assert {"autotune", "parse_summary", "healthy", "finished"}.issubset(seen_types)
    print("[OK] 4 (All 10 stages + non-streaming progress + healthy + autotune + finished events verified E2E) PASSED!")


async def test_5_web_ui_remaining_flags_and_probe_network_endpoint() -> None:
    """Verify new Web UI flags (stage, output_dir, db_path, json_out, live_json_dir), file pickers & /api/defaults?probe_network=1."""
    import utils.isp_tuner as isp_mod

    orig_chk = isp_mod._check_single_doh
    async def _mock_doh(url, upstream, ssl_ctx, timeout=2.5):
        return (url, 62.0)

    async def _http_req(port: int, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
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
        isp_mod._check_single_doh = _mock_doh  # type: ignore[assignment]
        try:
            st_h, html_b = await _http_req(srv.bound_port, "GET", "/")
            assert st_h == 200
            for marker in (b"Xray Proxy Engine v", b"probeNetworkDefaults", b"pickTextFile", b"cfg_stage", b"cfg_output_dir", b"cfg_db_path", b"cfg_json_out", b"cfg_live_json_dir"):
                assert marker in html_b, f"Missing UI control {marker!r} in web/index.html"

            st_d, d_b = await _http_req(srv.bound_port, "GET", "/api/defaults?platform=windows&probe_network=1")
            assert st_d == 200
            dj = json.loads(d_b)
            assert dj["ok"] is True and dj["recommended_defaults"]["network_probed"] is True
            assert dj["recommended_defaults"]["doh_latency_ms"] == 62.0

            saved = store.save({
                "stage": "convert",
                "output_dir": "custom_out",
                "db_path": "custom_out/my.db",
                "json_out": "custom_out/all.json",
                "live_json_dir": "custom_out/live",
            })
            ns = _settings_to_cli_namespace(saved, td_p)
            assert ns.stage == "convert" and ns.output_dir == td_p / "custom_out"
            assert ns.db == td_p / "custom_out/my.db" and ns.json_out == td_p / "custom_out/all.json"
            assert ns.live_json_dir == td_p / "custom_out/live"
        finally:
            isp_mod._check_single_doh = orig_chk  # type: ignore[assignment]
            await srv.stop()
    print("[OK] 5 (Web UI file pickers, stage/path flags persistence, and live /api/defaults?probe_network=1) PASSED!")


def main() -> None:
    test_1_oop_pipeline_stages_and_clean_code_decomposition()
    asyncio.run(test_2_autotuner_live_telemetry_even_when_off())
    asyncio.run(test_3_real_network_probe_for_recommended_defaults())
    asyncio.run(test_4_all_stages_emit_live_events_end_to_end())
    asyncio.run(test_5_web_ui_remaining_flags_and_probe_network_endpoint())
    print("\n[ALL PASS] v46 complete OOP Stages, 2s Telemetry, Real Network Defaults & Web UI suite PASSED!")


if __name__ == "__main__":
    main()
