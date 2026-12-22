"""Standalone regression test suite for xray_proxy_engine v18 (BUG-01..BUG-07).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v18_regressions.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import tempfile
import types
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=False)

from config import AppConfig
from cores.cert_pinner import _get_pinner_ssl_context
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer, TriageClass
from parsers.registry import parse_uri
from scanner.ip_prober import IpProber
from storage.live_exporter import LiveExporter
from utils.net_socket import count_chunked_payload_bytes, get_shared_ssl_context


async def test_bug01_chunked_large_and_small_frames() -> None:
    """BUG-01: Chunked frame >64KB must pass once >=64KB payload arrives; 50KB small chunks must still fail."""
    assert count_chunked_payload_bytes(b"20000\r\n" + b"G" * 80000) == 80000
    assert count_chunked_payload_bytes((b"64\r\n" + b"A" * 100 + b"\r\n") * 500 + b"0\r\n\r\n") == 50000

    async def mock_large_chunk_mirror(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20000\r\n" + b"G" * 80000)
            await writer.drain()
            await asyncio.sleep(1.0)
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_large_chunk_mirror, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    cfg = AppConfig()
    cfg.speed_check_urls = ("http://m1.local/bin", "http://m2.local/bin")
    cfg.anti_dpi_confirm_mirrors = 2
    status, speed = await IpProber(cfg).probe_anti_dpi_cut(
        port=port, username="u", password="p", target_bytes=65536, timeout_sec=0.8
    )
    srv.close(); await srv.wait_closed()
    assert status == "ok" and speed is not None and speed > 0, f"BUG-01 failed: status={status}, speed={speed}"
    print(f"[OK] BUG-01 (Chunked >64KB frame passes immediately: status={status}, speed={speed} KiB/s) PASSED!")


def test_bug02_vmess_grpc_hash_no_collision() -> None:
    """BUG-02: VMess gRPC mode=gun and mode=multi must have distinct canonical hashes."""
    u_gun = "vmess://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=grpc&security=tls&serviceName=svc1&mode=gun#Gun"
    u_multi = "vmess://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=grpc&security=tls&serviceName=svc1&mode=multi#Multi"
    r_gun, ob_gun = parse_uri(u_gun, enable_dual_core=False)
    r_multi, ob_multi = parse_uri(u_multi, enable_dual_core=False)
    assert r_gun.canonical_hash != r_multi.canonical_hash, "BUG-02 failed: VMess gRPC gun vs multi hash collision!"
    assert ob_gun["streamSettings"]["grpcSettings"].get("multiMode") is None
    assert ob_multi["streamSettings"]["grpcSettings"].get("multiMode") is True
    print("[OK] BUG-02 (VMess gRPC mode=gun vs mode=multi distinct canonical hashes) PASSED!")


async def test_bug03_multilayer_stats_exact() -> None:
    """BUG-03: Multi-layer revival (L1 cut -> L2 CleanCF cut -> L3 FinalMask ok) must report exact healthy_count=1."""
    rich_mod = types.ModuleType("rich")
    rich_console = types.ModuleType("rich.console")
    rich_panel = types.ModuleType("rich.panel")
    rich_progress = types.ModuleType("rich.progress")
    rich_table = types.ModuleType("rich.table")
    class _DC:
        def print(self, *a, **kw): pass
    class _DP:
        def __init__(self, *a, **kw): pass
    class _DT:
        def __init__(self, *a, **kw): pass
        def add_column(self, *a, **kw): pass
        def add_row(self, *a, **kw): pass
        def add_section(self): pass
    class _DPr:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def add_task(self, *a, **kw): return 1
        def update(self, *a, **kw): pass
    rich_console.Console = _DC
    rich_panel.Panel = _DP
    rich_table.Table = _DT
    rich_progress.Progress = _DPr
    for cn in ("BarColumn", "MofNCompleteColumn", "SpinnerColumn", "TaskProgressColumn", "TextColumn", "TimeElapsedColumn", "TimeRemainingColumn"):
        setattr(rich_progress, cn, lambda *a, **kw: None)
    sys.modules.setdefault("rich", rich_mod)
    sys.modules.setdefault("rich.console", rich_console)
    sys.modules.setdefault("rich.panel", rich_panel)
    sys.modules.setdefault("rich.progress", rich_progress)
    sys.modules.setdefault("rich.table", rich_table)

    import main as main_mod
    from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
    from utils.cf_cleaner import CleanCfEndpoint

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        # Cloudflare IP + WS + TLS -> enters L1, then L2 CleanCF, then L3 FinalMask!
        uri = "vless://11111111-2222-3333-4444-555555555555@104.16.1.5:443?type=ws&security=tls&host=cf.ex.dev&path=/ws#CF_3LAYER"
        in_f = td_p / "in.txt"; in_f.write_text(uri + "\n", encoding="utf-8")

        batch_mode = {"has_fm": False}

        async def mock_proxy(reader, writer):
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                first = raw.decode("ascii", errors="ignore").splitlines()[0]
                if first.startswith("CONNECT "):
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                    req1 = await reader.readuntil(b"\r\n\r\n")
                    if b"Range:" in req1:
                        if batch_mode["has_fm"]:
                            writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"G" * 65536)
                        else:
                            # Cut in both L1 and L2 CleanCF!
                            writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"X" * 8000)
                        await writer.drain()
                        return
                    for i in range(4):
                        if i > 0 and not await reader.readuntil(b"\r\n\r\n"):
                            break
                        ch = b"close" if i == 3 else b"keep-alive"
                        writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: " + ch + b"\r\n\r\n")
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
        sp = srv.sockets[0].getsockname()[1]

        class _MX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def __init__(self, c): self._c = c
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                batch_mode["has_fm"] = any("finalmask" in (ob.get("streamSettings") or {}) for _, ob in items)
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        class _MS(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def __init__(self, c): self._c = c
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError("no")
            async def stop_instance(self, h): return None

        o_xr, o_sb, o_ver, o_hip, o_bc, o_pre, o_cf = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips,
        )
        main_mod.XrayRunner = _MX
        main_mod.SingBoxRunner = _MS
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _fhip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _fhip
        from utils.isp_tuner import DEFAULT_DPI_PROFILES, IspPreflightReport
        async def _fpre(cfg, *a, **kw):
            return IspPreflightReport("", cfg.doh_endpoints, (), DEFAULT_DPI_PROFILES[0], 10.0)
        async def _fcf(*a, **kw):
            return [CleanCfEndpoint("104.17.2.2", 443, 20.0)]
        main_mod.run_isp_preflight = _fpre
        main_mod.find_clean_cloudflare_ips = _fcf

        def _cbc(ns):
            cfg, up = o_bc(ns)
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.rescue_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ("http://w.local/generate_204",)
            cfg.speed_check_urls = ("http://m1.local/f", "http://m2.local/f")
            cfg.enable_isp_preflight = True
            cfg.enable_clean_cf_revival = True
            cfg.enable_finalmask_rescue = True
            cfg.enable_tcp_precheck = False
            cfg.enable_ip_quality_check = False
            return cfg, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, output_dir=td_p / "out", json_out=None, db=None,
            xray=fake_xray, singbox=td_p / "missing-sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None, no_preflight=False,
            no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, use_204_gate=False, no_204_gate=False, retain_runs=20,
            fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=False, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            calibrate_gold=0,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips = o_pre, o_cf
            srv.close(); await srv.wait_closed()

        assert rc == 0
        conn = sqlite3.connect(str(td_p / "out/proxy_scanner.db"))
        cols = ("healthy_count", "iran_healthy_count", "clean_cf_rescued_count", "finalmask_rescued_count")
        vals = conn.execute("SELECT healthy_count, iran_healthy_count, clean_cf_rescued_count, finalmask_rescued_count FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone()
        conn.close()
        row = dict(zip(cols, vals))
        assert row == {"healthy_count": 1, "iran_healthy_count": 0, "clean_cf_rescued_count": 0, "finalmask_rescued_count": 1}, f"BUG-03 failed: {row}"
        assert (td_p / "out/finalmask_ready.json").exists()
        assert not (td_p / "out/finalmask_ready.json.tmp").exists()
        print(f"[OK] BUG-03 (L1 cut -> L2 CleanCF cut -> L3 FinalMask ok exact stats={row} + atomic finalmask_ready.json) PASSED!")


async def test_bug04_live_exporter_append_on_resume() -> None:
    """BUG-04: LiveExporter(..., append=True) preserves existing candidates-live.txt/jsonl on --resume."""
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td) / "candidates-live.txt"
        jp = Path(td) / "candidates-live.jsonl"
        tp.write_text("vless://prev@8.8.8.8:443#Prev\n", encoding="utf-8")
        jp.write_bytes(b'{"uri":"prev"}\n')

        le = LiveExporter(tp, jp, append=True)
        le.open()
        await le.write(HealthyProxyRecord("h1", "vless://new@8.8.4.4:443#New", "vless", "New", "8.8.4.4", "8.8.4.4", 443, "tcp", "tls", False, "xray", "a.json", "p1", "8.8.4.4", "DE", "FRA", 10.0, 20.0, None, "t", 0, working_uri="vless://new@8.8.4.4:443#New"))
        le.close()

        lines = tp.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2 and lines[0].startswith("vless://prev@") and lines[1].startswith("vless://new@"), f"BUG-04 failed: {lines}"
        assert len(jp.read_bytes().splitlines()) == 2
        print("[OK] BUG-04 (LiveExporter append=True preserves previous live outputs on --resume) PASSED!")


async def test_bug05_204_gate_404_fallback_and_cooldown() -> None:
    """BUG-05: In Trace-first mode, origin 404 on Trace URL cools down Trace target and falls through to Fast -> ALIVE."""
    async def mock_trace404_fast200(reader, writer):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if "cdn-cgi/trace" in first:
                writer.write(b"HTTP/1.1 404 Not Found\r\nServer: cloudflare\r\nContent-Length: 0\r\n\r\n")
            else:
                b = b"8.8.4.4\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: ipify\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_trace404_fast200, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    cfg = AppConfig()
    cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
    cfg.fast_probe_urls = ("http://t2.local/",)
    rec = ProxyRecord("hg", "vless://u@8.8.8.8:443", "vless", "G", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pg", "a.json", resolved_ip="8.8.8.8", tcp_ms=20.0)
    prober = IpProber(cfg)
    out = await prober.probe_proxy(port=port, username="pg", password="p", record=rec, timeout_sec=1.5)
    srv.close(); await srv.wait_closed()
    assert out.triage == TriageClass.ALIVE and out.exit_ipv4 == "8.8.4.4", f"BUG-05 failed: {out}"
    assert prober._trace_health._fail_streaks[0] == 1, f"BUG-05 cooldown not incremented: {prober._trace_health._fail_streaks}"
    print("[OK] BUG-05 (Trace-first origin 404 cools Trace target & falls through to Fast -> ALIVE) PASSED!")


def test_bug06_and_bug07_ssl_cache_and_utf8_console() -> None:
    """BUG-06 (shared SSLContext identity) & BUG-07 (_ensure_utf8_console exists & succeeds)."""
    assert get_shared_ssl_context() is get_shared_ssl_context()
    assert _get_pinner_ssl_context() is _get_pinner_ssl_context()
    cfg = AppConfig()
    assert IpProber(cfg)._ssl_ctx is get_shared_ssl_context()

    import main as main_mod
    import report_exporter as rep_mod
    main_mod._ensure_utf8_console()
    rep_mod._ensure_utf8_console()
    print("[OK] BUG-06 (cached shared SSLContext & cert_pinner SSLContext) & BUG-07 (_ensure_utf8_console) PASSED!")


def main() -> None:
    asyncio.run(test_bug01_chunked_large_and_small_frames())
    test_bug02_vmess_grpc_hash_no_collision()
    asyncio.run(test_bug03_multilayer_stats_exact())
    asyncio.run(test_bug04_live_exporter_append_on_resume())
    asyncio.run(test_bug05_204_gate_404_fallback_and_cooldown())
    test_bug06_and_bug07_ssl_cache_and_utf8_console()
    print("\n[ALL PASS] v18 complete regression suite (BUG-01..BUG-07) PASSED!")


if __name__ == "__main__":
    main()
