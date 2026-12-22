"""Standalone regression test suite for xray_proxy_engine v28
Covers full dead/legacy code removal + ALL 13 logical/runtime bug fixes (L-01 .. L-13).
Usage: python -X dev tests/test_v28_cleanup_and_fixes.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase, start_stderr_drainer, stop_stderr_drainer, terminate_process_cleanly
from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from precheck.dns_resolver import _DohEndpointPool, run_dns_precheck
from scanner.health_scanner import BatchScanOutput, HealthScanner
from scanner.ip_prober import IpProber
from scanner.rescue_engine import RescueEngine
from storage.sqlite_manager import SQLiteManager
from utils.cf_cleaner import CleanCfEndpoint, find_clean_cloudflare_ips
from utils.isp_tuner import DEFAULT_DPI_PROFILES, IspPreflightReport, _test_dpi_profile_via_xray
from utils.port_pool import PortPool
from utils.upstream import UpstreamProxy, open_stream_via_upstream


def test_part_a_clean_removal() -> None:
    assert not (ROOT / "scanner/net_socket.py").exists()
    cfg = AppConfig()
    for dead_attr in (
        "base_dir", "single_json_file", "proxies_per_json_file",
        "tcp_congestion_ratio_trigger", "batch_watchdog_multiplier",
        "enable_204_gate", "gate_204_timeout_sec", "gate_204_urls",
    ):
        assert not hasattr(cfg, dead_attr), f"Dead field still present: {dead_attr}"
    assert not hasattr(HealthScanner, "measure_warm_pings")
    assert not hasattr(HealthScanner, "measure_anti_dpi_cut_and_speed")
    assert not hasattr(IpProber, "set_host_ips")
    assert not hasattr(SQLiteManager, "get_resumed_healthy_uris")
    assert not hasattr(SQLiteManager, "update_warm_pings_bulk")
    assert not hasattr(SQLiteManager, "update_speed_and_dpi_bulk")
    import main as main_mod
    assert not hasattr(main_mod, "_run_ab_calibration")
    print("[OK] Part A (All dead files/fields/methods + --calibrate-gold + --use-204-gate cleanly removed) PASSED!")


async def test_l01_l02_dns() -> None:
    r1 = asyncio.StreamReader()
    r1.feed_data(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n")
    r1.feed_eof()
    assert await _DohEndpointPool._read_http_response(r1, 2.0) == (0, b"", False)

    r2 = asyncio.StreamReader()
    r2.feed_data(b'HTTP/1.1 200 OK\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n')
    r2.feed_eof()
    st2, body2, _ = await _DohEndpointPool._read_http_response(r2, 2.0)
    assert st2 == 200 and body2 == b"{}"

    async def slow_doh(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            await asyncio.sleep(5.0)
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(slow_doh, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    cfg = AppConfig()
    cfg.doh_endpoints = (f"http://127.0.0.1:{port}/dns-query",)
    cfg.doh_timeout_sec = 5.0
    recs = [
        ProxyRecord(f"d{i}", f"vless://u@slow{i}.ex.test:443", "vless", f"D{i}", f"slow{i}.ex.test", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, f"pd{i}", "a.json")
        for i in range(4)
    ]
    t = asyncio.create_task(run_dns_precheck(recs, cfg))
    await asyncio.sleep(0.08)
    t.cancel()
    try:
        await t
        assert False
    except asyncio.CancelledError:
        pass
    srv.close(); await srv.wait_closed()
    print("[OK] L-01 (DoH RFC 7230 chunked + 64KB cap) & L-02 (DoH cancel/drain) PASSED!")


async def test_l03_l04_l07_l08_l11_l12_l13() -> None:
    # L-03: Upstream cancel closes socket immediately
    client_closed = asyncio.Event()
    async def stall_socks(reader, writer):
        try:
            await reader.read(3)
            data = await asyncio.wait_for(reader.read(16), timeout=2.0)
            if not data:
                client_closed.set()
        except Exception:
            client_closed.set()
        finally:
            writer.close()

    srv = await asyncio.start_server(stall_socks, "127.0.0.1", 0)
    up = UpstreamProxy("socks5", "127.0.0.1", srv.sockets[0].getsockname()[1])
    t_up = asyncio.create_task(open_stream_via_upstream(up, "example.com", 443, timeout=5.0))
    await asyncio.sleep(0.08)
    t_up.cancel()
    try:
        await t_up
        assert False
    except asyncio.CancelledError:
        pass
    await asyncio.wait_for(client_closed.wait(), timeout=1.5)
    srv.close(); await srv.wait_closed()

    # L-04: cf_cleaner cancels & drains all children
    import utils.cf_cleaner as cf_mod
    cancelled_cf = {"n": 0}
    orig_pcf = cf_mod._probe_cf_edge_ip
    async def _slow_pcf(ip, port, ssl_ctx, timeout):
        try:
            await asyncio.sleep(5.0)
        except asyncio.CancelledError:
            cancelled_cf["n"] += 1
            raise
        return None
    cf_mod._probe_cf_edge_ip = _slow_pcf
    try:
        with tempfile.TemporaryDirectory() as td:
            cf_f = Path(td) / "cf.txt"
            cf_f.write_text("104.16.1.1:443\n104.16.1.2:443\n104.16.1.3:443\n", encoding="utf-8")
            t_cf = asyncio.create_task(find_clean_cloudflare_ips(clean_ip_file=cf_f, timeout_sec=5.0))
            await asyncio.sleep(0.05)
            t_cf.cancel()
            try:
                await t_cf
                assert False
            except asyncio.CancelledError:
                pass
        assert cancelled_cf["n"] == 3
    finally:
        cf_mod._probe_cf_edge_ip = orig_pcf

    # L-07: isp_tuner acquire inside try
    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.xray_bin = Path(td) / "xray.exe"; cfg.xray_bin.write_bytes(b"mock")
        class _FailPool(PortPool):
            async def acquire(self) -> int:
                raise RuntimeError("pool_empty")
        assert await _test_dpi_profile_via_xray(DEFAULT_DPI_PROFILES[0], cfg, _FailPool(28910, 28915)) == (0, None)

    # L-08: terminate_process_cleanly kills on CancelledError
    class _StubProc:
        def __init__(self):
            self.returncode = None; self.terminated = False; self.killed = False
        def terminate(self): self.terminated = True
        def kill(self): self.killed = True; self.returncode = -9
        async def wait(self): await asyncio.sleep(5.0)
    sp = _StubProc()
    t_term = asyncio.create_task(terminate_process_cleanly(sp))  # type: ignore[arg-type]
    await asyncio.sleep(0.05)
    t_term.cancel()
    try:
        await t_term
        assert False
    except asyncio.CancelledError:
        pass
    assert sp.terminated and sp.killed

    # L-11: start_stderr_drainer drains >64KB stderr output from a REAL subprocess without deadlocking and bounds memory tail!
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c",
        "import sys; sys.stderr.write('E' * 65536 + 'END_MARKER'); sys.stderr.flush()",
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    st_task, st_tail = start_stderr_drainer(proc.stderr, max_tail_bytes=4096)
    await asyncio.wait_for(proc.wait(), timeout=5.0)
    assert st_task is not None
    await asyncio.wait_for(st_task, timeout=2.0)
    tail_bytes = b"".join(st_tail)
    assert tail_bytes.endswith(b"END_MARKER"), "L-11 failed: stderr tail missing END_MARKER!"
    assert len(tail_bytes) <= 4096 + 2048, f"L-11 failed: unbounded stderr tail len={len(tail_bytes)}"
    await stop_stderr_drainer(st_task)

    # L-12: RescueEngine cancels sibling branch when one branch raises
    sibling_cancelled = {"flag": False}
    class _BranchTestScanner:
        async def scan_records(self, records, **kw):
            if kw.get("rescue_pass") == 1:
                try:
                    await asyncio.sleep(5.0)
                except asyncio.CancelledError:
                    sibling_cancelled["flag"] = True
                    raise
            else:
                await asyncio.sleep(0.03)
                raise RuntimeError("cert_branch_boom")
            return BatchScanOutput()
    class _MockSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None
    re_eng = RescueEngine(AppConfig(), _BranchTestScanner(), _MockSb())  # type: ignore[arg-type]
    r_t = ProxyRecord("rt", "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls", "vless", "T", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pt", "a.json")
    r_c = ProxyRecord("rc", "vless://11111111-2222-3333-4444-555555555555@8.8.4.4:443?security=tls&allowInsecure=1", "vless", "C", "8.8.4.4", 443, "tcp", "tls", TransportLayer.TCP, True, CoreEngine.XRAY, "pc", "a.json")
    try:
        await re_eng.run_rescue([r_t], [r_c])
        assert False
    except RuntimeError as exc:
        assert "cert_branch_boom" in str(exc)
    assert sibling_cancelled["flag"] is True, "L-12 failed: timeout branch was not cancelled when cert branch raised!"

    # L-13: report_exporter atomic writes leave no .tmp files
    import report_exporter as rep_mod
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "out.json"
        rep_mod._atomic_write_bytes(p, b'{"ok":true}')
        assert p.read_bytes() == b'{"ok":true}' and not p.with_suffix(".json.tmp").exists()

    print("[OK] L-03, L-04, L-07, L-08, L-11 (64KB stderr drain anti-deadlock), L-12 (rescue cancel), L-13 (atomic report) PASSED!")


async def test_l05_l06_l09_l10_main() -> None:
    import main as main_mod
    s_src = (ROOT / "pipeline/stages.py").read_text(encoding="utf-8")
    fin_part = s_src[s_src.index("async def cleanup_pipeline_resources"):]
    assert "resumed_unverified_uris=ctx.resumed_unverified_uris" in fin_part
    assert "resumed_dpi_cut_uris=ctx.resumed_dpi_cut_uris" in fin_part

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        uri = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=cut.ex.com#FM_CUT"
        in_f = td_p / "in.txt"; in_f.write_text(uri + "\n", encoding="utf-8")

        cf_called = {"count": 0}; preflight_called = {"count": 0}
        async def mock_cut(reader, writer):
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                first = raw.decode("ascii", errors="ignore").splitlines()[0]
                if first.startswith("CONNECT "):
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                    req1 = await reader.readuntil(b"\r\n\r\n")
                    if b"Range:" in req1:
                        writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"X" * 4000)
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

        srv = await asyncio.start_server(mock_cut, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        class _MX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def __init__(self, c): self._c = c
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None
        class _MS(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def __init__(self, c): self._c = c
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        o_xr, o_sb, o_ver, o_hip, o_bc, o_pre, o_cf = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _MS
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        async def _spy_pre(*a, **kw):
            preflight_called["count"] += 1
            return IspPreflightReport("", (), (), DEFAULT_DPI_PROFILES[0], 10.0)
        async def _spy_cf(*a, **kw):
            cf_called["count"] += 1
            return [CleanCfEndpoint("104.16.99.1", 443, 25.0)]
        main_mod.detect_host_public_ips = _ok_hip
        main_mod.run_isp_preflight = _spy_pre
        main_mod.find_clean_cloudflare_ips = _spy_cf

        def _cbc(ns):
            cfg, up = o_bc(ns)
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.rescue_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ("http://w.local/generate_204",)
            cfg.speed_check_urls = ("http://m1.local/f", "http://m2.local/f")
            cfg.enable_tcp_precheck = False
            cfg.enable_ip_quality_check = False
            return cfg, up
        main_mod._build_config = _cbc

        out_dir = td_p / "out"
        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, db=None,
            xray=fake_xray, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, retain_runs=20, fetch_subs=False, no_shuffle=False,
            speedtest_top=0, speed_url="", no_streaming=True, no_tcp_precheck=True,
            no_dual_core=False, no_warm_ping=True, batch_size=None, xray_instances=2,
            singbox_instances=1, tcp_concurrency=None, strict_anti_leak=False,
            require_verified_ip=False,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips = o_pre, o_cf
            srv.close(); await srv.wait_closed()

        assert rc == 0
        assert preflight_called["count"] == 0 and cf_called["count"] == 1
        assert not (out_dir / "finalmask_ready.json").exists()
        assert (out_dir / "dpi_cut.txt").exists()
    print("[OK] L-05, L-06 (finalmask_ready excludes dpi_cut), L-09, L-10 (CleanCF works with --no-preflight) PASSED!")


def main() -> None:
    test_part_a_clean_removal()
    asyncio.run(test_l01_l02_dns())
    asyncio.run(test_l03_l04_l07_l08_l11_l12_l13())
    asyncio.run(test_l05_l06_l09_l10_main())
    print("\n[ALL PASS] v28 complete cleanup + 13 logical/runtime bug fixes (L-01..L-13) PASSED!")


if __name__ == "__main__":
    main()
