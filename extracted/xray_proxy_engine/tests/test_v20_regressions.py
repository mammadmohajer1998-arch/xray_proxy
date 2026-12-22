"""Standalone regression test suite for xray_proxy_engine v20
(C-3, OPT-7, M-5, H-4-ext, H-2-ext, H-5-ext, M-6, M-7, OPT-6, TCP_NODELAY).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v20_regressions.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreConfigError, CoreInstanceHandle, CoreRunnerBase, CoreStartupTimeoutError
from cores.poison_isolator import isolate_poisoned_outbounds
from models.schemas import CoreEngine, FailureStage, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from precheck.dns_resolver import run_dns_precheck
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.net_socket import set_tcp_nodelay
from utils.port_pool import PortPool


def _mk_rec(h: str, host: str = "8.8.8.8") -> ProxyRecord:
    return ProxyRecord(
        h, f"vless://u@{host}:443", "vless", f"R_{h}", host, 443, "tcp", "tls",
        TransportLayer.TCP, False, CoreEngine.XRAY, f"p_{h}", "empty.json",
        resolved_ip=host, tcp_ms=20.0,
        runtime_outbound={"tag": f"p_{h}", "protocol": "vless", "settings": {}},
    )


async def test_c3_and_opt7_poison_isolator_and_port_retry() -> None:
    """C-3 (timeout != poison + 1x fresh port retry on CoreConfigError) & OPT-7 (validation budget cap)."""
    # 1) C-3a: validate_config_bytes returning timeout string or raising CoreStartupTimeoutError -> must raise CoreStartupTimeoutError
    class _TimeoutRunner(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return False, "xray_test_timeout"
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    items2 = [(_mk_rec("a"), {"tag": "p_a"}), (_mk_rec("b"), {"tag": "p_b"})]
    try:
        await isolate_poisoned_outbounds(_TimeoutRunner(), items2, AppConfig())
        assert False, "C-3 failed: timeout in validate_config_bytes should raise CoreStartupTimeoutError"
    except CoreStartupTimeoutError:
        pass

    # 2) OPT-7: 40 bad outbounds -> validation calls must stay capped & overflow items marked CORE_ERROR (not POISON_CONFIG)
    val_calls = {"n": 0}
    class _AllBadRunner(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b):
            val_calls["n"] += 1
            return False, "bad_config"
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    items40 = [(_mk_rec(f"b{i}"), {"tag": f"p_b{i}"}) for i in range(40)]
    valid, fails = await isolate_poisoned_outbounds(_AllBadRunner(), items40, AppConfig())
    assert valid == [] and len(fails) == 40
    assert val_calls["n"] <= 35, f"OPT-7 failed: too many validate calls ({val_calls['n']})"
    assert any(f.failure_stage == FailureStage.CORE_ERROR.value and f.triage_reason == "validate_budget_exceeded" for f in fails), "OPT-7 failed: no budget_exceeded records"

    # 3) C-3b: Transient port-bind CoreConfigError on first start_batch succeeds on fresh-port retry without calling isolate!
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "c3.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ()

        async def mock_ok_proxy(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                b = b"ip=8.8.4.4\nloc=DE\ncolo=FRA\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(mock_ok_proxy, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        ports_seen: list[int] = []
        class _TransientPortXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): raise AssertionError("Should not isolate on transient port glitch!")
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                ports_seen.append(port)
                if len(ports_seen) == 1:
                    raise CoreConfigError("bind: address already in use")
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28300, 28340), _TransientPortXray(), _NoSb())
        out = await hs.scan_records([_mk_rec("ok1")], timeout_sec=1.5, limiter=AdaptiveConcurrencyLimiter(10, 5, 20), rescue_pass=0)
        srv.close(); await srv.wait_closed()
        live.close(); await db.close()

        assert len(ports_seen) == 2 and ports_seen[0] != ports_seen[1], f"C-3 retry did not use fresh port: {ports_seen}"
        assert len(out.healthy_records) == 1 and out.healthy_records[0].exit_ipv4 == "8.8.4.4"
        print(f"[OK] C-3 (timeout!=poison + fresh-port retry) & OPT-7 (budget capped at {val_calls['n']} calls) PASSED!")


async def test_m5_and_h5_sqlite_conflict_and_resume() -> None:
    """M-5 (ON CONFLICT updates semantic columns & resets dpi_cut_passed on route change) & H-5 (empty unfinished run ignored)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.db_path = td_p / "m5.db"
        db = SQLiteManager(cfg)
        await db.initialize()

        # Run 1 (finished, has 1 healthy proxy)
        r1 = await db.start_run("in.txt", "a.json", "26.11.9", "1.14")
        hp_l1 = HealthyProxyRecord(
            "h_m5", "vless://u@1.1.1.1:443", "vless", "R1", "1.1.1.1", "1.1.1.1", 443, "ws", "tls", False,
            "xray", "a.json", "p1", "8.8.4.4", "DE", "FRA", 20.0, 45.0, None, "t", 0,
            scan_route=ScanRoute.IRAN.value, has_finalmask=False, dpi_cut_passed=0, dpi_status="dpi_cut",
        )
        await db.add_healthy(hp_l1)
        await db.flush_all()

        # Simulate L3 FinalMask revival on SAME run_id & canonical_hash!
        hp_l3 = HealthyProxyRecord(
            "h_m5", "vless://u@1.1.1.1:443", "vless", "R1 [Fragment]", "1.1.1.1", "1.1.1.1", 443, "ws", "tls", False,
            "xray", "a.json", "p1", "8.8.4.4", "DE", "FRA", 20.0, 50.0, None, "t", 5,
            scan_route=ScanRoute.IRAN_FRAGMENT.value, has_finalmask=True, dpi_cut_passed=None, dpi_status="",
        )
        await db.add_healthy(hp_l3)
        await db.flush_all()

        conn = sqlite3.connect(str(cfg.db_path))
        row = conn.execute(
            "SELECT scan_route, has_finalmask, rescue_pass, dpi_cut_passed, dpi_status FROM healthy_proxies WHERE run_id=? AND canonical_hash='h_m5'",
            (r1,),
        ).fetchone()
        conn.close()
        assert row == ("Iran-Fragment", 1, 5, None, ""), f"M-5 failed: stale columns not updated/reset: {row}"

        # Mark run 1 finished, then create an EMPTY unfinished run 2 (e.g. abrupt crash before any scan)
        from models.schemas import ScanRunStats
        await db.update_run_stats(ScanRunStats(run_id=r1, finalmask_rescued_count=1), finished=True)
        await db.start_run("in.txt", "a.json", "26.11.9", "1.14")  # run 2 left unfinished & EMPTY!

        resumed = await db.get_previously_scanned_hashes(mode="all", ttl_hours=24.0)
        assert "h_m5" in resumed, f"H-5 failed: empty unfinished run locked --resume to empty set! resumed={resumed}"
        await db.close()
        print("[OK] M-5 (ON CONFLICT updates has_finalmask/rescue_pass & resets dpi_cut on route change) & H-5 (empty unfinished run ignored) PASSED!")


async def test_h4_ext_and_m6_and_m7() -> None:
    """H-4 ext (measure_post_checks safe on PortPool exhaustion), M-6 (deferred poison cache DB writes), M-7 (LiveExporter.dropped)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "h4m6.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")

        class _ExhaustedPool(PortPool):
            async def acquire(self) -> int:
                raise RuntimeError("No free local TCP ports")

        class _DummyXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return False, "bad"
            async def start_batch(self, *a, **kw): raise RuntimeError("should not be reached")
            async def stop_instance(self, h): return None

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, _ExhaustedPool(28350, 28355), _DummyXray(), _NoSb())

        # H-4 ext: measure_post_checks must NOT crash when PortPool raises RuntimeError!
        r_ok = _mk_rec("mp1")
        post_res = await hs.measure_post_checks([r_ok], run_warm_ping=True, run_anti_dpi=True)
        assert post_res.batch_errors == 1 and "mp1" in post_res.indeterminate_hashes, f"H-4 ext failed: {post_res}"

        # M-6: pre-seed _poison_cache for r_p, scan with defer_failure_db_writes=True -> scan_failures must remain EMPTY!
        r_p = _mk_rec("mp_poison")
        hs._poison_cache[CoreEngine.XRAY].add(("mp_poison", "udp=0|dns=0|up=0|fm=0"))
        await hs.scan_records(
            [r_p], timeout_sec=1.0, limiter=AdaptiveConcurrencyLimiter(10, 5, 20),
            rescue_pass=0, defer_failure_db_writes=True,
        )
        live.close()
        assert live.dropped == 0
        await db.close()

        conn = sqlite3.connect(str(cfg.db_path))
        cnt = conn.execute("SELECT COUNT(*) FROM scan_failures WHERE canonical_hash='mp_poison'").fetchone()[0]
        conn.close()
        assert cnt == 0, f"M-6 failed: deferred poison cache hit wrote {cnt} row(s) to scan_failures!"
        print("[OK] H-4 ext (measure_post_checks PortPool safe), M-6 (deferred poison cache), M-7 (LiveExporter.dropped) PASSED!")


async def test_h2_ext_and_h5_strict_anti_leak() -> None:
    """H-2 ext (stale finalmask_ready.json removed on empty success) & H-5 ext (--strict-anti-leak marks run finished)."""
    import main as main_mod

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=a.ex.com#N1\n", encoding="utf-8")
        out_dir = td_p / "out"; out_dir.mkdir()
        (out_dir / "finalmask_ready.json").write_text('{"outbounds":[{"tag":"stale"}]}', encoding="utf-8")

        o_ver, o_hip, o_xr, o_sb, o_bc = (
            main_mod.detect_core_versions, main_mod.detect_host_public_ips,
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod._build_config,
        )
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _empty_hip(*a, **kw): return frozenset()
        main_mod.detect_host_public_ips = _empty_hip

        ns_strict = argparse.Namespace(
            input=in_f, output_dir=out_dir, json_out=None, db=None,
            xray=fake_xray, singbox=td_p / "missing-sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None, no_preflight=True,
            no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=True,
            no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, use_204_gate=False, no_204_gate=False, retain_runs=20,
            fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=True, require_verified_ip=False,
            calibrate_gold=0,
        )
        try:
            rc_s = await main_mod.run_pipeline(ns_strict)
        finally:
            main_mod.detect_core_versions, main_mod.detect_host_public_ips = o_ver, o_hip
        assert rc_s == 1
        conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
        fin_s = conn.execute("SELECT finished_at FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone()[0]
        conn.close()
        assert fin_s is not None, "H-5 ext failed: --strict-anti-leak left scan_runs.finished_at NULL!"

        # Now run a normal successful scan with no FinalMask outbounds -> stale finalmask_ready.json must be removed!
        async def mock_503(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(mock_503, "127.0.0.1", 0)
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

        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _ok_hip
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _MS

        def _cbc(ns):
            cfg, up = o_bc(ns)
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ()
            cfg.enable_isp_preflight = False
            cfg.enable_clean_cf_revival = False
            cfg.enable_finalmask_rescue = False
            cfg.enable_tcp_precheck = False
            cfg.enable_ip_quality_check = False
            return cfg, up
        main_mod._build_config = _cbc

        ns_ok = argparse.Namespace(**{**vars(ns_strict), "strict_anti_leak": False})
        try:
            rc_ok = await main_mod.run_pipeline(ns_ok)
        finally:
            main_mod.detect_core_versions, main_mod.detect_host_public_ips = o_ver, o_hip
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod._build_config = o_xr, o_sb, o_bc
            srv.close(); await srv.wait_closed()

        assert rc_ok == 0
        assert not (out_dir / "finalmask_ready.json").exists(), "H-2 ext failed: stale finalmask_ready.json was not removed!"
        print("[OK] H-5 ext (--strict-anti-leak closes run) & H-2 ext (stale finalmask_ready.json removed) PASSED!")


async def test_opt6_doh_chunked_and_tcp_nodelay() -> None:
    """OPT-6 (multi-chunk DoH JSON decoded cleanly without O(N^2)) & TCP_NODELAY applied on loopback socket."""
    async def mock_chunked_doh(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            payload = json.dumps({
                "Status": 0,
                "Answer": [{"name": "chunked.ex.com", "type": 1, "TTL": 300, "data": "1.1.1.1"}],
            }).encode()
            mid = len(payload) // 2
            c1 = f"{mid:x}\r\n".encode() + payload[:mid] + b"\r\n"
            c2 = f"{len(payload) - mid:x}\r\n".encode() + payload[mid:] + b"\r\n0\r\n\r\n"
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + c1)
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(c2)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_chunked_doh, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    cfg = AppConfig()
    cfg.doh_endpoints = (f"http://127.0.0.1:{port}/dns-query",)
    rec = _mk_rec("hck", "chunked.ex.com")
    rec.resolved_ip = ""
    dres = await run_dns_precheck([rec], cfg)
    assert rec.resolved_ip == "1.1.1.1" and dres.resolved_domains == 1

    # Verify set_tcp_nodelay enables TCP_NODELAY on a real local asyncio transport
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_connection(asyncio.Protocol, "127.0.0.1", port)
    set_tcp_nodelay(transport)
    sock = transport.get_extra_info("socket")
    nodelay_val = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
    transport.close()
    srv.close(); await srv.wait_closed()
    assert nodelay_val != 0, f"TCP_NODELAY not set: {nodelay_val}"
    print("[OK] OPT-6 (multi-chunk DoH decoding) & TCP_NODELAY on loopback socket PASSED!")


def main() -> None:
    asyncio.run(test_c3_and_opt7_poison_isolator_and_port_retry())
    asyncio.run(test_m5_and_h5_sqlite_conflict_and_resume())
    asyncio.run(test_h4_ext_and_m6_and_m7())
    asyncio.run(test_h2_ext_and_h5_strict_anti_leak())
    asyncio.run(test_opt6_doh_chunked_and_tcp_nodelay())
    print("\n[ALL PASS] v20 complete regression suite (C-3, OPT-7, M-5, H-4-ext, H-2-ext, H-5-ext, M-6, M-7, OPT-6, TCP_NODELAY) PASSED!")


if __name__ == "__main__":
    main()
