"""Standalone regression test suite for xray_proxy_engine v22
(D-1/O-1, D-2, D-3, D-4, D-5, D-6/O-2, D-7, D-8, O-3, O-6, O-7).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v22_fixes.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from cores.singbox_runner import SingBoxRunner
from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass
from precheck import tcp_precheck as tp_mod
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner
from scanner.ip_prober import IpProber, _make_basic_auth_header
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils import isp_tuner as it_mod
from utils.port_pool import PortPool
from utils.win_job import cleanup_stale_runtime_dir


def _mk_rec(
    h: str,
    *,
    host: str = "8.8.8.8",
    port: int = 443,
    protocol: str = "vless",
    transport: str = "ws",
    core: CoreEngine = CoreEngine.XRAY,
    tcp_ms: float | None = 20.0,
    raw_uri: str | None = None,
    runtime_outbound: dict | None = None,
) -> ProxyRecord:
    uri = raw_uri or f"vless://11111111-2222-3333-4444-555555555555@{host}:{port}?type={transport}&security=tls&sni=a.ex.com#{h}"
    ob = runtime_outbound if runtime_outbound is not None else {"tag": f"p_{h}", "protocol": protocol, "settings": {}}
    return ProxyRecord(
        h, uri, protocol, f"R_{h}", host, port, transport, "tls",
        TransportLayer.TCP, False, core, f"p_{h}", "empty.json",
        resolved_ip=host, tcp_ms=tcp_ms, runtime_outbound=ob,
    )


class _NoSb(CoreRunnerBase):
    engine = CoreEngine.SINGBOX
    def is_available(self): return False
    async def validate_config_bytes(self, b): return False, ""
    async def start_batch(self, *a, **kw): raise RuntimeError()
    async def stop_instance(self, h): return None


async def test_d1_streaming_priority_tuple_order() -> None:
    """D-1 / O-1: Streaming PriorityQueue prioritizes 3 latency buckets (fast before slow) while preserving IP interleaving."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "d1.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.xray_instances = 1
        cfg.batch_size_per_core = 1
        cfg.stream_min_batch_size = 1
        cfg.stream_fill_max_wait_sec = 0.05
        cfg.enable_anti_hammer_shuffle = True
        cfg.enable_smart_order = False

        seen_order: list[tuple[str, float]] = []

        class _CaptureXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                for r, _ in items:
                    seen_order.append((r.resolved_ip, float(r.tcp_ms or 0.0)))
                raise RuntimeError("stop_after_capture")
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28400, 28430), _CaptureXray(), _NoSb())

        # Scenario 1: Same IP, alternating slow (900ms) and fast (5ms) emitted together
        # Pause worker on first batch so all remaining items sit in PriorityQueue before pop!
        gate = asyncio.Event()
        orig_exec = hs._execute_single_batch

        async def _gated_exec(**kw):
            await gate.wait()
            for r in kw["batch"]:
                seen_order.append((r.resolved_ip, float(r.tcp_ms or 0.0)))

        hs._execute_single_batch = _gated_exec  # type: ignore[method-assign]

        recs_same_ip = [
            _mk_rec("s1", host="1.2.3.4", tcp_ms=900.0),
            _mk_rec("f1", host="1.2.3.4", tcp_ms=5.0),
            _mk_rec("s2", host="1.2.3.4", tcp_ms=900.0),
            _mk_rec("f2", host="1.2.3.4", tcp_ms=5.0),
            _mk_rec("s3", host="1.2.3.4", tcp_ms=900.0),
            _mk_rec("f3", host="1.2.3.4", tcp_ms=5.0),
        ]

        async def _prod1(on_ready):
            await on_ready(recs_same_ip)
            await asyncio.sleep(0.02)
            gate.set()
            return "ok"

        await hs.run_streaming_scan(
            timeout_sec=1.0,
            limiter=AdaptiveConcurrencyLimiter(10, 5, 20),
            producer_coro_factory=_prod1,
        )
        ms_seq = [ms for _, ms in seen_order]
        # First item might be popped immediately on first put, or all 6 ordered: at minimum remaining 5 must have all fast before slow!
        # Wait: _on_records_ready runs synchronously before awaiting q.put for all 6 since maxsize >> 6, so all 6 are in q before worker wakes up!
        assert ms_seq == [5.0, 5.0, 5.0, 900.0, 900.0, 900.0], f"D-1 failed: got {ms_seq}"

        # Scenario 2: Two distinct IPs in SAME fast bucket -> IP anti-hammering interleaving preserved!
        seen_order.clear()
        gate.clear()
        recs_two_ips = [
            _mk_rec("a1", host="1.1.1.1", tcp_ms=10.0),
            _mk_rec("a2", host="1.1.1.1", tcp_ms=10.0),
            _mk_rec("b1", host="2.2.2.2", tcp_ms=10.0),
            _mk_rec("b2", host="2.2.2.2", tcp_ms=10.0),
        ]

        async def _prod2(on_ready):
            await on_ready(recs_two_ips)
            await asyncio.sleep(0.02)
            gate.set()
            return "ok"

        await hs.run_streaming_scan(
            timeout_sec=1.0,
            limiter=AdaptiveConcurrencyLimiter(10, 5, 20),
            producer_coro_factory=_prod2,
        )
        ip_seq = [ip for ip, _ in seen_order]
        assert ip_seq == ["1.1.1.1", "2.2.2.2", "1.1.1.1", "2.2.2.2"], f"D-1 IP interleave broken: got {ip_seq}"

        hs._execute_single_batch = orig_exec  # type: ignore[method-assign]
        live.close(); await db.close()
    print("[OK] D-1 / O-1 (Streaming 3-bucket latency priority + IP anti-hammering preserved) PASSED!")


async def test_d5_alt_ip_revival_uses_pass2_timeout() -> None:
    """D-5: Alt-IP revival in run_tcp_precheck must use effective_p2_timeout (5.0s), not Pass 1 (3.2s)."""
    recorded_alt_timeouts: list[float] = []
    orig_probe = tp_mod.probe_tcp_once

    async def _mock_probe(ip: str, port: int, timeout: float):
        if ip == "8.8.8.8":
            return "timeout", None, "timeout"
        if ip == "8.8.4.4":
            recorded_alt_timeouts.append(timeout)
            return "alive", 120.0, ""
        return "timeout", None, "timeout"

    tp_mod.probe_tcp_once = _mock_probe  # type: ignore[assignment]
    try:
        cfg = AppConfig()
        cfg.tcp_precheck_timeout_sec = 3.2
        cfg.tcp_rescue_timeout_sec = 5.0
        cfg.tcp_rescue_min_timeout_sec = 3.5
        cfg.enable_subnet_24_quarantine = False

        rec = _mk_rec("alt1", host="multi.example.com", tcp_ms=None)
        rec.resolved_ip = "8.8.8.8"
        rec.resolved_ips = ("8.8.8.8", "8.8.4.4")

        res = await tp_mod.run_tcp_precheck([rec], cfg)
        assert recorded_alt_timeouts == [5.0], f"D-5 failed: alt-IP revival used timeout {recorded_alt_timeouts} (expected [5.0])"
        assert len(res.passed_records) == 1 and res.passed_records[0].resolved_ip == "8.8.4.4"
    finally:
        tp_mod.probe_tcp_once = orig_probe  # type: ignore[assignment]
    print("[OK] D-5 (Alt-IP revival uses effective_p2_timeout=5.0s instead of 3.2s) PASSED!")


async def test_d6_warm_ping_http_endpoint() -> None:
    """D-6 / O-2: probe_warm_ping prefers plain HTTP 204 endpoint over HTTPS (no TLS handshake)."""
    connect_targets: list[str] = []

    async def mock_http_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await reader.readuntil(b"\r\n\r\n")
            first = hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            parts = first.split(" ")
            if len(parts) >= 2:
                connect_targets.append(parts[1])
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            for i in range(4):
                try:
                    await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=1.0)
                except Exception:
                    break
                conn_hdr = b"close" if i == 3 else b"keep-alive"
                writer.write(b"HTTP/1.1 204 No Content\r\nServer: cloudflare\r\nConnection: " + conn_hdr + b"\r\n\r\n")
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_http_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.connectivity_204_urls = (
            "https://www.gstatic.com/generate_204",
            "http://cp.cloudflare.com/generate_204",
        )
        prober = IpProber(cfg)
        w_ms = await prober.probe_warm_ping(port=port, username="u1", password="p1", timeout_sec=2.0, samples=3)
        assert w_ms is not None and w_ms > 0, f"D-6 failed: warm ping returned {w_ms}"
        assert connect_targets == ["cp.cloudflare.com:80"], f"D-6 failed: expected HTTP host:80, got {connect_targets}"
    finally:
        srv.close(); await srv.wait_closed()
    print(f"[OK] D-6 / O-2 (Warm Ping selects HTTP host:80 without TLS: {w_ms}ms) PASSED!")


def test_d2_deprecated_transport_honest_failure() -> None:
    """D-2: When sing-box is missing, h2/http & quic records must fail with singbox_binary_not_found, while ws falls back to Xray."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "d2.db"

        class _OkXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        hs = HealthScanner(cfg, SQLiteManager(cfg), LiveExporter(td_p / "l.txt", td_p / "l.jsonl"), PortPool(28440, 28450), _OkXray(), _NoSb())
        ov: dict[str, dict] = {}

        rec_h2 = _mk_rec("h2r", transport="http", core=CoreEngine.SINGBOX)
        eng_h2, r_h2, fail_h2 = hs._route_single_record(rec_h2, ov)
        assert eng_h2 is None and r_h2 is None and fail_h2 is not None
        assert fail_h2.triage_reason == "singbox_binary_not_found" and "transport=http" in fail_h2.last_error

        rec_quic = _mk_rec("qr", transport="quic", core=CoreEngine.SINGBOX)
        eng_q, r_q, fail_q = hs._route_single_record(rec_quic, ov)
        assert eng_q is None and r_q is None and fail_q is not None
        assert fail_q.triage_reason == "singbox_binary_not_found" and "transport=quic" in fail_q.last_error

        rec_ws = _mk_rec("wsr", transport="ws", core=CoreEngine.SINGBOX)
        eng_ws, r_ws, fail_ws = hs._route_single_record(rec_ws, ov)
        assert eng_ws == CoreEngine.XRAY and r_ws is not None and fail_ws is None
    print("[OK] D-2 (Deprecated Xray v26 transports h2/quic report singbox_binary_not_found; ws falls back to Xray) PASSED!")


async def test_d3_db_write_error_isolation() -> None:
    """D-3: Transient DB add_healthy exception is isolated in db_write_errors; batch & in-batch post-check still complete."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "d3.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ("http://cp.local/generate_204",)
        cfg.speed_check_urls = ("http://m1.local/bin",)
        cfg.anti_dpi_confirm_mirrors = 1

        async def mock_proxy_ok(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                first = raw.decode("ascii", errors="ignore").splitlines()[0]
                if first.startswith("CONNECT "):
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                    req1 = await reader.readuntil(b"\r\n\r\n")
                    if b"Range:" in req1:
                        writer.write(
                            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n"
                            + b"G" * 65536
                        )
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

        srv = await asyncio.start_server(mock_proxy_ok, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        class _MockXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")

        async def _broken_add_healthy(rec):
            raise sqlite3.OperationalError("database is locked")

        db.add_healthy = _broken_add_healthy  # type: ignore[method-assign]
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28460, 28490), _MockXray(), _NoSb())

        recs = [_mk_rec(f"d3_{i}") for i in range(6)]
        out = await hs.scan_records(
            recs,
            timeout_sec=2.0,
            limiter=AdaptiveConcurrencyLimiter(10, 5, 20),
            rescue_pass=0,
            run_in_batch_post_check=True,
        )
        srv.close(); await srv.wait_closed()
        live.close(); await db.close()

        assert len(out.healthy_records) == 6, f"D-3 failed: expected 6 healthy, got {len(out.healthy_records)}"
        assert out.db_write_errors == 6, f"D-3 failed: expected db_write_errors=6, got {out.db_write_errors}"
        assert len(out.rescue_timeout_queue) == 0, f"D-3 failed: rescue queue should be empty, got {len(out.rescue_timeout_queue)}"
        assert len(out.post_check_result.passed_hashes) == 6, f"D-3 failed: in-batch post-check aborted ({len(out.post_check_result.passed_hashes)}/6)"
    print("[OK] D-3 (DB write error isolated: 6/6 healthy, db_write_errors=6, full in-batch post-check, 0 rescue requeue) PASSED!")


async def test_d4_o3_measure_post_checks_build_failures_and_auth_cache() -> None:
    """D-4 (outbound build failures recorded in indeterminate_hashes) & O-3 (cached auth_header passed to both probes)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "d4o3.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")

        class _MockXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28500, 28530), _MockXray(), _NoSb())

        seen_warm_auth: list[tuple[str, str, str | None]] = []
        seen_dpi_auth: list[tuple[str, str, str | None]] = []

        async def _fake_warm(*, port, username, password, timeout_sec, samples=3, auth_header=None):
            seen_warm_auth.append((username, password, auth_header))
            return 25.0

        async def _fake_dpi(*, port, username, password, target_bytes=65536, timeout_sec=8.0, auth_header=None):
            seen_dpi_auth.append((username, password, auth_header))
            return "ok", 500.0

        hs._prober.probe_warm_ping = _fake_warm  # type: ignore[method-assign]
        hs._prober.probe_anti_dpi_cut = _fake_dpi  # type: ignore[method-assign]

        rec_good = _mk_rec("good1")
        # Unparseable URI with json_length=0 and runtime_outbound=None -> triggers build_failures in _build_items_from_mmap!
        rec_bad = ProxyRecord(
            "bad_build", "not-a-valid-uri", "vless", "Bad", "8.8.8.8", 443, "ws", "tls",
            TransportLayer.TCP, False, CoreEngine.XRAY, "p_bad_build", "empty.json",
            resolved_ip="8.8.8.8", tcp_ms=20.0, json_offset=0, json_length=0, runtime_outbound=None,
        )

        prog_final: list[tuple[int, int]] = []
        res = await hs.measure_post_checks(
            [rec_good, rec_bad],
            run_warm_ping=True,
            run_anti_dpi=True,
            progress_callback=lambda d, t, _ok: prog_final.append((d, t)),
        )
        live.close(); await db.close()

        assert "bad_build" in res.indeterminate_hashes, f"D-4 failed: bad_build missing from {res.indeterminate_hashes}"
        assert res.batch_errors >= 1, f"D-4 failed: batch_errors={res.batch_errors}"
        assert "good1" in res.passed_hashes
        assert len(seen_warm_auth) == 1 and len(seen_dpi_auth) == 1
        u_w, p_w, ah_w = seen_warm_auth[0]
        u_d, p_d, ah_d = seen_dpi_auth[0]
        expected_ah = _make_basic_auth_header(u_w, p_w)
        assert ah_w is not None and ah_w == expected_ah and ah_d == expected_ah, f"O-3 failed: warm={ah_w!r} dpi={ah_d!r} exp={expected_ah!r}"
        assert prog_final[-1] == (2, 2), f"D-4 progress count mismatch: {prog_final}"
    print("[OK] D-4 (Outbound build failures -> indeterminate_hashes) & O-3 (cached auth_header in measure_post_checks) PASSED!")


def test_o6_cache_caps() -> None:
    """O-6: _runtime_outbounds LRU cap (min 100) and _poison_cache overflow reset."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "o6.db"
        cfg.scanner_cache_max_entries = 100

        class _DummyX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        hs = HealthScanner(cfg, SQLiteManager(cfg), LiveExporter(td_p / "l.txt", td_p / "l.jsonl"), PortPool(28540, 28550), _DummyX(), _NoSb())
        assert hs._cache_max_entries == 100

        # Insert 100 entries, touch k_0 (LRU refresh), then insert 5 more -> k_0 stays, k_1..k_5 evicted!
        for i in range(100):
            hs._cache_put_outbound(f"k_{i}", {"i": i})
        assert hs._cache_get_outbound("k_0") == {"i": 0}
        for i in range(100, 105):
            hs._cache_put_outbound(f"k_{i}", {"i": i})

        assert len(hs._runtime_outbounds) == 100, f"O-6 failed: len={len(hs._runtime_outbounds)}"
        assert "k_0" in hs._runtime_outbounds, "O-6 LRU failed: recently accessed k_0 was evicted!"
        assert "k_1" not in hs._runtime_outbounds and "k_5" not in hs._runtime_outbounds

        # Poison cache cap & overflow clear
        for i in range(105):
            hs._poison_cache_add(CoreEngine.XRAY, (f"ph_{i}", "ctx"))
        assert len(hs._poison_cache[CoreEngine.XRAY]) <= 100
        assert ("ph_104", "ctx") in hs._poison_cache[CoreEngine.XRAY]
    print("[OK] O-6 (LRU cap on _runtime_outbounds & bounded _poison_cache with set interface) PASSED!")


async def test_o7_probe_budget_reserve_for_second_attempt() -> None:
    """O-7: Non-rescue first attempt gets <=70% of remaining budget (~3.85s for 5.5s budget) so attempt 2 runs & succeeds."""
    cfg = AppConfig()
    cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
    cfg.fast_probe_urls = ("http://t2.local/",)
    prober = IpProber(cfg)

    seen_timeouts: list[float] = []

    async def _mock_dispatch(*, port, auth_header, target, timeout_sec):
        seen_timeouts.append(timeout_sec)
        if len(seen_timeouts) == 1:
            return 503, b"Service Unavailable", 200.0, "", None, True
        return 200, b"8.8.4.4\n", 150.0, "", None, True

    prober._dispatch_request = _mock_dispatch  # type: ignore[method-assign]
    rec = _mk_rec("o7")
    out = await prober.probe_proxy(port=21000, username="u", password="p", record=rec, timeout_sec=4.5)
    assert out.triage == TriageClass.ALIVE and out.exit_ipv4 == "8.8.4.4", f"O-7 failed: {out}"
    assert len(seen_timeouts) == 2, f"O-7 failed: expected 2 attempts, got {seen_timeouts}"
    assert 3.7 <= seen_timeouts[0] <= 3.95, f"O-7 failed: first attempt got {seen_timeouts[0]}s (expected ~3.85s)"
    print(f"[OK] O-7 (Non-rescue attempt 1 capped at {seen_timeouts[0]}s; attempt 2 succeeded -> ALIVE) PASSED!")


async def test_d7_isp_tuner_priority_and_job_guard() -> None:
    """D-7: _test_dpi_profile_via_xray uses build_subprocess_creationflags and WindowsJobGuard.assign_pid."""
    captured: dict[str, object] = {}

    class _FakeStdin:
        def write(self, data): pass
        async def drain(self): pass
        def close(self): pass

    class _FakeProc:
        pid = 424242
        returncode = 0
        stdin = _FakeStdin()

    class _FakeGuard:
        def assign_pid(self, pid: int) -> bool:
            captured["assigned_pid"] = pid
            return True

    def _fake_flags(below_normal: bool = True) -> int:
        captured["below_normal_arg"] = below_normal
        return 0x08004000

    async def _fake_exec(*args, **kwargs):
        captured["creationflags"] = kwargs.get("creationflags")
        return _FakeProc()

    orig_flags = it_mod.build_subprocess_creationflags
    orig_guard = it_mod.get_windows_job_guard
    orig_exec = asyncio.create_subprocess_exec
    import cores.base_runner as br_mod
    orig_ready = br_mod.wait_local_port_ready
    orig_term = br_mod.terminate_process_cleanly

    async def _fake_ready(*a, **kw): return False
    async def _fake_term(*a, **kw): return None

    it_mod.build_subprocess_creationflags = _fake_flags  # type: ignore[assignment]
    it_mod.get_windows_job_guard = lambda: _FakeGuard()  # type: ignore[assignment]
    asyncio.create_subprocess_exec = _fake_exec  # type: ignore[assignment]
    br_mod.wait_local_port_ready = _fake_ready  # type: ignore[assignment]
    br_mod.terminate_process_cleanly = _fake_term  # type: ignore[assignment]

    try:
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            cfg.xray_bin = Path(td) / "xray.exe"
            cfg.xray_bin.write_bytes(b"mock")
            cfg.below_normal_core_priority = True
            await it_mod._test_dpi_profile_via_xray(it_mod.DEFAULT_DPI_PROFILES[0], cfg, PortPool(28560, 28570))
    finally:
        it_mod.build_subprocess_creationflags = orig_flags  # type: ignore[assignment]
        it_mod.get_windows_job_guard = orig_guard  # type: ignore[assignment]
        asyncio.create_subprocess_exec = orig_exec  # type: ignore[assignment]
        br_mod.wait_local_port_ready = orig_ready  # type: ignore[assignment]
        br_mod.terminate_process_cleanly = orig_term  # type: ignore[assignment]

    assert captured.get("below_normal_arg") is True, f"D-7 failed: {captured}"
    assert captured.get("creationflags") == 0x08004000, f"D-7 failed: {captured}"
    assert captured.get("assigned_pid") == 424242, f"D-7 failed: {captured}"
    print("[OK] D-7 (isp_tuner calibration process uses BELOW_NORMAL creationflags & WindowsJobGuard.assign_pid) PASSED!")


def test_d8_runtime_sb_cleanup_mtime_gate() -> None:
    """D-8: cleanup_stale_runtime_dir only deletes .json files older than max_age_sec (30m), keeping fresh live files."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        rt_dir = td_p / ".runtime_sb"
        rt_dir.mkdir()
        fresh_f = rt_dir / "run_live_fresh.json"
        stale_f = rt_dir / "run_old_stale.json"
        fresh_f.write_text("{}", encoding="utf-8")
        stale_f.write_text("{}", encoding="utf-8")
        old_ts = time.time() - 3600.0  # 1 hour old
        os.utime(stale_f, (old_ts, old_ts))

        removed = cleanup_stale_runtime_dir(rt_dir)
        assert removed == 1, f"D-8 failed: expected 1 stale file removed, got {removed}"
        assert not stale_f.exists(), "D-8 failed: stale file was not deleted"
        assert fresh_f.exists(), "D-8 failed: fresh live file was wrongly deleted!"

        # Constructing SingBoxRunner must ALSO preserve fresh_f!
        cfg = AppConfig()
        cfg.output_dir = td_p
        _ = SingBoxRunner(cfg)
        assert fresh_f.exists(), "D-8 failed: SingBoxRunner.__init__ deleted fresh runtime config!"
    print("[OK] D-8 (mtime-gated cleanup_stale_runtime_dir removes 1h stale file & preserves fresh live file) PASSED!")


def main() -> None:
    asyncio.run(test_d1_streaming_priority_tuple_order())
    asyncio.run(test_d5_alt_ip_revival_uses_pass2_timeout())
    asyncio.run(test_d6_warm_ping_http_endpoint())
    test_d2_deprecated_transport_honest_failure()
    asyncio.run(test_d3_db_write_error_isolation())
    asyncio.run(test_d4_o3_measure_post_checks_build_failures_and_auth_cache())
    test_o6_cache_caps()
    asyncio.run(test_o7_probe_budget_reserve_for_second_attempt())
    asyncio.run(test_d7_isp_tuner_priority_and_job_guard())
    test_d8_runtime_sb_cleanup_mtime_gate()
    print("\n[ALL PASS] v22 complete fix regression suite (all 11 fixes in 10 test functions) PASSED!")


if __name__ == "__main__":
    main()
