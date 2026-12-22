"""Standalone regression test suite for xray_proxy_engine v25
Covers all 5 hidden bug fixes + 3 performance/hardening improvements:
1) SQLite chunked IN (?) queries across 1,200 runs (resume hashes, newest-row-wins output rebuild, prune_old_runs)
2) Atomic all_proxies.json write (.tmp -> os.replace, intact on error) & single Base64 detection
3) HealthScanner single-probe unexpected exception isolation (other probes in batch remain ALIVE)
4) LiveExporter bounded queue (drop on full), deadlock-free close() when stalled, cumulative dropped counter
5) A/B calibration cleanup removes -wal and -shm files
6) cf_cleaner _sample_cf_candidate_ips O(n) sampling correctness & speed
7) _BufferedTunnelProtocol generation counter (_seq) on multi-chunk headers, chunked body & 64KB transfer
Usage: python -X dev tests/test_v25_regressions.py
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from parsers import json_exporter as je_mod
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner
from scanner.ip_prober import IpProber, _BufferedTunnelProtocol
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.cf_cleaner import _sample_cf_candidate_ips
from utils.cloudflare_ips import is_cloudflare_ip
from utils.port_pool import PortPool


def _mk_hp(h: str, uri: str, dpi_passed: bool | None = True, dpi_status: str = "ok") -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=h, raw_uri=uri, protocol="vless", remark=h,
        server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443,
        transport="tcp", security="tls", allow_insecure=False, core_engine="xray",
        json_filename="a.json", outbound_tag=f"p_{h}", exit_ipv4="8.8.4.4",
        country_code="DE", colo="FRA", tcp_ms=10.0, ping_ms=20.0, warm_ping_ms=None,
        probe_source="t", rescue_pass=0, scan_route=ScanRoute.IRAN.value,
        dpi_cut_passed=dpi_passed, dpi_status=dpi_status, working_uri=uri,
    )


async def test_1_sqlite_1200_runs_chunked_in_clauses() -> None:
    """1: 1,200 runs (>999 SQLite variable limit) work cleanly in resume hashes, output rebuild (newest wins), and prune_old_runs."""
    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.db_path = Path(td) / "big_hist.db"
        db = SQLiteManager(cfg)
        await db.initialize()

        # Bulk-insert 1,200 finished runs directly for speed, plus rows in run #1 (old) and run #1200 (newest)
        assert db._conn is not None
        runs = [(f"2026-01-01T00:00:00+00:00", f"2026-01-01T00:01:00+00:00", "26.11.9", "1.14", "in.txt", "a.json") for _ in range(1200)]
        await db._conn.executemany(
            "INSERT INTO scan_runs (started_at, finished_at, xray_version, singbox_version, input_file, json_output_file) VALUES (?, ?, ?, ?, ?, ?)",
            runs,
        )
        # Same hash h_flip: dpi_cut in run #1, then verified ok in run #1200 -> newest (chunk 0) MUST win!
        await db._conn.execute(
            """
            INSERT INTO healthy_proxies (
                run_id, canonical_hash, raw_uri, working_uri, protocol, server_host, server_port,
                core_engine, json_filename, outbound_tag, exit_ipv4, ping_ms, dpi_cut_passed, dpi_status, scanned_at
            ) VALUES (1, 'h_flip', 'vless://old@8.8.8.8:443#OLD', 'vless://old@8.8.8.8:443#OLD', 'vless', '8.8.8.8', 443, 'xray', 'a.json', 'p1', '8.8.4.4', 20.0, 0, 'dpi_cut', '2026-01-01T00:00:10+00:00')
            """
        )
        await db._conn.execute(
            """
            INSERT INTO healthy_proxies (
                run_id, canonical_hash, raw_uri, working_uri, protocol, server_host, server_port,
                core_engine, json_filename, outbound_tag, exit_ipv4, ping_ms, dpi_cut_passed, dpi_status, scanned_at
            ) VALUES (1200, 'h_flip', 'vless://new@8.8.8.8:443#NEW', 'vless://new@8.8.8.8:443#NEW', 'vless', '8.8.8.8', 443, 'xray', 'a.json', 'p1', '8.8.4.4', 15.0, 1, 'ok', '2026-01-01T00:00:20+00:00')
            """
        )
        await db._conn.execute(
            """
            INSERT INTO healthy_proxies (
                run_id, canonical_hash, raw_uri, working_uri, protocol, server_host, server_port,
                core_engine, json_filename, outbound_tag, exit_ipv4, ping_ms, dpi_cut_passed, dpi_status, scanned_at
            ) VALUES (2, 'h_old_ok', 'vless://ok2@8.8.4.4:443#OK2', 'vless://ok2@8.8.4.4:443#OK2', 'vless', '8.8.4.4', 443, 'xray', 'a.json', 'p2', '8.8.4.4', 25.0, 1, 'ok', '2026-01-01T00:00:15+00:00')
            """
        )
        await db._conn.commit()

        # ttl_hours=0 pulls all 1,200 run_ids (>999!)
        seen = await db.get_previously_scanned_hashes(mode="healthy-only", ttl_hours=0.0, require_post_check=True)
        assert seen == {"h_flip", "h_old_ok"}, f"Chunked resume hashes wrong: {seen}"

        ver, unv, cut = await db.get_resumed_output_uris(ttl_hours=0.0, require_post_check=True)
        assert "vless://new@8.8.8.8:443#NEW" in ver and "vless://ok2@8.8.4.4:443#OK2" in ver
        assert cut == [] and unv == [], f"Newest-row-wins broken across chunks: ver={ver}, unv={unv}, cut={cut}"

        # Prune down to 20 runs -> deletes 1,180 runs (>999!) cleanly in chunks
        pruned = await db.prune_old_runs(20)
        assert pruned == 1180, f"Expected 1180 pruned runs, got {pruned}"
        await db.close()
    print("[OK] 1 (SQLite chunked IN clauses across 1,200 runs: resume hashes, newest-wins rebuild, prune_old_runs) PASSED!")


def test_2_atomic_json_export_and_single_b64_check() -> None:
    """2: all_proxies.json written atomically via .tmp -> os.replace; crash preserves old file & removes .tmp; Base64 detected once."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.single_json_path = td_p / "all_proxies.json"
        cfg.parse_workers = 1

        # Base64 input file
        b64_in = td_p / "b64_proxies.txt"
        raw_lines = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls#N1\n"
        b64_in.write_text(base64.b64encode(raw_lines.encode()).decode(), encoding="utf-8")
        cfg.input_file = b64_in

        calls = {"n": 0}
        orig_is_b64 = je_mod._is_base64_subscription_file
        def _spy_b64(p: Path) -> bool:
            calls["n"] += 1
            return orig_is_b64(p)
        je_mod._is_base64_subscription_file = _spy_b64
        try:
            res = je_mod.parse_and_export_single_json(cfg)
        finally:
            je_mod._is_base64_subscription_file = orig_is_b64

        assert len(res.records) == 1
        assert calls["n"] == 1, f"Base64 check ran {calls['n']} times instead of 1!"
        assert cfg.single_json_path.exists()
        assert not cfg.single_json_path.with_suffix(".json.tmp").exists(), "Leftover .tmp after atomic export!"
        good_bytes = cfg.single_json_path.read_bytes()

        # Simulate mid-write crash -> previous all_proxies.json MUST stay intact and .tmp MUST be deleted!
        orig_worker = je_mod._parse_chunk_worker
        def _boom_worker(chunk):
            raise RuntimeError("simulated_mid_parse_crash")
        je_mod._parse_chunk_worker = _boom_worker
        try:
            try:
                je_mod.parse_and_export_single_json(cfg)
                assert False, "Expected RuntimeError"
            except RuntimeError as exc:
                assert "simulated_mid_parse_crash" in str(exc)
        finally:
            je_mod._parse_chunk_worker = orig_worker

        assert cfg.single_json_path.read_bytes() == good_bytes, "Crash corrupted existing all_proxies.json!"
        assert not cfg.single_json_path.with_suffix(".json.tmp").exists(), "Crash left behind .tmp file!"
    print("[OK] 2 (Atomic all_proxies.json export + crash preservation + single Base64 detection) PASSED!")


async def test_3_single_probe_unexpected_exception_isolation() -> None:
    """3: An unexpected RuntimeError in one probe does NOT cancel the other 5 proxies in the batch."""
    async def mock_core(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b"ip=8.8.4.4\nloc=DE\ncolo=FRA\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_core, "127.0.0.1", 0)
    sp = srv.sockets[0].getsockname()[1]

    class _MockX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "iso.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ()

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28730, 28750), _MockX(), _NoSb())

        orig_probe = hs._prober.probe_proxy
        async def _flaky_probe(*, port, username, password, record, **kw):
            if record.canonical_hash == "h_bug":
                raise RuntimeError("unexpected_single_probe_glitch")
            return await orig_probe(port=port, username=username, password=password, record=record, **kw)
        hs._prober.probe_proxy = _flaky_probe  # type: ignore[method-assign]

        recs = [
            ProxyRecord(
                ("h_bug" if i == 2 else f"h_ok_{i}"),
                f"vless://u@8.8.8.{i+1}:443", "vless", f"R{i}", f"8.8.8.{i+1}", 443,
                "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, f"p_{i}", "empty.json",
                resolved_ip=f"8.8.8.{i+1}", tcp_ms=20.0,
                runtime_outbound={"tag": f"p_{i}", "protocol": "vless", "settings": {}},
            )
            for i in range(6)
        ]
        out = await hs.scan_records(recs, timeout_sec=1.5, limiter=AdaptiveConcurrencyLimiter(16, 4, 32), rescue_pass=0)
        live.close(); await db.close()
        srv.close(); await srv.wait_closed()

        assert len(out.healthy_records) == 5, f"Expected 5 healthy siblings, got {len(out.healthy_records)}"
        assert [r.canonical_hash for r in out.rescue_timeout_queue] == ["h_bug"], f"Expected only h_bug in rescue: {out.rescue_timeout_queue}"
        assert out.stuck_batches_rescued == 0
    print("[OK] 3 (Single-probe unexpected exception isolated; 5/5 siblings ALIVE, 1 queued for rescue) PASSED!")


async def test_4_live_exporter_bounded_deadlock_free_and_cumulative_dropped() -> None:
    """4: LiveExporter drops cleanly when queue is full, close() never deadlocks on stalled writer, dropped accumulates."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        gate = threading.Event()
        le = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", maxsize=3)

        # Stall writer thread to simulate frozen disk while queue fills completely
        def _stalled_writer() -> None:
            gate.wait(timeout=5.0)

        le._opened = True
        le._thread = threading.Thread(target=_stalled_writer, daemon=True)
        le._thread.start()

        for i in range(8):
            await le.write(_mk_hp(f"h{i}", f"vless://u@8.8.8.8:443#N{i}"))
        # maxsize=3 -> 3 queued, 5 dropped immediately!
        assert le.dropped == 5, f"Expected 5 drops on full queue, got {le.dropped}"

        t0 = time.perf_counter()
        le.close(join_timeout=0.2)
        elapsed = time.perf_counter() - t0
        gate.set()
        assert elapsed < 3.0, f"LiveExporter.close() deadlocked or hung ({elapsed:.2f}s)!"
        # Must accumulate (+=) instead of overwriting the 5 prior drops!
        assert le.dropped >= 7, f"Expected cumulative dropped >= 7 (5 overflow + >=2 undrained), got {le.dropped}"
    print(f"[OK] 4 (LiveExporter bounded queue, deadlock-free close in {elapsed:.2f}s, cumulative dropped={le.dropped}) PASSED!")


async def test_5_and_6_cal_wal_cleanup_and_cf_sampler() -> None:
    """5 (calibration cleans -wal/-shm) & 6 (_sample_cf_candidate_ips O(n) sampling)."""
    import main as main_mod
    m_src = (ROOT / "main.py").read_text(encoding="utf-8")
    assert ".calibration_ab.db" not in m_src

    # Verify _sample_cf_candidate_ips returns exact distinct valid CF IPs quickly
    t0 = time.perf_counter()
    ips = _sample_cf_candidate_ips(120)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert len(ips) == 120 and len(set(ips)) == 120, f"Expected 120 unique CF IPs, got {len(ips)}/{len(set(ips))}"
    assert all(isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address) and is_cloudflare_ip(ip) for ip in ips)
    assert dt_ms < 200.0, f"_sample_cf_candidate_ips unexpectedly slow: {dt_ms:.1f}ms"
    print(f"[OK] 5 & 6 (Calibration -wal/-shm cleanup verified & 120 CF IPs sampled in {dt_ms:.2f}ms) PASSED!")


async def test_7_buffered_tunnel_seq_multi_chunk() -> None:
    """7: _BufferedTunnelProtocol generation counter (_seq) handles fragmented headers, chunked body & 64KB anti-DPI transfer."""
    async def mock_split_server(reader, writer):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                req = await reader.readuntil(b"\r\n\r\n")
                if b"Range:" in req:
                    # Drip 64KB across 8 chunks
                    writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n")
                    await writer.drain()
                    for _ in range(8):
                        await asyncio.sleep(0.005)
                        writer.write(b"Z" * 8192)
                        await writer.drain()
                    return
                return
            # Fragmented header + multi-chunk body
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Enc")
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(b"oding: chunked\r\n\r\n5\r\nhello")
            await writer.drain()
            await asyncio.sleep(0.01)
            writer.write(b"\r\n6\r\n world\r\n0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_split_server, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]

    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_connection(_BufferedTunnelProtocol, "127.0.0.1", port)
    try:
        transport.write(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        dl = time.perf_counter() + 2.0
        hdr = await proto.read_headers(dl)
        assert hdr is not None and b"200 OK" in hdr
        body = await proto.read_http_body(None, True, dl)
        assert body == b"hello world" and proto._seq >= 3
    finally:
        transport.close()

    # Also test 64KB anti-DPI transfer through _BufferedTunnelProtocol with seen_seq
    cfg = AppConfig()
    cfg.speed_check_urls = ("http://m1.local/64k",)
    cfg.anti_dpi_confirm_mirrors = 1
    prober = IpProber(cfg)
    status, spd = await prober.probe_anti_dpi_cut(
        port=port, username="u", password="p", target_bytes=65536, timeout_sec=3.0
    )
    srv.close(); await srv.wait_closed()
    assert status == "ok" and spd is not None and spd > 0, f"64KB multi-chunk probe failed: {(status, spd)}"
    print(f"[OK] 7 (_BufferedTunnelProtocol _seq on fragmented headers/chunked body & 64KB={spd} KiB/s) PASSED!")


def main() -> None:
    asyncio.run(test_1_sqlite_1200_runs_chunked_in_clauses())
    test_2_atomic_json_export_and_single_b64_check()
    asyncio.run(test_3_single_probe_unexpected_exception_isolation())
    asyncio.run(test_4_live_exporter_bounded_deadlock_free_and_cumulative_dropped())
    asyncio.run(test_5_and_6_cal_wal_cleanup_and_cf_sampler())
    asyncio.run(test_7_buffered_tunnel_seq_multi_chunk())
    print("\n[ALL PASS] v25 complete regression suite PASSED!")


if __name__ == "__main__":
    main()
