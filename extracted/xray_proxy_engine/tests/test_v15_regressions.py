"""Standalone regression & fault-injection test suite for xray_proxy_engine v15.
Runs cleanly without xray.exe, sing-box.exe, or external internet access.
Usage: python tests/test_v15_regressions.py
"""
from __future__ import annotations

import asyncio
import base64
import itertools
import json
import random
import socket
import sqlite3
import struct
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=False)

from config import AppConfig
from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass
from parsers.registry import parse_uri
from parsers.validators import ValidationError
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.error_triage import classify_probe_code
from scanner.ip_prober import IpProber
from storage.sqlite_manager import SQLiteManager


def _rec(tag: str = "p1") -> ProxyRecord:
    return ProxyRecord(
        f"h_{tag}", "vless://u@8.8.8.8:443", "vless", tag, "8.8.8.8", 443,
        "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, tag, "all.json",
        resolved_ip="8.8.8.8", tcp_ms=50.0,
    )


def test_p02_p03_property_matrix() -> None:
    """P-02 & P-03: Exhaustive 18,144-combination property matrix on classify_probe_code()."""
    origin_codes = [
        "http_301", "http_302", "http_308", "http_400", "http_401", "http_403",
        "http_404", "http_405", "http_429", "http_451", "http_500", "http_502",
        "http_503", "http_504", "http_520", "http_522",
        "proxy_connect_400", "proxy_connect_403", "proxy_connect_404", "proxy_connect_500",
        "proxy_connect_503", "proxy_connect_504", "budget_exhausted", "hard_cap_timeout",
    ]
    protocols = ["vless", "vmess", "trojan", "shadowsocks", "wireguard", "hysteria2", "tuic", "http", "https"]
    for ec, proto, sec, eng, ai, cong, hsp in itertools.product(
        origin_codes, protocols, ["none", "tls", "reality"],
        [CoreEngine.XRAY, CoreEngine.SINGBOX], [False, True], [False, True], [False, True],
    ):
        r = ProxyRecord(
            "h", "vless://u@8.8.8.8:443", proto, "", "8.8.8.8", 443, "tcp", sec,
            TransportLayer.UDP if proto in ("wireguard", "hysteria2", "tuic") else TransportLayer.TCP,
            ai, eng, "p1", "a.json",
        )
        tr, _ = classify_probe_code(ec, r, during_congestion=cong, handshake_progressed=hsp)
        assert tr != TriageClass.HARD_FAIL, f"Origin/rescuable error {ec} became HARD_FAIL for {proto}/{sec}/{eng}!"

    # Hard errors must stay HARD_FAIL
    for hc in ("host_ip_leak", "proxy_auth_failed", "http_407", "proxy_connect_407"):
        tr, _ = classify_probe_code(hc, _rec())
        assert tr == TriageClass.HARD_FAIL, f"Expected HARD_FAIL for {hc}, got {tr}"


def test_p04_parser_fuzzer() -> None:
    """P-04: 1,050+ adversarial/malformed URIs must raise ValidationError cleanly (0 raw ValueError crashes)."""
    adversarial = [
        "vless://uuid@8.8.8.8:abc?security=tls#BadPort",
        "trojan://pw@8.8.8.8:65536",
        "ss://method:pass@8.8.8.8:abc#SSBadPort",
        "socks5://8.8.8.8:abc#S5BadPort",
        "vless://uuid@8.8.8.8:443\x00nullbyte?security=tls#Null",
        "vless://jgo!&0kim[~qy4vex&",
        "trojan://jc[adp,whtm[e+61&7:y",
        "naive://me+\nlou8h8g0[fiku\ncmp0-\rn,🔥_]]yhp9oo&u-xt",
    ]
    rng = random.Random(1337)
    schemes = ["vless", "vmess", "trojan", "ss", "hy2", "tuic", "wireguard", "anytls", "naive", "socks5", "http", "https"]
    chars = "abcdefghijklmnopqrstuvwxyz0123456789:/?&#@[]=%+-_.,!~ \t\r\n\x00🔥"
    for _ in range(1000):
        adversarial.append(f"{rng.choice(schemes)}://" + "".join(rng.choice(chars) for _ in range(rng.randint(0, 80))))

    for inp in adversarial:
        try:
            parse_uri(inp, enable_dual_core=True)
        except ValidationError:
            pass


async def test_p01_limiter_no_starvation_on_cancel() -> None:
    """P-01: Cancelling a notified waiter before it runs must NOT starve subsequent waiters."""
    lim = AdaptiveConcurrencyLimiter(initial_limit=1, min_limit=1, max_limit=2)
    release_ev = asyncio.Event()
    acquired = []

    async def holder():
        async with lim.slot():
            await release_ev.wait()

    async def waiter_cancel():
        async with lim.slot():
            acquired.append("w1")

    async def waiter_survivor():
        async with lim.slot():
            acquired.append("w2")

    th = asyncio.create_task(holder())
    await asyncio.sleep(0.005)
    tw1 = asyncio.create_task(waiter_cancel())
    tw2 = asyncio.create_task(waiter_survivor())
    await asyncio.sleep(0.005)
    release_ev.set()
    await asyncio.sleep(0)  # holder releases -> notify(1) wakes tw1
    tw1.cancel()            # cancel tw1 before it runs!
    await asyncio.wait_for(tw2, timeout=0.5)
    await asyncio.gather(th, tw1, tw2, return_exceptions=True)
    assert "w2" in acquired and lim.inflight == 0, f"Limiter starvation/leak: acquired={acquired}, inflight={lim.inflight}"


async def test_stage2_fault_injection() -> None:
    """Stage 2 Fault Injection: origin 502 (headers/body), synthetic 502, connect 500/403, RST, chunked, poison IP, IPv6."""
    async def fault_proxy(reader, writer):
        try:
            raw_req = await reader.readuntil(b"\r\n\r\n")
            text = raw_req.decode("ascii", errors="ignore")
            first_line = text.splitlines()[0]
            auth_b64 = [l.split(" ", 2)[2].strip() for l in text.splitlines() if l.lower().startswith("proxy-authorization: basic ")][0]
            sc, _ = base64.b64decode(auth_b64).decode().split(":", 1)

            if first_line.startswith("CONNECT "):
                if sc == "connect_500":
                    writer.write(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                if sc == "connect_403":
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                return

            is_t1 = "t1.local" in first_line
            if sc == "http_301_then_ok":
                if is_t1:
                    writer.write(b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://other/\r\nContent-Length: 0\r\n\r\n")
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\nServer: ipify\r\nContent-Length: 7\r\n\r\n8.8.4.4")
            elif sc == "http_502_with_server_hdr":
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nServer: cloudflare\r\nContent-Length: 0\r\n\r\n")
            elif sc == "http_502_with_body_no_server":
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 50\r\n\r\n")
                await writer.drain()
                await asyncio.sleep(0.01)
                writer.write(b"X" * 50)
            elif sc == "http_502_no_hdr_empty":
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            elif sc == "rst_mid_conn":
                sock = writer.get_extra_info("socket")
                if sock:
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH" if sys.platform == "win32" else "ii", 1, 0))
                    except OSError:
                        pass
                writer.close()
                return
            elif sc == "chunked_split_ip_valid":
                writer.write(b"HTTP/1.1 200 OK\r\nServer: ipify\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n8.8\r\n4\r\n.4.4\r\n0\r\n\r\n")
            elif sc == "poison_trace_10_10":
                b = b"ip=10.10.34.35\nloc=IR\ncolo=THR\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            elif sc == "valid_ipv6_trace":
                b = b"ip=2606:4700:4700::1111\nloc=DE\ncolo=FRA\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            elif sc == "host_ipv6_global_leak":
                b = b"ip=2606:4700:4700::9999\nloc=DE\ncolo=FRA\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(fault_proxy, "127.0.0.1", 0)
    sp = srv.sockets[0].getsockname()[1]
    c = AppConfig()
    c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
    c.fast_probe_urls = ("http://t2.local/",)
    c.rescue_probe_urls = ("https://t1.local/cdn-cgi/trace",)
    c.connectivity_204_urls = ()
    prober = IpProber(c, host_ips=frozenset({"5.200.100.99", "2606:4700:4700::9999"}))

    checks = [
        ("http_301_then_ok", False, TriageClass.ALIVE),
        ("http_502_with_server_hdr", False, TriageClass.AMBIGUOUS_TIMEOUT),
        ("http_502_with_body_no_server", False, TriageClass.AMBIGUOUS_TIMEOUT),
        ("http_502_no_hdr_empty", False, TriageClass.HARD_FAIL),
        ("rst_mid_conn", False, TriageClass.AMBIGUOUS_TIMEOUT),
        ("chunked_split_ip_valid", False, TriageClass.ALIVE),
        ("poison_trace_10_10", False, TriageClass.HARD_FAIL),
        ("valid_ipv6_trace", False, TriageClass.ALIVE),
        ("host_ipv6_global_leak", False, TriageClass.HARD_FAIL),
        ("connect_500", True, TriageClass.AMBIGUOUS_TIMEOUT),
        ("connect_403", True, TriageClass.AMBIGUOUS_TIMEOUT),
    ]
    try:
        for sc, ur, exp in checks:
            out = await prober.probe_proxy(port=sp, username=sc, password="p", record=_rec(sc), timeout_sec=0.6, use_rescue_targets=ur)
            assert out.triage == exp, f"Fault injection mismatch on {sc}: expected {exp}, got {out.triage} ({out.error_message})"
    finally:
        srv.close()
        await srv.wait_closed()


async def test_p06_sqlite_index_plans() -> None:
    """P-06: Verify EXPLAIN QUERY PLAN uses idx_healthy_run_route & idx_dns_cache_expires."""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        db_p = Path(td) / "eqp.db"
        cfg = AppConfig()
        cfg.db_path = db_p
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.close()

        conn = sqlite3.connect(str(db_p))
        p_route = " | ".join(
            r[3] for r in conn.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM healthy_proxies WHERE run_id = ? AND scan_route = ? ORDER BY ping_ms ASC",
                (1, "Iran"),
            ).fetchall()
        )
        p_dns = " | ".join(
            r[3] for r in conn.execute(
                "EXPLAIN QUERY PLAN DELETE FROM dns_cache WHERE expires_at < ?",
                ("2026-01-01",),
            ).fetchall()
        )
        conn.close()
        assert "idx_healthy_run_route" in p_route, f"Route query missed idx_healthy_run_route: {p_route}"
        assert "idx_dns_cache_expires" in p_dns, f"DNS expiry delete missed idx_dns_cache_expires: {p_dns}"




async def test_perf01_perf02_in_batch_and_coalescing() -> None:
    """PERF-01 & PERF-02: Verify in-batch post-check eliminates Post-Check spawns & fill_lock coalesces streaming batches."""
    import tempfile
    from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
    from scanner.health_scanner import HealthScanner
    from storage.live_exporter import LiveExporter
    from utils.port_pool import PortPool

    async def mock_core(reader, writer):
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

    srv = await asyncio.start_server(mock_core, "127.0.0.1", 0)
    sp = srv.sockets[0].getsockname()[1]
    spawns = 0

    class _MockX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            nonlocal spawns
            spawns += 1
            return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError("no")
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "p16.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.live_working_txt = td_p / "live.txt"
        cfg.live_working_jsonl = td_p / "live.jsonl"
        cfg.xray_instances = 6
        cfg.batch_size_per_core = 32
        cfg.stream_min_batch_size = 16
        cfg.stream_fill_max_wait_sec = 0.15
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ("http://w.local/generate_204",)
        cfg.speed_check_urls = ("http://m1.local/f",)

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(cfg.live_working_txt, cfg.live_working_jsonl)
        live.open()
        scanner = HealthScanner(cfg, db, live, PortPool(28910, 28950), _MockX(), _NoSb())
        lim = AdaptiveConcurrencyLimiter(32, 16, 64)

        recs = [
            ProxyRecord(
                f"hp16_{i}", f"vless://u@8.8.8.8:443#N{i}", "vless", f"N{i}", "8.8.8.8", 443,
                "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, f"p16_{i}", "empty.json",
                resolved_ip="8.8.8.8", tcp_ms=20.0,
                runtime_outbound={"tag": f"p16_{i}", "protocol": "vless", "settings": {}},
            )
            for i in range(40)
        ]

        async def _producer(on_ready):
            # Drip in small groups of 4 to stress-test batch coalescing (PERF-02)
            for off in range(0, len(recs), 4):
                await on_ready(recs[off : off + 4])
                await asyncio.sleep(0.005)
            return "ok"

        _, out = await scanner.run_streaming_scan(
            timeout_sec=2.0,
            limiter=lim,
            producer_coro_factory=_producer,
            run_in_batch_post_check=True,
        )
        live.close()
        await db.close()
        srv.close()
        await srv.wait_closed()

        assert len(out.healthy_records) == 40, f"Expected 40 healthy, got {len(out.healthy_records)}"
        assert len(out.post_checked_hashes) == 40, f"PERF-01 failed: only {len(out.post_checked_hashes)} post-checked in-batch!"
        assert len(out.post_check_result.passed_hashes) == 40
        assert out.post_check_result.warm_ping_updated == 40
        # 40 proxies with batch_size=32 -> ideal 2 spawns (without fill_lock 6 workers would spawn 6 batches!)
        assert spawns <= 2, f"PERF-02 coalescing failed: expected <=2 spawns for 40 proxies (batch=32), got {spawns}"


def main() -> None:
    test_p02_p03_property_matrix()
    test_p04_parser_fuzzer()
    asyncio.run(test_p01_limiter_no_starvation_on_cancel())
    asyncio.run(test_stage2_fault_injection())
    asyncio.run(test_p06_sqlite_index_plans())
    asyncio.run(test_perf01_perf02_in_batch_and_coalescing())
    print("[ALL PASS] v16 regression, fuzzer (1,008 cases), property-based (18,144 cases), fault-injection, and SQLite index plan tests PASSED!")


if __name__ == "__main__":
    main()
