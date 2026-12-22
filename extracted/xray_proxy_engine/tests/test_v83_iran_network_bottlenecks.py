"""Comprehensive v83 Iran Restricted-Internet Network Bottlenecks Test Suite (All 8 Fixes):
1) DoH Bootstrap IP mapping + 60s Circuit-Breaker after 3 transient failures + IPv6 AAAA blackhole skip
2) Dynamic Xray policy.levels.0.handshake scaling (4s Pass 1 vs 12s FinalMask/Upstream/Rescue)
3) Shared L2 || L3 CGNAT/Router budget (sum <= config.xray_instances) + Active Saturation Canary loop
4) CleanCF Iran-priority CIDRs + two-stage 32KB payload verification (rejects half-clean 16KB-cut IP) + tlshello_fast DPI profile
5) DPI-Resistant Fragmented ClientHello in cert_pinner.py (splits ClientHello into <=24B chunks on MemoryBIO)
6) Cloudflare Worker Error 1000 avoidance (non-CF attempt 0 target + non-CF 64KB mirrors first)
7) Single-pipe upstream 10808 64KB semaphore cap (upstream_dpi_concurrency=10 instead of 60)
8) Wired Keep-Alive Warm Ping (skips duplicate warm ping), LiveIspFastTracker UDP Fast-Track & Fast Host IP FIRST_COMPLETED race
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from cores.batch_builder import build_xray_batch_config, build_xray_batch_config_raw_spliced
import cores.cert_pinner as cp_mod
from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass
from precheck.dns_resolver import DOH_BOOTSTRAP_IPS, _DohEndpointPool, _resolve_domain_via_doh
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, HealthScanner, LiveIspFastTracker
from scanner.ip_prober import IpProber
from scanner.rescue_engine import RescueEngine
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
import utils.cf_cleaner as cf_mod
from utils.cf_cleaner import CleanCfEndpoint, _probe_cf_edge_ip, _sample_cf_candidate_ips
from utils.isp_tuner import DEFAULT_DPI_PROFILES
import utils.net_socket as ns_mod
from utils.port_pool import PortPool
from utils.upstream import UpstreamProxy


async def test_1_doh_bootstrap_circuit_breaker_and_ipv6_guard() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 83 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    # 1a) Bootstrap IP resolution avoids OS poisoned DNS
    p_cf = _DohEndpointPool("https://cloudflare-dns.com/dns-query", pool_size=2, qps=100, timeout=2.0, use_bootstrap_ip=True)
    p_gg = _DohEndpointPool("https://dns.google/resolve", pool_size=2, qps=100, timeout=2.0, use_bootstrap_ip=True)
    assert p_cf.connect_host == "1.1.1.1" and p_cf.host == "cloudflare-dns.com"
    assert p_gg.connect_host == "8.8.8.8" and p_gg.host == "dns.google"
    assert DOH_BOOTSTRAP_IPS["dns.quad9.net"] == "9.9.9.9"

    # 1b) Circuit-Breaker trips after 3 consecutive transient failures & skips tripped pool!
    p_bad = _DohEndpointPool("https://127.0.0.1:1/dns-query", pool_size=1, qps=100, timeout=0.5, enable_circuit_breaker=True)
    p_good = _DohEndpointPool("https://127.0.0.1:2/dns-query", pool_size=1, qps=100, timeout=0.5, enable_circuit_breaker=True)
    bad_calls = {"n": 0}
    good_qtypes: list[str] = []

    async def _bad_q(domain: str, qtype: str = "A"):
        bad_calls["n"] += 1
        p_bad._record_cb_transient_fail()
        return "transient", (), None, "doh_timeout"

    async def _good_q(domain: str, qtype: str = "A"):
        good_qtypes.append(qtype)
        if domain == "v6only.example.com":
            return "nodata", (), None, "nodata"
        return "ok", ("93.184.216.34",), 300, ""

    p_bad.query = _bad_q  # type: ignore[method-assign]
    p_good.query = _good_q  # type: ignore[method-assign]

    # Trip p_bad manually via 3 transient fails
    for _ in range(3):
        await p_bad.query("t.com", "A")
    assert p_bad.circuit_open is True and p_bad.cb_trips == 1
    bad_calls["n"] = 0

    cfg = AppConfig()
    cfg.enable_hedged_doh = False
    # Next 5 queries MUST skip tripped p_bad completely and go straight to p_good!
    for i in range(5):
        st, ips, _, _, _, _ = await _resolve_domain_via_doh(i, f"ok{i}.example.com", [p_bad, p_good], cfg, allow_aaaa=False)
        assert st == "ok" and ips == ("93.184.216.34",)
    assert bad_calls["n"] == 0, f"Tripped DoH pool was still queried {bad_calls['n']} times!"

    # 1c) With allow_aaaa=False, nodata on A must NOT query AAAA!
    good_qtypes.clear()
    await _resolve_domain_via_doh(0, "v6only.example.com", [p_good], cfg, allow_aaaa=False)
    assert "AAAA" not in good_qtypes, f"Expected AAAA skipped when allow_aaaa=False, got {good_qtypes}"
    print("[OK] 1 (DoH Bootstrap IPs + 60s Circuit-Breaker + IPv6 AAAA blackhole skip) PASSED!")


def test_2_dynamic_xray_handshake_timeout() -> None:
    cfg = AppConfig()
    cfg.xray_policy_handshake = 4
    rec = ProxyRecord("h1", "vless://u@8.8.8.8:443", "vless", "R1", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p1", "a.json")
    ob = {"tag": "p1", "protocol": "vless", "settings": {}}

    # Standard Pass 1 -> 4s
    d_std = orjson.loads(build_xray_batch_config([(rec, ob)], 21001, "pw", cfg))
    assert d_std["policy"]["levels"]["0"]["handshake"] == 4

    # FinalMask / Upstream / Rescue -> dynamic 12s!
    d_fm = orjson.loads(build_xray_batch_config([(rec, ob)], 21001, "pw", cfg, handshake_timeout_sec=12))
    assert d_fm["policy"]["levels"]["0"]["handshake"] == 12
    d_raw = orjson.loads(build_xray_batch_config_raw_spliced([(rec, orjson.dumps(ob))], 21001, "pw", cfg, handshake_timeout_sec=11))
    assert d_raw["policy"]["levels"]["0"]["handshake"] == 11

    # Verify HealthScanner._compute_xray_handshake_sec logic
    class _Stub(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    hs = HealthScanner(cfg, None, None, PortPool(29600, 29610), _Stub(), _Stub())  # type: ignore[arg-type]
    assert hs._compute_xray_handshake_sec(timeout_sec=4.5, rescue_pass=0, upstream=None, finalmask_tcp=None, finalmask_udp=None) == 4
    assert hs._compute_xray_handshake_sec(timeout_sec=11.5, rescue_pass=5, upstream=None, finalmask_tcp={"type": "fragment"}, finalmask_udp=None) == 12
    assert hs._compute_xray_handshake_sec(timeout_sec=9.0, rescue_pass=0, upstream=UpstreamProxy("socks5", "127.0.0.1", 10808), finalmask_tcp=None, finalmask_udp=None) == 9
    print("[OK] 2 (Dynamic Xray policy.levels.0.handshake: 4s Pass 1 vs 9-12s Upstream/FinalMask/Rescue) PASSED!")


async def test_3_shared_l2_l3_budget_and_active_canary_loop() -> None:
    cfg = AppConfig()
    cfg.xray_instances = 20
    cfg.rescue_max_concurrency = 140
    seen_xr: list[int | None] = []
    seen_max_c: list[int] = []

    class _SpyScan:
        async def scan_records(self, records, **kw):
            seen_xr.append(kw.get("xray_instances_override"))
            seen_max_c.append(kw["limiter"].max_limit)
            return BatchScanOutput()

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    eng = RescueEngine(cfg, _SpyScan(), _NoSb())  # type: ignore[arg-type]
    cf_r = ProxyRecord("cf1", "vless://u@104.16.1.1:443?type=ws&security=tls&sni=a.com", "vless", "C", "104.16.1.1", 443, "ws", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pc1", "a.json", is_cloudflare=True)
    fm_r = ProxyRecord("fm1", "vless://u@8.8.4.1:443?type=tcp&security=tls&sni=b.com", "vless", "F", "8.8.4.1", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pf1", "a.json", tcp_state="alive")

    await eng.run_clean_cf_revival([cf_r], [CleanCfEndpoint("104.16.10.1", 443, 30.0)], max_xray_instances=10, max_concurrency_override=70)
    await eng.run_finalmask_dpi_rescue([fm_r], DEFAULT_DPI_PROFILES[0], max_xray_instances=10, max_concurrency_override=70)
    assert seen_xr == [10, 10] and sum(seen_xr) <= cfg.xray_instances
    assert seen_max_c == [70, 70] and sum(seen_max_c) <= cfg.rescue_max_concurrency

    # Active Saturation Canary Background Loop
    hs = HealthScanner(cfg, None, None, PortPool(29611, 29620), _NoSb(), _NoSb())  # type: ignore[arg-type]
    samples = iter([30.0, 32.0, 350.0])  # 3rd sample triggers saturation!

    async def _mock_canary() -> float | None:
        return next(samples, 30.0)

    hs.start_saturation_canary(_mock_canary, interval_sec=0.05)
    await asyncio.sleep(0.22)
    await hs.stop_saturation_canary()
    assert hs._saturation_oracle.saturation_events >= 1 and hs._saturation_oracle.is_saturated is True
    print("[OK] 3 (Shared L2||L3 CGNAT budget enforced + Active Saturation Canary loop triggered Oracle) PASSED!")


async def test_4_cleancf_32kb_verify_and_fast_dpi_profile() -> None:
    # 4a) tlshello_fast profile exists in DEFAULT_DPI_PROFILES
    names = [p.name for p in DEFAULT_DPI_PROFILES]
    assert "tlshello_fast" in names, f"Missing tlshello_fast in {names}"
    fast_p = next(p for p in DEFAULT_DPI_PROFILES if p.name == "tlshello_fast")
    assert fast_p.tcp_finalmask["settings"]["interval"] == "1-5"

    # 4b) Iran-priority CIDRs appear in sampled CF candidates
    sampled = _sample_cf_candidate_ips(40, scan_mode="normal")
    assert any(ip.startswith("188.114.") or ip.startswith("162.159.") for ip in sampled), f"Priority Iran CF CIDRs not sampled: {sampled[:10]}"

    # 4c) Two-stage 32KB payload verification rejects half-clean CF IP!
    orig_open = asyncio.open_connection
    orig_verify = cf_mod._verify_cf_payload_transfer

    class _MockTraceReader:
        def __init__(self) -> None:
            self._sent = False
        async def read(self, n: int) -> bytes:
            if not self._sent:
                self._sent = True
                return b"HTTP/1.1 200 OK\r\n\r\nip=1.2.3.4\ncolo=FRA\n"
            return b""

    class _MockWriter:
        def write(self, b: bytes) -> None: pass
        async def drain(self) -> None: pass
        def is_closing(self) -> bool: return False
        def close(self) -> None: pass
        @property
        def transport(self): return None

    async def _fake_open(ip, port, **kw):
        return _MockTraceReader(), _MockWriter()

    async def _fake_verify(ip, port, ssl_ctx, *, payload_bytes=32768, timeout=3.5):
        # 188.114.96.10 survives 32KB; 188.114.96.20 cuts at 16KB (half-clean!)
        return ip == "188.114.96.10"

    asyncio.open_connection = _fake_open  # type: ignore[assignment]
    cf_mod._verify_cf_payload_transfer = _fake_verify  # type: ignore[assignment]
    try:
        good_ep = await _probe_cf_edge_ip("188.114.96.10", 443, None, 2.0, verify_payload_bytes=32768)  # type: ignore[arg-type]
        half_ep = await _probe_cf_edge_ip("188.114.96.20", 443, None, 2.0, verify_payload_bytes=32768)  # type: ignore[arg-type]
        assert good_ep is not None and good_ep.ip == "188.114.96.10"
        assert half_ep is None, "Half-clean CF IP (cuts at 16KB) must be rejected by 32KB stage-2 verification!"
    finally:
        asyncio.open_connection = orig_open  # type: ignore[assignment]
        cf_mod._verify_cf_payload_transfer = orig_verify  # type: ignore[assignment]
    print("[OK] 4 (Iran-priority CleanCF CIDRs + 32KB half-clean rejection + tlshello_fast profile) PASSED!")


async def test_5_fragmented_client_hello_cert_pinner() -> None:
    """Verify _fetch_cert_fragmented_bio actually fragments the first ClientHello flight into multiple <=24B writes!"""
    recv_chunks: list[int] = []

    async def _inspect_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            for _ in range(6):
                chunk = await asyncio.wait_for(r.read(512), timeout=0.4)
                if not chunk:
                    break
                recv_chunks.append(len(chunk))
                if sum(recv_chunks) >= 60:
                    break
        except Exception:
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(_inspect_srv, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        # Call with fragment_client_hello=True; server only inspects chunks then closes (returns None cleanly)
        sha, tries = await cp_mod.fetch_peer_cert_sha256_with_attempts(
            "127.0.0.1", port, "blocked-sni.example.com", timeout=1.0, retries=0, fragment_client_hello=True
        )
        assert sha is None and tries == 1
        assert len(recv_chunks) >= 2 and recv_chunks[0] <= 24, (
            f"Expected fragmented ClientHello writes (first chunk <=24B, >=2 chunks), got {recv_chunks}"
        )
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 5 (DPI-Resistant Fragmented ClientHello in cert_pinner: observed chunks={recv_chunks[:5]} bytes) PASSED!")


async def test_6_cf_worker_error_1000_avoidance() -> None:
    seen_hosts: list[str] = []

    async def _spy_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            hdr = await r.readuntil(b"\r\n\r\n")
            first = hdr.decode("ascii", errors="ignore").splitlines()[0]
            seen_hosts.append(first)
            if first.startswith("CONNECT "):
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await w.drain()
                await r.readuntil(b"\r\n\r\n")
                w.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"Z" * 65536)
                await w.drain()
                return
            body = b"93.184.216.34\n"
            w.write(b"HTTP/1.1 200 OK\r\nServer: ipify\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(_spy_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.trace_probe_urls = ("http://www.cloudflare.com/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://www.cloudflare.com/cdn-cgi/trace", "http://api.ipify.org")
        cfg.speed_check_urls = ("http://speed.cloudflare.com/__down?bytes=65536", "http://proof.ovh.net/files/1Mb.dat")
        cfg.enable_cf_worker_non_cf_probe = True
        prober = IpProber(cfg)

        worker_rec = ProxyRecord(
            "wk1", "vless://u@104.16.1.1:443?type=ws&security=tls&sni=my.workers.dev", "vless", "WK",
            "104.16.1.1", 443, "ws", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pwk1", "a.json",
            is_cloudflare=True, sni="my.workers.dev",
        )
        out = await prober.probe_proxy(port=port, username="u", password="p", record=worker_rec, timeout_sec=3.0)
        assert out.triage == TriageClass.ALIVE and out.exit_ipv4 == "93.184.216.34"
        assert "api.ipify.org" in seen_hosts[0], f"Worker node hit Cloudflare on attempt 0 instead of ipify: {seen_hosts}"

        seen_hosts.clear()
        st, spd, _ = await prober.probe_anti_dpi_cut_with_ttfb(
            port=port, username="u", password="p", target_bytes=65536, timeout_sec=3.0, prefer_non_cf=True
        )
        assert st == "ok" and spd is not None
        assert "proof.ovh.net" in seen_hosts[0], f"CF Worker 64KB test hit speed.cloudflare.com first: {seen_hosts}"
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 6 (Cloudflare Worker Error 1000 avoidance: non-CF attempt 0 & non-CF 64KB mirror first) PASSED!")


async def test_7_and_8_upstream_dpi_cap_ka_warm_udp_ft_and_fast_host_ip() -> None:
    # 7) Single-pipe upstream 64KB semaphore cap
    cfg = AppConfig()
    cfg.upstream_concurrency = 80
    cfg.anti_dpi_cut_concurrency = 60
    cfg.upstream_dpi_concurrency = 10

    class _Dummy(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    hs = HealthScanner(cfg, None, None, PortPool(29621, 29630), _Dummy(), _Dummy())  # type: ignore[arg-type]
    assert hs._in_batch_up_dpi_sem._value == 10, f"Expected upstream DPI cap=10, got {hs._in_batch_up_dpi_sem._value}"

    # 8b) UDP Fast-Track in LiveIspFastTracker
    ft = LiveIspFastTracker(udp_min_samples=10)
    for i in range(10):
        u_rec = ProxyRecord(f"u{i}", "hy2://p@1.2.3.4:443", "hysteria2", f"U{i}", "1.2.3.4", 443, "quic", "tls", TransportLayer.UDP, False, CoreEngine.XRAY, f"pu{i}", "a.json")
        ft.record_outcome(u_rec, alive=False)
    assert ft.udp_direct_blocked is True
    u_next = ProxyRecord("u_nx", "hy2://p@5.6.7.8:443", "hysteria2", "UN", "5.6.7.8", 443, "quic", "tls", TransportLayer.UDP, False, CoreEngine.XRAY, "pun", "a.json")
    assert ft.should_fast_track(u_next) == "isp_fast_track_udp_blocked"

    # 8a) Keep-Alive Warm Ping wired in HealthScanner Pass 1 (skips redundant probe_warm_ping!)
    ka_conns = {"n": 0}
    async def _ka_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        ka_conns["n"] += 1
        try:
            while True:
                try:
                    hdr = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=1.0)
                except Exception:
                    break
                first = hdr.decode("ascii", errors="ignore").splitlines()[0]
                if "cdn-cgi/trace" in first:
                    b = b"ip=93.184.216.34\nloc=DE\ncolo=FRA\n"
                    w.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\nConnection: keep-alive\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
                    await w.drain()
                else:
                    w.write(b"HTTP/1.1 204 No Content\r\nServer: cloudflare\r\nConnection: keep-alive\r\n\r\n")
                    await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(_ka_srv, "127.0.0.1", 0)
    sp = srv.sockets[0].getsockname()[1]

    class _LocalX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)  # type: ignore[arg-type]
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        c_ka = AppConfig()
        c_ka.output_dir = td_p
        c_ka.db_path = td_p / "ka.db"
        c_ka.single_json_path = td_p / "empty.json"
        c_ka.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        c_ka.trace_probe_urls = ("http://www.cloudflare.com/cdn-cgi/trace",)
        c_ka.connectivity_204_urls = ("http://cp.cloudflare.com/generate_204",)
        c_ka.enable_warm_ping = True
        c_ka.enable_anti_dpi_cut_check = False
        c_ka.enable_keepalive_warm_ping = True
        db = SQLiteManager(c_ka)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        live.open()
        hs_ka = HealthScanner(c_ka, db, live, PortPool(29631, 29640), _LocalX(), _Dummy())
        rec_ka = ProxyRecord(
            "ka_h", "vless://u@8.8.4.4:443", "vless", "KA", "8.8.4.4", 443, "tcp", "tls",
            TransportLayer.TCP, False, CoreEngine.XRAY, "p_ka", "empty.json",
            resolved_ip="8.8.4.4", runtime_outbound={"tag": "p_ka", "protocol": "vless", "settings": {}},
        )
        out_ka = await hs_ka.scan_records(
            [rec_ka], timeout_sec=3.0, limiter=AdaptiveConcurrencyLimiter(10, 4, 20),
            rescue_pass=0, run_in_batch_post_check=True,
        )
        live.close()
        await db.close()
    srv.close()
    await srv.wait_closed()
    assert len(out_ka.healthy_records) == 1 and hs_ka._keepalive_warm_hits == 1
    assert ka_conns["n"] == 1, f"Expected 1 single keep-alive TCP connection for Trace+WarmPing, got {ka_conns['n']}"

    # 8c) Fast Host IP Discovery: 1 fast IP-literal responder + 5 blocked/hanging domains -> finishes in < 0.5s!
    orig_fetch = ns_mod._fetch_ip_url

    async def _fast_and_blocked(url: str, timeout: float, upstream=None):
        if "1.1.1.1" in url:
            return "5.200.10.20"
        await asyncio.sleep(5.0)
        return None

    ns_mod._fetch_ip_url = _fast_and_blocked  # type: ignore[assignment]
    try:
        t0 = time.perf_counter()
        ips = await ns_mod.detect_host_public_ips(timeout=3.0)
        dt = time.perf_counter() - t0
        assert "5.200.10.20" in ips and dt < 0.8, f"detect_host_public_ips waited for blocked domains ({dt:.2f}s)!"
    finally:
        ns_mod._fetch_ip_url = orig_fetch  # type: ignore[assignment]
    print(f"[OK] 7 & 8 (Upstream DPI cap=10, Keep-Alive Warm Ping 1 conn, UDP Fast-Track & Host IP early-return in {dt:.2f}s) PASSED!")


def main() -> None:
    asyncio.run(test_1_doh_bootstrap_circuit_breaker_and_ipv6_guard())
    test_2_dynamic_xray_handshake_timeout()
    asyncio.run(test_3_shared_l2_l3_budget_and_active_canary_loop())
    asyncio.run(test_4_cleancf_32kb_verify_and_fast_dpi_profile())
    asyncio.run(test_5_fragmented_client_hello_cert_pinner())
    asyncio.run(test_6_cf_worker_error_1000_avoidance())
    asyncio.run(test_7_and_8_upstream_dpi_cap_ka_warm_udp_ft_and_fast_host_ip())
    print("\n[ALL PASS] v83 Iran Restricted-Internet Network Bottlenecks Suite PASSED!")


if __name__ == "__main__":
    main()
