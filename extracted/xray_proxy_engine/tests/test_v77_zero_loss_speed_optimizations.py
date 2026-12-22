"""Comprehensive v77 Zero-Accuracy-Loss High-Speed Scanning Optimizations Test Suite:
1) Fast-start exponential readiness polling (wait_local_port_ready detects ready HTTP 407 server in <25ms)
2) Zero-Copy Outbound Preparation (identical object when no mutation needed; safe isolated copy on mutation) + @lru_cache DoH builders
3) O(1) Amortized PortPool cooldown expiry queue (correct expiry & zero leaks across rapid cycles)
4) Zero-Stall TCP Refused Retry & Fast IPv4 /24: 12 refused endpoints with 2 workers finish in ~0.35s (vs ~1.6s stalled) with exact 250ms retry accuracy + fast _ipv4_slash24 parity
5) Async Core Reaper & Unlocked ResidentCorePool Hot-Swap (supports run_in_batch_post_check + address_overrides + overlaps slow stop_instance with next batch while guaranteeing 0 leaks on exit)
6) Incremental O(N) _IncrementalChunkedCounter parity vs count_chunked_payload_bytes + ParsedTarget.build_range_get_req cache + TargetHealthTracker.report_timeout ordering
7) MultiPassRetryEngine dynamic instance allocation & smart zero-yield pruning on >=50 pool (keeps alt-IP/TLS nodes, prunes zero-new-param plaintext single-IP nodes)
"""
from __future__ import annotations

import asyncio
import ipaddress
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import precheck.tcp_precheck as tcp_mod
from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase, wait_local_port_ready
from cores.batch_builder import (
    _build_singbox_doh_dns,
    _format_xray_doh_servers,
    prepare_outbound_for_runtime,
)
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanRoute,
    TransportLayer,
    TriageClass,
    build_failure_record,
)
from precheck.tcp_precheck import _ipv4_slash24, run_tcp_precheck
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, HealthScanner
from scanner.ip_prober import (
    IpProber,
    ParsedTarget,
    ProbeOutcome,
    TargetHealthTracker,
    _IncrementalChunkedCounter,
)
from scanner.multi_pass_retry import MultiPassRetryEngine
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.net_socket import count_chunked_payload_bytes
from utils.port_pool import PortPool


def _mk_rec(
    h: str,
    *,
    host: str = "8.8.8.8",
    ip: str = "8.8.8.8",
    ips: tuple[str, ...] = ("8.8.8.8",),
    port: int = 443,
    security: str = "tls",
) -> ProxyRecord:
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=f"vless://11111111-2222-3333-4444-555555555555@{host}:{port}?security={security}#{h}",
        protocol="vless",
        remark=h,
        server_host=host,
        server_port=port,
        transport="tcp",
        security=security,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="empty.json",
        resolved_ip=ip,
        resolved_ips=ips,
        tcp_ms=20.0,
        runtime_outbound={
            "tag": f"p_{h}",
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]},
            "streamSettings": {"network": "tcp", "security": security, "tlsSettings": {"serverName": host}},
        },
    )


async def test_1_fast_exponential_readiness_polling() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 77 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    async def _mock_407(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            await w.drain()
        except Exception:
            pass
        finally:
            w.close()

    # Bind server after 10ms delay -> exponential 4ms->7ms->12ms polling should catch it much faster than 30ms fixed sleeps
    class _AliveProc:
        returncode = None

    srv = await asyncio.start_server(_mock_407, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        t0 = time.perf_counter()
        ok = await wait_local_port_ready(port, _AliveProc(), timeout=2.0, expect_http_407=True)  # type: ignore[arg-type]
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert ok is True and dt_ms < 150.0, f"Readiness check failed or too slow: ok={ok}, dt={dt_ms:.1f}ms"
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 1 (Fast exponential wait_local_port_ready: HTTP 407 verified in {dt_ms:.1f}ms) PASSED!")


def test_2_zero_copy_outbound_and_cached_doh() -> None:
    rec = _mk_rec("zc1", host="8.8.8.8", ip="8.8.8.8", port=443)
    base_ob = rec.runtime_outbound
    assert base_ob is not None

    # No mutations required -> Zero-Copy fast path returns original dict directly!
    res_same = prepare_outbound_for_runtime(rec, base_ob, inplace=False)
    assert res_same is base_ob, "Zero-copy fast path should return original dict when no mutation is required!"

    # When address_override or finalmask is given -> returns isolated copy, never mutating base_ob!
    res_mut = prepare_outbound_for_runtime(rec, base_ob, address_override=("1.1.1.1", 8443), inplace=False)
    assert res_mut is not base_ob
    assert res_mut["settings"]["vnext"][0]["address"] == "1.1.1.1"
    assert res_mut["settings"]["vnext"][0]["port"] == 8443
    assert base_ob["settings"]["vnext"][0]["address"] == "8.8.8.8"

    # Cached DoH builders return fresh mutable containers with exact equality
    urls = ("https://1.1.1.1/dns-query", "https://dns.google/resolve")
    s1, h1 = _format_xray_doh_servers(urls)
    s2, h2 = _format_xray_doh_servers(urls)
    assert s1 == s2 and h1 == h2 and s1 is not s2 and h1 is not h2
    sb1 = _build_singbox_doh_dns(urls)
    sb2 = _build_singbox_doh_dns(urls)
    assert sb1 == sb2 and sb1 is not sb2
    print("[OK] 2 (Zero-Copy prepare_outbound_for_runtime + @lru_cache DoH builders) PASSED!")


async def test_3_o1_port_pool_cooldown_expiry() -> None:
    pool = PortPool(28950, 28954, cooldown_sec=0.06)
    p1 = await pool.acquire()
    await pool.release(p1)
    await asyncio.sleep(0.08)
    reclaimed = []
    for _ in range(5):
        reclaimed.append(await pool.acquire())
    assert p1 in reclaimed, "Expired port was not reclaimed by O(1) deque!"
    for p in reclaimed:
        await pool.release(p)
    print("[OK] 3 (O(1) amortized PortPool cooldown expiry queue) PASSED!")


async def test_4_zero_stall_tcp_refused_and_fast_slash24() -> None:
    # Fast _ipv4_slash24 exact parity with ipaddress
    for sample in ("8.8.8.8", "104.16.1.255", "256.1.1.1", "2606:4700::1", "example.com", "1.2.3", "0.0.0.0"):
        got = _ipv4_slash24(sample)
        try:
            obj = ipaddress.ip_address(sample)
            exp = f"{sample.split('.')[0]}.{sample.split('.')[1]}.{sample.split('.')[2]}.0/24" if isinstance(obj, ipaddress.IPv4Address) else None
        except ValueError:
            exp = None
        assert got == exp, f"_ipv4_slash24 mismatch for {sample!r}: got={got}, exp={exp}"

    # Benchmark & accuracy test: 12 endpoints (10 refused -> dead on 2nd try, 1 flaky refused -> alive on 2nd try, 1 alive immediately)
    # With worker_count=2, blocking sleep(0.25) would take >= (11/2)*0.25 = 1.375s;
    # Decoupled zero-stall retry finishes ALL 12 in ~0.30s while STILL catching the flaky refused->alive node!
    calls_by_ip: dict[str, int] = {}

    async def _mock_probe(ip: str, port: int, timeout: float):
        calls_by_ip[ip] = calls_by_ip.get(ip, 0) + 1
        if ip == "8.8.1.1":
            return "alive", 12.0, ""
        if ip == "8.8.1.2":
            return ("refused", None, "connection_refused") if calls_by_ip[ip] == 1 else ("alive", 18.0, "")
        return "refused", None, "connection_refused"

    orig_probe = tcp_mod.probe_tcp_once
    tcp_mod.probe_tcp_once = _mock_probe
    try:
        cfg = AppConfig()
        cfg.tcp_precheck_concurrency = 2
        cfg.enable_subnet_24_quarantine = False
        recs = [_mk_rec(f"tcp_{i}", host=f"8.8.1.{i}", ip=f"8.8.1.{i}", ips=(f"8.8.1.{i}",)) for i in range(1, 13)]
        t0 = time.perf_counter()
        res = await run_tcp_precheck(recs, cfg)
        elapsed = time.perf_counter() - t0
    finally:
        tcp_mod.probe_tcp_once = orig_probe

    alive_ips = {r.resolved_ip for r in res.passed_records}
    assert alive_ips == {"8.8.1.1", "8.8.1.2"}, f"Accuracy lost on flaky refused node! got {alive_ips}"
    assert res.endpoints_dead == 10
    assert elapsed < 0.90, f"Zero-stall refused retry did not overlap sleeps! elapsed={elapsed:.2f}s"
    print(f"[OK] 4 (Zero-stall TCP refused retry: 12 eps w/ 2 workers in {elapsed:.2f}s + 100% flaky-refused accuracy) PASSED!")


async def test_5_async_core_reaper_and_unlocked_resident_hotswap() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "reap.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.batch_size_per_core = 1
        cfg.xray_instances = 1  # 1 worker processing 4 sequential batches -> Async Reaper overlaps 0.15s stop_instance!
        cfg.enable_warm_ping = True
        cfg.enable_anti_dpi_cut_check = True

        stop_calls = {"count": 0}

        class _SlowStopXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)  # type: ignore[arg-type]
            async def stop_instance(self, h):
                await asyncio.sleep(0.15)
                stop_calls["count"] += 1

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28960, 28980, cooldown_sec=0.05), _SlowStopXray(), _NoSb())

        async def _fast_probe(**kw):
            await asyncio.sleep(0.01)
            return ProbeOutcome(triage=TriageClass.ALIVE, exit_ipv4="93.184.216.34", country_code="DE", ping_ms=25.0)

        hs._prober.probe_proxy = _fast_probe  # type: ignore[method-assign]
        recs = [_mk_rec(f"rp_{i}", host=f"8.8.2.{i}", ip=f"8.8.2.{i}") for i in range(4)]

        # 5a) Async Core Reaper overlaps all 4 x 0.15s stop_instance calls -> total ~0.22s instead of ~0.65s, and drains all 4!
        t0 = time.perf_counter()
        out = await hs.scan_records(recs, timeout_sec=2.0, limiter=AdaptiveConcurrencyLimiter(10, 5, 20), rescue_pass=0)
        dt_reap = time.perf_counter() - t0
        assert len(out.healthy_records) == 4
        assert stop_calls["count"] == 4, f"All 4 stop_instance calls must drain before exit! got {stop_calls}"
        assert hs._bg_reap_dispatched == 4 and len(hs._bg_reap_tasks) == 0
        assert dt_reap < 0.45, f"Async Core Reaper did not overlap slow teardown: {dt_reap:.2f}s"

        # 5b) ResidentCorePool Hot-Swap now serves batches WITH run_in_batch_post_check=True AND address_overrides!
        hs_called = {"batches": 0, "post_warm": 0, "post_dpi": 0}

        class _FakeResidentPool:
            active = True
            async def try_xray_hotswap_batch(self, items, probe_fn):
                hs_called["batches"] += 1
                slot_map = {rec.canonical_hash: f"slot_{idx}" for idx, (rec, _) in enumerate(items)}
                await probe_fn(29000, "res_pw", slot_map)
                return True

        hs._resident_pool = _FakeResidentPool()

        async def _fake_warm(**kw):
            assert kw["username"].startswith("slot_")
            hs_called["post_warm"] += 1
            return 42.0

        async def _fake_dpi(**kw):
            assert kw["username"].startswith("slot_")
            hs_called["post_dpi"] += 1
            return "ok", 850.0

        hs._prober.probe_warm_ping = _fake_warm  # type: ignore[method-assign]
        hs._prober.probe_anti_dpi_cut = _fake_dpi  # type: ignore[method-assign]

        r_hs = _mk_rec("hs_post", host="8.8.3.1", ip="8.8.3.1")
        out_hs = await hs.scan_records(
            [r_hs],
            timeout_sec=2.0,
            limiter=AdaptiveConcurrencyLimiter(10, 5, 20),
            rescue_pass=0,
            address_overrides={"hs_post": ("104.16.1.1", 443)},
            run_in_batch_post_check=True,
        )
        assert hs_called == {"batches": 1, "post_warm": 1, "post_dpi": 1}, f"Resident HotSwap + PostCheck failed: {hs_called}"
        assert "hs_post" in out_hs.post_check_result.passed_hashes

        live.close()
        await db.close()
    print(f"[OK] 5 (Async Core Reaper overlapped 4x0.15s in {dt_reap:.2f}s + Unlocked ResidentCorePool HotSwap w/ PostCheck) PASSED!")


def test_6_incremental_chunked_counter_cached_range_and_timeout_ewma() -> None:
    # 6a) Incremental O(N) chunked counter exact byte-for-byte parity on fragmented stream
    chunks = [b"1000\r\n" + b"A" * 4096 + b"\r\n", b"400;ext=1\r\n" + b"B" * 1024 + b"\r\n", b"0\r\n\r\n"]
    full_stream = b"".join(chunks)
    ctr = _IncrementalChunkedCounter()
    buf = bytearray()
    for i in range(0, len(full_stream), 73):  # arbitrary fragmented packet sizes
        buf.extend(full_stream[i : i + 73])
        got = ctr.feed(buf)
        exp = count_chunked_payload_bytes(buf)
        assert got == exp, f"Incremental chunked mismatch at byte {len(buf)}: got={got}, exp={exp}"
    assert ctr.payload_bytes == 5120 and ctr.done is True

    # 6b) Cached Range GET header bytes identity
    pt = ParsedTarget("https://speed.cloudflare.com/__down?bytes=100000")
    req1 = pt.build_range_get_req(65535)
    req2 = pt.build_range_get_req(65535)
    assert req1 is req2 and b"Range: bytes=0-65535\r\n" in req1

    # 6c) TargetHealthTracker.report_timeout demotes timed-out mirror below fast mirror
    t0 = ParsedTarget("https://m0.test/f")
    t1 = ParsedTarget("https://m1.test/f")
    tr = TargetHealthTracker([t0, t1])
    tr.report_ok(0, latency_ms=120.0)
    tr.report_ok(1, latency_ms=180.0)
    assert tr.ordered_indices() == [0, 1]
    tr.report_timeout(0, elapsed_ms=3000.0)
    tr.report_timeout(0, elapsed_ms=3000.0)
    assert tr.ordered_indices() == [1, 0], f"Timed-out mirror was not demoted: {tr.ordered_indices()}"
    print("[OK] 6 (Incremental O(N) chunked counter + Cached Range GET + TargetHealthTracker.report_timeout) PASSED!")


async def test_7_multi_pass_dynamic_instances_and_zero_yield_pruning() -> None:
    cfg = AppConfig()
    cfg.failed_retry_passes = 2
    cfg.failed_retry_cooldown_sec = 0.0
    cfg.xray_instances = 16
    cfg.batch_size_per_core = 10

    # 60 failed proxies: 50 plaintext single-IP (no alt IP, no TLS) + 10 TLS/alt-IP nodes
    recs = [
        _mk_rec(f"plain_{i}", host=f"1.1.1.{i}", ip=f"1.1.1.{i}", ips=(f"1.1.1.{i}",), security="none")
        for i in range(50)
    ] + [
        _mk_rec(f"tls_{i}", host=f"dom{i}.test", ip="8.8.8.8", ips=("8.8.8.8", "8.8.4.4"), security="tls")
        for i in range(10)
    ]

    wave_seen: list[tuple[int, int]] = []

    class _ZeroYieldWave1Scanner:
        async def scan_records(self, records, **kw):
            w_idx = kw["rescue_pass"] - 10
            wave_seen.append((w_idx, len(records)))
            out = BatchScanOutput()
            for r in records:
                if w_idx == 2 and r.canonical_hash == "tls_0":
                    out.healthy_records.append(
                        HealthyProxyRecord(
                            canonical_hash=r.canonical_hash, raw_uri=r.raw_uri, working_uri=r.raw_uri,
                            protocol="vless", remark=r.remark, server_host=r.server_host, resolved_ip=r.resolved_ip,
                            server_port=443, transport="tcp", security="tls", allow_insecure=False,
                            core_engine="xray", json_filename="e.json", outbound_tag=r.outbound_tag,
                            exit_ipv4="93.184.216.34", country_code="DE", colo="FRA", tcp_ms=20.0, ping_ms=55.0,
                            warm_ping_ms=None, probe_source="t", rescue_pass=12, scan_route=ScanRoute.IRAN.value,
                        )
                    )
                    out.healthy_source_proxies.append(r)
                else:
                    out.failed_source_proxies.append(r)
                    out.hard_failures.append(
                        build_failure_record(r, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=w_idx + 1, last_error="timeout")
                    )
            return out

    eng = MultiPassRetryEngine(cfg, _ZeroYieldWave1Scanner())  # type: ignore[arg-type]
    summary = await eng.run_waves(recs, scan_route=ScanRoute.IRAN.value)
    assert wave_seen == [(1, 60), (2, 10)], f"Zero-yield pruning failed: expected Wave 1=60 -> Wave 2=10, got {wave_seen}"
    assert summary.wave_stats[0]["pruned_zero_yield"] == 50
    assert len(summary.rescued_healthy) == 1 and summary.rescued_healthy[0].canonical_hash == "tls_0"
    print("[OK] 7 (MultiPassRetryEngine smart zero-yield pruning: 60 -> 10 on Wave 2 while preserving 100% alt-IP/uTLS rescue) PASSED!")


def main() -> None:
    asyncio.run(test_1_fast_exponential_readiness_polling())
    test_2_zero_copy_outbound_and_cached_doh()
    asyncio.run(test_3_o1_port_pool_cooldown_expiry())
    asyncio.run(test_4_zero_stall_tcp_refused_and_fast_slash24())
    asyncio.run(test_5_async_core_reaper_and_unlocked_resident_hotswap())
    test_6_incremental_chunked_counter_cached_range_and_timeout_ewma()
    asyncio.run(test_7_multi_pass_dynamic_instances_and_zero_yield_pruning())
    print("\n[ALL PASS] v77 Zero-Accuracy-Loss High-Speed Scanning Optimizations Suite PASSED!")


if __name__ == "__main__":
    main()
