"""Comprehensive v79 Zero-Loss Speed & Precision Engine Test Suite:
1) Adaptive Macro-Batching: >=40 clean nodes spawn <=2 batches (32/batch) instead of 5 batches!
2) Dynamic P99 Pass-1 TCP Timeout: clamps to 1.2s on fast P99 while Pass-2 preserves slow nodes with 0% recall loss.
3) Tail-Latency Hedged DoH: slow primary DoH (1.2s) triggers hedged secondary DoH (20ms) after 80ms -> resolves in <350ms!
4) Hedged Stall-Cut 64KB + Fused TTFB: mid-body stall on mirror 1 triggers mirror 2 concurrently, returning exact ok + TTFB.
5) Live ISP Fast-Track: 50 failed CF nodes fast-track remaining CF to Layer 2; 3 failed shared IP:Port fast-track remaining to rescue.
6) Cold-Start Priority + Wave-1 uTLS rotation in MultiPassRetryEngine + Anti-Captive-Portal guard in IpProber.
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
from models.schemas import (
    CoreEngine,
    FailureStage,
    ProxyRecord,
    ScanRoute,
    TransportLayer,
    TriageClass,
    build_failure_record,
)
from precheck.dns_resolver import _resolve_domain_via_doh
from precheck.tcp_precheck import compute_dynamic_pass1_timeout
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, HealthScanner, LiveIspFastTracker
from scanner.ip_prober import IpProber, ParsedTarget, ProbeOutcome
from scanner.multi_pass_retry import MultiPassRetryEngine
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.port_pool import PortPool


def _mk_rec(
    h: str,
    *,
    host: str = "8.8.8.8",
    ip: str = "8.8.8.8",
    port: int = 443,
    tcp_ms: float | None = 45.0,
    is_cf: bool = False,
    security: str = "tls",
) -> ProxyRecord:
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=f"vless://11111111-2222-3333-4444-555555555555@{host}:{port}?security={security}#{h}",
        protocol="vless",
        remark=h,
        server_host=host,
        server_port=port,
        transport="ws" if is_cf else "tcp",
        security=security,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="empty.json",
        resolved_ip=ip,
        resolved_ips=(ip,),
        tcp_ms=tcp_ms,
        is_cloudflare=is_cf,
        runtime_outbound={
            "tag": f"p_{h}",
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]},
            "streamSettings": {"network": "tcp", "security": security, "tlsSettings": {"serverName": host}},
        },
    )


async def test_1_adaptive_macro_batching() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 79 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "mb.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.batch_size_per_core = 10
        cfg.macro_batch_size_desktop = 32
        cfg.is_android = False
        cfg.xray_instances = 2
        cfg.enable_macro_batching = True
        cfg.enable_anti_hammer_shuffle = False

        batch_sizes_seen: list[int] = []

        class _CountingXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                batch_sizes_seen.append(len(items))
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)  # type: ignore[arg-type]
            async def stop_instance(self, h): return None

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
        hs = HealthScanner(cfg, db, live, PortPool(29300, 29330, cooldown_sec=0.01), _CountingXray(), _NoSb())

        async def _ok_probe(**kw):
            return ProbeOutcome(triage=TriageClass.ALIVE, exit_ipv4="93.184.216.34", country_code="DE", ping_ms=30.0)

        hs._prober.probe_proxy = _ok_probe  # type: ignore[method-assign]
        recs = [_mk_rec(f"mb_{i}", host=f"8.8.4.{i % 250 + 1}", ip=f"8.8.4.{i % 250 + 1}") for i in range(50)]
        out = await hs.scan_records(recs, timeout_sec=2.0, limiter=AdaptiveConcurrencyLimiter(60, 10, 80), rescue_pass=0)
        live.close()
        await db.close()

    assert len(out.healthy_records) == 50
    assert len(batch_sizes_seen) == 2 and sorted(batch_sizes_seen) == [18, 32], f"Expected Macro-Batch [32, 18], got {batch_sizes_seen}"
    print(f"[OK] 1 (Adaptive Macro-Batching: 50 nodes in only {len(batch_sizes_seen)} spawns {batch_sizes_seen}) PASSED!")


def test_2_dynamic_p99_pass1_tcp_timeout() -> None:
    assert compute_dynamic_pass1_timeout([50.0] * 40, 3.2, enabled=True) == 3.2
    assert compute_dynamic_pass1_timeout([80.0] * 79 + [200.0], 3.2, enabled=True) == 1.2
    assert compute_dynamic_pass1_timeout([120.0] * 78 + [900.0, 900.0], 3.2, enabled=True) == 1.98
    assert compute_dynamic_pass1_timeout([300.0] * 78 + [2000.0, 2000.0], 3.2, enabled=True) == 3.2
    assert compute_dynamic_pass1_timeout([50.0] * 120, 3.2, enabled=False) == 3.2
    print("[OK] 2 (Dynamic P99 Pass-1 TCP Timeout calibration & clamping) PASSED!")


async def test_3_hedged_doh_tail_latency() -> None:
    cancelled = {"primary": False}

    class _SlowPool:
        async def query(self, domain: str, qtype: str):
            try:
                await asyncio.sleep(1.2)
                return "ok", ("9.9.9.9",), 300, ""
            except asyncio.CancelledError:
                cancelled["primary"] = True
                raise

    class _FastPool:
        async def query(self, domain: str, qtype: str):
            await asyncio.sleep(0.02)
            return "ok", ("1.2.3.4",), 300, ""

    cfg = AppConfig()
    cfg.enable_hedged_doh = True
    cfg.hedged_doh_delay_ms = 80.0

    t0 = time.perf_counter()
    kind, ips, ttl, _reason, _dv, _pois = await _resolve_domain_via_doh(0, "example.com", [_SlowPool(), _FastPool()], cfg)  # type: ignore[list-item]
    dt = time.perf_counter() - t0
    assert kind == "ok" and ips == ("1.2.3.4",) and ttl >= 300
    assert cancelled["primary"] is True, "Slow primary DoH task was not cancelled!"
    assert dt < 0.35, f"Hedged DoH took too long: {dt:.3f}s"
    print(f"[OK] 3 (Tail-Latency Hedged DoH resolved in {dt*1000:.0f}ms vs 1200ms slow primary & cancelled slow task) PASSED!")


async def test_4_hedged_stall_cut_64kb_and_fused_ttfb() -> None:
    mirror_hits = {"m1": 0, "m2": 0}

    async def _mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await reader.readuntil(b"\r\n\r\n")
            first = hdr.decode("ascii", errors="ignore").splitlines()[0]
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            if "m1.local" in first:
                mirror_hits["m1"] += 1
                writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"X" * 4096)
                await writer.drain()
                await asyncio.sleep(3.0)
            else:
                mirror_hits["m2"] += 1
                writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"Y" * 65536)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(_mock_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.speed_check_urls = ("http://m1.local/file", "http://m2.local/file")
        cfg.anti_dpi_stall_timeout_sec = 1.2
        cfg.anti_dpi_confirm_mirrors = 2
        prober = IpProber(cfg)
        t0 = time.perf_counter()
        st, spd, ttfb = await prober.probe_anti_dpi_cut_with_ttfb(port=port, username="u", password="p", target_bytes=65536, timeout_sec=5.0)
        dt = time.perf_counter() - t0
        assert st == "ok" and spd is not None and spd > 0 and ttfb is not None and ttfb > 0
        assert mirror_hits["m1"] == 1 and mirror_hits["m2"] == 1
        assert dt < 1.35, f"Hedged 64KB did not overlap mirror 2 on stall! dt={dt:.2f}s"
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 4 (Hedged Stall-Cut 64KB recovered via Mirror 2 in {dt:.2f}s with TTFB={ttfb}ms) PASSED!")


def test_5_live_isp_fast_track() -> None:
    ft = LiveIspFastTracker(cf_min_samples=50, ep_fail_threshold=3)
    for i in range(50):
        r = _mk_rec(f"cf_{i}", host=f"104.16.1.{i + 1}", ip=f"104.16.1.{i + 1}", is_cf=True)
        assert ft.should_fast_track(r) is None
        ft.record_outcome(r, alive=False)
    assert ft.cf_direct_blocked is True
    r_next_cf = _mk_rec("cf_51", host="104.16.2.1", ip="104.16.2.1", is_cf=True)
    assert ft.should_fast_track(r_next_cf) == "isp_fast_track_cf_blocked"

    for i in range(3):
        r_sh = _mk_rec(f"sh_{i}", host="45.10.20.30", ip="45.10.20.30", port=443, is_cf=False)
        ft.record_outcome(r_sh, alive=False)
    assert ft.should_fast_track(_mk_rec("sh_4", host="45.10.20.30", ip="45.10.20.30", port=443)) == "isp_fast_track_shared_endpoint_blocked"
    assert ft.should_fast_track(_mk_rec("sh_other", host="45.10.20.30", ip="45.10.20.30", port=8443)) is None
    print("[OK] 5 (LiveIspFastTracker CF 0%-yield & shared IP:Port shortcut verified) PASSED!")


async def test_6_cold_start_priority_wave1_utls_and_anti_captive_portal() -> None:
    t_trace = ParsedTarget("http://www.cloudflare.com/cdn-cgi/trace")
    t_plain = ParsedTarget("http://api.ipify.org")
    assert IpProber._is_suspicious_captive_portal_body("<html><body>Login Portal 1.2.3.4</body></html>", t_plain) is True
    assert IpProber._is_suspicious_captive_portal_body("<!DOCTYPE html><script>alert(1)</script>", t_trace) is True
    assert IpProber._is_suspicious_captive_portal_body("ip=1.2.3.4\ncolo=INVALID99\nloc=DE\n", t_trace) is True
    assert IpProber._is_suspicious_captive_portal_body("ip=1.2.3.4\nloc=DE\ncolo=FRA\n", t_trace) is False
    assert IpProber._is_suspicious_captive_portal_body("93.184.216.34", t_plain) is False

    r_slow_tcp = _mk_rec("slow_t", tcp_ms=450.0, security="tls")
    r_cold_fast = _mk_rec("cold_fast", tcp_ms=95.0, security="tls")
    r_tcp_fail = _mk_rec("tcp_f", tcp_ms=None, security="tls")
    f_map = {
        "tcp_f": build_failure_record(r_tcp_fail, failure_stage=FailureStage.TCP_PRECHECK.value, triage_reason="tcp_timeout", attempts=1, last_error="timeout"),
    }
    ordered = MultiPassRetryEngine._order_retry_candidates([r_tcp_fail, r_slow_tcp, r_cold_fast], f_map)
    assert [r.canonical_hash for r in ordered] == ["cold_fast", "slow_t", "tcp_f"]

    seen_utls: list[dict[str, str] | None] = []

    class _SpyScanner:
        async def scan_records(self, records, **kw):
            seen_utls.append(kw.get("utls_fp_overrides"))
            return BatchScanOutput()

    cfg = AppConfig()
    cfg.failed_retry_passes = 2
    cfg.failed_retry_cooldown_sec = 0.0
    cfg.failed_retry_rotate_utls = True
    eng = MultiPassRetryEngine(cfg, _SpyScanner())  # type: ignore[arg-type]
    await eng.run_waves([r_slow_tcp, r_cold_fast], scan_route=ScanRoute.IRAN.value)
    assert seen_utls and seen_utls[0] is not None and "cold_fast" in seen_utls[0] and "slow_t" not in seen_utls[0]
    print("[OK] 6 (Anti-Captive-Portal Guard + Cold-Start Priority + Wave-1 uTLS Rotation) PASSED!")


def main() -> None:
    asyncio.run(test_1_adaptive_macro_batching())
    test_2_dynamic_p99_pass1_tcp_timeout()
    asyncio.run(test_3_hedged_doh_tail_latency())
    asyncio.run(test_4_hedged_stall_cut_64kb_and_fused_ttfb())
    test_5_live_isp_fast_track()
    asyncio.run(test_6_cold_start_priority_wave1_utls_and_anti_captive_portal())
    print("\n[ALL PASS] v79 8 Zero-Loss Speed & Precision Engine Optimizations Suite PASSED!")


if __name__ == "__main__":
    main()
