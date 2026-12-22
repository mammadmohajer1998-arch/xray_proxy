"""Comprehensive v80 Deep Speed & Precision Engine Test Suite:
1) ClientSaturationOracle: baseline calibration, >=2.5x RTT spike detection, loss detection & window overlap
2) AdaptiveDpiByteTracker: early cuts (<20KB) shrink to 32KB (2x faster), late cuts (>=52KB) expand to 96KB
3) CDN-Origin Collapse: 50 Cloudflare clones sharing 1 backend collapse to 1 lowest-tcp_ms representative while preserving non-CF & REALITY
4) Zero-Core TLS ClientHello Pre-Filter: real local mock TCP servers verifying 'ok' (0x16 ServerHello), 'tls_alert' (0x15), 'reset' (EOF/RST)
5) Expected-Completion-Time Mirror Tracker (flaky fast mirror demoted behind reliable mirror) + 204 Cache-Buster (?t=...)
6) Early-Slope Bandwidth Estimation in probe_serial_benchmark() + HealthScanner CDN collapse integration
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
from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from scanner.ip_prober import IpProber, ParsedTarget, TargetHealthTracker
from scanner.saturation_oracle import (
    AdaptiveDpiByteTracker,
    ClientSaturationOracle,
    build_minimal_tls_client_hello,
    collapse_cdn_clones,
    probe_tls_client_hello,
)


def _mk_cf_clone(h: str, edge_ip: str, tcp_ms: float, *, uuid: str = "11111111-2222-3333-4444-555555555555", host_hdr: str = "cdn.backend.example", path: str = "/ws") -> ProxyRecord:
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=f"vless://{uuid}@{edge_ip}:443?type=ws&security=tls&host={host_hdr}&sni={host_hdr}&path={path}#{h}",
        protocol="vless",
        remark=h,
        server_host=edge_ip,
        server_port=443,
        transport="ws",
        security="tls",
        sni=host_hdr,
        host_header=host_hdr,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="empty.json",
        resolved_ip=edge_ip,
        resolved_ips=(edge_ip,),
        tcp_ms=tcp_ms,
        is_cloudflare=True,
    )


def test_1_client_saturation_oracle() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 80 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    oracle = ClientSaturationOracle(spike_multiplier=2.5, min_spike_ms=150.0, saturation_hold_sec=4.0)
    assert oracle.record_canary_sample(40.0, now=100.0) is False
    assert oracle.record_canary_sample(42.0, now=103.0) is False
    assert oracle.is_saturated is False
    # Sudden 260ms spike -> saturation triggered!
    assert oracle.record_canary_sample(260.0, now=106.0) is True
    assert oracle.saturation_events == 1
    assert oracle.was_saturated_during(105.0, 107.0) is True
    assert oracle.was_saturated_during(90.0, 95.0) is False
    # Loss sample (None) also triggers saturation
    assert oracle.record_canary_sample(None, now=120.0) is True
    assert oracle.saturation_events == 2
    print("[OK] 1 (ClientSaturationOracle baseline, >=2.5x spike, packet loss & window overlap) PASSED!")


def test_2_adaptive_dpi_byte_tracker() -> None:
    # Early DPI cuts (~16KB) -> shrinks from 64KB to 32KB
    t_early = AdaptiveDpiByteTracker(base_bytes=65536, min_bytes=32768, max_bytes=98304, min_samples=5)
    for b in (16384, 15000, 17200, 16000):
        t_early.record_cut_offset(b)
    assert t_early.effective_target_bytes(enabled=True) == 65536  # < 5 samples
    t_early.record_cut_offset(16500)
    assert t_early.effective_target_bytes(enabled=True) == 32768
    assert t_early.effective_target_bytes(enabled=False) == 65536

    # Late DPI cuts (~58KB) -> expands to 96KB
    t_late = AdaptiveDpiByteTracker(base_bytes=65536, min_bytes=32768, max_bytes=98304, min_samples=5)
    for b in (56000, 58000, 60000, 55000, 61000):
        t_late.record_cut_offset(b)
    assert t_late.effective_target_bytes(enabled=True) == 98304
    print("[OK] 2 (AdaptiveDpiByteTracker 32KB early-cut shrink & 96KB late-cut expansion) PASSED!")


def test_3_cdn_origin_collapse() -> None:
    clones = [
        _mk_cf_clone(f"c_{i}", f"104.16.1.{i + 1}", tcp_ms=120.0 - i)
        for i in range(20)
    ]
    # Make c_15 the fastest clone (tcp_ms=12.0)
    clones[15].tcp_ms = 12.0
    # Different backend (different UUID) -> MUST be kept separately
    diff_backend = _mk_cf_clone("other_b", "172.67.1.5", tcp_ms=55.0, uuid="22222222-2222-3333-4444-555555555555")
    # Non-CF node -> MUST be kept untouched
    non_cf = _mk_cf_clone("direct_1", "45.10.20.30", tcp_ms=40.0)
    non_cf.is_cloudflare = False

    kept, collapsed = collapse_cdn_clones([*clones, diff_backend, non_cf])
    assert collapsed == 19, f"Expected 19 CDN clones collapsed, got {collapsed}"
    assert len(kept) == 3
    kept_hashes = {r.canonical_hash for r in kept}
    assert kept_hashes == {"c_15", "other_b", "direct_1"}, f"Expected lowest-tcp_ms representative c_15, got {kept_hashes}"
    print("[OK] 3 (CDN-Origin Collapse: 20 clones -> 1 fastest representative, non-CF & distinct backends preserved) PASSED!")


async def test_4_zero_core_tls_prefilter() -> None:
    hello = build_minimal_tls_client_hello("www.microsoft.com")
    assert hello[0] == 0x16 and b"www.microsoft.com" in hello

    async def _run_mock(reply_bytes: bytes | None):
        async def _handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                await r.read(512)
                if reply_bytes is not None:
                    w.write(reply_bytes)
                    await w.drain()
            finally:
                w.close()
        srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
        return srv, srv.sockets[0].getsockname()[1]

    s_ok, p_ok = await _run_mock(b"\x16\x03\x03\x00\x30" + b"\x00" * 48)
    s_al, p_al = await _run_mock(b"\x15\x03\x03\x00\x02\x02\x28")
    s_rs, p_rs = await _run_mock(None)
    try:
        st_ok, rtt_ok = await probe_tls_client_hello("127.0.0.1", p_ok, "www.microsoft.com", timeout_sec=2.0)
        st_al, _ = await probe_tls_client_hello("127.0.0.1", p_al, "blocked.example", timeout_sec=2.0)
        st_rs, _ = await probe_tls_client_hello("127.0.0.1", p_rs, "dpi-reset.example", timeout_sec=2.0)
        assert st_ok == "ok" and rtt_ok is not None
        assert st_al == "tls_alert"
        assert st_rs == "reset"
    finally:
        for s in (s_ok, s_al, s_rs):
            s.close()
            await s.wait_closed()
    print("[OK] 4 (Zero-Core TLS ClientHello Pre-Filter: ServerHello=ok, Alert=tls_alert, EOF/RST=reset) PASSED!")


def test_5_ect_mirror_tracker_and_204_cache_buster() -> None:
    t_flaky = ParsedTarget("https://flaky.mirror.test/file")
    t_solid = ParsedTarget("https://solid.mirror.test/file")
    tr = TargetHealthTracker([t_flaky, t_solid])

    # Mirror 0 is faster (90ms) but fails frequently (2 errors, 1 ok); Mirror 1 is 130ms with 100% success
    tr.report_ok(0, 90.0)
    tr.report_server_error(0)
    tr.report_server_error(0)
    tr.report_ok(1, 130.0)
    tr.report_ok(1, 130.0)

    # Expected Completion Time puts reliable Mirror 1 ahead of flaky Mirror 0!
    assert tr.expected_completion_ms(1) < tr.expected_completion_ms(0)
    assert tr.ordered_indices() == [1, 0]

    # 204 Cache-Buster appends unique ?t=<6-hex> on generate_204 requests
    t204 = ParsedTarget("http://cp.cloudflare.com/generate_204", is_204=True)
    req_a = t204.build_single_packet_http_proxy_req("", cache_buster=True)
    req_b = t204.build_single_packet_http_proxy_req("", cache_buster=True)
    assert b"generate_204?t=" in req_a and b"generate_204?t=" in req_b and req_a != req_b
    print("[OK] 5 (Expected-Completion-Time Mirror Tracker + 204 Cache-Buster) PASSED!")


async def test_6_early_slope_bandwidth_estimation() -> None:
    """Slow 40KB/s server (would take 25s for 1MB) stops early in ~3.0s via Early-Slope Estimation!"""
    async def _slow_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            hdr = await r.readuntil(b"\r\n\r\n")
            first = hdr.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await w.drain()
                await r.readuntil(b"\r\n\r\n")
                w.write(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 1048576\r\n\r\n")
                await w.drain()
                # Drip 20KB every 0.5s (~40 KB/s)
                for _ in range(40):
                    w.write(b"A" * 20480)
                    await w.drain()
                    await asyncio.sleep(0.5)
            else:
                w.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: close\r\n\r\n")
                await w.drain()
        except Exception:
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(_slow_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.speed_check_urls = ("http://slow.local/1mb",)
        cfg.connectivity_204_urls = ("http://cp.local/generate_204",)
        cfg.enable_early_slope_benchmark = True
        prober = IpProber(cfg)
        t0 = time.perf_counter()
        spd, _up, _jit, stab = await prober.probe_serial_benchmark(
            port=port, username="u", password="p", download_bytes=1_048_576, timeout_sec=12.0, test_upload=False, stability_rounds=2
        )
        dt = time.perf_counter() - t0
        assert spd is not None and 20.0 <= spd <= 75.0, f"Unexpected early-slope speed: {spd}"
        assert dt < 5.5, f"Early-Slope did not terminate slow 1MB download early! dt={dt:.2f}s"
        assert stab is not None and stab > 0
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 6 (Early-Slope Benchmark estimated slow {spd}KB/s in {dt:.2f}s instead of 12s timeout) PASSED!")


def main() -> None:
    test_1_client_saturation_oracle()
    test_2_adaptive_dpi_byte_tracker()
    test_3_cdn_origin_collapse()
    asyncio.run(test_4_zero_core_tls_prefilter())
    test_5_ect_mirror_tracker_and_204_cache_buster()
    asyncio.run(test_6_early_slope_bandwidth_estimation())
    print("\n[ALL PASS] v80 Deep Speed & Precision Engine Suite PASSED!")


if __name__ == "__main__":
    main()
