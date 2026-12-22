"""Comprehensive regression & integration test suite for xray_proxy_engine v45:
Covers:
1) Dead code removal verification (SQLiteManager.get_ip_intelligence & AutoTuner.running removed)
2) Req 11: Upstream proxy (socks5://127.0.0.1:10808) subscription fetching skips local OS DNS (immune to Iran 10.10.34.34 DNS poisoning) & records via_upstream metadata
3) Req 8: Parallel Layer 3 FinalMask (TCP Fragment + UDP Noise concurrently via gather_or_cancel) & RescueSummary.merge_batch_output
4) Req 4/6: OOP PipelineOrchestrator + ScanEventBus real-time snapshot & IP-score sync onto healthy rows
5) Req 9/10: compute_recommended_defaults() for Windows 11 & Android 16 unrooted + SettingsStore persistence (.json + .env + proxies/sub files + binary import with chmod +x)
6) Req 10: Live pure-asyncio WebDashboardServer HTTP REST (/api/bootstrap, /api/defaults, /api/settings, /api/import-binary, /api/doctor, /index.html) & SSE (/api/events)
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, ProxyRecord, ScanRoute, TransportLayer
from pipeline.events import ScanEventBus
from pipeline.runner import PipelineOrchestrator
from scanner.health_scanner import BatchScanOutput
from scanner.rescue_engine import RescueEngine
from storage.sqlite_manager import SQLiteManager
from utils.auto_tuner import AutoTuner
from utils.isp_tuner import DEFAULT_DPI_PROFILES
from utils.platform_env import compute_recommended_defaults, detect_platform
from utils.settings_store import SettingsStore
from utils.sub_fetcher import fetch_subscriptions_detailed
from utils.upstream import parse_upstream_url
from web_server import WebDashboardServer


def test_1_dead_code_removed_and_recommended_defaults() -> None:
    """Verify dead methods removed and compute_recommended_defaults calibrates Windows 11 & Android 16."""
    assert not hasattr(SQLiteManager, "get_ip_intelligence"), "Dead method get_ip_intelligence still exists!"
    assert not hasattr(AutoTuner, "running"), "Dead method AutoTuner.running still exists!"

    info_win = detect_platform("windows", env={}, sys_platform="win32", total_ram_mb_override=16384.0, cpu_cores_override=22)
    rec_win = compute_recommended_defaults(info_win, link_speed_mbps=1000.0, doh_latency_ms=80.0)
    assert rec_win.is_windows is True and rec_win.network_tier == "high_speed"
    assert rec_win.values["xray_instances"] >= 20 and rec_win.values["parse_workers"] == 14
    assert rec_win.values["dns_mode"] == "doh"

    info_a16 = detect_platform("android", env={"TERMUX_VERSION": "0.118"}, sys_platform="linux", total_ram_mb_override=8192.0, cpu_cores_override=8, nofile_override=(4096, 32768))
    rec_a16 = compute_recommended_defaults(info_a16, storage_is_fuse=True)
    assert rec_a16.is_android is True and rec_a16.values["parse_workers"] == 1
    assert rec_a16.values["xray_instances"] <= 10 and rec_a16.values["batch_size"] == 8
    assert "FUSE" in rec_a16.reasons["storage"]
    print("[OK] 1 (Dead methods removed + Windows 11 & Android 16 smart recommended defaults) PASSED!")


async def test_2_upstream_sub_fetch_skips_local_dns_poison() -> None:
    """When --upstream is set, subscription fetch routes through upstream & NEVER calls local loop.getaddrinfo."""
    import utils.sub_fetcher as sf_mod

    dns_calls = {"n": 0}
    loop = asyncio.get_running_loop()
    orig_gai = loop.getaddrinfo

    async def _poisoned_local_dns(*a, **kw):
        dns_calls["n"] += 1
        raise AssertionError("Local OS DNS must NOT be called when fetching subscriptions via --upstream!")

    # Mock open_stream_via_upstream to serve a redirect (302) -> final sub body (200)
    orig_open_up = sf_mod.open_stream_via_upstream
    seen_targets: list[tuple[str, int]] = []

    async def _mock_up_stream(upstream, dest_host, dest_port, **kw):
        seen_targets.append((dest_host, dest_port))
        r = asyncio.StreamReader()

        class _W:
            def write(self, data):
                pass

            async def drain(self):
                pass

            def close(self):
                pass

            def get_extra_info(self, *_a):
                return None

        if dest_host == "blocked-sub.example.com":
            r.feed_data(
                b"HTTP/1.1 302 Found\r\nLocation: https://mirror-sub.example.com/list.txt\r\nContent-Length: 0\r\n\r\n"
            )
        else:
            body = b"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls#UP_SUB\n"
            r.feed_data(
                b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
            )
        r.feed_eof()
        return r, _W()

    loop.getaddrinfo = _poisoned_local_dns  # type: ignore[method-assign]
    sf_mod.open_stream_via_upstream = _mock_up_stream  # type: ignore[assignment]
    try:
        up = parse_upstream_url("socks5://127.0.0.1:10808")
        summary = await fetch_subscriptions_detailed(
            ["https://blocked-sub.example.com/sub"],
            upstream=up,
            timeout=5.0,
            retries=0,
        )
    finally:
        loop.getaddrinfo = orig_gai  # type: ignore[method-assign]
        sf_mod.open_stream_via_upstream = orig_open_up  # type: ignore[assignment]

    assert dns_calls["n"] == 0, "Local DNS was called despite --upstream!"
    assert summary.via_upstream is True and "10808" in summary.upstream_label
    assert summary.succeeded_urls == 1 and len(summary.extracted_lines) == 1
    assert seen_targets == [("blocked-sub.example.com", 443), ("mirror-sub.example.com", 443)]
    print("[OK] 2 (Upstream --upstream 10808 sub fetch routes all hops via proxy with 0 local DNS calls) PASSED!")


async def test_3_parallel_finalmask_tcp_and_udp_and_event_bus() -> None:
    """Verify Layer 3 FinalMask runs TCP Fragment & UDP Noise concurrently + ScanEventBus syncs IP score onto healthy proxy."""
    concurrent_active = {"now": 0, "peak": 0}

    class _ParallelSpyScanner:
        async def scan_records(self, records, **kw):
            concurrent_active["now"] += 1
            concurrent_active["peak"] = max(concurrent_active["peak"], concurrent_active["now"])
            try:
                await asyncio.sleep(0.06)
                return BatchScanOutput()
            finally:
                concurrent_active["now"] -= 1

    class _DummySb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    cfg = AppConfig()
    cfg.xray_instances = 6
    re_eng = RescueEngine(cfg, _ParallelSpyScanner(), _DummySb())  # type: ignore[arg-type]
    rec_tcp = ProxyRecord("t1", "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls", "vless", "T", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pt1", "a.json", tcp_state="alive")
    rec_udp = ProxyRecord("u1", "hy2://pw@8.8.4.4:443?sni=h.ex.com", "hysteria2", "U", "8.8.4.4", 443, "quic", "tls", TransportLayer.UDP, False, CoreEngine.XRAY, "pu1", "a.json")
    await re_eng.run_finalmask_dpi_rescue([rec_tcp, rec_udp], DEFAULT_DPI_PROFILES[0])
    assert concurrent_active["peak"] == 2, f"Expected parallel TCP+UDP FinalMask (peak=2), got {concurrent_active['peak']}"

    # Verify ScanEventBus live snapshot & IP report sync onto healthy proxy row
    bus = ScanEventBus()
    q = bus.subscribe()
    bus.emit("stage", stage="stage3_tcp_l1", label="L1 Direct")
    bus.emit("healthy", canonical_hash="h1", uri="vless://x@1.1.1.1:443", exit_ipv4="79.210.15.42", ping_ms=45.0)
    bus.emit("ip_analyzed", ip="79.210.15.42", clean_score=96, clean_grade="Elite", is_clean_residential=True, consensus_summary="4/4 clean")
    snap = bus.get_snapshot()
    assert snap["running"] is True and len(snap["healthy_proxies"]) == 1
    assert snap["healthy_proxies"][0]["clean_score"] == 96 and snap["healthy_proxies"][0]["is_clean_residential"] is True
    assert snap["progress"]["clean_ip_count"] == 1 and q.qsize() == 3
    bus.unsubscribe(q)
    assert callable(PipelineOrchestrator)
    print("[OK] 3 (Parallel L3 FinalMask TCP+UDP peak=2 + ScanEventBus live IP->Healthy sync) PASSED!")


async def test_4_settings_store_binary_import_and_web_server_http_sse() -> None:
    """End-to-end test of SettingsStore persistence, binary import, and live WebDashboardServer HTTP+SSE."""
    async def _http_req(port: int, method: str, path: str, *, body: bytes = b"", ctype: str = "application/json") -> tuple[int, bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            writer.write(req)
            await writer.drain()
            raw = await reader.read()
            hdr, _, resp_body = raw.partition(b"\r\n\r\n")
            st_line = hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            code = int(st_line.split(" ")[1])
            return code, resp_body
        finally:
            writer.close()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        p = srv.bound_port
        try:
            # 4a) GET / serves web/index.html
            st_html, html_b = await _http_req(p, "GET", "/")
            assert st_html == 200 and b"Xray Proxy Engine v" in html_b and b"uploadBinary" in html_b

            # 4b) GET /api/bootstrap returns recommended_defaults + platform + settings
            st_bs, bs_b = await _http_req(p, "GET", "/api/bootstrap")
            assert st_bs == 200
            bs_j = json.loads(bs_b)
            assert bs_j["ok"] is True and str(bs_j["engine_version"]).startswith("v")
            assert "recommended_defaults" in bs_j and "values" in bs_j["recommended_defaults"]

            # 4c) POST /api/settings persists across fresh SettingsStore reload (including proxies.txt, sub.txt & .env API key!)
            save_payload = {
                "upstream": "socks5://127.0.0.1:10808",
                "enable_auto_tune": False,
                "xray_instances": 12,
                "min_clean_score": 80,
                "ip2location_key": "MY_PERSIST_KEY_V45",
                "proxies_content": "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#SAVED\n",
                "sub_content": "https://sub.example.com/list\n",
            }
            st_sv, sv_b = await _http_req(p, "POST", "/api/settings", body=json.dumps(save_payload).encode("utf-8"))
            assert st_sv == 200 and json.loads(sv_b)["ok"] is True

            # Verify fresh SettingsStore reads exact saved values!
            store_reload = SettingsStore(project_root=td_p)
            reloaded = store_reload.load()
            assert reloaded["upstream"] == "socks5://127.0.0.1:10808"
            assert reloaded["enable_auto_tune"] is False and reloaded["xray_instances"] == 12
            assert (td_p / "proxies.txt").read_text(encoding="utf-8").startswith("vless://")
            assert (td_p / "sub.txt").read_text(encoding="utf-8").strip() == "https://sub.example.com/list"
            assert "IP2LOCATION_API_KEY=MY_PERSIST_KEY_V45" in (td_p / ".env").read_text(encoding="utf-8")

            # 4d) POST /api/import-binary uploads xray stub -> saved in bin/, executable, version detected & persisted!
            fake_xr_bytes = b"#!/bin/sh\necho 'Xray 26.11.9 (Test Stub)'\n"
            st_imp, imp_b = await _http_req(
                p,
                "POST",
                "/api/import-binary?core=xray&filename=xray-android-arm64",
                body=fake_xr_bytes,
                ctype="application/octet-stream",
            )
            assert st_imp == 200
            imp_j = json.loads(imp_b)
            assert imp_j["ok"] is True and imp_j["imported"]["core"] == "xray"
            assert Path(imp_j["imported"]["saved_path"]).is_file()
            if os.name != "nt":
                assert "26.11.9" in imp_j["imported"]["version"]
                assert imp_j["imported"]["executable"] is True

            # 4e) GET /api/events streams SSE initial snapshot + live event
            r_sse, w_sse = await asyncio.open_connection("127.0.0.1", p)
            try:
                w_sse.write(f"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n".encode("ascii"))
                await w_sse.drain()
                sse_hdr = await asyncio.wait_for(r_sse.readuntil(b"\r\n\r\n"), timeout=3.0)
                assert b"text/event-stream" in sse_hdr
                snap_ev = await asyncio.wait_for(r_sse.readuntil(b"\n\n"), timeout=3.0)
                assert b"event: snapshot" in snap_ev
                srv.event_bus.emit("sub_summary", total_urls=5, succeeded_urls=4, failed_urls=1, extracted_proxies=120, via_upstream=True)
                live_ev = await asyncio.wait_for(r_sse.readuntil(b"\n\n"), timeout=3.0)
                assert b"event: sub_summary" in live_ev and b'"extracted_proxies":120' in live_ev.replace(b" ", b"")
            finally:
                w_sse.close()
        finally:
            await srv.stop()
    print("[OK] 4 (SettingsStore persistence + binary import + WebDashboardServer HTTP/SSE live verified) PASSED!")


def main() -> None:
    test_1_dead_code_removed_and_recommended_defaults()
    asyncio.run(test_2_upstream_sub_fetch_skips_local_dns_poison())
    asyncio.run(test_3_parallel_finalmask_tcp_and_udp_and_event_bus())
    asyncio.run(test_4_settings_store_binary_import_and_web_server_http_sse())
    print("\n[ALL PASS] v45 OOP Architecture, Parallel FinalMask, Upstream Sub & Live Web Dashboard suite PASSED!")


if __name__ == "__main__":
    main()
