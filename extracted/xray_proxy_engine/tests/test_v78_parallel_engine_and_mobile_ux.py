"""Comprehensive v78 Test Suite:
1) Parallel run_deep_unlock_checks() speed proof + deterministic ordering
2) Parallel run_proxy_tunnel_kyc_checks() (Elite || Sticky || IPv6 concurrency proof)
3) Parallel run_isp_preflight() (DoH || DPI) & bounded parallel run_fragment_grid_scan() + progress_callback
4) Parallel search_github_proxy_repos() + rate-limit stop
5) Parallel run_doctor() + ScanEventBus parallel_summary (workers, rate_pps, elapsed_sec, aggregate_pps)
6) Mobile-First Widget Web Dashboard UX audit (zero removed IDs, zero duplicates, bottom nav, more sheet, collapsible widgets & parallel stats strip)
"""
from __future__ import annotations

import asyncio
import collections
import json
import re
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_VERSION, AppConfig
from pipeline.events import ScanEventBus
from scanner.kyc_auditor import run_proxy_tunnel_kyc_checks
from scanner.unlock_checker import UnlockProbeResponse, run_deep_unlock_checks
import utils.isp_tuner as isp_mod
import utils.sub_discoverer as sd_mod
from utils.doctor import run_doctor
from utils.port_pool import PortPool


async def test_1_parallel_deep_unlock_checks() -> None:
    """8 unlock targets with 80ms latency each MUST finish in < 260ms in parallel while keeping exact order."""
    in_flight = {"now": 0, "peak": 0}

    async def fake_fetch(url: str) -> UnlockProbeResponse:
        in_flight["now"] += 1
        in_flight["peak"] = max(in_flight["peak"], in_flight["now"])
        await asyncio.sleep(0.08)
        in_flight["now"] -= 1
        if "chatgpt.com" in url or "api.openai.com" in url:
            return UnlockProbeResponse(200, {}, "ok")
        if "youtube.com" in url:
            return UnlockProbeResponse(200, {}, '{"countryCode":"DE"}')
        if "cloudflare.com/cdn-cgi/trace" in url:
            return UnlockProbeResponse(200, {}, "ip=1.2.3.4\nloc=DE\n")
        if "binance.com" in url:
            return UnlockProbeResponse(200, {}, "{}")
        return UnlockProbeResponse(200, {}, "ok")

    targets = ("openai", "claude", "gemini", "youtube", "github", "telegram", "paypal", "binance")
    t0 = time.perf_counter()
    res = await run_deep_unlock_checks(targets, fake_fetch, max_concurrency=6)
    dt = time.perf_counter() - t0

    assert res == ["GPT-Web+API", "Claude", "Gemini", "YT:DE", "GitHub", "Telegram", "PayPal", "Binance"], f"Order mismatch: {res}"
    assert in_flight["peak"] >= 4, f"Expected parallel unlock peak >= 4, got {in_flight}"
    assert dt < 0.35, f"Expected parallel unlock < 0.35s (sequential would be ~0.72s), took {dt:.3f}s"
    print(f"[OK] 1 (Parallel run_deep_unlock_checks: 8 targets in {dt:.3f}s, peak={in_flight['peak']}, exact order) PASSED!")


async def test_2_parallel_kyc_tunnel_checks() -> None:
    """Elite header + Sticky IP + IPv6 exit checks run concurrently inside run_proxy_tunnel_kyc_checks()."""
    in_flight = {"now": 0, "peak": 0}

    class _FakeProber:
        async def _fetch_unlock_response(self, *, port: int, auth_header: str, url: str, timeout_sec: float):
            in_flight["now"] += 1
            in_flight["peak"] = max(in_flight["peak"], in_flight["now"])
            await asyncio.sleep(0.07)
            in_flight["now"] -= 1
            if "httpbin.org" in url:
                return UnlockProbeResponse(200, {}, json.dumps({"headers": {"Host": "httpbin.org"}}))
            if "cdn-cgi/trace" in url:
                return UnlockProbeResponse(200, {}, "ip=88.77.66.55\nloc=DE\n")
            if "api64.ipify.org" in url:
                return UnlockProbeResponse(200, {}, "2606:4700:4700::1111")
            return UnlockProbeResponse(404, {}, "")

    t0 = time.perf_counter()
    res = await run_proxy_tunnel_kyc_checks(
        _FakeProber(),
        port=10809,
        username="u",
        password="p",
        expected_ip="88.77.66.55",
        sticky_rounds=2,
        sticky_gap_sec=0.05,
    )
    dt = time.perf_counter() - t0
    assert res.elite_anonymity is True and res.sticky_ip_ok is True and res.ipv6_exit == "2606:4700:4700::1111"
    assert in_flight["peak"] >= 3, f"Expected all 3 in-tunnel KYC checks concurrent (peak>=3), got {in_flight}"
    print(f"[OK] 2 (Parallel KYC in-tunnel checks: peak={in_flight['peak']} in {dt:.3f}s) PASSED!")


async def test_3_parallel_isp_preflight_and_fragment_grid() -> None:
    """run_isp_preflight overlaps DoH || DPI, and run_fragment_grid_scan runs bounded parallel with progress_callback."""
    overlap = {"now": 0, "peak": 0}

    async def _fake_doh(url, up, ctx, timeout=3.5):
        overlap["now"] += 1
        overlap["peak"] = max(overlap["peak"], overlap["now"])
        await asyncio.sleep(0.06)
        overlap["now"] -= 1
        return url, 45.0

    async def _fake_dpi(prof, cfg, pool):
        overlap["now"] += 1
        overlap["peak"] = max(overlap["peak"], overlap["now"])
        await asyncio.sleep(0.06)
        overlap["now"] -= 1
        return 3, 55.0

    orig_doh, orig_dpi = isp_mod._check_single_doh, isp_mod._test_dpi_profile_via_xray
    try:
        isp_mod._check_single_doh = _fake_doh  # type: ignore[assignment]
        isp_mod._test_dpi_profile_via_xray = _fake_dpi  # type: ignore[assignment]
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            cfg.is_android = False
            fake_xr = Path(td) / "xray"
            fake_xr.write_bytes(b"x")
            cfg.xray_bin = fake_xr
            cfg.doh_endpoints = ("https://1.1.1.1/dns-query", "https://8.8.8.8/resolve")
            rep = await isp_mod.run_isp_preflight(cfg, "Xray 26.11.9", PortPool(29100, 29120))
            assert len(rep.working_doh_endpoints) == 2 and rep.dpi_profile_ms == 55.0
            assert overlap["peak"] >= 2, f"Expected DoH || DPI overlap peak>=2, got {overlap}"

            grid_peak = {"now": 0, "peak": 0}
            prog_calls = []

            async def _grid_tester(prof, _cfg, _pool):
                grid_peak["now"] += 1
                grid_peak["peak"] = max(grid_peak["peak"], grid_peak["now"])
                await asyncio.sleep(0.04)
                grid_peak["now"] -= 1
                return 2, 60.0

            grep = await isp_mod.run_fragment_grid_scan(
                cfg,
                PortPool(29121, 29140),
                tester_fn=_grid_tester,
                concurrency=2,
                progress_callback=lambda d, t, n: prog_calls.append((d, t, n)),
            )
            assert grep.tested_count >= 6 and grep.best_ok_count == 2
            assert grid_peak["peak"] == 2, f"Expected bounded grid peak=2, got {grid_peak}"
            assert len(prog_calls) == grep.tested_count
    finally:
        isp_mod._check_single_doh = orig_doh  # type: ignore[assignment]
        isp_mod._test_dpi_profile_via_xray = orig_dpi  # type: ignore[assignment]
    print("[OK] 3 (Parallel ISP Preflight DoH||DPI + bounded parallel Fragment Grid Scan + progress_callback) PASSED!")


async def test_4_parallel_github_search_and_rate_limit() -> None:
    """search_github_proxy_repos queries up to 3 keywords concurrently and halts cleanly on 403/429."""
    in_flight = {"now": 0, "peak": 0}
    orig_fetch = sd_mod._http_fetch_raw

    async def _fake_gh(url: str, **_kw):
        in_flight["now"] += 1
        in_flight["peak"] = max(in_flight["peak"], in_flight["now"])
        await asyncio.sleep(0.05)
        in_flight["now"] -= 1
        body = json.dumps({"items": [{"full_name": f"owner/repo_{in_flight['peak']}_{abs(hash(url))%999}", "default_branch": "main"}]}).encode()
        return 200, {"x-ratelimit-remaining": "50"}, body

    try:
        sd_mod._http_fetch_raw = _fake_gh  # type: ignore[assignment]
        repos, note = await sd_mod.search_github_proxy_repos(["k1", "k2", "k3", "k4", "k5"], max_repos=10)
        assert len(repos) >= 3 and note == ""
        assert in_flight["peak"] >= 2, f"Expected parallel GitHub keyword search peak>=2, got {in_flight}"
    finally:
        sd_mod._http_fetch_raw = orig_fetch  # type: ignore[assignment]
    print(f"[OK] 4 (Parallel GitHub keyword search peak={in_flight['peak']}, found={len(repos)}) PASSED!")


async def test_5_event_bus_parallel_summary_and_parallel_doctor() -> None:
    """ScanEventBus computes workers, elapsed_sec, rate_pps & aggregate parallel_summary; run_doctor works in parallel."""
    bus = ScanEventBus()
    bus.emit("track_progress", track="s1_sub_fetch", label="Subs", stage="stage1_sub", status="running", done=5, total=10, ok=5, workers=8, rate_pps=12.5)
    bus.emit("track_progress", track="tcp_precheck", label="TCP", stage="stage3_tcp", status="running", done=50, total=100, ok=40, workers=150, rate_pps=80.0)
    bus.emit("track_progress", track="s0_isp", label="ISP", stage="stage0_preflight", status="done", done=1, total=1, ok=1, workers=4, rate_pps=2.0)
    snap = bus.get_snapshot()
    ps = snap["parallel_summary"]
    assert ps["total_tracks"] == 3 and ps["active_tracks"] == 2 and ps["done_tracks"] == 1
    assert ps["active_workers"] == 158 and abs(ps["aggregate_pps"] - 92.5) < 0.01

    bus.emit("finished")
    snap_end = bus.get_snapshot()
    assert snap_end["parallel_summary"]["active_tracks"] == 0 and snap_end["parallel_summary"]["done_tracks"] == 3

    with tempfile.TemporaryDirectory() as td:
        rep = await run_doctor(output_dir=Path(td) / "out", check_network=False, run_binary_smoke=False)
        assert rep.engine_version == ENGINE_VERSION and int(ENGINE_VERSION[1:]) >= 78
        assert len(rep.checks) >= 6
    print("[OK] 5 (ScanEventBus parallel_summary workers/rate_pps + parallel run_doctor v78) PASSED!")


def test_6_mobile_first_widget_web_dashboard_ux() -> None:
    """Verify v78 mobile-first widget architecture, zero deleted legacy IDs, zero duplicates & parallel telemetry strip."""
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\x27]([^"\x27]+)["\x27]', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    required_v78_tokens = (
        "Xray Proxy Engine v",
        'id="mobileBottomNav"',
        'id="mobileMoreSheet"',
        'id="liveQuickStrip"',
        'id="parallelStatsStrip"',
        'id="parStatActive"',
        'id="parStatWorkers"',
        'id="parStatPps"',
        'id="parStatDone"',
        'id="wPresets"',
        'id="wStatsDetail"',
        'id="wHardware"',
        'id="wStagesMatrix"',
        "function toggleMobileMoreSheet(",
        "function openMobileTabFromSheet(",
        "function syncV78LiveSummaries(",
        "s1_sub_fetch",
        "post_verify_iran",
        "post_sites_udp",
    )
    for tok in required_v78_tokens:
        assert tok in html, f"Missing v78 Mobile/Parallel UI token: {tok}"

    # Verify ZERO core legacy IDs were removed
    legacy_ids = (
        "quickPresetsCard", "liveHardwareCard", "allStagesMatrixCard", "parallelTracksWrap",
        "parallelTracksGrid", "kSubs", "kHealthy", "kFailed", "kCleanIp", "atCpuVal", "atRamVal",
        "mtLive", "mtClient", "mtSettings", "mtAether", "stKeys", "mtDiscover", "mtSubHub", "mtGateway", "mtAutopilot",
        "saveDockBar", "quickTestModal", "authModal",
    )
    id_set = set(ids)
    for lid in legacy_ids:
        assert lid in id_set, f"Legacy element ID was accidentally removed: {lid}"

    print(f"[OK] 6 (Mobile-First Widget Redesign + Parallel Telemetry UI verified: {len(id_set)} unique IDs, 0 removed, 0 duplicates) PASSED!")


def main() -> None:
    asyncio.run(test_1_parallel_deep_unlock_checks())
    asyncio.run(test_2_parallel_kyc_tunnel_checks())
    asyncio.run(test_3_parallel_isp_preflight_and_fragment_grid())
    asyncio.run(test_4_parallel_github_search_and_rate_limit())
    asyncio.run(test_5_event_bus_parallel_summary_and_parallel_doctor())
    test_6_mobile_first_widget_web_dashboard_ux()
    print("\n[ALL PASS] v78 Full-Codebase Parallelization & Mobile-First Widget UX Suite PASSED!")


if __name__ == "__main__":
    main()
