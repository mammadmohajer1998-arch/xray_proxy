"""Comprehensive Test Suite for v108:
1) Pure-Python Protobuf `geosite.dat` & `geoip.dat` binary encoder/decoder round-trip
2) Smart Device Scanner (Android packages + Windows installed apps/processes)
3) Multi-Source Async Crawler + Manual Overrides + Excluded Domains + Full `.dat` & ZIP Bundle Build
4) Live WebDashboardServer E2E tests for all v108 APIs (Iran Bypass, Failure Autopsy, Run Diff,
   Visual Reports, Gold Pool, Route Simulator + Hop Flow, Storage Maintenance, Output Explorer, Backup/Restore)
5) Web UI & CSS integrity (all v108 studios, Ctrl+K Command Palette, Alerts, zero dup IDs, balanced DOM)
"""
from __future__ import annotations

import asyncio
import collections
import io
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from models.schemas import FailureStage, HealthyProxyRecord, ScanFailureRecord, ScanRunStats
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.iran_bypass_dat import (
    DOMAIN_TYPE_FULL,
    DOMAIN_TYPE_PLAIN,
    DOMAIN_TYPE_ROOT,
    build_iran_bypass_dat_bundle,
    crawl_iran_bypass_sources,
    decode_geoip_dat,
    decode_geosite_dat,
    encode_geoip_dat,
    encode_geosite_dat,
    save_bypass_store,
    scan_installed_iranian_apps,
)
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_protobuf_geosite_and_geoip_binary_roundtrip() -> None:
    gs_in = {
        "IR": [(DOMAIN_TYPE_ROOT, "digikala.com"), (DOMAIN_TYPE_FULL, "my.gov.ir"), (DOMAIN_TYPE_PLAIN, "shaparak")],
        "IRAN-CUSTOM": [(DOMAIN_TYPE_ROOT, "custom-site.ir")],
    }
    raw_gs = encode_geosite_dat(gs_in)
    assert len(raw_gs) > 30
    gs_out = decode_geosite_dat(raw_gs)
    assert set(gs_out["IR"]) == set(gs_in["IR"])
    assert gs_out["IRAN-CUSTOM"] == [(DOMAIN_TYPE_ROOT, "custom-site.ir")]

    # geoip.dat collapses adjacent CIDRs and supports both IPv4 & IPv6
    gi_in = {
        "IR": ["5.160.0.0/24", "5.160.1.0/24", "2a01:5ec0::/32"],
        "PRIVATE": ["10.0.0.0/8", "192.168.0.0/16"],
    }
    raw_gi = encode_geoip_dat(gi_in)
    gi_out = decode_geoip_dat(raw_gi)
    assert "5.160.0.0/23" in gi_out["IR"], f"Adjacent /24 CIDRs should collapse into /23: {gi_out['IR']}"
    assert "2a01:5ec0::/32" in gi_out["IR"]
    assert set(gi_out["PRIVATE"]) == {"10.0.0.0/8", "192.168.0.0/16"}
    print("[OK] 1 (Pure-Python Protobuf geosite.dat & geoip.dat binary round-trip + CIDR collapse) PASSED!")


async def test_2_device_scanner_crawler_manual_and_dat_bundle() -> None:
    # 2a) Android smart scan filters Iranian apps & ignores global non-Iranian apps
    and_scan = scan_installed_iranian_apps(
        platform_override="android",
        simulated_packages=[
            "com.whatsapp",
            "com.android.chrome",
            "ir.divar",
            "com.digikala",
            "com.samanpr.blu",
            "ir.eitaa.messenger",
            "ir.custombank.app",
        ],
    )
    found_and = {a["identifier"] for a in and_scan["detected_apps"]}
    assert {"ir.divar", "com.digikala", "com.samanpr.blu", "ir.eitaa.messenger", "ir.custombank.app"} <= found_and
    assert "com.whatsapp" not in found_and and "com.android.chrome" not in found_and

    # 2b) Windows smart scan detects Iranian desktop apps by exe / Persian name / .ir URL
    win_scan = scan_installed_iranian_apps(
        platform_override="windows",
        simulated_windows_entries=[
            {"exe": "notepad.exe", "display_name": "Notepad", "publisher": "Microsoft"},
            {"exe": "rubika.exe", "display_name": "Rubika Desktop", "publisher": "Tosca"},
            {"exe": "holoo.exe", "display_name": "نرم‌افزار حسابداری هلو", "publisher": "طرفه‌نگار", "url": "https://holoo.co.ir"},
        ],
    )
    found_win = {a["identifier"] for a in win_scan["detected_apps"]}
    assert {"rubika.exe", "holoo.exe"} <= found_win and "notepad.exe" not in found_win

    # 2c) Multi-source async crawler + manual customization + excluded domain + full .dat bundle build
    async def mock_fetch(method: str, url: str, **_kw):
        if "ipv4" in url:
            return 200, {}, b"# comment\n5.200.0.0/16\n185.143.232.0/22\n", ""
        if "ipv6" in url:
            return 200, {}, b"2a01:5ec0::/32\n", ""
        if "custom-proxy" in url:
            return 200, {}, b"bbc.com\n", ""
        if "category-ir" in url:
            return 200, {}, b"domain:v2fly-ir.example\nfull:exact-ir.example\nskip-ad.example @ads\n", ""
        return 200, {}, b"DOMAIN-SUFFIX,crawled-iran.org\n- '+.persian-shop.net'\n", ""

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        crawl_res = await crawl_iran_bypass_sources(
            output_dir=out_d,
            custom_urls=["https://example.test/my-iran-domains.txt"],
            fetch_fn=mock_fetch,
        )
        assert crawl_res["ok"] is True and crawl_res["sources_ok"] == crawl_res["sources_total"] and crawl_res["sources_ok"] >= 6
        assert crawl_res["crawled_domains_total"] >= 4 and crawl_res["crawled_cidrs_total"] >= 3

        # Add manual domains/apps/CIDRs + exclude one domain
        from utils.iran_bypass_dat import load_bypass_store
        st = load_bypass_store(out_d)
        st["manual_domains"] = ["my-custom-bank.ir", "full:portal.internal.ir", "keyword:shaparak"]
        st["manual_cidrs"] = ["94.182.0.0/16"]
        st["manual_android_packages"] = ["ir.my.customapp"]
        st["manual_windows_processes"] = ["myiranapp.exe"]
        st["excluded_domains"] = ["crawled-iran.org"]
        st["detected_apps"] = [*and_scan["detected_apps"], *win_scan["detected_apps"]]
        save_bypass_store(out_d, st)

        built = build_iran_bypass_dat_bundle(out_d, project_root=td_p, install_to_bin=True)
        assert built["ok"] is True and built["installed_to_bin"] is True
        assert (td_p / "bin/geosite.dat").is_file() and (td_p / "bin/geoip.dat").is_file()

        dec_gs = decode_geosite_dat((out_d / "iran_bypass/geosite.dat").read_bytes())
        ir_vals = {v for _, v in dec_gs["IR"]}
        assert "digikala.com" in ir_vals and "my-custom-bank.ir" in ir_vals and "v2fly-ir.example" in ir_vals
        assert "crawled-iran.org" not in ir_vals, "Excluded domain leaked into geosite.dat!"
        assert "skip-ad.example" not in ir_vals, "@ads domain leaked into IR category!"
        assert "IRAN-CUSTOM" in dec_gs and "IRAN-APPS" in dec_gs and "CATEGORY-ADS-ALL" in dec_gs

        dec_gi = decode_geoip_dat((out_d / "iran_bypass/geoip.dat").read_bytes())
        assert len(dec_gi["IR"]) >= 20 and "PRIVATE" in dec_gi

        # Verify bundle ZIP integrity
        bz = out_d / "iran_bypass/iran_bypass_bundle.zip"
        assert bz.is_file()
        with zipfile.ZipFile(bz, "r") as zf:
            names = set(zf.namelist())
            assert {"geosite.dat", "geoip.dat", "iran_bypass_android_packages.txt", "iran_bypass_windows_processes.txt", "README_INSTALL.txt"} <= names
    print("[OK] 2 (Smart Android/Windows scanner + Async Crawler + Manual/Excluded + Binary .dat & ZIP Bundle) PASSED!")


async def test_3_live_web_server_all_v108_routes() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)
        db_p = out_d / "proxy_scanner.db"

        # Seed SQLite with 2 runs for Failure Autopsy, Run Diff & Visual Reports
        cfg = AppConfig()
        cfg.db_path = db_p
        cfg.enable_sqlite_async_writer = False
        db = SQLiteManager(cfg)
        await db.initialize()
        try:
            u1 = "vless://11111111-2222-3333-4444-555555555501@8.8.8.8:443?security=tls&sni=a.ex#N1"
            u2 = "vless://11111111-2222-3333-4444-555555555502@8.8.4.4:443?security=tls&sni=b.ex#N2"
            u3 = "vless://11111111-2222-3333-4444-555555555503@1.1.1.1:443?security=tls&sni=c.ex#N3"
            r1 = await db.start_run("in.txt", "all.json", "26", "1.14")
            await db.add_healthy(HealthyProxyRecord("h1", u1, "vless", "N1", "8.8.8.8", "8.8.8.8", 443, "tcp", "tls", False, "xray", "all.json", "p1", "93.184.216.34", "DE", "FRA", 20.0, 95.0, 90.0, "trace", 0, working_uri=u1, clean_score=92, is_clean_residential=True))
            await db.add_healthy(HealthyProxyRecord("h2", u2, "vless", "N2", "8.8.4.4", "8.8.4.4", 443, "tcp", "tls", False, "xray", "all.json", "p2", "93.184.216.35", "NL", "AMS", 30.0, 130.0, 120.0, "trace", 0, working_uri=u2))
            await db.flush_all()
            await db.update_run_stats(ScanRunStats(run_id=r1, iran_healthy_count=2), finished=True)

            r2 = await db.start_run("in.txt", "all.json", "26", "1.14")
            await db.add_healthy(HealthyProxyRecord("h1", u1, "vless", "N1", "8.8.8.8", "8.8.8.8", 443, "tcp", "tls", False, "xray", "all.json", "p1", "93.184.216.34", "DE", "FRA", 18.0, 82.0, 80.0, "trace", 0, working_uri=u1, clean_score=92, is_clean_residential=True))
            await db.add_healthy(HealthyProxyRecord("h3", u3, "vless", "N3", "1.1.1.1", "1.1.1.1", 443, "tcp", "tls", False, "xray", "all.json", "p3", "93.184.216.36", "SE", "ARN", 25.0, 110.0, 105.0, "trace", 0, working_uri=u3))
            await db.add_failures_bulk([
                ScanFailureRecord("f1", u2, "vless", "all.json", FailureStage.TCP_PRECHECK.value, "tcp_timeout", 1, "tcp_timeout_3s"),
                ScanFailureRecord("f2", u2, "vless", "all.json", FailureStage.POST_HANDSHAKE_CUT.value, "dpi_post_handshake_cut", 1, "dpi_cut"),
            ])
            await db.flush_all()
            await db.update_run_stats(ScanRunStats(run_id=r2, iran_healthy_count=2, final_failed_count=2), finished=True)
        finally:
            await db.close()

        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None, raw_bytes: bool = False):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(body_obj) if body_obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    st = int(hdr.split(b" ", 2)[1])
                    return st, (b if raw_bytes else orjson.loads(b))
                finally:
                    w.close()

            # A. Iran Bypass APIs + .dat binary download
            st, j = await _req("GET", "/api/iran-bypass/state")
            assert st == 200 and j["ok"] is True and j["seed_stats"]["catalog_android_packages"] >= 60

            st, j = await _req("POST", "/api/iran-bypass/scan-device", {"platform": "android", "packages": ["ir.divar", "com.whatsapp"]})
            assert st == 200 and j["detected_count"] == 1

            st, j = await _req("POST", "/api/iran-bypass/custom", {"manual_domains": ["mytest.ir"], "excluded_domains": ["force-vpn.ir"]})
            assert st == 200 and "mytest.ir" in j["store"]["manual_domains"]

            st, j = await _req("POST", "/api/iran-bypass/build-dat", {"install_to_bin": True})
            assert st == 200 and j["ok"] is True and j["ir_domains_total"] >= 150

            st_dl, b_gs = await _req("GET", "/api/download?file=iran_geosite_dat", raw_bytes=True)
            assert st_dl == 200 and "IR" in decode_geosite_dat(b_gs)

            # B. Failure Autopsy, Run Diff & Visual Reports
            st, j = await _req("GET", "/api/analytics/failures")
            assert st == 200 and j["total_failures"] == 2 and j["retryable_failures"] == 2, f"got st={st} j={j}"

            st, j = await _req("GET", "/api/analytics/run-diff")
            assert st == 200 and j["has_diff"] is True and j["persisted_count"] == 1 and j["added_count"] == 1 and j["died_count"] == 1
            assert j["avg_ping_delta_ms"] == -13.0

            st, j = await _req("POST", "/api/reports/export", {"format": "csv", "sort_by": "ping"})
            assert st == 200 and j["count"] == 2 and "93.184.216.34" in j["content"]

            # C. Gold Pool
            st, j = await _req("POST", "/api/gold-pool/add", {"uri": u1, "tag": "پی‌پال آلمان", "country_code": "DE"})
            assert st == 200 and j["count"] == 1
            gid = j["items"][0]["id"]
            st, j = await _req("GET", "/api/gold-pool")
            assert st == 200 and j["count"] == 1
            st, j = await _req("POST", "/api/gold-pool/remove", {"id": gid})
            assert st == 200 and j["count"] == 0

            # D. Route Simulator + Hop Flow & Client Connections
            st, j = await _req("POST", "/api/client/simulate-route", {"target": "digikala.com"})
            assert st == 200 and j["action"] == "DIRECT" and len(j["hops"]) >= 2

            st, j = await _req("POST", "/api/client/simulate-route", {"target": "ir.divar"})
            assert st == 200 and j["action"] == "DIRECT"

            st, j = await _req("POST", "/api/client/simulate-route", {"target": "rubika.exe"})
            assert st == 200 and j["action"] == "DIRECT"

            st, j = await _req("POST", "/api/client/simulate-route", {"target": "force-vpn.ir"})
            assert st == 200 and j["action"] == "PROXY"

            st, j = await _req("POST", "/api/client/simulate-route", {"target": "openai.com"})
            assert st == 200 and j["action"] == "PROXY"

            st, j = await _req("GET", "/api/client/connections")
            assert st == 200 and j["ok"] is True

            # E. Storage Stats & Maintenance
            st, j = await _req("GET", "/api/storage/stats")
            assert st == 200 and j["db_size_bytes"] > 0 and "healthy_proxies" in j["tables"]

            st, j = await _req("POST", "/api/storage/maintain", {"action": "vacuum_db"})
            assert st == 200 and j["ok"] is True

            # F. Output Explorer, Preview & Export ZIP
            st, j = await _req("GET", "/api/files/explorer")
            assert st == 200 and j["total_count"] >= 5
            st, j = await _req("GET", "/api/files/preview?path=iran_bypass/iran_bypass_android_packages.txt")
            assert st == 200 and "ir.divar" in j["content"]
            st, zb = await _req("GET", "/api/files/export-zip", raw_bytes=True)
            assert st == 200 and zipfile.ZipFile(io.BytesIO(zb)).testzip() is None

            # G. Backup Export, Diff & Restore
            st, j_bk = await _req("GET", "/api/backup/export")
            assert st == 200 and j_bk["backup"]["schema"] == "xray_proxy_engine_backup_v1"
            st, j_df = await _req("GET", "/api/backup/diff")
            assert st == 200 and j_df["ok"] is True
            j_bk["backup"]["settings"]["batch_size"] = 24
            st, j_im = await _req("POST", "/api/backup/import", {"backup": j_bk["backup"]})
            assert st == 200 and j_im["ok"] is True and j_im["settings"]["batch_size"] == 24
        finally:
            await srv.stop()
    print("[OK] 3 (Live WebDashboardServer E2E: all 24 v108 routes verified) PASSED!")


def test_4_web_ui_and_css_v108_integrity() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    for tok in (
        'id="btnCmdPalette"',
        'id="btnAlertsToggle"',
        'id="cmdPaletteModal"',
        'id="ltFailures"',
        'id="ltGold"',
        'id="ltArena"',
        'id="ltGeoMap"',
        'id="ltReports"',
        'id="clSubRoute"',
        'id="stMaintenance"',
        'id="shSubIranBypass"',
        'id="shSubFiles"',
        'id="btnIbBuildDat"',
        'id="btnIbCrawl"',
        'id="btnIbScanDevice"',
        'id="ibManualDomains"',
        'id="ibManualAndroid"',
        'id="ibManualWindows"',
        "function openIranBypassStudio(",
        "async function buildIranBypassDatUI(",
        "async function crawlIranBypassUI(",
        "async function scanDeviceIranAppsUI(",
        "async function loadFailureAutopsyUI(",
        "async function loadGoldPoolUI(",
        "async function runNodeArenaUI(",
        "function renderOfflineGeoMap(",
        "async function loadRunDiffUI(",
        "async function runRouteSimulatorUI(",
        "async function loadStorageStatsUI(",
        "async function loadOutputExplorerUI(",
        "function openCmdPalette(",
        "function toggleDesktopAlerts(",
    ):
        assert tok in html, f"Missing v108 UI/JS token: {tok}"

    assert ".v108-hop-flow{" in css and ".cmdp-item{" in css and ".iran-dat-grid{" in css

    # Strict anti-overlap navigation invariants (Sidebar, MainNav, MobileBottomNav & MobileMoreSheet)
    main_panes = re.findall(r'<div class="main-pane[^"]*" id="([^"]+)"', body)
    assert len(main_panes) == 9

    m_sb = re.search(r'<aside class="app-sidebar".*?</aside>', body, re.S)
    assert m_sb
    sb_tabs = re.findall(r'class="sb-item[^"]*"[^>]*data-tab="([^"]+)"', m_sb.group(0))
    assert len(sb_tabs) == len(set(sb_tabs)) == len(main_panes), f"Sidebar must have 1-to-1 unique main tabs, got {sb_tabs}"
    assert set(sb_tabs) == set(main_panes)
    assert "openIranBypassStudio(" not in m_sb.group(0), "Subtab shortcut must not duplicate mtSubHub in sidebar"

    m_mb = re.search(r'<nav class="mobile-bottom-nav".*?</nav>', body, re.S)
    m_ms = re.search(r'id="mobileMoreSheet".*?<div class="toast"', body, re.S)
    assert m_mb and m_ms
    mb_tabs = [t for t in re.findall(r'data-tab="([^"]+)"', m_mb.group(0)) if t != "__more__"]
    ms_grid_m = re.search(r'<div class="sheet-grid">(.*?)</div>', m_ms.group(0), re.S)
    assert ms_grid_m
    ms_tabs = re.findall(r'data-tab="([^"]+)"', ms_grid_m.group(1))
    assert not (set(mb_tabs) & set(ms_tabs)), f"Overlap between mobileBottomNav and mobileMoreSheet: {set(mb_tabs) & set(ms_tabs)}"
    assert set(mb_tabs) | set(ms_tabs) == set(main_panes), "Mobile BottomNav + MoreSheet must partition all 9 main tabs"
    assert "openIranBypassStudio(" not in m_ms.group(0), "Subtab shortcut must not duplicate mtSubHub in mobileMoreSheet"
    assert "openCmdPalette(" not in ms_grid_m.group(1), "Command Palette belongs in .sheet-actions, not .sheet-grid"
    assert 'id="btnAlertsToggleMobile"' in m_ms.group(0)
    assert ".top-actions #btnCmdPalette,.top-actions #btnAlertsToggle" in html
    print("[OK] 4 (Web UI all v108 studios, Iran Bypass .dat UI, Ctrl+K Palette, CSS & 0 dup IDs) PASSED!")


def main() -> None:
    test_1_protobuf_geosite_and_geoip_binary_roundtrip()
    asyncio.run(test_2_device_scanner_crawler_manual_and_dat_bundle())
    asyncio.run(test_3_live_web_server_all_v108_routes())
    test_4_web_ui_and_css_v108_integrity()
    print("\n[ALL PASS] v108 Comprehensive Iran Bypass (.dat) & Creative Dashboard Studios Suite PASSED!")


if __name__ == "__main__":
    main()
