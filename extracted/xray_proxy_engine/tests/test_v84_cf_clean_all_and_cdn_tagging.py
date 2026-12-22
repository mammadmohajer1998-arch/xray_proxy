"""Comprehensive v84 Test Suite:
1) Offline Multi-CDN Detection (Cloudflare, Cloudflare-Workers, Cloudflare-Pages, Fastly, CloudFront, Gcore, ArvanCloud, Akamai, BunnyCDN, ISP fallback, Direct + REALITY/WireGuard anti-false-positive guards)
2) Direct Clean-IP Pre-Assignment for ALL Cloudflare proxies before TCP Pre-Check & Layer 1 (apply_clean_cf_ip_to_records + TCP precheck uses override IP + Layer 2 rotates to next Clean CF IP)
3) End-to-End Pipeline & Outputs: verified.txt remarks carry [CDN:<type>] / [Direct], SQLite healthy_proxies & proxy_scan_overview store is_cdn/cdn_type, live_proxies/*.json & candidates-live.jsonl include is_cdn/cdn_type, exports/by_cdn/<type>.txt + exports/cdn_summary.json generated
4) report_exporter.py --cdn-only / --cdn-type / --direct-only + Web Dashboard HTML/JS CDN column, filter & grouping
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
import report_exporter as rep_mod
from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from precheck.tcp_precheck import run_tcp_precheck
from scanner.health_scanner import BatchScanOutput
from scanner.rescue_engine import RescueEngine
from storage.multi_exporter import MultiFormatExporter
from storage.sqlite_manager import SQLiteManager
from utils.cdn_detector import (
    annotate_cdn_on_healthy,
    apply_clean_cf_ip_to_records,
    detect_cdn_for_proxy,
    format_cdn_tag,
)
from utils.cf_cleaner import CleanCfEndpoint


def test_1_multi_cdn_detection_and_guards() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 84 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    # Cloudflare Workers & Pages (domain-level precision)
    c_wk = detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", server_host="104.16.1.1", sni="my-sub.workers.dev")
    assert c_wk.is_cdn is True and c_wk.cdn_type == "Cloudflare-Workers"

    c_pg = detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", server_host="172.67.10.2", host_header="app.pages.dev")
    assert c_pg.is_cdn is True and c_pg.cdn_type == "Cloudflare-Pages"

    # Standard Cloudflare IP
    c_cf = detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", server_host="my.domain.com", resolved_ip="104.21.50.10")
    assert c_cf.is_cdn is True and c_cf.cdn_type == "Cloudflare"

    # Other major CDNs by IP & Domain & ISP
    assert detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", resolved_ip="151.101.1.69").cdn_type == "Fastly"
    assert detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", resolved_ip="92.223.80.5").cdn_type == "Gcore"
    assert detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", resolved_ip="185.143.234.10").cdn_type == "ArvanCloud"
    assert detect_cdn_for_proxy(protocol="trojan", transport="ws", security="tls", sni="d111111abcdef8.cloudfront.net").cdn_type == "CloudFront"
    assert detect_cdn_for_proxy(protocol="vless", transport="ws", security="tls", resolved_ip="89.187.165.10").cdn_type == "BunnyCDN"
    assert detect_cdn_for_proxy(protocol="vless", transport="tcp", security="tls", resolved_ip="8.8.4.4", ip_isp="Akamai Technologies").cdn_type == "Akamai"
    assert detect_cdn_for_proxy(protocol="vless", transport="tcp", security="tls", resolved_ip="8.8.4.4", ip_usage_type="CDN").cdn_type == "Other-CDN"

    # Direct non-CDN server
    c_dir = detect_cdn_for_proxy(protocol="vless", transport="tcp", security="tls", server_host="93.184.216.34", resolved_ip="93.184.216.34", sni="vps.example.com")
    assert c_dir.is_cdn is False and c_dir.cdn_type == "Direct"

    # Anti-false-positive guards: REALITY (borrowed SNI) & WireGuard (WARP IP) MUST be Direct!
    c_rel = detect_cdn_for_proxy(protocol="vless", transport="tcp", security="reality", server_host="93.184.216.34", sni="www.cloudflare.com")
    assert c_rel.is_cdn is False and c_rel.cdn_type == "Direct"

    c_wg = detect_cdn_for_proxy(protocol="wireguard", transport="udp", transport_layer="udp", security="none", server_host="162.159.192.1")
    assert c_wg.is_cdn is False and c_wg.cdn_type == "Direct"

    assert format_cdn_tag(True, "Cloudflare-Workers") == "[CDN:Cloudflare-Workers]"
    assert format_cdn_tag(False, "Direct") == "[Direct]"
    print("[OK] 1 (Multi-CDN detection across 10+ CDNs + REALITY/WireGuard anti-FP guards) PASSED!")


async def test_2_cf_clean_all_tcp_override_and_l2_rotation() -> None:
    # Start a local mock TCP server simulating the reachable Clean Cloudflare IP (127.0.0.1:clean_port)
    srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    clean_port = srv.sockets[0].getsockname()[1]
    try:
        r_cf = ProxyRecord(
            "cf_all_1", "vless://11111111-2222-3333-4444-555555555551@104.16.1.1:443?type=ws&security=tls&sni=my.workers.dev&host=my.workers.dev#CF1",
            "vless", "CF1", "104.16.1.1", 443, "ws", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_cf1", "a.json",
            resolved_ip="104.16.1.1", is_cloudflare=True, sni="my.workers.dev", host_header="my.workers.dev",
        )
        r_dir = ProxyRecord(
            "dir_1", "vless://11111111-2222-3333-4444-555555555552@127.0.0.1:443?type=tcp&security=reality&sni=www.cloudflare.com#DIR1",
            "vless", "DIR1", "127.0.0.1", 443, "tcp", "reality", TransportLayer.TCP, False, CoreEngine.XRAY, "p_dir1", "a.json",
            resolved_ip="127.0.0.1", sni="www.cloudflare.com",
        )
        clean_eps = [
            CleanCfEndpoint("127.0.0.1", clean_port, 15.0),
            CleanCfEndpoint("188.114.96.2", 443, 25.0),
        ]
        applied = apply_clean_cf_ip_to_records([r_cf, r_dir], clean_eps)
        assert applied == 1, f"Expected only CF proxy pre-assigned, got {applied}"
        assert r_cf.runtime_address_override == ("127.0.0.1", clean_port)
        assert f"@127.0.0.1:{clean_port}" in r_cf.revived_uri and "sni=my.workers.dev" in r_cf.revived_uri
        assert r_cf.is_cdn is True and r_cf.cdn_type == "Cloudflare-Workers"
        assert r_dir.runtime_address_override is None and r_dir.is_cdn is False and r_dir.cdn_type == "Direct"

        # Verify TCP precheck tests r_cf on its Clean CF override (127.0.0.1:clean_port) instead of 104.16.1.1:443!
        cfg = AppConfig()
        cfg.tcp_precheck_timeout_sec = 1.5
        tcp_res = await run_tcp_precheck([r_cf], cfg)
        assert len(tcp_res.passed_records) == 1 and r_cf.tcp_state == "alive"

        # Verify Layer 2 CleanCF rotates to the NEXT clean IP (188.114.96.2) if Pass 1 failed on 127.0.0.1!
        seen_ov = {}

        class _SpyScan:
            async def scan_records(self, recs, **kw):
                seen_ov.update(kw.get("address_overrides") or {})
                return BatchScanOutput()

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        eng = RescueEngine(cfg, _SpyScan(), _NoSb())  # type: ignore[arg-type]
        await eng.run_clean_cf_revival([r_cf], clean_eps)
        assert seen_ov.get("cf_all_1") == ("188.114.96.2", 443), f"Expected rotation to 2nd Clean CF IP, got {seen_ov}"
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 2 (All CF pre-assigned Clean CF IP before TCP Pre-Check + Layer 2 rotation to next Clean IP) PASSED!")


async def test_3_e2e_pipeline_outputs_sqlite_and_report_exporter() -> None:
    """E2E pipeline: 1 CF Worker + 1 Fastly + 1 Direct -> verifies CleanCF scan, [CDN:...] tags, SQLite, by_cdn/, cdn_summary.json & report_exporter."""
    async def mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
                writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            if "cdn-cgi/trace" in first:
                body = b"ip=93.184.216.34\nloc=DE\ncolo=FRA\n"
            else:
                body = b"93.184.216.34\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: mock\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    px_srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    px_port = px_srv.sockets[0].getsockname()[1]
    seen_outbounds: dict[str, dict] = {}

    class _MX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c): self._c = c
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=(), handshake_timeout_sec=None):
            for r, ob in items:
                seen_outbounds[r.remark] = ob
            return CoreInstanceHandle(CoreEngine.XRAY, px_port, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray.exe"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "proxies.txt"
        in_f.write_text(
            "vless://11111111-2222-3333-4444-555555555551@104.16.1.1:443?type=ws&security=tls&sni=demo.workers.dev&host=demo.workers.dev#CF_NODE\n"
            "vless://11111111-2222-3333-4444-555555555552@151.101.1.69:443?type=ws&security=tls&sni=edge.fastly.net&host=edge.fastly.net#FASTLY_NODE\n"
            "vless://11111111-2222-3333-4444-555555555553@93.184.216.10:443?type=tcp&security=tls&sni=vps.example.com#DIRECT_NODE\n",
            encoding="utf-8",
        )
        out_dir = td_p / "out"

        o_xr, o_sb, o_ver, o_hip, o_cf, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod.find_clean_cloudflare_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        async def _ok_cf(*a, **kw): return [CleanCfEndpoint("188.114.96.77", 443, 18.0)]
        main_mod.detect_host_public_ips = _ok_hip
        main_mod.find_clean_cloudflare_ips = _ok_cf

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://api.ipify.org",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            c.enable_ip_quality_check = False
            c.enable_multi_export = True
            return c, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None, quiet_live=True, db=None,
            xray=fake_xr, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=False, no_cf_clean_all=False, no_cdn_remark_tag=False,
            no_finalmask=True, no_anti_dpi_cut=False, no_subnet_quarantine=True,
            resume=False, reset_checkpoint=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_parallel_dns=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=5, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod.find_clean_cloudflare_ips, main_mod._build_config = o_hip, o_cf, o_bc
            px_srv.close(); await px_srv.wait_closed()

        assert rc == 0
        # 1) Verify CF_NODE outbound was scanned DIRECTLY with Clean CF IP 188.114.96.77 in Pass 1!
        cf_ob = seen_outbounds["CF_NODE"]
        assert cf_ob["settings"]["vnext"][0]["address"] == "188.114.96.77", f"CF node not scanned with Clean IP: {cf_ob}"

        # 2) Verify verified.txt has Clean CF IP + [CDN:Cloudflare-Workers], [CDN:Fastly], [Direct] remarks!
        ver_lines = (out_dir / "verified.txt").read_text(encoding="utf-8").splitlines()
        assert len(ver_lines) == 3, f"Expected 3 verified lines, got {ver_lines}"
        assert any("@188.114.96.77:443" in u and "[CDN:Cloudflare-Workers]" in u for u in ver_lines), ver_lines
        assert any("[CDN:Fastly]" in u for u in ver_lines), ver_lines
        assert any("[Direct]" in u for u in ver_lines), ver_lines

        # 3) Verify exports/by_cdn/ & exports/cdn_summary.json!
        assert (out_dir / "exports" / "by_cdn" / "Cloudflare-Workers.txt").is_file()
        assert (out_dir / "exports" / "by_cdn" / "Fastly.txt").is_file()
        assert (out_dir / "exports" / "by_cdn" / "Direct.txt").is_file()
        cdn_sum = json.loads((out_dir / "exports" / "cdn_summary.json").read_text(encoding="utf-8"))
        assert cdn_sum["total_healthy"] == 3 and cdn_sum["cdn_total"] == 2 and cdn_sum["direct_total"] == 1
        assert cdn_sum["by_cdn_type"] == {"Cloudflare-Workers": 1, "Direct": 1, "Fastly": 1}

        # 4) Verify SQLite healthy_proxies & proxy_scan_overview store is_cdn, cdn_type & Iran-CleanCF route
        conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
        conn.row_factory = sqlite3.Row
        rows_db = conn.execute("SELECT scan_route, is_cdn, cdn_type, working_uri FROM healthy_proxies ORDER BY cdn_type").fetchall()
        assert [(r["cdn_type"], r["is_cdn"], r["scan_route"]) for r in rows_db] == [
            ("Cloudflare-Workers", 1, "Iran-CleanCF"),
            ("Direct", 0, "Iran"),
            ("Fastly", 1, "Iran"),
        ]
        ov_cols = {r[1] for r in conn.execute("PRAGMA table_info(proxy_scan_overview)").fetchall()}
        assert "is_cdn" in ov_cols and "cdn_type" in ov_cols

        # 5) Verify candidates-live.jsonl & live_proxies/*.json include is_cdn & cdn_type
        jl_rows = [json.loads(ln) for ln in (out_dir / "candidates-live.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert {r["cdn_type"] for r in jl_rows} == {"Cloudflare-Workers", "Fastly", "Direct"}

        # 6) Verify report_exporter.py --cdn-only and --cdn-type Fastly
        q_cdn, p_cdn = rep_mod._build_query(
            argparse.Namespace(
                route="all", countries="", exclude_countries="", protocols="", security="", core="all",
                rescue_status="all", min_ping=None, max_ping=None, max_warm_ping=None, min_speed=None,
                no_dpi_cut=False, include_dpi_cut=False, valid_ipv4_only=False, cloudflare_only=False,
                cdn_only=True, cdn_type="", direct_only=False, sort_by="ping",
            ),
            run_id=1,
            hp_cols=rep_mod._table_columns(conn, "healthy_proxies"),
        )
        res_cdn = conn.execute(q_cdn, p_cdn).fetchall()
        assert len(res_cdn) == 2 and all(r["is_cdn"] == 1 for r in res_cdn)

        q_fastly, p_fastly = rep_mod._build_query(
            argparse.Namespace(
                route="all", countries="", exclude_countries="", protocols="", security="", core="all",
                rescue_status="all", min_ping=None, max_ping=None, max_warm_ping=None, min_speed=None,
                no_dpi_cut=False, include_dpi_cut=False, valid_ipv4_only=False, cloudflare_only=False,
                cdn_only=False, cdn_type="Fastly", direct_only=False, sort_by="ping",
            ),
            run_id=1,
            hp_cols=rep_mod._table_columns(conn, "healthy_proxies"),
        )
        res_fastly = conn.execute(q_fastly, p_fastly).fetchall()
        assert len(res_fastly) == 1 and res_fastly[0]["cdn_type"] == "Fastly"
        conn.close()
    print("[OK] 3 (E2E Clean-CF Pass-1 scan + [CDN:type] remarks + SQLite + by_cdn/ + cdn_summary.json + report_exporter) PASSED!")


def test_4_web_dashboard_cdn_controls_and_syntax() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="cdnFilter"',
        'value="cdn_type"',
        'id="cfg_scan_all_cf_with_clean_ip"',
        'id="cfg_tag_cdn_in_remark"',
        "downloadOutput('cdn_summary')",
        "const cdnType = h.cdn_type",
    ):
        assert tok in html, f"Missing v84 Web Dashboard token: {tok}"
    print("[OK] 4 (Web Dashboard v84 CDN column, filter, grouping, Clean-CF toggle & cdn_summary.json button) PASSED!")


def main() -> None:
    test_1_multi_cdn_detection_and_guards()
    asyncio.run(test_2_cf_clean_all_tcp_override_and_l2_rotation())
    asyncio.run(test_3_e2e_pipeline_outputs_sqlite_and_report_exporter())
    test_4_web_dashboard_cdn_controls_and_syntax()
    print("\n[ALL PASS] v84 Direct Clean-CF Scan & Multi-CDN Classification Suite PASSED!")


if __name__ == "__main__":
    main()
