"""Regression & unit test suite for xray_proxy_engine v34:
Real-Time Concurrent IP Cleanliness Intelligence & 0-100 Scoring Engine.
Covers:
1) 9-dimension 0-100 scoring curve: spotless residential (100 Elite), mild fraud, botnet/Tor/bogon hard ceilings,
   VPN/public proxy/residential proxy/AI crawler, word-boundary ISP keywords (Dawson vs AWS), Anycast, basic plan cap
2) RealtimeIpQualityAnalyzer with mock IP2Location HTTP server:
   - Authorization: Bearer header auth
   - Per-IP in-flight deduplication (multiple proxies sharing 1 exit IP -> 1 API call)
   - L2 SQLite persistent cache (2nd run = 0 API calls)
   - Error 10001 (Invalid IP) does NOT halt subsequent lookups
   - Fatal error 10006 (Insufficient credits) DOES halt further API calls
3) End-to-End run_pipeline real-time concurrent IP cleanliness analysis during scan ->
   enriches healthy_proxies + ip_intelligence + exports sorted output/clean_residential.txt
4) report_exporter.py --min-clean-score, --clean-residential-only, --max-fraud-score, --sort-by clean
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
from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine
from storage.sqlite_manager import SQLiteManager
from utils.ip_intelligence import (
    RealtimeIpQualityAnalyzer,
    evaluate_ip_cleanliness,
    is_public_routable_ip,
    normalize_ip,
)


def _base_clean_payload(ip: str = "79.210.15.42") -> dict:
    return {
        "ip": ip,
        "country_code": "DE",
        "country_name": "Germany",
        "region_name": "Hesse",
        "city_name": "Frankfurt am Main",
        "zip_code": "60311",
        "idd_code": "49",
        "latitude": 50.11,
        "longitude": 8.68,
        "time_zone": "+01:00",
        "time_zone_info": {"olson": "Europe/Berlin", "is_dst": False},
        "isp": "Deutsche Telekom AG",
        "domain": "telekom.de",
        "asn": "3320",
        "as": "Deutsche Telekom AG",
        "as_info": {"as_name": "Deutsche Telekom AG", "as_usage_type": "ISP", "as_cidr": "79.192.0.0/10"},
        "usage_type": "ISP",
        "address_type": "Unicast",
        "net_speed": "DSL",
        "ads_category_name": "Telecommunications",
        "fraud_score": 0,
        "is_proxy": False,
        "proxy": {
            "last_seen": 0,
            "proxy_type": "-",
            "threat": "-",
            "provider": "-",
            "is_vpn": False,
            "is_tor": False,
            "is_data_center": False,
            "is_public_proxy": False,
            "is_web_proxy": False,
            "is_web_crawler": False,
            "is_ai_crawler": False,
            "is_residential_proxy": False,
            "is_consumer_privacy_network": False,
            "is_enterprise_private_network": False,
            "is_spammer": False,
            "is_scanner": False,
            "is_botnet": False,
            "is_bogon": False,
        },
    }


def test_1_nine_dimension_scoring_model() -> None:
    """Verify 0-100 scoring across clean residential, mild fraud, VPN, botnet/Tor, AI bot, ISP keywords, basic plan."""
    # 1a) Spotless residential ISP -> 100/100 Elite, is_clean_residential=True
    r_elite = evaluate_ip_cleanliness(_base_clean_payload())
    assert r_elite.clean_score == 100 and r_elite.clean_grade == "Elite" and r_elite.is_clean_residential is True
    assert r_elite.risk_flags == () and r_elite.data_depth == "full"

    # 1b) Word-boundary protection: "Dawson Cable" must NOT trigger "aws" false positive!
    dawson = _base_clean_payload("71.12.34.56")
    dawson["isp"] = "Dawson Fiber Broadband"
    dawson["as_info"]["as_name"] = "Shaws Cable Communications"
    r_dawson = evaluate_ip_cleanliness(dawson)
    assert r_dawson.clean_score == 100 and r_dawson.is_clean_residential is True

    # 1c) Mild fraud_score=8 on residential -> still Clean (>=90 or >=85), is_clean_residential=True
    mild = _base_clean_payload("79.210.15.43")
    mild["fraud_score"] = 8
    r_mild = evaluate_ip_cleanliness(mild)
    assert 90 <= r_mild.clean_score <= 96 and r_mild.is_clean_residential is True

    # 1d) VPN + Datacenter + recent activity -> heavily penalized & NOT residential
    vpn_dc = _base_clean_payload("185.220.10.5")
    vpn_dc["usage_type"] = "DCH"
    vpn_dc["as_info"]["as_usage_type"] = "DCH"
    vpn_dc["isp"] = "Hetzner Online GmbH"
    vpn_dc["fraud_score"] = 45
    vpn_dc["is_proxy"] = True
    vpn_dc["proxy"].update({"is_vpn": True, "is_data_center": True, "proxy_type": "VPN", "provider": "NordVPN", "last_seen": 2})
    r_vpn = evaluate_ip_cleanliness(vpn_dc)
    assert r_vpn.clean_score <= 35 and r_vpn.clean_grade == "Dirty" and r_vpn.is_clean_residential is False
    assert "VPN" in r_vpn.risk_flags and "DATACENTER" in r_vpn.risk_flags

    # 1e) Botnet + Tor -> hard ceiling <= 15
    bot = _base_clean_payload("45.33.12.9")
    bot["proxy"].update({"is_botnet": True, "is_tor": True, "threat": "BOTNET"})
    r_bot = evaluate_ip_cleanliness(bot)
    assert r_bot.clean_score <= 15 and r_bot.clean_grade == "Dirty" and r_bot.is_clean_residential is False
    assert "BOTNET" in r_bot.risk_flags and "TOR" in r_bot.risk_flags

    # 1f) AI Crawler bot -> capped <= 50, NOT clean residential
    aic = _base_clean_payload("66.249.66.161")
    aic["fraud_score"] = 1
    aic["proxy"].update({"is_ai_crawler": True, "proxy_type": "AIC"})
    r_aic = evaluate_ip_cleanliness(aic)
    assert r_aic.clean_score <= 50 and r_aic.is_clean_residential is False and "AI_BOT" in r_aic.risk_flags

    # 1g) Residential proxy pool (is_residential_proxy=True) -> capped <= 45, NOT clean residential
    res_p = _base_clean_payload("79.210.15.99")
    res_p["proxy"].update({"is_residential_proxy": True, "proxy_type": "RES"})
    r_resp = evaluate_ip_cleanliness(res_p)
    assert r_resp.clean_score <= 45 and r_resp.is_clean_residential is False and "RES_PROXY" in r_resp.risk_flags

    # 1h) Basic/Free plan without fraud_score/proxy object -> data_depth='basic', capped <= 75
    basic = {"ip": "79.210.15.77", "country_code": "DE", "city_name": "Berlin", "zip_code": "10115", "time_zone_info": {"olson": "Europe/Berlin"}, "isp": "Vodafone GmbH", "is_proxy": False}
    r_basic = evaluate_ip_cleanliness(basic)
    assert r_basic.data_depth == "basic" and r_basic.clean_score <= 75

    # 1i) IP normalization & public check (rejects private, CGNAT, multicast)
    assert normalize_ip("2606:4700::1") == "2606:4700:0000:0000:0000:0000:0000:0001"
    assert is_public_routable_ip("100.64.0.1") is False
    assert is_public_routable_ip("224.0.0.1") is False
    assert is_public_routable_ip("79.210.15.42") is True
    print("[OK] 1 (9-dimension 0-100 IP cleanliness scoring model + word boundaries + hard ceilings) PASSED!")


async def test_2_realtime_analyzer_bearer_dedup_cache_and_error_codes() -> None:
    """Verify Bearer auth, per-IP deduplication, L2 SQLite cache, non-fatal 10001 vs fatal 10006."""
    seen_auth: list[str] = []
    call_counts: dict[str, int] = {}

    async def mock_ip2loc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            hdr_lines = raw_hdr.decode("ascii", errors="ignore").splitlines()
            first = hdr_lines[0]
            for hl in hdr_lines[1:]:
                if hl.lower().startswith("authorization:"):
                    seen_auth.append(hl.split(":", 1)[1].strip())
            # Extract ip=... from query string
            q_part = first.split(" ")[1]
            ip_val = q_part.split("ip=", 1)[1].split("&", 1)[0]
            call_counts[ip_val] = call_counts.get(ip_val, 0) + 1

            if ip_val == "45.80.10.1":
                # Error 10001 (Invalid IP) MUST NOT halt the API key!
                body = json.dumps({"error": {"error_code": 10001, "error_message": "Invalid IP address."}}).encode()
                writer.write(b"HTTP/1.1 400 Bad Request\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            elif ip_val == "45.80.10.99":
                # Error 10006 (Insufficient credits) MUST halt further API calls!
                body = json.dumps({"error": {"error_code": 10006, "error_message": "Insufficient credits."}}).encode()
                writer.write(b"HTTP/1.1 402 Payment Required\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            else:
                payload = _base_clean_payload(ip_val)
                if ip_val == "8.8.4.4":
                    payload["usage_type"] = "DCH"
                    payload["isp"] = "Google LLC"
                    payload["proxy"]["is_data_center"] = True
                    payload["fraud_score"] = 25
                body = json.dumps(payload).encode()
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_ip2loc, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.output_dir = Path(td)
        cfg.db_path = Path(td) / "intel.db"
        cfg.ip2location_api_key = "SECRET_TEST_KEY_34"
        cfg.ip_quality_api_delay_sec = 0.0
        cfg.ip_quality_concurrency = 2

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "1.14")

        # Run 1: submit 4 proxies sharing 79.210.15.42 + 1 invalid-IP error (10001) + 1 datacenter IP (8.8.4.4) + 1 private IP
        az1 = RealtimeIpQualityAnalyzer(cfg, db, api_base_url=base_url)
        await az1.start()
        for idx in range(4):
            az1.submit(f"h_dup_{idx}", "79.210.15.42")
        az1.submit("h_bad10001", "45.80.10.1")
        az1.submit("h_dc", "8.8.4.4")
        az1.submit("h_priv", "10.0.0.5")  # skipped without API call
        await az1.drain()

        assert call_counts.get("79.210.15.42") == 1, f"Dedup failed: {call_counts}"
        assert call_counts.get("45.80.10.1") == 1
        assert call_counts.get("8.8.4.4") == 1, f"10001 wrongly halted subsequent lookups! {call_counts}"
        assert "10.0.0.5" not in call_counts and az1.skipped_non_public == 1
        assert all(a == "Bearer SECRET_TEST_KEY_34" for a in seen_auth), f"Bearer auth missing: {seen_auth}"
        assert az1.halted_reason == ""
        assert az1.get_report("79.210.15.42").clean_score == 100
        assert az1.get_report("8.8.4.4").is_clean_residential is False

        # Run 2: New analyzer loads L2 SQLite cache -> ZERO new API calls for cached IPs!
        prev_calls = dict(call_counts)
        az2 = RealtimeIpQualityAnalyzer(cfg, db, api_base_url=base_url)
        await az2.start()
        cached_imm = az2.submit("h_cached", "79.210.15.42")
        assert cached_imm is not None and cached_imm.clean_score == 100
        await az2.drain()
        assert call_counts == prev_calls, f"L2 SQLite cache missed! {call_counts} vs {prev_calls}"

        # Run 3: Fatal error 10006 halts key immediately
        az3 = RealtimeIpQualityAnalyzer(cfg, db, api_base_url=base_url)
        az3._concurrency = 1
        await az3.start()
        az3.submit("h_fatal", "45.80.10.99")
        az3.submit("h_after_fatal", "9.9.9.9")
        await az3.drain()
        assert "10006" in az3.halted_reason and "9.9.9.9" not in call_counts, f"Fatal 10006 did not halt: {az3.halted_reason}, {call_counts}"

        await db.close()
    srv.close()
    await srv.wait_closed()
    print("[OK] 2 (RealtimeIpQualityAnalyzer: Bearer auth, dedup, L2 SQLite cache, non-fatal 10001, fatal 10006) PASSED!")


async def test_3_e2e_pipeline_and_report_exporter_clean_sorting() -> None:
    """End-to-End scan with concurrent IP cleanliness analysis -> clean_residential.txt + report_exporter --sort-by clean."""
    # Mock IP2Location server returning 2 clean residential IPs (score 100 & 94) and 1 dirty VPN/DC IP (score <=35)
    async def mock_ip2loc(reader, writer):
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            q_part = raw_hdr.decode("ascii", errors="ignore").splitlines()[0].split(" ")[1]
            ip_val = q_part.split("ip=", 1)[1].split("&", 1)[0]
            if ip_val == "79.210.15.10":
                d = _base_clean_payload(ip_val)
                d["fraud_score"] = 0
            elif ip_val == "79.210.15.20":
                d = _base_clean_payload(ip_val)
                d["fraud_score"] = 9
            else:
                d = _base_clean_payload(ip_val)
                d["usage_type"] = "DCH"
                d["isp"] = "DigitalOcean LLC"
                d["fraud_score"] = 55
                d["proxy"].update({"is_vpn": True, "is_data_center": True})
            body = json.dumps(d).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    ip_srv = await asyncio.start_server(mock_ip2loc, "127.0.0.1", 0)
    ip_port = ip_srv.sockets[0].getsockname()[1]

    # Mock proxy server returning different exit IP per outbound tag
    tag_to_exit_ip: dict[str, str] = {}

    async def mock_proxy(reader, writer):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            hdr_txt = raw.decode("ascii", errors="ignore")
            first = hdr_txt.splitlines()[0]
            import base64 as _b64
            tag = ""
            for hl in hdr_txt.splitlines()[1:]:
                if hl.lower().startswith("proxy-authorization: basic "):
                    tag = _b64.b64decode(hl.split(" ", 2)[2].strip()).decode("utf-8", errors="ignore").split(":", 1)[0]
                    break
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
            ex_ip = tag_to_exit_ip.get(tag, "185.220.10.99")
            body = f"ip={ex_ip}\nloc=DE\ncolo=FRA\n".encode()
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    px_srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    px_port = px_srv.sockets[0].getsockname()[1]

    class _MX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c): self._c = c
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            for r, _ in items:
                if r.server_host == "1.1.1.1":
                    tag_to_exit_ip[r.outbound_tag] = "79.210.15.20"   # score ~95
                elif r.server_host == "8.8.8.8":
                    tag_to_exit_ip[r.outbound_tag] = "79.210.15.10"   # score 100
                else:
                    tag_to_exit_ip[r.outbound_tag] = "185.220.10.99"  # dirty VPN/DC
            return CoreInstanceHandle(CoreEngine.XRAY, px_port, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    import pipeline.stages as stages_mod
    orig_az_cls = stages_mod.RealtimeIpQualityAnalyzer

    class _LocalMockAnalyzer(orig_az_cls):
        def __init__(self, cfg, db, *, upstream=None, **kw):
            super().__init__(cfg, db, upstream=upstream, api_base_url=f"http://127.0.0.1:{ip_port}", **kw)

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray.exe"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text(
            "vless://11111111-2222-3333-4444-555555555551@1.1.1.1:443?security=tls&sni=a.ex.com#RES_95\n"
            "vless://11111111-2222-3333-4444-555555555552@8.8.8.8:443?security=tls&sni=b.ex.com#RES_100\n"
            "vless://11111111-2222-3333-4444-555555555553@9.9.9.9:443?security=tls&sni=c.ex.com#DIRTY_VPN\n",
            encoding="utf-8",
        )
        out_dir = td_p / "out"

        o_xr, o_sb, o_ver, o_hip, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _ok_hip
        stages_mod.RealtimeIpQualityAnalyzer = _LocalMockAnalyzer  # type: ignore[misc]

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            c.ip_quality_api_delay_sec = 0.0
            return c, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None, quiet_live=True, db=None,
            xray=fake_xr, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="TEST_KEY", ip_check_keyless=False, no_ip_quality=False,
            min_clean_score=70, ip_cache_days=30, ip_api_delay=0.0, ip_concurrency=2,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            stages_mod.RealtimeIpQualityAnalyzer = orig_az_cls  # type: ignore[misc]
            ip_srv.close(); await ip_srv.wait_closed()
            px_srv.close(); await px_srv.wait_closed()

        assert rc == 0
        clean_txt = (out_dir / "clean_residential.txt").read_text(encoding="utf-8").splitlines()
        assert len(clean_txt) == 2, f"Expected 2 clean residential proxies (dirty VPN excluded), got {clean_txt}"
        # Highest clean_score (RES_100 = 100) MUST appear BEFORE RES_95 (~95)!
        assert "RES_100" in clean_txt[0] and "RES_95" in clean_txt[1], f"Not sorted by clean_score DESC: {clean_txt}"

        # Verify report_exporter.py --min-clean-score & --sort-by clean
        conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
        conn.row_factory = sqlite3.Row
        rep_ns = argparse.Namespace(
            route="all", iran_direct_only=False, upstream_only=False,
            countries="", exclude_countries="", protocols="", security="", core="all",
            rescue_status="all", min_ping=None, max_ping=None, max_warm_ping=None,
            min_speed=None, no_dpi_cut=False, include_dpi_cut=False, valid_ipv4_only=False,
            cloudflare_only=False, direct_only=False,
            min_clean_score=90, clean_residential_only=True, max_fraud_score=10, sort_by="clean",
        )
        sql, params = rep_mod._build_query(rep_ns, 1, rep_mod._table_columns(conn, "healthy_proxies"))
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        assert len(rows) == 2 and rows[0]["clean_score"] == 100 and rows[1]["clean_score"] >= 90

    print("[OK] 3 (E2E real-time IP cleanliness + sorted clean_residential.txt + report_exporter --sort-by clean) PASSED!")


def main() -> None:
    test_1_nine_dimension_scoring_model()
    asyncio.run(test_2_realtime_analyzer_bearer_dedup_cache_and_error_codes())
    asyncio.run(test_3_e2e_pipeline_and_report_exporter_clean_sorting())
    print("\n[ALL PASS] v34 real-time IP cleanliness & 0-100 scoring suite PASSED!")


if __name__ == "__main__":
    main()
