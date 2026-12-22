"""Regression & integration test suite for xray_proxy_engine v37:
4-Service Multi-Provider IP Cleanliness Consensus & Per-Provider SQLite Tables.
Covers:
1) Individual evaluators: proxycheck.io (v3 nested + v2 legacy), ipapi.is (full + abuser_score), AbuseIPDB v2
2) Consensus engine (aggregate_provider_scores):
   - 4/4 clean (including free basic IP2Location + 3 full providers) -> Elite (>=95), is_clean_residential=True
   - 3/4 clean + 1 dirty lone outlier (e.g. AbuseIPDB dirty or IP2Location dirty) -> STILL Clean (~80-90) & is_clean_residential=True + SINGLE_DISPUTE flag!
   - 2/4 corroborated VPN/DC (proxycheck + ipapi_is) -> hard ceiling <=42, is_clean_residential=False!
   - 3/4 or 4/4 dirty / 2+ critical threats -> Dirty (<=20), is_clean_residential=False!
   - 2-provider 1-vs-1 tie -> SPLIT_1V1, capped <=68, is_clean_residential=False!
3) 4 live mock HTTP providers + 4 dedicated SQLite tables (ip_check_ip2location, ip_check_proxycheck, ip_check_ipapi_is, ip_check_abuseipdb):
   - Concurrent parallel query per IP across all 4 services
   - All 4 dedicated SQLite tables populated + unified ip_intelligence + healthy_proxies
   - Per-provider caching: 2nd run = 0 API calls across ALL 4 services; incremental new provider only queries missing provider!
   - Per-provider fault/quota isolation: AbuseIPDB returning 429 halts ONLY abuseipdb while the other 3 providers continue scoring!
4) End-to-End pipeline with all 4 keys set in config.py / CLI -> exports clean_residential.txt with consensus score!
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
from config import (
    ABUSEIPDB_API_KEY,
    IP2LOCATION_API_KEY,
    IPAPI_IS_API_KEY,
    PROXYCHECK_API_KEY,
    AppConfig,
)
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine
from storage.sqlite_manager import SQLiteManager
from utils.ip_intelligence import RealtimeIpQualityAnalyzer, evaluate_ip_cleanliness
from utils.ip_providers import (
    aggregate_provider_scores,
    evaluate_abuseipdb,
    evaluate_ipapi_is,
    evaluate_proxycheck,
    provider_score_from_ip2location_report,
)


def _ip2loc_clean(ip: str, *, basic: bool = False) -> dict:
    if basic:
        return {
            "ip": ip, "country_code": "DE", "country_name": "Germany",
            "city_name": "Frankfurt", "zip_code": "60311",
            "time_zone_info": {"olson": "Europe/Berlin"},
            "isp": "Deutsche Telekom AG", "usage_type": "ISP", "is_proxy": False,
        }
    return {
        "ip": ip, "country_code": "DE", "country_name": "Germany",
        "city_name": "Frankfurt", "zip_code": "60311",
        "time_zone_info": {"olson": "Europe/Berlin"},
        "isp": "Deutsche Telekom AG",
        "as_info": {"as_name": "Deutsche Telekom AG", "as_usage_type": "ISP"},
        "usage_type": "ISP", "address_type": "Unicast",
        "fraud_score": 0, "is_proxy": False,
        "proxy": {"proxy_type": "-", "threat": "-", "provider": "-"},
    }


def _proxycheck_v3(ip: str, *, vpn: bool = False, hosting: bool = False, tor: bool = False, risk: int = 0, net_type: str = "Residential", operator: str | None = None) -> dict:
    return {
        "status": "ok",
        ip: {
            "network": {
                "asn": "AS3320", "range": "79.192.0.0/10",
                "provider": "Deutsche Telekom AG", "organisation": "Deutsche Telekom AG",
                "type": net_type,
            },
            "location": {
                "country_name": "Germany", "country_code": "DE",
                "city_name": "Frankfurt", "timezone": "Europe/Berlin",
            },
            "detections": {
                "proxy": False, "vpn": vpn, "compromised": False, "scraper": False,
                "tor": tor, "hosting": hosting, "anonymous": bool(vpn or tor),
                "risk": risk, "confidence": 100,
                "first_seen": None, "last_seen": None, "times_seen": None,
            },
            "operator": {"name": operator} if operator else None,
        },
    }


def _ipapi_payload(ip: str, *, vpn: bool = False, dc: bool = False, tor: bool = False, abuser: bool = False, comp_type: str = "isp", abuser_score: str = "0 (Very Low)") -> dict:
    return {
        "ip": ip, "rir": "RIPE", "is_bogon": False, "is_mobile": False,
        "is_satellite": False, "is_anycast": False, "is_crawler": False,
        "is_datacenter": dc, "is_tor": tor, "is_proxy": False,
        "is_vpn": vpn, "is_abuser": abuser,
        "vpn": {"service": "NordVPN"} if vpn else None,
        "datacenter": {"datacenter": "Hetzner"} if dc else None,
        "company": {"name": "Deutsche Telekom AG", "type": comp_type, "abuser_score": abuser_score},
        "asn": {"asn": 3320, "org": "Deutsche Telekom AG", "type": comp_type, "abuser_score": abuser_score},
        "location": {"country_code": "DE", "country": "Germany", "city": "Frankfurt", "timezone": "Europe/Berlin"},
    }


def _abuseipdb_payload(ip: str, *, score: int = 0, tor: bool = False, usage: str = "Fixed Line ISP", reports: int = 0) -> dict:
    return {
        "data": {
            "ipAddress": ip, "isPublic": True, "ipVersion": 4,
            "isWhitelisted": False, "abuseConfidenceScore": score,
            "countryCode": "DE", "usageType": usage,
            "isp": "Deutsche Telekom AG", "domain": "telekom.de",
            "isTor": tor, "totalReports": reports, "numDistinctUsers": reports,
            "lastReportedAt": "2026-11-20T00:00:00+00:00" if reports else None,
        }
    }


def test_1_provider_evaluators_and_4service_consensus() -> None:
    """Verify individual provider evaluators + 4-service outlier-resistant consensus logic."""
    ip = "79.210.15.42"
    assert (IP2LOCATION_API_KEY, PROXYCHECK_API_KEY, IPAPI_IS_API_KEY, ABUSEIPDB_API_KEY) == ("", "", "", "")

    # 1a) proxycheck v2 legacy compatibility
    pc_v2 = evaluate_proxycheck({"status": "ok", ip: {"proxy": "yes", "type": "VPN", "risk": 66, "isocode": "DE", "country": "Germany"}}, ip)
    assert pc_v2.is_dirty and pc_v2.has_vpn_proxy and pc_v2.score <= 45

    # 1b) 4/4 Clean (even with IP2Location on free/basic plan = 75!) -> Elite >=94, is_clean_residential=True
    s_ip2_basic = provider_score_from_ip2location_report(evaluate_ip_cleanliness(_ip2loc_clean(ip, basic=True)))
    s_pc_ok = evaluate_proxycheck(_proxycheck_v3(ip), ip)
    s_ipapi_ok = evaluate_ipapi_is(_ipapi_payload(ip), ip)
    s_ab_ok = evaluate_abuseipdb(_abuseipdb_payload(ip), ip)

    cons_4ok = aggregate_provider_scores([s_ip2_basic, s_pc_ok, s_ipapi_ok, s_ab_ok], ip=ip)
    assert cons_4ok.clean_score >= 95 and cons_4ok.clean_grade == "Elite" and cons_4ok.is_clean_residential is True
    assert cons_4ok.providers_checked == 4 and cons_4ok.providers_clean == 3 and cons_4ok.providers_unknown == 1 and cons_4ok.providers_flagged == 0

    # 1c) CORE USER CASE: 3/4 Clean + 1 Dirty Outlier (AbuseIPDB flags score=55 on residential IP) -> STILL Clean!
    s_ab_dirty = evaluate_abuseipdb(_abuseipdb_payload(ip, score=55, reports=12), ip)
    assert s_ab_dirty.is_dirty and s_ab_dirty.score <= 42
    cons_3v1_ab = aggregate_provider_scores([s_ip2_basic, s_pc_ok, s_ipapi_ok, s_ab_dirty], ip=ip)
    assert cons_3v1_ab.clean_score >= 80 and cons_3v1_ab.is_clean_residential is True, (
        f"3/4 clean + 1 dirty outlier should remain Clean! got {cons_3v1_ab.clean_score}, {cons_3v1_ab.is_clean_residential}"
    )
    assert "SINGLE_DISPUTE:abuseipdb" in cons_3v1_ab.risk_flags
    assert cons_3v1_ab.providers_clean == 2 and cons_3v1_ab.providers_unknown == 1 and cons_3v1_ab.providers_flagged == 1

    # 1d) 3/4 Clean + 1 Dirty Outlier (IP2Location stale VPN false positive, while proxycheck + ipapi_is + AbuseIPDB are 100!)
    ip2_fp = _ip2loc_clean(ip, basic=False)
    ip2_fp["fraud_score"] = 45
    ip2_fp["proxy"]["is_vpn"] = True
    s_ip2_dirty = provider_score_from_ip2location_report(evaluate_ip_cleanliness(ip2_fp))
    cons_3v1_ip2 = aggregate_provider_scores([s_ip2_dirty, s_pc_ok, s_ipapi_ok, s_ab_ok], ip=ip)
    assert cons_3v1_ip2.clean_score >= 80 and cons_3v1_ip2.is_clean_residential is True
    assert "SINGLE_DISPUTE:ip2location" in cons_3v1_ip2.risk_flags

    # 1e) 2/4 Corroborated VPN+DC (proxycheck + ipapi_is agree it's VPN/Hosting; free ip2loc & abuseipdb don't flag) -> REJECTED!
    s_pc_vpn = evaluate_proxycheck(_proxycheck_v3(ip, vpn=True, hosting=True, risk=66, net_type="Hosting", operator="NordVPN"), ip)
    s_ipapi_vpn = evaluate_ipapi_is(_ipapi_payload(ip, vpn=True, dc=True, comp_type="hosting", abuser_score="0.18 (High)"), ip)
    cons_2v2_vpn = aggregate_provider_scores([s_ip2_basic, s_pc_vpn, s_ipapi_vpn, s_ab_ok], ip=ip)
    assert cons_2v2_vpn.clean_score <= 42 and cons_2v2_vpn.is_clean_residential is False, (
        f"Corroborated 2/4 VPN should be rejected <=42, got {cons_2v2_vpn.clean_score}"
    )
    assert "CONSENSUS:VPN_PROXY" in cons_2v2_vpn.risk_flags

    # 1f) 2+ Critical Threat (Tor on proxycheck + ipapi_is + AbuseIPDB) -> Dirty <= 15
    s_pc_tor = evaluate_proxycheck(_proxycheck_v3(ip, tor=True, risk=95), ip)
    s_ipapi_tor = evaluate_ipapi_is(_ipapi_payload(ip, tor=True, abuser=True), ip)
    s_ab_tor = evaluate_abuseipdb(_abuseipdb_payload(ip, score=90, tor=True), ip)
    cons_tor = aggregate_provider_scores([s_ip2_basic, s_pc_tor, s_ipapi_tor, s_ab_tor], ip=ip)
    assert cons_tor.clean_score <= 15 and cons_tor.clean_grade == "Dirty" and cons_tor.is_clean_residential is False

    # 1g) 2-provider 1-vs-1 tie -> SPLIT_1V1, capped <= 68, is_clean_residential=False
    cons_split = aggregate_provider_scores([s_pc_ok, s_ipapi_vpn], ip=ip)
    assert cons_split.clean_score <= 68 and cons_split.is_clean_residential is False
    assert "SPLIT_1V1:ipapi_is" in cons_split.risk_flags
    print("[OK] 1 (4-service evaluators + outlier-resistant consensus: 4/4, 3v1 outlier, 2v2 corroborated VPN, Tor, 1v1 split) PASSED!")


async def test_2_four_tables_parallel_fetch_per_provider_cache_and_quota_isolation() -> None:
    """Verify 4 live mock providers, 4 dedicated SQLite tables, per-provider cache, and 429 quota isolation."""
    calls: dict[str, dict[str, int]] = {"ip2location": {}, "proxycheck": {}, "ipapi_is": {}, "abuseipdb": {}}
    seen_headers: dict[str, list[str]] = {"ip2location": [], "ipapi_is": [], "abuseipdb": []}
    abuse_force_429 = {"enabled": False}

    async def mock_multi_srv(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            lines = raw_hdr.decode("ascii", errors="ignore").splitlines()
            target = lines[0].split(" ")[1]
            hdr_map = {}
            for hl in lines[1:]:
                if ":" in hl:
                    k, v = hl.split(":", 1)
                    hdr_map[k.strip().lower()] = v.strip()

            if target.startswith("/ip2loc"):
                ip_v = target.split("ip=", 1)[1].split("&", 1)[0]
                calls["ip2location"][ip_v] = calls["ip2location"].get(ip_v, 0) + 1
                seen_headers["ip2location"].append(hdr_map.get("authorization", ""))
                body = json.dumps(_ip2loc_clean(ip_v, basic=True)).encode()
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

            elif target.startswith("/proxycheck/"):
                ip_v = target.split("/proxycheck/", 1)[1].split("?", 1)[0]
                calls["proxycheck"][ip_v] = calls["proxycheck"].get(ip_v, 0) + 1
                is_vpn = (ip_v == "185.220.10.5")
                body = json.dumps(_proxycheck_v3(ip_v, vpn=is_vpn, hosting=is_vpn, risk=75 if is_vpn else 0, net_type="Hosting" if is_vpn else "Residential")).encode()
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

            elif target.startswith("/ipapi"):
                ip_v = target.split("q=", 1)[1].split("&", 1)[0]
                calls["ipapi_is"][ip_v] = calls["ipapi_is"].get(ip_v, 0) + 1
                seen_headers["ipapi_is"].append(hdr_map.get("authorization", ""))
                is_vpn = (ip_v == "185.220.10.5")
                body = json.dumps(_ipapi_payload(ip_v, vpn=is_vpn, dc=is_vpn, comp_type="hosting" if is_vpn else "isp")).encode()
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

            elif target.startswith("/abuse"):
                ip_v = target.split("ipAddress=", 1)[1].split("&", 1)[0]
                calls["abuseipdb"][ip_v] = calls["abuseipdb"].get(ip_v, 0) + 1
                seen_headers["abuseipdb"].append(hdr_map.get("key", ""))
                if abuse_force_429["enabled"]:
                    body = json.dumps({"errors": [{"detail": "Daily rate limit exceeded"}]}).encode()
                    writer.write(b"HTTP/1.1 429 Too Many Requests\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                else:
                    # Simulate single-provider outlier on 79.210.15.50 (AbuseIPDB=60, other 3 clean!)
                    ab_sc = 60 if ip_v == "79.210.15.50" else 0
                    body = json.dumps(_abuseipdb_payload(ip_v, score=ab_sc, reports=5 if ab_sc else 0)).encode()
                    writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_multi_srv, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    base_urls = {
        "ip2location": f"http://127.0.0.1:{port}/ip2loc",
        "proxycheck": f"http://127.0.0.1:{port}/proxycheck",
        "ipapi_is": f"http://127.0.0.1:{port}/ipapi",
        "abuseipdb": f"http://127.0.0.1:{port}/abuse",
    }

    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.db_path = Path(td) / "multi.db"
        cfg.ip2location_api_key = "K_IP2"
        cfg.proxycheck_api_key = "K_PC"
        cfg.ipapi_is_api_key = "K_IPAPI"
        cfg.abuseipdb_api_key = "K_ABUSE"
        cfg.ip_quality_api_delay_sec = 0.0
        cfg.ip_quality_concurrency = 2

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "1.14")

        # Run 1: Check 2 IPs across ALL 4 providers concurrently
        az1 = RealtimeIpQualityAnalyzer(cfg, db, provider_base_urls=base_urls)
        await az1.start()
        assert az1.enabled_providers == ("ip2location", "proxycheck", "ipapi_is", "abuseipdb")
        az1.submit("h_disputed", "79.210.15.50")  # 3 clean + 1 AbuseIPDB dirty outlier -> STILL Clean!
        az1.submit("h_vpn", "185.220.10.5")      # proxycheck + ipapi_is BOTH VPN+DC -> Rejected!
        await az1.drain()

        r_disp = az1.get_report("79.210.15.50")
        r_vpn = az1.get_report("185.220.10.5")
        assert r_disp is not None and r_disp.providers_checked == 4 and r_disp.is_clean_residential is True and r_disp.clean_score >= 80
        assert r_vpn is not None and r_vpn.providers_checked == 4 and r_vpn.is_clean_residential is False and r_vpn.clean_score <= 42

        # Verify auth headers sent properly
        assert all(h == "Bearer K_IP2" for h in seen_headers["ip2location"])
        assert all(h == "Bearer K_IPAPI" for h in seen_headers["ipapi_is"])
        assert all(h == "K_ABUSE" for h in seen_headers["abuseipdb"])

        # Verify ALL 4 dedicated SQLite tables + unified ip_intelligence have 2 rows each!
        conn = sqlite3.connect(str(cfg.db_path))
        for tbl in ("ip_check_ip2location", "ip_check_proxycheck", "ip_check_ipapi_is", "ip_check_abuseipdb", "ip_intelligence"):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            assert cnt == 2, f"Expected 2 rows in {tbl}, got {cnt}"
        intel_row = conn.execute(
            "SELECT providers_checked, providers_clean, providers_flagged, ip2location_score, proxycheck_score, ipapi_is_score, abuseipdb_score FROM ip_intelligence WHERE ip='79.210.15.50'"
        ).fetchone()
        conn.close()
        assert intel_row[:3] == (4, 2, 1) and intel_row[4] == 100 and intel_row[5] == 100 and intel_row[6] <= 42, f"Bad ip_intelligence row: {intel_row}"

        # Run 2: New analyzer on same DB -> 0 API calls across ALL 4 providers!
        snap_calls = {p: dict(d) for p, d in calls.items()}
        az2 = RealtimeIpQualityAnalyzer(cfg, db, provider_base_urls=base_urls)
        await az2.start()
        imm = az2.submit("h_cached", "79.210.15.50")
        assert imm is not None and imm.providers_checked == 4 and imm.is_clean_residential is True
        await az2.drain()
        assert calls == snap_calls, f"Cached IP re-queried on Run 2! {calls} vs {snap_calls}"

        # Run 3: AbuseIPDB hits 429 quota limit -> ONLY abuseipdb halts, other 3 providers STILL score new IP 79.210.15.99!
        abuse_force_429["enabled"] = True
        az3 = RealtimeIpQualityAnalyzer(cfg, db, provider_base_urls=base_urls)
        await az3.start()
        az3.submit("h_new_q", "79.210.15.99")
        await az3.drain()
        r_new = az3.get_report("79.210.15.99")
        assert "abuseipdb" in az3.halted_providers and len(az3.halted_providers) == 1
        assert r_new is not None and r_new.providers_checked == 3 and r_new.is_clean_residential is True and r_new.clean_score >= 95

        await db.close()
    srv.close(); await srv.wait_closed()
    print("[OK] 2 (4 dedicated SQLite tables + parallel fetch + per-provider zero-recheck cache + 429 fault isolation) PASSED!")


async def test_3_e2e_pipeline_4_providers_config_and_export() -> None:
    """End-to-End pipeline test using 4 provider keys -> consensus clean_residential.txt + healthy_proxies columns."""
    async def mock_multi_srv(reader, writer):
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            target = raw_hdr.decode("ascii", errors="ignore").splitlines()[0].split(" ")[1]
            if target.startswith("/ip2loc"):
                ip_v = target.split("ip=", 1)[1].split("&", 1)[0]
                body = json.dumps(_ip2loc_clean(ip_v, basic=True)).encode()
            elif target.startswith("/proxycheck/"):
                ip_v = target.split("/proxycheck/", 1)[1].split("?", 1)[0]
                body = json.dumps(_proxycheck_v3(ip_v)).encode()
            elif target.startswith("/ipapi"):
                ip_v = target.split("q=", 1)[1].split("&", 1)[0]
                body = json.dumps(_ipapi_payload(ip_v)).encode()
            else:
                ip_v = target.split("ipAddress=", 1)[1].split("&", 1)[0]
                # AbuseIPDB flags 79.210.15.88 as dirty, but the other 3 say clean -> consensus STILL Clean!
                body = json.dumps(_abuseipdb_payload(ip_v, score=50, reports=8)).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    ip_srv = await asyncio.start_server(mock_multi_srv, "127.0.0.1", 0)
    ip_port = ip_srv.sockets[0].getsockname()[1]

    async def mock_proxy(reader, writer):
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
            body = b"ip=79.210.15.88\nloc=DE\ncolo=FRA\n"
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
    orig_az = stages_mod.RealtimeIpQualityAnalyzer

    class _Mock4Analyzer(orig_az):
        def __init__(self, cfg, db, *, upstream=None, **kw):
            super().__init__(
                cfg, db, upstream=upstream,
                provider_base_urls={
                    "ip2location": f"http://127.0.0.1:{ip_port}/ip2loc",
                    "proxycheck": f"http://127.0.0.1:{ip_port}/proxycheck",
                    "ipapi_is": f"http://127.0.0.1:{ip_port}/ipapi",
                    "abuseipdb": f"http://127.0.0.1:{ip_port}/abuse",
                },
                **kw,
            )

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray.exe"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text("vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#NODE_4P\n", encoding="utf-8")
        out_dir = td_p / "out"

        o_xr, o_sb, o_ver, o_hip, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _ok_hip
        stages_mod.RealtimeIpQualityAnalyzer = _Mock4Analyzer  # type: ignore[misc]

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
            output_dir=out_dir, json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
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
            ip2location_key="K1", proxycheck_key="K2", ipapi_key="K3", abuseipdb_key="K4",
            ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=False,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=0.0, ip_concurrency=2,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            stages_mod.RealtimeIpQualityAnalyzer = orig_az  # type: ignore[misc]
            ip_srv.close(); await ip_srv.wait_closed()
            px_srv.close(); await px_srv.wait_closed()

        assert rc == 0
        clean_lines = (out_dir / "clean_residential.txt").read_text(encoding="utf-8").splitlines()
        assert len(clean_lines) == 1 and "NODE_4P" in clean_lines[0]

        conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
        hp_row = conn.execute(
            "SELECT clean_score, is_clean_residential, ip_providers_checked, ip_consensus_summary FROM healthy_proxies"
        ).fetchone()
        t_counts = [
            conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("ip_check_ip2location", "ip_check_proxycheck", "ip_check_ipapi_is", "ip_check_abuseipdb")
        ]
        conn.close()
        assert hp_row[0] >= 80 and hp_row[1] == 1 and hp_row[2] == 4 and "2/4 clean" in hp_row[3] and "1 unk" in hp_row[3], f"Bad hp_row: {hp_row}"
        assert t_counts == [1, 1, 1, 1], f"Not all 4 provider tables saved: {t_counts}"
    print("[OK] 3 (E2E 4-provider consensus pipeline + all 4 SQLite tables + clean_residential.txt) PASSED!")


def main() -> None:
    test_1_provider_evaluators_and_4service_consensus()
    asyncio.run(test_2_four_tables_parallel_fetch_per_provider_cache_and_quota_isolation())
    asyncio.run(test_3_e2e_pipeline_4_providers_config_and_export())
    print("\n[ALL PASS] v37 4-service multi-provider consensus & per-provider SQLite tables suite PASSED!")


if __name__ == "__main__":
    main()
