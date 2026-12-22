"""Comprehensive v52 100% Free KYC / Banking IP Readiness Auditor test suite:
1) Zero paid API domains in scanner/kyc_auditor.py
2) Spamhaus ZEN code interpretation (SBL/CSS/XBL/DROP vs residential PBL 127.0.0.10/11 vs resolver blocked 127.255.255.254)
3) rDNS classification, Elite Level-1 header anonymity check, and evaluate_kyc_readiness scoring & hard ceilings
4) Async mocked integration of DNSBL, rDNS, RDAP/BGP/RPKI, Multi-GeoIP, and export_kyc_audit_outputs
5) SQLite round-trip (update_kyc_audit_bulk + load_healthy_records_for_run)
6) WebDashboardServer endpoints (/api/kyc-audit, /api/download?file=kyc_bank_ready, /sub/kyc) & web/index.html parity
"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import scanner.kyc_auditor as ka
from config import AppConfig
from models.schemas import HealthyProxyRecord
from storage.sqlite_manager import SQLiteManager
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_zero_paid_apis_and_pure_evaluators() -> None:
    src = (ROOT / "scanner/kyc_auditor.py").read_text(encoding="utf-8").lower()
    for paid_dom in ("ipqualityscore.com", "spur.us", "scamalytics.com", "minfraud.maxmind.com"):
        assert paid_dom not in src, f"Paid API domain must not be used: {paid_dom}"

    assert ka.reverse_ipv4_for_dns("1.2.3.4") == "4.3.2.1"
    assert ka.reverse_ipv4_for_dns("not-an-ip") is None

    # Spamhaus ZEN interpretation
    crit, warn, pbl, blocked = ka.interpret_spamhaus_zen_codes(["127.0.0.10", "127.0.0.11"])
    assert not crit and not warn and pbl is True and blocked is False

    crit2, warn2, pbl2, blocked2 = ka.interpret_spamhaus_zen_codes(["127.255.255.254"])
    assert not crit2 and not warn2 and pbl2 is False and blocked2 is True

    crit3, warn3, _, _ = ka.interpret_spamhaus_zen_codes(["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.9"])
    assert set(crit3) == {"SPAMHAUS_SBL", "SPAMHAUS_XBL", "SPAMHAUS_DROP"}
    assert warn3 == ["SPAMHAUS_CSS"]

    # rDNS classification
    assert ka.classify_rdns_hostname("p5b123456.dip0.t-ipconnect.de") == "residential"
    assert ka.classify_rdns_hostname("static.1.2.3.4.clients.your-server.de") == "datacenter"
    assert ka.classify_rdns_hostname("ec2-1-2-3-4.compute-1.amazonaws.com") == "datacenter"
    assert ka.classify_rdns_hostname("mail.example.org") == "generic"

    # Elite header anonymity
    ok_e, leaked_e = ka.evaluate_proxy_headers_anonymity({"Host": "httpbin.org", "User-Agent": "Mozilla/5.0"})
    assert ok_e is True and leaked_e == []
    ok_b, leaked_b = ka.evaluate_proxy_headers_anonymity({"Host": "httpbin.org", "X-Forwarded-For": "1.1.1.1", "Via": "1.1 proxy"})
    assert ok_b is False and leaked_b == ["via", "x-forwarded-for"]

    # Scoring: Ideal Bank-Ready Residential IP
    good = ka.evaluate_kyc_readiness(
        ip="93.184.216.34",
        dnsbl=ka.DnsblCheckResult(spamhaus_pbl_residential=True, checked_zones=5),
        rdns=ka.RdnsCheckResult(ptr_host="dsl-93-184.telekom.de", fcrdns_ok=True, rdns_class="residential"),
        rdap_bgp=ka.RdapBgpResult(rdap_country="DE", rdap_org="Deutsche Telekom AG", origin_asn="3320", rpki_status="valid"),
        geo=ka.MultiGeoIpResult(
            countries_by_source={"cloudflare": "DE", "ipwhois": "DE", "ip_api": "DE", "rdap": "DE"},
            consensus_country="DE",
            geo_mismatch=False,
            timezone="Europe/Berlin",
            city="Frankfurt",
            isp="Deutsche Telekom",
        ),
        open_proxy_ports=[],
        open_admin_ports=[],
        tunnel=ka.ProxyTunnelCheckResult(elite_anonymity=True, sticky_ip_ok=True, observed_exit_ips=["93.184.216.34"]),
        base_clean_score=95,
        base_is_clean_residential=True,
    )
    assert good.bank_ready is True and good.kyc_grade == "Bank-Ready" and good.kyc_score == 100

    # Scoring: Rotating IP + Open Proxy Port + Geo Mismatch + Spamhaus XBL -> Reject
    bad = ka.evaluate_kyc_readiness(
        ip="45.133.1.10",
        dnsbl=ka.DnsblCheckResult(listed_critical=["SPAMHAUS_XBL"], checked_zones=5),
        rdns=ka.RdnsCheckResult(ptr_host="vps-123.hetzner.de", fcrdns_ok=True, rdns_class="datacenter"),
        rdap_bgp=ka.RdapBgpResult(rdap_country="DE", rdap_org="Hetzner Cloud Hosting", rdap_is_datacenter=True, rpki_status="invalid"),
        geo=ka.MultiGeoIpResult(countries_by_source={"cloudflare": "US", "ipwhois": "DE"}, consensus_country="US", geo_mismatch=True, is_hosting=True),
        open_proxy_ports=[1080, 3128],
        open_admin_ports=[22],
        tunnel=ka.ProxyTunnelCheckResult(elite_anonymity=False, leaked_headers=["via"], sticky_ip_ok=False),
    )
    assert bad.bank_ready is False and bad.kyc_grade == "Reject" and bad.kyc_score <= 30
    assert "SPAMHAUS_XBL" in bad.flags and "ROTATING_IP" in bad.flags and "GEO_MISMATCH" in bad.flags
    print("[OK] 1 (Zero paid APIs + Spamhaus ZEN/rDNS/Elite/Scoring pure evaluators) PASSED!")


async def test_2_mocked_async_free_checks_and_exports() -> None:
    orig_doh = ka._doh_query_records
    orig_http = ka._http_get_json_free

    async def _fake_doh(name: str, qtype: str, **_kw):
        if name.endswith("zen.spamhaus.org"):
            return ["127.0.0.10"]  # residential PBL
        if name.endswith("in-addr.arpa") and qtype == "PTR":
            return ["fiber-home-88.vodafone.de"]
        if name == "fiber-home-88.vodafone.de" and qtype == "A":
            return ["88.77.66.55"]
        return []

    async def _fake_http(url: str, **_kw):
        if "rdap.org" in url:
            return {"country": "DE", "name": "VODAFONE-DE-HOME", "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Vodafone GmbH"]]]}]}
        if "network-info" in url:
            return {"data": {"asns": ["3209"], "prefix": "88.77.0.0/16"}}
        if "rpki-validation" in url:
            return {"data": {"status": "valid"}}
        if "ipwho.is" in url:
            return {"success": True, "country_code": "DE", "city": "Berlin", "timezone": {"id": "Europe/Berlin"}, "connection": {"isp": "Vodafone"}}
        if "ip-api.com" in url:
            return {"status": "success", "countryCode": "DE", "city": "Berlin", "timezone": "Europe/Berlin", "isp": "Vodafone", "hosting": False, "proxy": False, "mobile": False}
        return None

    ka._doh_query_records = _fake_doh  # type: ignore[assignment]
    ka._http_get_json_free = _fake_http  # type: ignore[assignment]
    try:
        dnsbl = await ka.run_free_dnsbl_check("88.77.66.55")
        assert dnsbl.spamhaus_pbl_residential is True and not dnsbl.listed_critical
        rdns = await ka.run_free_rdns_check("88.77.66.55")
        assert rdns.rdns_class == "residential" and rdns.fcrdns_ok is True
        rdap = await ka.run_free_rdap_bgp_rpki("88.77.66.55")
        assert rdap.origin_asn == "3209" and rdap.rpki_status == "valid" and rdap.rdap_is_datacenter is False
        geo = await ka.run_free_multi_geoip("88.77.66.55", cf_country="DE", rdap_country="DE")
        assert geo.consensus_country == "DE" and geo.geo_mismatch is False and geo.timezone == "Europe/Berlin"

        rep = ka.evaluate_kyc_readiness(
            ip="88.77.66.55", dnsbl=dnsbl, rdns=rdns, rdap_bgp=rdap, geo=geo,
            open_proxy_ports=[], open_admin_ports=[],
            tunnel=ka.ProxyTunnelCheckResult(elite_anonymity=True, sticky_ip_ok=True),
        )
        assert rep.bank_ready is True and rep.kyc_score == 100

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            h_rec = HealthyProxyRecord(
                canonical_hash="h_kyc_1", raw_uri="vless://id@88.77.66.55:443#DE", protocol="vless",
                remark="DE", server_host="88.77.66.55", resolved_ip="88.77.66.55", server_port=443,
                transport="tcp", security="reality", allow_insecure=False, core_engine="xray",
                json_filename="all.json", outbound_tag="p1", exit_ipv4="88.77.66.55",
                country_code="DE", colo="FRA", tcp_ms=30.0, ping_ms=65.0, warm_ping_ms=50.0,
                probe_source="cf", rescue_pass=0, working_uri="vless://id@88.77.66.55:443#DE",
            )
            st = ka.export_kyc_audit_outputs(out_dir, [(h_rec, rep)])
            assert st == {"audited": 1, "bank_ready": 1}
            assert "vless://id@88.77.66.55:443#DE" in (out_dir / "kyc_bank_ready.txt").read_text(encoding="utf-8")
            j_rep = json.loads((out_dir / "kyc_audit_report.json").read_text(encoding="utf-8"))
            assert j_rep["bank_ready_count"] == 1 and j_rep["items"][0]["audit"]["timezone"] == "Europe/Berlin"
    finally:
        ka._doh_query_records = orig_doh  # type: ignore[assignment]
        ka._http_get_json_free = orig_http  # type: ignore[assignment]
    print("[OK] 2 (Async mocked free DNSBL/rDNS/RDAP/BGP/RPKI/GeoIP + kyc_bank_ready.txt/JSON export) PASSED!")


async def test_3_sqlite_and_web_server_kyc_endpoints() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p / "output"
        cfg.db_path = cfg.output_dir / "proxy_scanner.db"
        cfg.ensure_dirs()

        db = SQLiteManager(cfg)
        await db.initialize()
        try:
            rid = await db.start_run("proxies.txt", "all.json", "26.11.9", "1.14.0")
            h = HealthyProxyRecord(
                canonical_hash="kyc_hash_1", raw_uri="vless://u@1.2.3.4:443#N1", protocol="vless",
                remark="N1", server_host="1.2.3.4", resolved_ip="1.2.3.4", server_port=443,
                transport="tcp", security="tls", allow_insecure=False, core_engine="xray",
                json_filename="all.json", outbound_tag="t1", exit_ipv4="88.77.66.55",
                country_code="DE", colo="FRA", tcp_ms=25.0, ping_ms=70.0, warm_ping_ms=60.0,
                probe_source="cf", rescue_pass=0,
            )
            await db.add_healthy(h)
            await db.update_kyc_audit_bulk([(96, "Bank-Ready", "Europe/Berlin", "", "Bank-Ready(96/100)", "kyc_hash_1")])
            loaded = await db.load_healthy_records_for_run(rid)
            assert len(loaded) == 1
            assert loaded[0].kyc_score == 96 and loaded[0].kyc_grade == "Bank-Ready" and loaded[0].kyc_timezone == "Europe/Berlin"
        finally:
            await db.close()

        # WebDashboardServer /api/kyc-audit + /sub/kyc + /api/download?file=kyc_bank_ready
        (cfg.output_dir / "kyc_bank_ready.txt").write_text("vless://u@88.77.66.55:443#DE\n", encoding="utf-8")
        store = SettingsStore(project_root=td_p)
        store.save({"output_dir": str(cfg.output_dir)}, sync_dotenv=False)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()

        orig_audit = ka.audit_ip_for_kyc_free

        async def _fake_audit(ip: str, **_kw):
            return ka.KycAuditReport(
                ip=ip, kyc_score=94, kyc_grade="Bank-Ready", bank_ready=True,
                consensus_country="DE", timezone="Europe/Berlin", summary="Bank-Ready(94/100)",
            )

        ka.audit_ip_for_kyc_free = _fake_audit  # type: ignore[assignment]
        try:
            async def _req(method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
                    w.write(req)
                    await w.drain()
                    raw = await r.read()
                    hdr, _, b = raw.partition(b"\r\n\r\n")
                    st = int(hdr.split(b"\r\n", 1)[0].split(b" ")[1])
                    return st, b
                finally:
                    w.close()

            st1, b1 = await _req("POST", "/api/kyc-audit", json.dumps({"ip": "88.77.66.55"}).encode("utf-8"))
            assert st1 == 200
            j1 = json.loads(b1.decode("utf-8"))
            assert j1["ok"] is True and j1["audit"]["bank_ready"] is True and j1["audit"]["kyc_score"] == 94

            st_bad, _ = await _req("POST", "/api/kyc-audit", json.dumps({"ip": "127.0.0.1"}).encode("utf-8"))
            assert st_bad == 400

            st_sub, b_sub = await _req("GET", "/sub/kyc")
            assert st_sub == 200 and b"88.77.66.55" in b_sub

            st_dl, b_dl = await _req("GET", "/api/download?file=kyc_bank_ready")
            assert st_dl == 200 and b"88.77.66.55" in b_dl
        finally:
            ka.audit_ip_for_kyc_free = orig_audit  # type: ignore[assignment]
            await srv.stop()
    print("[OK] 3 (SQLite KYC columns round-trip + WebDashboardServer /api/kyc-audit, /sub/kyc & download) PASSED!")


def main() -> None:
    test_1_zero_paid_apis_and_pure_evaluators()
    asyncio.run(test_2_mocked_async_free_checks_and_exports())
    asyncio.run(test_3_sqlite_and_web_server_kyc_endpoints())
    print("\n[ALL PASS] v52 100% Free KYC / Banking IP Readiness Auditor Suite PASSED!")


if __name__ == "__main__":
    main()
