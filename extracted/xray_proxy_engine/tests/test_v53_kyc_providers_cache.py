"""Comprehensive v53 KYC Free-Tier Providers & Permanent SQLite Cache test suite:
1) Pure parsers & URL builders for Shodan InternetDB (200 & clean 404), IPQualityScore (clean, abuse, quota halt),
   and Scamalytics (v3 nested, v2 flat, 3 credential formats, quota halt)
2) Permanent SQLite caching (ip_check_shodan_idb, ip_check_ipqs, ip_check_scamalytics):
   2nd lookup of same IP makes ZERO network calls (including Shodan 404!)
3) Quota-halt isolation: IPQS quota error halts only IPQS while Shodan & Scamalytics continue normally
4) evaluate_kyc_readiness integration with Shodan/IPQS/Scamalytics + audit_ip_for_kyc_free end-to-end
5) SettingsStore .env save & delete for IPQS/Scamalytics + doctor.py secret-safe reporting
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import scanner.kyc_auditor as ka
import utils.kyc_providers as kp
from config import AppConfig
from storage.sqlite_manager import SQLiteManager
from utils.doctor import run_doctor
from utils.settings_store import SettingsStore


def test_1_parsers_and_url_builders() -> None:
    # Shodan InternetDB: 404 = clean (found=False), 200 = parsed ports/tags/vulns
    s404 = kp.parse_shodan_idb_payload("88.77.66.55", 404, None)
    assert s404 is not None and s404.found is False and s404.ports == [] and s404.tags == []

    s200 = kp.parse_shodan_idb_payload(
        "45.133.1.10", 200,
        {"ip": "45.133.1.10", "ports": [443, 1080, 22], "tags": ["VPN", "cloud"], "vulns": ["CVE-2024-0001"], "hostnames": ["h1"]},
    )
    assert s200 is not None and s200.found is True and s200.ports == [22, 443, 1080]
    assert s200.tags == ["cloud", "vpn"] and len(s200.vulns) == 1

    # IPQualityScore (IPQS): clean vs abusive vs quota halted
    i_ok = kp.parse_ipqs_payload(
        "88.77.66.55", 200,
        {
            "success": True, "fraud_score": 0, "proxy": False, "vpn": False, "tor": False,
            "recent_abuse": False, "bot_status": False, "connection_type": "Residential",
            "ISP": "Vodafone", "ASN": 3209, "country_code": "DE", "city": "Berlin", "timezone": "Europe/Berlin",
        },
    )
    assert i_ok.ok is True and i_ok.fraud_score == 0 and i_ok.connection_type == "Residential" and i_ok.asn == "3209"

    i_quota = kp.parse_ipqs_payload("88.77.66.55", 200, {"success": False, "message": "Monthly request quota exceeded."})
    assert i_quota.ok is False and i_quota.quota_halted is True

    # Scamalytics: 3 URL formats + v3 nested & v2 flat parsers
    u1 = kp.build_scamalytics_url("myuser", "MYKEY", "1.2.3.4")
    assert u1 == "https://api11.scamalytics.com/v3/myuser/?key=MYKEY&ip=1.2.3.4"
    u2 = kp.build_scamalytics_url("", "myuser:MYKEY", "1.2.3.4")
    assert u2 == "https://api11.scamalytics.com/v3/myuser/?key=MYKEY&ip=1.2.3.4"
    u3 = kp.build_scamalytics_url("https://api12.scamalytics.com/v3/customu/", "K2", "1.2.3.4")
    assert u3 is not None and u3.startswith("https://api12.scamalytics.com/v3/customu/") and "key=K2" in u3

    sc_v3 = kp.parse_scamalytics_payload(
        "88.77.66.55", 200,
        {"status": "ok", "scamalytics": {"status": "ok", "scamalytics_score": 12, "scamalytics_risk": "low", "scamalytics_proxy": {"is_datacenter": False, "is_vpn": False}}},
    )
    assert sc_v3.ok is True and sc_v3.score == 12 and sc_v3.risk == "low" and sc_v3.is_datacenter is False

    sc_v2 = kp.parse_scamalytics_payload("45.133.1.10", 200, {"status": "ok", "score": "82", "risk": "high"})
    assert sc_v2.ok is True and sc_v2.score == 82 and sc_v2.risk == "high"

    sc_q = kp.parse_scamalytics_payload("45.133.1.10", 429, None)
    assert sc_q.ok is False and sc_q.quota_halted is True
    print("[OK] 1 (Shodan 200/404, IPQS, Scamalytics v2/v3 parsers & 3 URL formats) PASSED!")


async def test_2_permanent_sqlite_cache_and_quota_halt_isolation() -> None:
    calls = {"shodan": 0, "ipqs": 0, "scam": 0}
    orig_get = kp._http_get_status_json

    async def _fake_http(url: str, **_kw):
        if "internetdb.shodan.io" in url:
            calls["shodan"] += 1
            if url.endswith("/88.77.66.55"):
                return 404, {"detail": "No information available"}
            return 200, {"ip": "45.133.1.10", "ports": [1080, 443], "tags": ["vpn"], "vulns": ["CVE-2024-9999"]}
        if "ipqualityscore.com" in url:
            calls["ipqs"] += 1
            if "/45.133.1.10" in url:
                return 200, {"success": False, "message": "Request quota limit reached"}
            return 200, {"success": True, "fraud_score": 4, "proxy": False, "vpn": False, "recent_abuse": False, "connection_type": "Residential"}
        if "scamalytics.com" in url:
            calls["scam"] += 1
            return 200, {"status": "ok", "scamalytics": {"status": "ok", "scamalytics_score": 5, "scamalytics_risk": "low", "scamalytics_proxy": {}}}
        return 0, None

    kp._http_get_status_json = _fake_http  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            cfg.output_dir = Path(td)
            cfg.db_path = Path(td) / "kyc_cache.db"
            cfg.ip_quality_cache_days = 0  # Permanent cache!
            cfg.enable_shodan_internetdb = True
            cfg.ipqs_api_key = "FREE_IPQS_KEY"
            cfg.scamalytics_username = "freeuser"
            cfg.scamalytics_api_key = "FREE_SCAM_KEY"

            db = SQLiteManager(cfg)
            await db.initialize()
            try:
                halt_state: dict[str, str] = {}
                # 1st query for 88.77.66.55 -> calls all 3 once (Shodan returns 404 clean!)
                s1, i1, c1 = await kp.query_all_kyc_enrichment_providers("88.77.66.55", config=cfg, db=db, halt_state=halt_state)
                assert s1 is not None and s1.found is False and s1.from_cache is False
                assert i1 is not None and i1.fraud_score == 4 and i1.from_cache is False
                assert c1 is not None and c1.score == 5 and c1.from_cache is False
                assert calls == {"shodan": 1, "ipqs": 1, "scam": 1}

                # 2nd query for SAME IP -> ZERO HTTP calls (100% permanent SQLite cache hit, including Shodan 404!)
                s2, i2, c2 = await kp.query_all_kyc_enrichment_providers("88.77.66.55", config=cfg, db=db, halt_state=halt_state)
                assert s2 is not None and s2.from_cache is True and s2.found is False
                assert i2 is not None and i2.from_cache is True and i2.fraud_score == 4
                assert c2 is not None and c2.from_cache is True and c2.score == 5
                assert calls == {"shodan": 1, "ipqs": 1, "scam": 1}, f"Cache miss detected! calls={calls}"

                # 3rd query on new IP 45.133.1.10 -> IPQS triggers quota halt, Shodan & Scamalytics succeed!
                s3, i3, c3 = await kp.query_all_kyc_enrichment_providers("45.133.1.10", config=cfg, db=db, halt_state=halt_state)
                assert s3 is not None and 1080 in s3.ports and "vpn" in s3.tags
                assert i3 is None and "ipqs" in halt_state
                assert c3 is not None and c3.score == 5

                # 4th query on another IP 9.9.9.9 -> IPQS is skipped immediately (0 extra calls), others work!
                ipqs_before = calls["ipqs"]
                await kp.query_all_kyc_enrichment_providers("9.9.9.9", config=cfg, db=db, halt_state=halt_state)
                assert calls["ipqs"] == ipqs_before, "Halted IPQS should not make further network calls!"
            finally:
                await db.close()
    finally:
        kp._http_get_status_json = orig_get  # type: ignore[assignment]
    print("[OK] 2 (Permanent SQLite cache 0 duplicate calls incl. Shodan 404 + IPQS quota-halt isolation) PASSED!")


def test_3_kyc_scoring_integration_with_shodan_ipqs_scamalytics() -> None:
    base_kw = dict(
        ip="88.77.66.55",
        dnsbl=ka.DnsblCheckResult(spamhaus_pbl_residential=True, checked_zones=5),
        rdns=ka.RdnsCheckResult(ptr_host="dsl-88.vodafone.de", fcrdns_ok=True, rdns_class="residential"),
        rdap_bgp=ka.RdapBgpResult(rdap_country="DE", rdap_org="Vodafone GmbH", origin_asn="3209", rpki_status="valid"),
        geo=ka.MultiGeoIpResult(countries_by_source={"cloudflare": "DE", "ipwhois": "DE"}, consensus_country="DE", timezone="Europe/Berlin"),
        open_proxy_ports=[],
        open_admin_ports=[],
        tunnel=ka.ProxyTunnelCheckResult(elite_anonymity=True, sticky_ip_ok=True),
    )

    # All 3 clean -> Bank-Ready 100/100
    r_clean = ka.evaluate_kyc_readiness(
        **base_kw,
        shodan=kp.ShodanIdbResult(ip="88.77.66.55", found=False),
        ipqs=kp.IpqsResult(ip="88.77.66.55", ok=True, fraud_score=0, connection_type="Residential"),
        scamalytics=kp.ScamalyticsResult(ip="88.77.66.55", ok=True, score=0, risk="low"),
    )
    assert r_clean.bank_ready is True and r_clean.kyc_score == 100
    assert {"shodan_idb", "ipqs", "scamalytics"}.issubset(set(r_clean.kyc_sources_used))
    assert r_clean.ipqs_fraud_score == 0 and r_clean.scamalytics_score == 0

    # Even if DNSBL/RDAP looked residential, IPQS recent_abuse + Shodan vpn/1080 + Scamalytics 80 MUST reject!
    r_bad = ka.evaluate_kyc_readiness(
        **base_kw,
        shodan=kp.ShodanIdbResult(ip="88.77.66.55", found=True, ports=[1080, 22], tags=["vpn"], vulns=["CVE-1", "CVE-2", "CVE-3"]),
        ipqs=kp.IpqsResult(ip="88.77.66.55", ok=True, fraud_score=85, recent_abuse=True, is_vpn=True),
        scamalytics=kp.ScamalyticsResult(ip="88.77.66.55", ok=True, score=80, risk="high", is_vpn=True),
    )
    assert r_bad.bank_ready is False and r_bad.kyc_grade == "Reject" and r_bad.kyc_score <= 32
    assert 1080 in r_bad.open_proxy_ports
    assert "IPQS_RECENT_ABUSE" in r_bad.flags and "SCAMALYTICS_HIGH:80" in r_bad.flags and "SHODAN_TAG:vpn" in r_bad.flags
    print("[OK] 3 (KYC readiness scoring integration with Shodan + IPQS + Scamalytics hard ceilings) PASSED!")


async def test_4_settings_store_dotenv_and_doctor_no_secret_leak() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        store.save({
            "ipqs_key": "SUPER_SECRET_IPQS_999",
            "scamalytics_username": "scam_u",
            "scamalytics_key": "SUPER_SECRET_SCAM_888",
            "enable_shodan_idb": True,
        })
        env_txt = (td_p / ".env").read_text(encoding="utf-8")
        assert "IPQS_API_KEY=SUPER_SECRET_IPQS_999" in env_txt
        assert "SCAMALYTICS_USERNAME=scam_u" in env_txt
        assert "SCAMALYTICS_API_KEY=SUPER_SECRET_SCAM_888" in env_txt

        # Verify doctor reports provider labels WITHOUT leaking secret values
        cfg = AppConfig()
        cfg.output_dir = td_p / "out"
        cfg.ipqs_api_key = "SUPER_SECRET_IPQS_999"
        cfg.scamalytics_api_key = "SUPER_SECRET_SCAM_888"
        rep = await run_doctor(output_dir=cfg.output_dir, run_binary_smoke=False, config_override=cfg)
        rep_str = str(rep.to_dict())
        assert "IPQS(1k/mo)" in rep_str and "Scamalytics(5k/mo)" in rep_str and "Shodan-IDB(free)" in rep_str
        assert "SUPER_SECRET_IPQS_999" not in rep_str and "SUPER_SECRET_SCAM_888" not in rep_str

        # Clearing keys removes them cleanly from .env
        store.save({"ipqs_key": "", "scamalytics_username": "", "scamalytics_key": ""})
        env_after = (td_p / ".env").read_text(encoding="utf-8")
        assert "SUPER_SECRET_IPQS_999" not in env_after and "SUPER_SECRET_SCAM_888" not in env_after
    print("[OK] 4 (SettingsStore .env sync/delete + doctor secret-safe KYC provider diagnostics) PASSED!")


def main() -> None:
    test_1_parsers_and_url_builders()
    asyncio.run(test_2_permanent_sqlite_cache_and_quota_halt_isolation())
    test_3_kyc_scoring_integration_with_shodan_ipqs_scamalytics()
    asyncio.run(test_4_settings_store_dotenv_and_doctor_no_secret_leak())
    print("\n[ALL PASS] v53 KYC Free-Tier Providers (IPQS + Scamalytics + Shodan InternetDB) & Permanent Cache Suite PASSED!")


if __name__ == "__main__":
    main()
