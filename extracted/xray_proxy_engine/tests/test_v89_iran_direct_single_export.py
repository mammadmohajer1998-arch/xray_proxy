"""Comprehensive Test Suite for Single-File Healthy Proxy Export with Iran Direct Routing Rules:
1) Curated Iran Direct database integrity: `.ir`, `.ایران` (`xn--mgba3a4f16a`), 150+ Persian/Iran non-`.ir` sites,
   200+ valid collapsed RIPE Iran IPv4 CIDRs, Private LAN CIDRs, and auto-merge with synced community `output/rules/iran_direct.json`
2) Single-file Xray JSON export (`build_single_proxy_xray_iran_direct`): proxy + direct + block, split DNS, inline domains & IP CIDRs, optional geo tags
3) Single-file sing-box 1.14+ strict JSON export (`build_single_proxy_singbox_iran_direct`): no deprecated fields, inline domain_suffix & ip_cidr, optional TUN inbound
4) Single-file Clash / Mihomo YAML export (`build_single_proxy_clash_iran_direct`): proxy, PROXY group, DOMAIN-SUFFIX, IP-CIDR no-resolve, GEOIP,IR, MATCH
5) Standalone single-file Iran Direct Rules export (`render_iran_direct_rules_file`) in all 4 formats (xray, singbox, clash, txt)
6) MultiFormatExporter.export_all integration (`best_proxy_iran_direct_*` & `iran_direct_rules_*`)
7) Live WebDashboardServer HTTP routes (`/api/export/single-proxy`, `/api/export/iran-direct-rules`, `/sub/best-iran-direct-*`) & Web UI modal integrity
"""
from __future__ import annotations

import asyncio
import collections
import ipaddress
import json
import re
import sys
import tempfile
import urllib.request
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from models.schemas import CoreEngine, HealthyProxyRecord, ScanRoute
from storage.multi_exporter import MultiFormatExporter
from utils.iran_direct_rules import (
    IRAN_DIRECT_DOMAINS_FULL,
    IRAN_DIRECT_IPV4_CIDRS,
    PRIVATE_LAN_CIDRS,
    build_single_proxy_clash_iran_direct,
    build_single_proxy_singbox_iran_direct,
    build_single_proxy_xray_chocolate4u_lite,
    build_single_proxy_xray_iran_direct,
    export_single_proxy_with_iran_direct,
    load_iran_direct_rule_data,
    render_iran_direct_rules_file,
)


SAMPLE_VLESS = (
    "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443"
    "?security=tls&type=ws&path=%2Fws&sni=edge.example.com#DE-Fast-Node"
)


def _mk_healthy() -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash="ir_exp_001",
        raw_uri=SAMPLE_VLESS,
        working_uri=SAMPLE_VLESS,
        protocol="vless",
        remark="DE-Fast-Node",
        server_host="8.8.8.8",
        resolved_ip="8.8.8.8",
        server_port=443,
        transport="ws",
        security="tls",
        allow_insecure=False,
        core_engine=CoreEngine.XRAY.value,
        json_filename="all_proxies.json",
        outbound_tag="p_1",
        exit_ipv4="95.10.20.30",
        country_code="DE",
        country_name="Germany",
        colo="FRA",
        tcp_ms=42.0,
        ping_ms=85.0,
        warm_ping_ms=80.0,
        probe_source="cf_trace",
        rescue_pass=0,
        scan_route=ScanRoute.IRAN.value,
        dpi_cut_passed=True,
        dpi_status="ok",
        clean_score=88,
        is_clean_residential=True,
    )


def test_1_iran_direct_database_integrity_and_community_merge() -> None:
    doms, cidrs = load_iran_direct_rule_data()
    assert len(IRAN_DIRECT_DOMAINS_FULL) >= 180
    assert len(doms) >= 140
    assert len(cidrs) >= 200

    # Key domains must be present
    for must_d in ("ir", "xn--mgba3a4f16a", "digikala.com", "aparat.com", "filimo.com", "varzesh3.com", "zarinpal.com", "blu.bank", "snapp.taxi", "eitaa.com", "bale.ai", "virgool.io", "arvancloud.com", "faradars.org"):
        assert must_d in doms, f"Missing Iran/Persian domain: {must_d}"

    # Compacted list drops redundant *.ir subdomains (already matched by 'ir')
    assert all(d == "ir" or not d.endswith(".ir") for d in doms)

    # Every CIDR must parse cleanly as valid IPv4/IPv6 network
    for c in (*IRAN_DIRECT_IPV4_CIDRS, *PRIVATE_LAN_CIDRS):
        ipaddress.ip_network(c, strict=True)

    # Known Iranian datacenter/ISP IP must fall inside IRAN_DIRECT_IPV4_CIDRS (e.g. ArvanCloud 185.143.234.10, TCI 2.180.10.5)
    nets = [ipaddress.IPv4Network(c) for c in cidrs]
    for sample_ir_ip in ("185.143.234.10", "2.180.10.5", "5.114.20.1", "194.225.50.10"):
        ip_obj = ipaddress.IPv4Address(sample_ir_ip)
        assert any(ip_obj in n for n in nets), f"Expected Iran IP {sample_ir_ip} to match Iran CIDRs"

    # Community synced rules auto-merge + custom extra_domains/extra_cidrs
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        (out_dir / "rules").mkdir(parents=True)
        (out_dir / "rules" / "iran_direct.json").write_text(
            json.dumps({"version": 2, "rules": [{"domain_suffix": ["custom-iran-host.com", "sub.example.ir"]}]}),
            encoding="utf-8",
        )
        doms2, cidrs2 = load_iran_direct_rule_data(
            output_dir=out_dir,
            extra_domains="my-persian-app.org, extra.ir",
            extra_cidrs="203.0.113.0/24",
        )
        assert "custom-iran-host.com" in doms2
        assert "my-persian-app.org" in doms2
        assert "203.0.113.0/24" in cidrs2
    print("[OK] 1 (Iran Direct database integrity, RIPE IPv4 CIDRs & community auto-merge) PASSED!")


def test_2_single_file_xray_singbox_clash_exporters() -> None:
    # 1) Xray JSON
    xr = build_single_proxy_xray_iran_direct(SAMPLE_VLESS, block_ads=True, include_geo_tags=True, extra_domains="custombank.co")
    assert xr["outbounds"][0]["tag"] == "proxy"
    assert [o["tag"] for o in xr["outbounds"]] == ["proxy", "direct", "block"]
    assert xr["routing"]["domainStrategy"] == "IPIfNonMatch"
    dir_rules = [r for r in xr["routing"]["rules"] if r.get("outboundTag") == "direct"]
    all_doms = [d for r in dir_rules for d in r.get("domain", [])]
    all_ips = [ip for r in dir_rules for ip in r.get("ip", [])]
    assert "domain:ir" in all_doms and "domain:digikala.com" in all_doms and "domain:custombank.co" in all_doms
    assert "geosite:ir" in all_doms and "geoip:ir" in all_ips
    assert "185.143.232.0/22" in all_ips and "192.168.0.0/16" in all_ips
    assert any(isinstance(s, dict) and s.get("address") == "localhost" for s in xr["dns"]["servers"])

    # 2) sing-box 1.14+ strict JSON (with TUN enabled for SFA Android / Windows)
    sb = build_single_proxy_singbox_iran_direct(SAMPLE_VLESS, enable_tun=True, block_ads=True)
    assert all("sniff" not in ib for ib in sb["inbounds"])
    assert any(ib.get("type") == "tun" and ib.get("auto_route") is True for ib in sb["inbounds"])
    assert all("address" not in ds for ds in sb["dns"]["servers"])
    assert sb["route"]["default_domain_resolver"] == "dns_local"
    assert sb["route"]["final"] == "proxy"
    sb_dom_rule = next(r for r in sb["route"]["rules"] if r.get("outbound") == "direct" and "domain_suffix" in r)
    sb_ip_rule = next(r for r in sb["route"]["rules"] if r.get("outbound") == "direct" and "ip_cidr" in r)
    assert "ir" in sb_dom_rule["domain_suffix"] and "aparat.com" in sb_dom_rule["domain_suffix"]
    assert len(sb_ip_rule["ip_cidr"]) >= 200

    # 3) Clash / Mihomo YAML
    cl = build_single_proxy_clash_iran_direct(SAMPLE_VLESS, block_ads=True)
    assert "proxies:" in cl and "proxy-groups:" in cl
    assert "  - DOMAIN-SUFFIX,ir,DIRECT" in cl
    assert "  - DOMAIN-SUFFIX,digikala.com,DIRECT" in cl
    assert "  - IP-CIDR,185.143.232.0/22,DIRECT,no-resolve" in cl
    assert "  - GEOIP,IR,DIRECT,no-resolve" in cl
    assert "  - MATCH,PROXY" in cl

    # 4) Standalone single-file Iran Direct Rules in all 4 formats
    for fmt, must_sub in (
        ("xray", b"domain:digikala.com"),
        ("singbox", b'"version": 2'),
        ("clash", b"DOMAIN-SUFFIX,ir"),
        ("txt", b"[IRAN_HOSTED_IPV4_CIDRS]"),
    ):
        raw_b, ct, fn = render_iran_direct_rules_file(fmt)
        assert len(raw_b) > 2000 and must_sub in raw_b, f"Rules format {fmt} missing expected content"
        assert fn.startswith("iran_direct_rules")
    print("[OK] 2 (Single-file Xray JSON, sing-box 1.14+ TUN JSON, Clash YAML & standalone rules) PASSED!")


def test_3_multi_exporter_writes_iran_direct_single_files() -> None:
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        res = MultiFormatExporter(out_dir).export_all([_mk_healthy()], routing_mode="iran-smart", block_ads=True)
        assert "iran_direct_single_export" in res
        exp = out_dir / "exports"
        for fn in (
            "best_proxy_iran_direct_xray.json",
            "best_proxy_iran_direct_singbox.json",
            "best_proxy_iran_direct_clash.yaml",
            "iran_direct_rules_xray.json",
            "iran_direct_rules_singbox.json",
            "iran_direct_rules_clash.yaml",
            "iran_direct_rules.txt",
        ):
            p = exp / fn
            assert p.is_file() and p.stat().st_size > 2000, f"Missing or empty exported file: {fn}"
    print("[OK] 3 (MultiFormatExporter automatic single-file Iran Direct outputs) PASSED!")


async def test_4_live_web_api_and_ui_integrity() -> None:
    from web_server import WebDashboardServer

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "output"
        out_dir.mkdir(parents=True, exist_ok=True)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p)
        await srv.start()
        base = f"http://127.0.0.1:{srv.bound_port}"
        try:
            def _http(method: str, path: str, payload: dict | None = None) -> tuple[int, dict[str, str], bytes]:
                data = json.dumps(payload).encode("utf-8") if payload is not None else None
                req = urllib.request.Request(
                    base + path,
                    data=data,
                    method=method,
                    headers={"Content-Type": "application/json"} if data is not None else {},
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    return resp.status, dict(resp.headers.items()), resp.read()

            # POST /api/export/single-proxy (JSON preview response)
            st1, _, b1 = await asyncio.to_thread(
                _http,
                "POST",
                "/api/export/single-proxy",
                {
                    "uri": SAMPLE_VLESS,
                    "remark": "DE-Fast-Node",
                    "format": "singbox",
                    "enable_tun": True,
                    "block_ads": True,
                    "extra_domains": "custom-site.ir, persian-site.net",
                    "download": False,
                },
            )
            assert st1 == 200
            j1 = json.loads(b1.decode("utf-8"))
            assert j1["ok"] is True and j1["format"] == "singbox" and j1["enable_tun"] is True
            assert j1["iran_domains_count"] >= 140 and j1["iran_cidrs_count"] >= 200
            sb_doc = json.loads(j1["content"])
            assert any(ib.get("type") == "tun" for ib in sb_doc["inbounds"])
            assert "persian-site.net" in j1["content"]

            # POST /api/export/single-proxy (direct attachment download)
            st2, hdr2, b2 = await asyncio.to_thread(
                _http,
                "POST",
                "/api/export/single-proxy",
                {"uri": SAMPLE_VLESS, "format": "clash", "download": True},
            )
            assert st2 == 200 and "attachment" in hdr2.get("Content-Disposition", "")
            assert b"DOMAIN-SUFFIX,ir,DIRECT" in b2

            # GET /api/export/iran-direct-rules?format=clash&download=1
            st3, hdr3, b3 = await asyncio.to_thread(_http, "GET", "/api/export/iran-direct-rules?format=clash&download=1")
            assert st3 == 200 and "iran_direct_rules_clash.yaml" in hdr3.get("Content-Disposition", "")
            assert b"DOMAIN-SUFFIX,digikala.com" in b3 and b"IP-CIDR,185.143.232.0/22,no-resolve" in b3
        finally:
            await srv.stop()

    # Verify UI modal & zero duplicate HTML IDs
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for must_id in (
        "singleIranExportModal",
        "sieFormatSel",
        "sieTunChk",
        "sieAdsChk",
        "sieExtraDomains",
        "btnSieDownload",
        "btnSieRulesOnly",
    ):
        assert must_id in set(ids), f"Missing Iran-Direct UI ID: {must_id}"
    print("[OK] 4 (Live WebDashboardServer /api/export/single-proxy & /api/export/iran-direct-rules + UI integrity) PASSED!")


def main() -> None:
    test_1_iran_direct_database_integrity_and_community_merge()
    test_2_single_file_xray_singbox_clash_exporters()
    test_3_multi_exporter_writes_iran_direct_single_files()
    asyncio.run(test_4_live_web_api_and_ui_integrity())
    test_5_chocolate4u_lite_single_proxy_and_v2rayng_rules()
    print("\n[ALL PASS] Single-File Proxy + Comprehensive Iran Direct Routing Export Suite PASSED!")



def test_5_chocolate4u_lite_single_proxy_and_v2rayng_rules() -> None:
    from utils.ech_and_fragment import export_fragment_client_bundle
    from utils.multi_edge_failover import build_cf_multi_edge_bundle
    from utils.cf_cleaner import CleanCfEndpoint
    from utils.qos_balancer import export_smart_balancer_suite
    from utils.regional_batch import build_regional_failover_batches, export_regional_failover_batches
    from utils.sub_composer import CustomSubProfile, render_custom_subscription

    # 1) Hardened lightweight single-proxy Xray JSON (~3KB) with all 8 security controls
    res = export_single_proxy_with_iran_direct(
        SAMPLE_VLESS + "&allowInsecure=1",
        fmt="xray-chocolate4u",
        block_ads=True,
        block_malware=True,
        block_bittorrent=True,
        block_webrtc_stun=True,
        block_quic=True,
        block_risky_ports=True,
        block_ipv6=True,
        harden_tls=True,
        extra_domains="mybank.org",
    )
    assert res["format"] == "xray-chocolate4u"
    assert res["lite_mode"] is True
    assert len(res["content_bytes"]) < 4500, f"Expected lightweight < 4.5KB, got {len(res['content_bytes'])} bytes"
    doc = json.loads(res["content_text"])
    assert doc["iran_direct_meta"]["mode"] == "xray-chocolate4u-lite"
    assert [o["tag"] for o in doc["outbounds"]] == ["proxy", "direct", "block"]
    # TLS hardened: allowInsecure=False + uTLS fingerprint injected + tcpNoDelay=True
    ss = doc["outbounds"][0]["streamSettings"]
    assert ss["tlsSettings"]["allowInsecure"] is False
    assert ss["tlsSettings"]["fingerprint"] == "chrome"
    assert ss["sockopt"]["tcpNoDelay"] is True
    # Strict DNS anti-leak
    assert doc["dns"]["disableFallback"] is True and doc["dns"]["queryStrategy"] == "UseIPv4"
    rules = doc["routing"]["rules"]
    assert any(r.get("outboundTag") == "block" and "geosite:category-ads-all" in r.get("domain", []) for r in rules)
    assert any(r.get("outboundTag") == "block" and "geosite:malware" in r.get("domain", []) for r in rules)
    assert any(r.get("outboundTag") == "block" and "geoip:malware" in r.get("ip", []) for r in rules)
    assert any(r.get("outboundTag") == "block" and "bittorrent" in r.get("protocol", []) for r in rules)
    assert any(r.get("outboundTag") == "block" and r.get("network") == "udp" and "3478" in str(r.get("port", "")) for r in rules)
    assert any(r.get("outboundTag") == "block" and r.get("network") == "udp" and str(r.get("port", "")) == "443" for r in rules)
    assert any(r.get("outboundTag") == "block" and "445" in str(r.get("port", "")) for r in rules)
    assert any(r.get("outboundTag") == "block" and "2000::/3" in r.get("ip", []) for r in rules)
    assert any(r.get("outboundTag") == "direct" and "geosite:ir" in r.get("domain", []) and "domain:mybank.org" in r.get("domain", []) for r in rules)
    assert any(r.get("outboundTag") == "direct" and "geoip:ir" in r.get("ip", []) and "geoip:private" in r.get("ip", []) for r in rules)

    # 2) Standalone hardened v2rayNG native Routing Ruleset JSON (< 2.5KB, 10 rules)
    rb, ct, fn = render_iran_direct_rules_file("chocolate4u")
    assert fn == "v2rayng_chocolate4u_iran_direct_rules.json"
    assert len(rb) < 2500
    arr = json.loads(rb.decode("utf-8"))
    assert isinstance(arr, list) and len(arr) == 10
    assert all(isinstance(r, dict) and r.get("enabled") is True and r.get("outboundTag") in {"direct", "block"} for r in arr)

    # 3) All export modules write hardened Chocolate4U Secure Lite configs
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        h1 = _mk_healthy()
        h2 = _mk_healthy()
        h2.canonical_hash = "ir_exp_002"
        h2.raw_uri = SAMPLE_VLESS.replace("8.8.8.8", "104.16.10.2").replace("DE-Fast-Node", "DE-CF-Node")
        h2.working_uri = h2.raw_uri
        h2.server_host = "104.16.10.2"
        h2.resolved_ip = "104.16.10.2"
        h2.exit_ipv4 = "95.10.21.31"
        h2.is_cloudflare = True
        h2.is_cdn = True
        h2.cdn_type = "Cloudflare"

        MultiFormatExporter(out_dir).export_all([h1, h2], routing_mode="iran-smart", block_ads=True)
        for rel_exp in (
            "exports/best_proxy_iran_direct_chocolate4u.json",
            "exports/iran_direct_rules_chocolate4u.json",
            "exports/xray_balanced_chocolate4u.json",
            "exports/xray_observatory_chocolate4u.json",
        ):
            assert (out_dir / rel_exp).is_file(), f"Missing {rel_exp}"

        # Sub-Store custom format xray-chocolate4u
        prof = CustomSubProfile(slug="c4u-test", name="C4U Test", format="xray-chocolate4u")
        sub_b, sub_ct, sub_cnt, _ = render_custom_subscription([h1, h2], prof)
        assert sub_cnt == 2 and "application/json" in sub_ct
        assert json.loads(sub_b.decode("utf-8"))["iran_direct_meta"]["mode"] == "xray-chocolate4u-lite"

        # Regional Batch Chocolate4U
        batches = build_regional_failover_batches([h1, h2], batch_size=2, min_nodes=2)
        assert batches
        export_regional_failover_batches(batches, output_dir=out_dir)
        assert (out_dir / "exports/region_batch_xray_chocolate4u.json").is_file()

        # Fragment Bundle & CF Multi-Edge Chocolate4U
        export_fragment_client_bundle([h1, h2], output_dir=out_dir)
        assert (out_dir / "exports/fragment_v2rayng_chocolate4u.json").is_file()
        build_cf_multi_edge_bundle([h2], [CleanCfEndpoint("104.16.1.1", 443, 30.0), CleanCfEndpoint("172.67.1.1", 443, 35.0)], output_dir=out_dir)
        assert (out_dir / "exports/cf_multi_edge_xray_chocolate4u.json").is_file()

    # 4) Simplified Web UI controls & security checkboxes present
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for tok in (
        'value="xray-chocolate4u" selected',
        'id="sieMalwareChk"',
        'id="sieBitTorrentChk"',
        'id="sieWebrtcChk"',
        'id="sieQuicChk"',
        'id="sieRiskyPortsChk"',
        'id="sieIpv6Chk"',
        'id="sieHardenTlsChk"',
        'id="chocolate4uExportHub"',
    ):
        assert tok in html, f"Missing UI token {tok}"
    print(f"[OK] 5 (Hardened Chocolate4U Lite single-proxy {len(res['content_bytes'])}B, 10-rule v2rayNG {len(rb)}B & all exporters + simplified UI) PASSED!")

if __name__ == "__main__":
    main()
