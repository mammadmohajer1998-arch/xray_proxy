"""Comprehensive v73 Next-Gen Zero-Leak & Anti-Detect Shield Redesign Test Suite:
1) Deterministic Fingerprint Seed + Real City GPS Coordinates + Pre-Seeded Chromium Default/Preferences
2) Native CDP MV3 GeoTime Extension (zero JS prototype tampering) + Arkenfox Firefox user.js + Win11 tzutil scripts
3) Proactive Windows Firewall Loopback-Jail (`netsh advfirewall` non-loopback IPv4 + IPv6 block scripts)
4) 10-Point Zero-Leak Audit: IPv6 leak detection, Elite HTTP Header check (Via/XFF), JA4T/Datacenter ASN warning
5) Live WebDashboardServer: GET /banking-check, POST /api/client/banking-browser, POST /api/client/firewall-jail + UI v73 integrity
"""
from __future__ import annotations

import asyncio
import collections
import json
import re
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from utils import json_compat as orjson
from utils.banking_shield import (
    build_country_identity_blueprint,
    build_windows_firewall_jail_scripts,
    compute_deterministic_fingerprint_seed,
    export_banking_browser_bundle,
    render_local_banking_check_html,
    run_banking_shield_audit,
)
from utils.settings_store import SettingsStore
from utils.upstream import UpstreamProbeResult
from web_server import WebDashboardServer


def test_1_deterministic_seed_gps_preferences_cdp_ext_and_arkenfox() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 73
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    s1 = compute_deterministic_fingerprint_seed("paypal_de", "DE")
    s2 = compute_deterministic_fingerprint_seed("paypal_de", "DE")
    s3 = compute_deterministic_fingerprint_seed("wise_nl", "NL")
    assert s1 == s2 and s1 != s3 and s1 > 0

    bp = build_country_identity_blueprint("DE", exit_ip="79.210.1.5", profile_name="paypal_de", socks_port=10818)
    assert bp.iana_timezone == "Europe/Berlin" and abs(bp.latitude - 50.1109) < 0.01
    assert any(f"--fingerprint={s1}" in fl for fl in bp.fingerprint_chromium_flags)
    assert "--timezone=Europe/Berlin" in bp.fingerprint_chromium_flags
    assert "--window-size=1920,1040" in bp.chromium_flags

    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td)
        bundle = export_banking_browser_bundle(
            output_dir=out_d,
            country_code="CH",
            socks_port=10818,
            exit_ip="85.10.20.30",
            profile_name="swiss_bank",
            preferred_engine="chromium",
            use_cdp_geotime_ext=True,
        )
        assert bundle["ok"] is True and bundle["cdp_geotime_ext_enabled"] is True
        files = bundle["files"]

        # Pre-seeded Chromium Preferences JSON
        prefs = json.loads(Path(files["chromium_preferences"]).read_text(encoding="utf-8"))
        assert prefs["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"
        assert prefs["webrtc"]["multiple_routes_enabled"] is False
        assert prefs["net"]["network_prediction_options"] == 2
        assert "de-CH" in prefs["intl"]["accept_languages"]

        # Native CDP MV3 GeoTime Extension (zero JS prototype tampering!)
        ext_dir = Path(files["cdp_geotime_ext_dir"])
        mf = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        bg = (ext_dir / "background.js").read_text(encoding="utf-8")
        assert mf["manifest_version"] == 3 and "debugger" in mf["permissions"]
        assert "Emulation.setTimezoneOverride" in bg and "Emulation.setLocaleOverride" in bg and "Emulation.setGeolocationOverride" in bg
        assert "Europe/Zurich" in bg and "Date.prototype" not in bg

        # Arkenfox-hardened Firefox user.js
        ff_js = Path(files["firefox_user_js"]).read_text(encoding="utf-8")
        for req_pref in (
            'user_pref("network.proxy.socks_remote_dns", true);',
            'user_pref("network.proxy.failover_direct", false);',
            'user_pref("network.dns.disableIPv6", true);',
            'user_pref("network.dns.disablePrefetch", true);',
            'user_pref("media.peerconnection.enabled", false);',
            'user_pref("network.cookie.cookieBehavior", 5);',
            'user_pref("privacy.resistFingerprinting", false);',
        ):
            assert req_pref in ff_js, f"Missing Firefox hardening pref: {req_pref}"

        # Proactive Windows Firewall Loopback-Jail + tzutil sync/restore scripts
        fw_en = Path(files["firewall_jail_enable_bat"]).read_text(encoding="utf-8")
        fw_dis = Path(files["firewall_jail_disable_bat"]).read_text(encoding="utf-8")
        assert "netsh advfirewall firewall add rule" in fw_en
        assert "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255" in fw_en
        assert "XrayEngine_BankingJail_BlockNonLoopbackV6" in fw_en and "XrayEngine_BankingJail_BlockNonLoopbackV4" in fw_dis
        assert 'tzutil /s "W. Europe Standard Time"' in Path(files["sync_tz_bat"]).read_text(encoding="utf-8")
        assert "original_win_tz.txt" in Path(files["restore_tz_bat"]).read_text(encoding="utf-8")
    print("[OK] 1 (Deterministic Seed + GPS + Pre-seeded Preferences + Native CDP MV3 Ext + Arkenfox + Firewall Jail) PASSED!")


async def test_2_ten_point_audit_ipv6_headers_and_ja4t_asn() -> None:
    import scanner.security_auditor as sec_mod
    import utils.banking_shield as bs_mod

    orig_hip = bs_mod.detect_host_public_ips
    orig_probe = bs_mod.probe_upstream_proxy
    orig_sec = sec_mod.run_proxy_security_audit
    orig_v6 = bs_mod._probe_ipv6_leak_through_tunnel
    orig_hdr = bs_mod._probe_http_header_anonymity

    try:
        async def _mock_hip(*a, **kw): return frozenset({"5.200.10.99"})
        async def _mock_sec(*a, **kw):
            return sec_mod.SecurityAuditReport(status="clean", score=100, tls_mitm_ok=True, tls_issuer="DigiCert", content_integrity_ok=True, dns_leak_checked=True, dns_resolver_ip="1.1.1.1", dns_resolver_country="DE", dns_geo_match=True)
        async def _mock_v6_ok(*a, **kw): return True, "IPv6 مسدود است ✅"
        async def _mock_hdr_ok(*a, **kw): return True, [], "پاک ✅"

        bs_mod.detect_host_public_ips = _mock_hip  # type: ignore[assignment]
        sec_mod.run_proxy_security_audit = _mock_sec  # type: ignore[assignment]
        bs_mod._probe_ipv6_leak_through_tunnel = _mock_v6_ok  # type: ignore[assignment]
        bs_mod._probe_http_header_anonymity = _mock_hdr_ok  # type: ignore[assignment]

        # 2a) Residential ISP -> SAFE, 0 datacenter risk
        async def _probe_res(*a, **kw):
            return UpstreamProbeResult(ok=True, upstream_label="http://127.0.0.1:10819", scheme="http", exit_ip="79.210.1.5", country_code="DE", country_name="Germany", isp="Deutsche Telekom AG", ping_ms=60.0)
        bs_mod.probe_upstream_proxy = _probe_res  # type: ignore[assignment]
        rep_res = await run_banking_shield_audit(http_port=10819, socks_port=10818, banking_shield_enabled=True, block_ipv6_enabled=True, kill_switch_enabled=True, run_kyc_reputation=False)
        assert rep_res["verdict"] == "SAFE" and rep_res["score"] == 100 and rep_res["datacenter_asn_risk"] is False and len(rep_res["checks"]) == 9

        # 2b) Datacenter ISP (Hetzner) -> flags JA4T/ASN warning and deducts points
        async def _probe_dc(*a, **kw):
            return UpstreamProbeResult(ok=True, upstream_label="http://127.0.0.1:10819", scheme="http", exit_ip="95.216.1.5", country_code="DE", country_name="Germany", isp="Hetzner Online GmbH", ping_ms=55.0)
        bs_mod.probe_upstream_proxy = _probe_dc  # type: ignore[assignment]
        rep_dc = await run_banking_shield_audit(http_port=10819, socks_port=10818, banking_shield_enabled=True, run_kyc_reputation=False)
        assert rep_dc["datacenter_asn_risk"] is True and rep_dc["score"] == 88

        # 2c) Transparent Proxy leaking X-Forwarded-For / Via -> UNSAFE!
        async def _mock_hdr_bad(*a, **kw): return False, ["Via", "X-Forwarded-For"], "leaked"
        bs_mod._probe_http_header_anonymity = _mock_hdr_bad  # type: ignore[assignment]
        rep_bad_hdr = await run_banking_shield_audit(http_port=10819, socks_port=10818, banking_shield_enabled=True, run_kyc_reputation=False)
        assert rep_bad_hdr["header_elite"] is False and rep_bad_hdr["verdict"] == "UNSAFE" and rep_bad_hdr["ready"] is False
    finally:
        bs_mod.detect_host_public_ips = orig_hip  # type: ignore[assignment]
        bs_mod.probe_upstream_proxy = orig_probe  # type: ignore[assignment]
        sec_mod.run_proxy_security_audit = orig_sec  # type: ignore[assignment]
        bs_mod._probe_ipv6_leak_through_tunnel = orig_v6  # type: ignore[assignment]
        bs_mod._probe_http_header_anonymity = orig_hdr  # type: ignore[assignment]
    print("[OK] 2 (10-Point Audit: IPv6 + Elite HTTP Headers + JA4T/Datacenter ASN Risk) PASSED!")


async def test_3_live_web_endpoints_banking_check_and_firewall_jail() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None, parse_json: bool = True, extra_hdrs=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(body_obj) if body_obj is not None else b""
                    hdrs = [
                        f"{method} {path} HTTP/1.1",
                        "Host: 127.0.0.1",
                        "Content-Type: application/json",
                        f"Content-Length: {len(raw)}",
                        "Connection: close",
                    ]
                    if extra_hdrs:
                        for k, v in extra_hdrs.items():
                            hdrs.append(f"{k}: {v}")
                    w.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + raw)
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    st = int(hdr.split(b" ", 2)[1])
                    return st, (orjson.loads(b) if parse_json else b.decode("utf-8", errors="replace"))
                finally:
                    w.close()

            # 3a) GET /banking-check self-hosted local browser consistency inspector
            st_chk, html_chk = await _req("GET", "/banking-check?cc=NL", parse_json=False, extra_hdrs={"Accept-Language": "nl-NL,nl;q=0.9"})
            assert st_chk == 200 and "Europe/Amsterdam" in html_chk and "RTCPeerConnection" in html_chk and "nl-NL,nl;q=0.9" in html_chk

            # 3b) POST /api/client/banking-browser defaults start_url='local' to /banking-check
            st_br, j_br = await _req("POST", "/api/client/banking-browser", {"country_code": "DE", "profile_name": "acct1", "preferred_engine": "chromium", "start_url": "local", "launch": False})
            assert st_br == 200 and j_br["ok"] is True
            assert "/banking-check?cc=DE" in j_br["bundle"]["local_check_url"]
            assert Path(j_br["bundle"]["files"]["firewall_jail_enable_bat"]).is_file()
            assert Path(j_br["bundle"]["files"]["sync_tz_bat"]).is_file()

            # 3c) POST /api/client/firewall-jail exports scripts cleanly even on non-Windows/non-Admin
            st_fw, j_fw = await _req("POST", "/api/client/firewall-jail", {"enable": True})
            assert st_fw == 200 and j_fw["ok"] is True and Path(j_fw["scripts"]["enable_bat"]).is_file()
        finally:
            await srv.stop()

    # 3d) Web UI v73 tokens & zero duplicate IDs
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")
    dups = [k for k, v in collections.Counter(re.findall(r'\bid=["\']([^"\']+)["\']', html)).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        'id="bkEngineSel"', 'id="bkProfileNameInput"', 'id="bkStartUrlPresetSel"', 'id="bkUseCdpExtChk"',
        'id="btnFwJailOn"', 'id="btnFwJailOff"', 'id="bkFwJailOut"',
        "function syncBkStartUrlInput(", "function toggleWindowsFirewallJailUI(",
    ):
        assert tok in html, f"Missing v73 UI token: {tok}"
    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"
    print("[OK] 3 (Live Web /banking-check + /api/client/banking-browser + /api/client/firewall-jail + UI v73 integrity) PASSED!")


def main() -> None:
    test_1_deterministic_seed_gps_preferences_cdp_ext_and_arkenfox()
    asyncio.run(test_2_ten_point_audit_ipv6_headers_and_ja4t_asn())
    asyncio.run(test_3_live_web_endpoints_banking_check_and_firewall_jail())
    print("\n[ALL PASS] v73 Next-Gen Zero-Leak & Anti-Detect Shield Redesign Suite PASSED!")


if __name__ == "__main__":
    main()
