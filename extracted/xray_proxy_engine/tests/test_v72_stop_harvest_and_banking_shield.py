"""Comprehensive v72 Partial-Scan Stop-Harvest & Banking/KYC Origin-Masking Shield Test Suite:
1) Partial-Scan Harvest on Stop: stopping a running scan immediately harvests healthy proxies from
   live SSE snapshot + candidates-live.jsonl/txt into VPN Client tab & returns them in POST /api/scan/stop
2) Strict Banking Shield Config Hardening (Xray & sing-box 1.14+): Global zero-Iran-bypass, IPv6 blackhole,
   WebRTC/STUN/QUIC UDP block, remote-only DNS (no localhost fallback) & VALID_CLIENT_SETTING_KEYS
3) Isolated Zero-Leak Banking Browser Bundle: Country->TZ/Locale blueprint, Chromium zero-leak flags,
   Win11 .bat, POSIX .sh & hardened Firefox user.js
4) 7-Point Origin-Masking Banking Audit: proves SAFE on clean sticky foreign IP, UNSAFE on origin-IP/country leak,
   and UNSAFE on rotating/non-sticky IP
5) Live WebDashboardServer /api/scan/stop + /api/client/banking-browser + Web UI v72 integrity
"""
from __future__ import annotations

import asyncio
import collections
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
    export_banking_browser_bundle,
    run_banking_shield_audit,
)
from utils.settings_store import SettingsStore
from utils.upstream import UpstreamProbeResult
from utils.vpn_client import (
    VALID_CLIENT_SETTING_KEYS,
    VpnClientConfig,
    build_singbox_client_config,
    build_xray_client_config,
)
from web_server import WebDashboardServer


def test_1_strict_banking_shield_xray_and_singbox_configs() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 72 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    for k in ("client_banking_shield", "client_block_ipv6", "client_kill_switch"):
        assert k in VALID_CLIENT_SETTING_KEYS

    # Even if user had routing_mode='iran-smart', banking_shield=True MUST force global zero-leak!
    cfg_bank = VpnClientConfig(
        mode="system_proxy",
        socks_port=10818,
        http_port=10819,
        routing_mode="iran-smart",
        banking_shield=True,
        block_ipv6=True,
        kill_switch=True,
    )
    xr = build_xray_client_config({"protocol": "vless", "settings": {}}, cfg_bank)
    rules = xr["routing"]["rules"]
    assert any(r.get("outboundTag") == "block" and "::/0" in (r.get("ip") or []) for r in rules), "Missing IPv6 block in Xray!"
    assert any(r.get("outboundTag") == "block" and r.get("network") == "udp" and "3478" in str(r.get("port", "")) for r in rules), "Missing STUN/WebRTC block!"
    assert not any(r.get("outboundTag") == "direct" for r in rules), "Iran direct bypass MUST be disabled in banking_shield!"
    assert xr["dns"].get("disableFallback") is True
    assert not any(isinstance(s, dict) and s.get("address") == "localhost" for s in xr["dns"]["servers"])
    assert xr["inbounds"][0]["settings"]["udp"] is False

    sb = build_singbox_client_config({"type": "trojan", "server": "1.2.3.4", "server_port": 443, "password": "pw"}, cfg_bank, enable_tun=True)
    sb_rules = sb["route"]["rules"]
    assert sb_rules[0] == {"action": "sniff"}
    assert {"ip_version": 6, "action": "reject"} in sb_rules
    assert any(r.get("action") == "reject" and r.get("network") == "udp" and 3478 in (r.get("port") or []) for r in sb_rules)
    assert sb["dns"]["rules"] == [], "Local Iran DNS rule MUST be stripped in banking_shield!"
    assert not any("domain_suffix" in r and r.get("outbound") == "direct" for r in sb_rules)
    print("[OK] 1 (Strict Banking Shield Xray + sing-box 1.14+ Zero-Leak IPv6/WebRTC/Global hardening) PASSED!")


def test_2_country_identity_blueprint_and_isolated_browser_bundle() -> None:
    bp = build_country_identity_blueprint("DE", exit_ip="79.210.15.42", socks_port=10818)
    assert bp.iana_timezone == "Europe/Berlin" and bp.locale == "de-DE"
    assert bp.windows_tz_id == "W. Europe Standard Time"
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in bp.chromium_flags
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in bp.chromium_flags
    assert "--disable-quic" in bp.chromium_flags

    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td)
        bundle = export_banking_browser_bundle(
            output_dir=out_d,
            country_code="NL",
            socks_port=10818,
            exit_ip="82.10.20.30",
        )
        assert bundle["ok"] is True
        assert bundle["blueprint"]["iana_timezone"] == "Europe/Amsterdam"
        bat_p = Path(bundle["files"]["bat"])
        sh_p = Path(bundle["files"]["sh"])
        ff_p = Path(bundle["files"]["firefox_user_js"])
        bp_p = Path(bundle["files"]["blueprint_json"])
        for fp in (bat_p, sh_p, ff_p, bp_p):
            assert fp.is_file(), f"Missing exported file {fp}"
        bat_txt = bat_p.read_text(encoding="utf-8")
        assert 'set "TZ=Europe/Amsterdam"' in bat_txt and "disable_non_proxied_udp" in bat_txt
        ff_txt = ff_p.read_text(encoding="utf-8")
        assert 'user_pref("network.proxy.socks_remote_dns", true);' in ff_txt
        assert 'user_pref("media.peerconnection.enabled", false);' in ff_txt
        assert 'user_pref("network.dns.disableIPv6", true);' in ff_txt
    print("[OK] 2 (Identity Blueprint + Isolated Zero-Leak Banking Browser .bat/.sh/Firefox user.js) PASSED!")


async def test_3_seven_point_banking_origin_masking_audit() -> None:
    import scanner.security_auditor as sec_mod
    import utils.banking_shield as bs_mod

    orig_hip = bs_mod.detect_host_public_ips
    orig_probe = bs_mod.probe_upstream_proxy
    orig_sec = sec_mod.run_proxy_security_audit

    try:
        async def _mock_hip(*a, **kw):
            return frozenset({"5.200.10.99"})

        async def _mock_sec(*a, **kw):
            return sec_mod.SecurityAuditReport(
                status="clean", score=100, tls_mitm_ok=True, tls_issuer="DigiCert",
                content_integrity_ok=True, dns_leak_checked=True, dns_resolver_ip="1.1.1.1",
                dns_resolver_country="DE", dns_geo_match=True,
            )

        bs_mod.detect_host_public_ips = _mock_hip  # type: ignore[assignment]
        sec_mod.run_proxy_security_audit = _mock_sec  # type: ignore[assignment]

        # 3a) Clean foreign sticky IP + banking_shield=True -> SAFE!
        async def _probe_clean(*a, **kw):
            return UpstreamProbeResult(ok=True, upstream_label="http://127.0.0.1:10819", scheme="http", exit_ip="79.210.15.42", country_code="DE", country_name="Germany", city="Frankfurt", isp="Deutsche Telekom", ping_ms=65.0)

        bs_mod.probe_upstream_proxy = _probe_clean  # type: ignore[assignment]
        rep_ok = await run_banking_shield_audit(
            http_port=10819, socks_port=10818, banking_shield_enabled=True,
            block_ipv6_enabled=True, kill_switch_enabled=True, run_kyc_reputation=False,
        )
        assert rep_ok["verdict"] == "SAFE" and rep_ok["ready"] is True and rep_ok["score"] >= 90
        assert rep_ok["origin_ip_hidden"] is True and rep_ok["sticky_ip_ok"] is True

        # 3b) Origin IP / IR country leak -> UNSAFE!
        async def _probe_leak(*a, **kw):
            return UpstreamProbeResult(ok=True, upstream_label="http://127.0.0.1:10819", scheme="http", exit_ip="5.200.10.99", country_code="IR", country_name="Iran", ping_ms=15.0)

        bs_mod.probe_upstream_proxy = _probe_leak  # type: ignore[assignment]
        rep_leak = await run_banking_shield_audit(
            http_port=10819, socks_port=10818, banking_shield_enabled=True, run_kyc_reputation=False,
        )
        assert rep_leak["verdict"] == "UNSAFE" and rep_leak["ready"] is False and rep_leak["origin_ip_hidden"] is False

        # 3c) Rotating IP across 3 rounds -> UNSAFE!
        rot_ips = iter(["79.210.15.1", "79.210.15.2", "79.210.15.3"])
        async def _probe_rot(*a, **kw):
            return UpstreamProbeResult(ok=True, upstream_label="http://127.0.0.1:10819", scheme="http", exit_ip=next(rot_ips), country_code="DE", ping_ms=80.0)

        bs_mod.probe_upstream_proxy = _probe_rot  # type: ignore[assignment]
        rep_rot = await run_banking_shield_audit(
            http_port=10819, socks_port=10818, banking_shield_enabled=True, run_kyc_reputation=False,
        )
        assert rep_rot["sticky_ip_ok"] is False and rep_rot["verdict"] == "UNSAFE" and rep_rot["ready"] is False
    finally:
        bs_mod.detect_host_public_ips = orig_hip  # type: ignore[assignment]
        bs_mod.probe_upstream_proxy = orig_probe  # type: ignore[assignment]
        sec_mod.run_proxy_security_audit = orig_sec  # type: ignore[assignment]
    print("[OK] 3 (7-Point Banking Origin-Masking Audit: SAFE vs Origin-Leak UNSAFE vs Rotating-IP UNSAFE) PASSED!")


async def test_4_partial_scan_stop_harvest_and_web_api() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)

        # Simulate a mid-scan partial state: NO verified.txt, NO SQLite rows — ONLY candidates-live.jsonl + 1 SSE live node!
        u_disk = "vless://11111111-2222-3333-4444-555555555551@8.8.8.1:443?security=tls&sni=a.test#PARTIAL_DISK"
        u_sse = "trojan://pw123@8.8.8.2:443?sni=b.test#PARTIAL_SSE"
        (out_d / "candidates-live.jsonl").write_text(
            orjson.dumps({
                "canonical_hash": "h_disk",
                "working_uri": u_disk,
                "protocol": "vless",
                "remark": "PARTIAL_DISK",
                "country_code": "DE",
                "exit_ipv4": "79.210.1.10",
                "ping_ms": 62.0,
                "scan_route": "Iran",
            }).decode("utf-8") + "\n",
            encoding="utf-8",
        )

        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        # Emit a live healthy event as if scan found it 1 second before Stop!
        srv.event_bus.emit("healthy", canonical_hash="h_sse", uri=u_sse, protocol="trojan", remark="PARTIAL_SSE", country_code="NL", exit_ipv4="82.10.2.20", ping_ms=75.0, scan_route="Iran")

        # Simulate an active scan task that gets cancelled on POST /api/scan/stop
        async def _dummy_running_scan() -> int:
            await asyncio.sleep(60)
            return 0
        srv._scan_task = asyncio.create_task(_dummy_running_scan())

        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None):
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
                    return int(hdr.split(b" ", 2)[1]), orjson.loads(b)
                finally:
                    w.close()

            # 4a) POST /api/scan/stop stops task AND immediately returns BOTH partial healthy proxies for VPN Client tab!
            st_stop, j_stop = await _req("POST", "/api/scan/stop", {})
            assert st_stop == 200 and j_stop["ok"] is True and j_stop["stopped"] is True
            assert j_stop["client_nodes_count"] == 2, f"Expected 2 partial nodes on stop, got {j_stop}"
            got_hashes = {n["canonical_hash"] for n in j_stop["client_nodes"]}
            assert got_hashes == {"h_disk", "h_sse"}

            # 4b) POST /api/client/banking-browser exports Zero-Leak bundle cleanly
            st_br, j_br = await _req("POST", "/api/client/banking-browser", {"country_code": "CH", "launch": False})
            assert st_br == 200 and j_br["ok"] is True and j_br["bundle"]["blueprint"]["iana_timezone"] == "Europe/Zurich"
            assert Path(j_br["bundle"]["files"]["bat"]).is_file()
            assert Path(j_br["bundle"]["files"]["firefox_user_js"]).is_file()

            # 4c) POST /api/client/banking-audit returns clean 400 when VPN client is disconnected
            st_au, j_au = await _req("POST", "/api/client/banking-audit", {})
            assert st_au == 400 and j_au["ok"] is False
        finally:
            await srv.stop()

    # 4d) Web UI v72 tokens & zero duplicate IDs
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")
    dups = [k for k, v in collections.Counter(re.findall(r'\bid=["\']([^"\']+)["\']', html)).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        'id="cfg_client_banking_shield"', 'id="cfg_client_block_ipv6"', 'id="cfg_client_kill_switch"',
        'id="clSubBanking"', 'id="btnRunBankingAudit"', 'id="btnLaunchBankBrowser"',
        "function upsertLiveHealthyIntoClientNodes(", "function syncLiveHealthyToClientTab(",
        "function runClientBankingAuditUI(", "function runBankingBrowserUI(",
    ):
        assert tok in html, f"Missing v72 UI token: {tok}"
    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"
    print("[OK] 4 (Partial-scan Stop-Harvest to VPN Client + /api/client/banking-* + Web UI v72 integrity) PASSED!")


def main() -> None:
    test_1_strict_banking_shield_xray_and_singbox_configs()
    test_2_country_identity_blueprint_and_isolated_browser_bundle()
    asyncio.run(test_3_seven_point_banking_origin_masking_audit())
    asyncio.run(test_4_partial_scan_stop_harvest_and_web_api())
    print("\n[ALL PASS] v72 Partial-Scan Stop-Harvest & Banking Origin-Masking Shield Suite PASSED!")


if __name__ == "__main__":
    main()
