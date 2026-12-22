"""Comprehensive v59 Packages 1–4 test suite:
1) Package 1 — Smart 2-Hop Chaining (utils/smart_chainer.py):
   Iran Entry (Route='Iran'/'Iran-CleanCF') -> Clean Residential/KYC Exit (Route='Proxy')
   Exported to Xray (dialerProxy + leastPing), sing-box (detour + urltest) & Clash (dialer-proxy)
2) Package 2 — In-Tunnel Security Auditor & Pre-Login KYC Guard (scanner/security_auditor.py):
   HTTP tampering/script injection detection, in-tunnel DNS leak/country-mismatch detection,
   and 3-second Pre-Login KYC Guard (READY vs BLOCK on IP churn or tampered tunnel)
3) Package 3 — Local Iran Rule-Sets, iOS Exporters & Standard Subscription Headers (utils/rule_sets.py):
   ensure_local_rule_sets(), Clash rule-providers, sing-box rule_set v2, Shadowrocket/Surge/QuanX
   and build_subscription_headers (Profile-Title, Profile-Update-Interval, Subscription-Userinfo)
4) Package 4 — Relay/Transit Detection, Unique-Exit-IP & SQLite node_reliability (utils/relay_and_reliability.py):
   IR->DE relay annotation, deduplicate_by_exit_ip, multi-cycle uptime_pct/alive_streak/ip_churn_count,
   and Sub-Store filters (unique_exit_ip, relay_only, min_uptime_pct, exclude_security_risks)
5) Live WebDashboardServer endpoints:
   /rules/iran_direct.yaml, /rules/iran_direct.json, /api/smart-chain/build, /sub/smart-chain-xray,
   /sub/shadowrocket, /sub/surge, /sub/quanx, /sub/custom/<slug> (headers + rule-providers),
   /api/node-reliability & /api/gateway/prelogin-guard (400 when stopped)
"""
from __future__ import annotations

import asyncio
import base64
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from models.schemas import HealthyProxyRecord, ScanRoute
from scanner.security_auditor import (
    check_content_integrity_through_proxy,
    check_tunnel_dns_leak,
    run_prelogin_kyc_guard,
)
from storage.multi_exporter import MultiFormatExporter, build_singbox_from_records, render_clash_from_records
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.relay_and_reliability import annotate_relay_records, deduplicate_by_exit_ip, detect_relay_status
from utils.rule_sets import (
    build_subscription_headers,
    ensure_local_rule_sets,
    render_quantumultx_list,
    render_shadowrocket_sub,
    render_surge_profile,
)
from utils.smart_chainer import SmartChainExporter, select_smart_chain_candidates
from utils.sub_composer import CustomSubProfile, filter_and_sort_records, render_custom_subscription
from web_server import WebDashboardServer


def _make_rec(
    h: str,
    uri: str,
    *,
    proto: str = "vless",
    server_host: str = "8.8.8.8",
    exit_ip: str = "79.210.15.1",
    cc: str = "DE",
    ping: float = 65.0,
    route: str = ScanRoute.IRAN.value,
    clean_score: int | None = 90,
    clean_res: bool = True,
    kyc_score: int | None = None,
    kyc_grade: str = "",
    uptime: float | None = None,
    churn: int = 0,
    sec_st: str = "",
    is_cf: bool = False,
) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=h,
        raw_uri=uri,
        working_uri=uri,
        protocol=proto,
        remark=f"{cc}_{h}",
        server_host=server_host,
        resolved_ip=server_host,
        server_port=443,
        transport="tcp",
        security="tls",
        allow_insecure=False,
        core_engine="xray",
        json_filename="t",
        outbound_tag=f"p_{h}",
        exit_ipv4=exit_ip,
        country_code=cc,
        colo="FRA",
        tcp_ms=20.0,
        ping_ms=ping,
        warm_ping_ms=ping,
        probe_source="cf",
        rescue_pass=0,
        is_cloudflare=is_cf,
        scan_route=route,
        clean_score=clean_score,
        clean_grade="Elite" if (clean_score or 0) >= 90 else "Clean",
        is_clean_residential=clean_res,
        kyc_score=kyc_score,
        kyc_grade=kyc_grade,
        uptime_pct=uptime,
        ip_churn_count=churn,
        security_status=sec_st,
    )


def test_1_smart_2hop_chainer_xray_singbox_and_clash() -> None:
    u_en = "vless://11111111-2222-3333-4444-555555555501@8.8.8.8:443?security=tls&sni=en.ex.com#EN1"
    u_ex1 = "trojan://pass123456@9.9.9.9:443?security=tls&sni=ex1.ex.com#EX1"
    u_ex2 = "vless://11111111-2222-3333-4444-555555555502@1.1.1.1:443?security=tls&sni=ex2.ex.com#EX2"

    r_entry = _make_rec("en1", u_en, route=ScanRoute.IRAN.value, exit_ip="138.201.1.1", cc="DE", ping=42.0, clean_score=35, clean_res=False)
    r_exit1 = _make_rec("ex1", u_ex1, proto="trojan", route=ScanRoute.PROXY.value, exit_ip="79.210.15.88", cc="DE", ping=80.0, clean_score=95, clean_res=True, kyc_score=96, kyc_grade="Bank-Ready")
    r_exit2 = _make_rec("ex2", u_ex2, route=ScanRoute.PROXY.value, exit_ip="84.24.10.22", cc="NL", ping=90.0, clean_score=91, clean_res=True)
    # Duplicate exit IP should be deduplicated
    r_exit_dup = _make_rec("ex_dup", u_ex1, proto="trojan", route=ScanRoute.PROXY.value, exit_ip="79.210.15.88", cc="DE", ping=120.0, clean_score=95, clean_res=True, kyc_score=96, kyc_grade="Bank-Ready")

    entries, exits = select_smart_chain_candidates([r_entry, r_exit1, r_exit2, r_exit_dup])
    assert len(entries) == 1 and len(exits) == 2

    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td)
        res = SmartChainExporter(out_d).export([r_entry, r_exit1, r_exit2, r_exit_dup])
        assert res.pairs_built == 2 and res.xray_chains == 2 and res.singbox_chains == 2 and res.clash_chains == 2

        xr = orjson.loads((out_d / "exports" / "smart_chain_xray.json").read_bytes())
        xr_ex = next(o for o in xr["outbounds"] if o["tag"] == "clean-exit-01")
        assert xr_ex["streamSettings"]["sockopt"]["dialerProxy"] == "iran-entry-01"

        sb = orjson.loads((out_d / "exports" / "smart_chain_singbox.json").read_bytes())
        sb_ex = next(o for o in sb["outbounds"] if o["tag"] == "clean-exit-01")
        assert sb_ex["detour"] == "iran-entry-01"

        cl_txt = (out_d / "exports" / "smart_chain_clash.yaml").read_text(encoding="utf-8")
        assert "dialer-proxy" in cl_txt and "IranEntry-01-DE" in cl_txt
    print("[OK] 1 (Package 1: Smart 2-Hop Chaining Xray dialerProxy / sing-box detour / Clash dialer-proxy) PASSED!")


async def test_2_security_auditor_and_prelogin_kyc_guard() -> None:
    # Live mock HTTP proxy server supporting clean vs tampered vs IP-churn modes
    mode = {"tamper": False, "dns_geo": "Germany - Telekom", "ip_seq": ["79.210.15.88", "79.210.15.88"], "ip_idx": 0}

    async def _mock_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            raw_h = await r.readuntil(b"\r\n\r\n")
            first = raw_h.splitlines()[0].decode("ascii", errors="ignore")
            url = first.split(" ")[1] if len(first.split(" ")) >= 2 else "/"
            if "generate_204" in url:
                if mode["tamper"]:
                    body = b"<html><script>alert('ad')</script></html>"
                    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                else:
                    w.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif "edns" in url:
                body = orjson.dumps({"dns": {"ip": "194.25.2.129", "geo": mode["dns_geo"]}})
                w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            elif "cdn-cgi/trace" in url:
                ip_now = mode["ip_seq"][min(mode["ip_idx"], len(mode["ip_seq"]) - 1)]
                mode["ip_idx"] += 1
                body = f"ip={ip_now}\nloc=DE\ncolo=FRA\n".encode("ascii")
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            elif "paypal" in url:
                body = b"<html>Log in to your PayPal account</html>"
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(_mock_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        # 2a) Clean 204 & matching DE DNS
        ok_int, det_int = await check_content_integrity_through_proxy("127.0.0.1", port)
        assert ok_int is True and det_int == "ok_204_clean"
        d_chk, d_ip, d_cc, d_match = await check_tunnel_dns_leak("127.0.0.1", port, exit_country="DE")
        assert d_chk is True and d_ip == "194.25.2.129" and d_cc == "DE" and d_match is True

        # 2b) Pre-Login KYC Guard -> READY
        g_ok = await run_prelogin_kyc_guard(
            "127.0.0.1", port, expected_country="DE", paypal_url="http://www.paypal.com/signin", check_tls_mitm=False
        )
        assert g_ok.verdict == "READY" and g_ok.ready is True and g_ok.sticky_ip_ok is True and g_ok.timezone == "Europe/Berlin"

        # 2c) Tampered HTTP + Iran DNS Leak + IP Churn -> BLOCK!
        mode["tamper"] = True
        mode["dns_geo"] = "Iran - TIC"
        mode["ip_seq"] = ["79.210.15.88", "84.24.10.99"]
        mode["ip_idx"] = 0
        ok_tamp, det_tamp = await check_content_integrity_through_proxy("127.0.0.1", port)
        assert ok_tamp is False and "injection" in det_tamp
        _, _, d_cc_ir, d_match_ir = await check_tunnel_dns_leak("127.0.0.1", port, exit_country="DE")
        assert d_cc_ir == "IR" and d_match_ir is False

        g_blk = await run_prelogin_kyc_guard(
            "127.0.0.1", port, expected_country="DE", paypal_url="http://www.paypal.com/signin", check_tls_mitm=False
        )
        assert g_blk.verdict == "BLOCK" and g_blk.ready is False and g_blk.sticky_ip_ok is False and g_blk.security_status == "tampered"
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 2 (Package 2: In-Tunnel Security Auditor, Tamper/DNS-Leak & Pre-Login KYC Guard READY/BLOCK) PASSED!")


async def test_3_and_4_rulesets_ios_relay_reliability_and_substore() -> None:
    u_tr = "trojan://pass123456@185.110.10.5:443?security=tls&sni=ir-tun.ex.com#IR_DE"
    u_vl1 = "vless://11111111-2222-3333-4444-555555555511@8.8.8.8:443?security=tls&sni=a.ex.com#DE1"
    u_vl2 = "vless://11111111-2222-3333-4444-555555555512@9.9.9.9:443?security=tls&sni=b.ex.com#DE2_SAME_IP"
    u_mitm = "vless://11111111-2222-3333-4444-555555555513@1.1.1.1:443?security=tls&sni=bad.ex.com#MITM"

    # Package 4a: Relay detection (Iran entry IP 185.110.x.x -> DE exit IP)
    r_rel = _make_rec("rel1", u_tr, proto="trojan", server_host="185.110.10.5", exit_ip="79.210.15.88", cc="DE", ping=45.0, uptime=95.0)
    r_d1 = _make_rec("d1", u_vl1, exit_ip="84.24.10.5", cc="NL", ping=55.0, uptime=90.0)
    r_d2 = _make_rec("d2", u_vl2, exit_ip="84.24.10.5", cc="NL", ping=75.0, uptime=90.0)
    r_bad = _make_rec("bad1", u_mitm, exit_ip="99.99.99.9", cc="US", ping=40.0, uptime=99.0, sec_st="mitm")

    is_rel, en_cc, badge = detect_relay_status(r_rel)
    assert is_rel is True and en_cc == "IR" and "IR" in badge and "DE" in badge
    assert annotate_relay_records([r_rel, r_d1, r_d2, r_bad]) >= 1
    assert len(deduplicate_by_exit_ip([r_rel, r_d1, r_d2])) == 2

    # Package 4b: SQLite node_reliability multi-cycle tracking (uptime_pct, alive_streak, ip_churn_count)
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p / "output"
        cfg.db_path = cfg.output_dir / "proxy_scanner.db"
        cfg.output_dir.mkdir(parents=True)

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "1.14.0")
        await db.add_healthy(r_rel)
        await db.add_healthy(r_d1)
        await db.flush_all()

        # Cycle 1: both alive
        await db.record_node_reliability_bulk([(r_rel, True), (r_d1, True)])
        # Cycle 2: r_rel alive with SAME IP (streak=2, uptime=100%, churn=0); r_d1 dead (streak=0, uptime=50%)
        await db.record_node_reliability_bulk([(r_rel, True), (r_d1, False)])
        # Cycle 3: r_d1 back alive with DIFFERENT exit IP -> ip_churn_count == 1
        r_d1_moved = _make_rec("d1", u_vl1, exit_ip="84.24.10.99", cc="NL", ping=55.0)
        await db.record_node_reliability_bulk([(r_d1_moved, True)])

        lb = await db.get_reliability_leaderboard(limit=10)
        by_h = {row["canonical_hash"]: row for row in lb}
        assert by_h["rel1"]["uptime_pct"] == 100.0 and by_h["rel1"]["alive_streak"] == 2 and by_h["rel1"]["ip_churn_count"] == 0 and by_h["rel1"]["is_relay"] is True
        assert by_h["d1"]["total_checks"] == 3 and by_h["d1"]["alive_checks"] == 2 and by_h["d1"]["ip_churn_count"] == 1
        await db.close()

        # Package 3: Local Rule-Sets + Clash rule-providers + sing-box rule_set + iOS formats + Subscription headers
        rs_info = ensure_local_rule_sets(cfg.output_dir)
        assert rs_info["iran_domains_count"] >= 70 and (cfg.output_dir / "rules" / "iran_direct.yaml").is_file() and (cfg.output_dir / "rules" / "iran_direct.json").is_file()

        cl_rp, _ = render_clash_from_records([r_rel, r_d1], rules_base_url="http://127.0.0.1:8765/rules")
        assert "rule-providers:" in cl_rp and "RULE-SET,iran_direct,DIRECT" in cl_rp
        sb_rs = build_singbox_from_records([r_rel, r_d1], rules_base_url="http://127.0.0.1:8765/rules")
        assert any(r.get("tag") == "iran-direct" for r in sb_rs["route"].get("rule_set", []))

        sr_b = render_shadowrocket_sub([u_tr, u_vl1], status_line="Alive:2")
        assert b"STATUS=Alive:2" in base64.b64decode(sr_b)
        surge_txt, s_cnt = render_surge_profile([r_rel, r_d1])
        assert s_cnt == 1 and "[Proxy]" in surge_txt and "GEOIP,IR,DIRECT" in surge_txt
        qx_txt, q_cnt = render_quantumultx_list([r_rel, r_d1])
        assert q_cnt == 2 and "trojan=" in qx_txt and "vless=" in qx_txt

        sub_hdrs = build_subscription_headers("MyProfile", matched_nodes=5, total_nodes=10)
        assert "Subscription-Userinfo" in sub_hdrs and sub_hdrs["Profile-Update-Interval"] == "6"

        # Package 4c: Sub-Store Composer with unique_exit_ip, min_uptime_pct, exclude_security_risks & iOS quanx
        # Note: r_d1 was updated to uptime=50% by Cycle 2 above, so r_d1 is filtered out by min_uptime_pct=85!
        r_hi1 = _make_rec("hi1", u_vl1, exit_ip="84.24.10.5", cc="NL", ping=55.0, uptime=92.0)
        r_hi2 = _make_rec("hi2", u_vl2, exit_ip="84.24.10.5", cc="NL", ping=75.0, uptime=92.0)
        prof_u = CustomSubProfile.from_dict({
            "slug": "clean-uniq", "name": "Clean Unique", "format": "quanx",
            "unique_exit_ip": True, "min_uptime_pct": 85, "exclude_security_risks": True,
            "rename_template": "{{flag}} {{cc}} | {{relay}} | {{uptime}}",
        })
        filt = filter_and_sort_records([r_rel, r_d1, r_hi1, r_hi2, r_bad], prof_u)
        assert [x.canonical_hash for x in filt] == ["rel1", "hi1"]  # r_d1 dropped by uptime<85, r_hi2 deduped by exit_ip, r_bad dropped by mitm!
        b_qx, _, cnt_qx, prev_qx = render_custom_subscription([r_rel, r_d1, r_hi1, r_hi2, r_bad], prof_u)
        assert cnt_qx == 2 and b"trojan=" in b_qx and "IR→DE" in prev_qx[0]["name"] and "Up:100%" in prev_qx[0]["name"]

        mexp = MultiFormatExporter(cfg.output_dir).export_all([r_rel, r_d1])
        assert (cfg.output_dir / "exports" / "shadowrocket.txt").is_file()
        assert (cfg.output_dir / "exports" / "surge.conf").is_file()
        assert (cfg.output_dir / "exports" / "quanx.txt").is_file()
        assert mexp["quanx_count"] == 2
    print("[OK] 3 & 4 (Packages 3 & 4: Local Rule-Sets, Clash/sing-box rule_set, Shadowrocket/Surge/QuanX, Relay/Unique-IP & SQLite node_reliability) PASSED!")


async def test_5_web_endpoints_packages_1_to_4() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p / "output"
        cfg.db_path = cfg.output_dir / "proxy_scanner.db"
        cfg.output_dir.mkdir(parents=True)

        u_en = "vless://11111111-2222-3333-4444-555555555501@8.8.8.8:443?security=tls&sni=en.ex.com#EN1"
        u_ex = "trojan://pass123456@9.9.9.9:443?security=tls&sni=ex.ex.com#EX1"
        r_en = _make_rec("en1", u_en, route=ScanRoute.IRAN.value, exit_ip="138.201.1.1", cc="DE", ping=40.0, clean_score=40, clean_res=False)
        r_ex = _make_rec("ex1", u_ex, proto="trojan", route=ScanRoute.PROXY.value, exit_ip="79.210.15.88", cc="DE", ping=70.0, clean_score=95, clean_res=True, kyc_score=95, kyc_grade="Bank-Ready")

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "1.14.0")
        await db.add_healthy(r_en)
        await db.add_healthy(r_ex)
        await db.flush_all()
        await db.record_node_reliability_bulk([(r_en, True), (r_ex, True)])
        await db.close()
        MultiFormatExporter(cfg.output_dir).export_all([r_en, r_ex])

        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web")
        await srv.start()
        try:
            async def _req(method: str, path: str, obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(obj) if obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{srv.bound_port}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), hdr.decode("latin-1", errors="ignore"), b
                finally:
                    w.close()

            st_ry, _, b_ry = await _req("GET", "/rules/iran_direct.yaml")
            assert st_ry == 200 and b"payload:" in b_ry and b"+.shaparak.ir" in b_ry
            st_rj, _, b_rj = await _req("GET", "/rules/iran_direct.json")
            assert st_rj == 200 and orjson.loads(b_rj)["version"] == 2

            st_sc, _, b_sc = await _req("POST", "/api/smart-chain/build", {})
            assert st_sc == 200 and orjson.loads(b_sc)["smart_chain"]["pairs_built"] == 1
            st_sx, h_sx, b_sx = await _req("GET", "/sub/smart-chain-xray")
            assert st_sx == 200 and "Subscription-Userinfo:" in h_sx and b"dialerProxy" in b_sx

            st_sr, h_sr, _ = await _req("GET", "/sub/shadowrocket")
            assert st_sr == 200 and "Profile-Update-Interval: 6" in h_sr
            st_sg, _, b_sg = await _req("GET", "/sub/surge")
            assert st_sg == 200 and b"[Proxy Group]" in b_sg
            st_qx, _, b_qx = await _req("GET", "/sub/quanx")
            assert st_qx == 200 and b"trojan=" in b_qx

            st_cs, h_cs, b_cs = await _req("GET", "/sub/custom/iran-smart-clean")
            assert st_cs == 200 and "Subscription-Userinfo:" in h_cs and b"rule-providers:" in b_cs

            st_rel, _, b_rel = await _req("GET", "/api/node-reliability")
            assert st_rel == 200 and len(orjson.loads(b_rel)["items"]) == 2

            # Pre-login guard returns clean 400 when gateway is not running
            st_pg, _, _ = await _req("POST", "/api/gateway/prelogin-guard", {})
            assert st_pg == 400
        finally:
            await srv.stop()
    print("[OK] 5 (Web endpoints: /rules/*, /api/smart-chain/build, /sub/smart-chain-*, /sub/shadowrocket|surge|quanx, /api/node-reliability) PASSED!")


def main() -> None:
    test_1_smart_2hop_chainer_xray_singbox_and_clash()
    asyncio.run(test_2_security_auditor_and_prelogin_kyc_guard())
    asyncio.run(test_3_and_4_rulesets_ios_relay_reliability_and_substore())
    asyncio.run(test_5_web_endpoints_packages_1_to_4())
    print("\n[ALL PASS] v59 Packages 1–4 (Smart 2-Hop Chain, Security/Pre-Login Guard, Local Rule-Sets/iOS & Relay/Uptime) Suite PASSED!")


if __name__ == "__main__":
    main()
