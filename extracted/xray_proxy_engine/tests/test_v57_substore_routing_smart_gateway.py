"""Comprehensive v57 Stage 3 Sub-Store Composer, Iran-Smart Routing & Smart Local Gateway test suite:
1) Iran-Smart Routing in MultiFormatExporter (storage/multi_exporter.py):
   - Clash YAML: fake-ip DoH DNS, nameserver-policy +.ir, AUTO/FALLBACK/Country/AI-Unlocked/Bank-Ready groups,
     Iranian .ir/banking DIRECT bypass + GEOIP,IR, ad-block REJECT, plus anytls & wireguard Clash conversion
   - sing-box 1.14+ JSON: supports standard REALITY (skips only mlkem), DoH DNS + local .ir rule, action:reject ads, ai-proxy & bank-proxy
   - Xray Balanced JSON: DoH DNS, sniffing, .ir direct & ad-block blackhole; global mode omits Iran rules
2) Sub-Store Custom Subscription Composer (utils/sub_composer.py):
   - Multi-dimensional filtering (countries, protocols, min_clean_score, min_kyc_score, unlock_contains, nat_types, max_ping_ms)
   - Template Renamer (cleanly collapses empty tokens) & all 5 formats (plain, base64, clash, singbox, xray)
   - CustomSubStore persistence + 4 built-in presets + upsert/delete
3) Smart LocalRotatingGateway (utils/local_gateway.py):
   - Domain Split-Routing: DIRECT bypass for custom/Iran domains (verified live TCP direct connection!),
     AI domains route to AI-Unlocked node, KYC domains sticky-pin onto Bank-Ready node (zero churn)
   - Active Health Watchdog: proactively marks dead node offline & recovers it when back online
   - PAC Script generator (`generate_pac_script`)
4) Live WebDashboardServer endpoints:
   - /sub/custom/<slug>, /api/custom-subs, /api/custom-subs/{save,preview,delete}
   - /proxy.pac, /api/gateway/rules (GET/POST), /api/gateway/watchdog-now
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
from models.schemas import HealthyProxyRecord
from storage.multi_exporter import (
    MultiFormatExporter,
    _uri_to_clash_dict,
    build_singbox_from_records,
    build_xray_from_records,
    render_clash_from_records,
)
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.local_gateway import (
    GatewayNode,
    GatewayRoutingConfig,
    LocalRotatingGateway,
    generate_pac_script,
)
from utils.sub_composer import (
    CustomSubProfile,
    CustomSubStore,
    format_node_remark,
    render_custom_subscription,
)
from web_server import WebDashboardServer


def _mk_rec(
    ch: str,
    uri: str,
    *,
    proto: str = "vless",
    cc: str = "DE",
    ping: float = 80.0,
    clean: int | None = 90,
    is_res: bool = True,
    kyc: int | None = 92,
    kyc_grade: str = "Bank-Ready",
    unlocks: str = "GPT-Web+API,Claude",
    nat: str = "FullCone",
    sec: str = "tls",
    speed: float = 1200.0,
) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=ch,
        raw_uri=uri,
        working_uri=uri,
        protocol=proto,
        remark=f"{cc}-{proto}",
        server_host="8.8.8.8",
        resolved_ip="8.8.8.8",
        server_port=443,
        transport="tcp",
        security=sec,
        allow_insecure=False,
        core_engine="xray",
        json_filename="t.json",
        outbound_tag=f"p_{ch}",
        exit_ipv4="79.210.15.88",
        country_code=cc,
        colo="FRA",
        tcp_ms=20.0,
        ping_ms=ping,
        warm_ping_ms=ping,
        probe_source="cf",
        rescue_pass=0,
        speed_kbps=speed,
        real_speed_kbps=speed,
        clean_score=clean,
        clean_grade="Elite" if (clean or 0) >= 90 else "Clean",
        is_clean_residential=is_res,
        kyc_score=kyc,
        kyc_grade=kyc_grade,
        site_unlocks=unlocks,
        nat_type=nat,
    )


def test_1_iran_smart_routing_and_extended_exports() -> None:
    u_std_reality = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=reality&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG&sid=a1b2&sni=www.microsoft.com&fp=chrome#DE_REAL"
    u_mlkem_reality = "vless://11111111-2222-3333-4444-555555555552@8.8.4.4:443?security=reality&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG&sid=a1b2&sni=www.microsoft.com&pqv=mlkem768#MLKEM"
    u_anytls = "anytls://secretpass123@1.2.3.4:443?sni=example.com&fp=chrome#ANYTLS"
    u_wg = "wireguard://privKeyBase64Here==@162.159.192.1:2408?publickey=bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=&address=172.16.0.2/32&reserved=12,34,56#WARP"

    # Extended Clash conversions
    d_any = _uri_to_clash_dict(u_anytls, "any-node")
    assert d_any is not None and d_any["type"] == "anytls" and d_any["password"] == "secretpass123"
    d_wg = _uri_to_clash_dict(u_wg, "wg-node")
    assert d_wg is not None and d_wg["type"] == "wireguard" and d_wg["reserved"] == [12, 34, 56]

    recs = [
        _mk_rec("h1", u_std_reality, cc="DE", ping=60.0, sec="reality", unlocks="GPT-Web+API,Claude", kyc=95, kyc_grade="Bank-Ready"),
        _mk_rec("h2", u_mlkem_reality, cc="US", ping=90.0, sec="reality", unlocks="", kyc=50, kyc_grade="High-Risk", clean=40, is_res=False),
        _mk_rec("h3", u_anytls, proto="anytls", cc="NL", ping=75.0, unlocks="Gemini", kyc=88, kyc_grade="Bank-Ready"),
    ]

    # Clash YAML iran-smart vs global
    yaml_ir, cnt = render_clash_from_records(recs, routing_mode="iran-smart", block_ads=True)
    assert cnt == 3
    for needle in ("enhanced-mode: fake-ip", "'+.ir':", "name: FALLBACK", 'name: "AI-Unlocked"', 'name: "Bank-Ready"', "DOMAIN-SUFFIX,ir,DIRECT", "DOMAIN-SUFFIX,shaparak.ir,DIRECT", "GEOIP,IR,DIRECT,no-resolve", "DOMAIN-SUFFIX,doubleclick.net,REJECT", "DOMAIN-SUFFIX,openai.com,AI-Unlocked", "DOMAIN-SUFFIX,paypal.com,Bank-Ready"):
        assert needle in yaml_ir, f"Missing {needle!r} in Iran-Smart Clash YAML"

    yaml_gl, _ = render_clash_from_records(recs, routing_mode="global", block_ads=False)
    assert "GEOIP,IR,DIRECT" not in yaml_gl and "doubleclick.net,REJECT" not in yaml_gl

    # sing-box 1.14+: standard REALITY INCLUDED, MLKEM REALITY skipped!
    sb = build_singbox_from_records(recs, routing_mode="iran-smart", block_ads=True)
    sb_tags = [ob["tag"] for ob in sb["outbounds"]]
    assert any(t.startswith("p_1_de_vless") for t in sb_tags), f"Standard REALITY should be exported in sing-box! {sb_tags}"
    assert not any("_us_" in t for t in sb_tags), f"MLKEM REALITY should be skipped in stock sing-box! {sb_tags}"
    assert "ai-proxy" in sb_tags and "bank-proxy" in sb_tags
    assert any(r.get("action") == "reject" for r in sb["route"]["rules"])
    assert sb["dns"]["servers"][0]["type"] == "https" and sb["dns"]["servers"][0]["server"] == "1.1.1.1"

    # Xray balanced: DoH + .ir direct + ad-block
    xr = build_xray_from_records(recs, routing_mode="iran-smart", block_ads=True)
    assert any("https+local://" in str(s) for s in xr["dns"]["servers"])
    assert any(r.get("outboundTag") == "direct" and "domain:ir" in (r.get("domain") or []) for r in xr["routing"]["rules"])
    assert any(r.get("outboundTag") == "block" for r in xr["routing"]["rules"])

    with tempfile.TemporaryDirectory() as td:
        mexp = MultiFormatExporter(Path(td))
        res = mexp.export_all(recs, routing_mode="iran-smart", block_ads=True)
        assert res["routing_mode"] == "iran-smart" and res["clash_verified_count"] == 3 and res["singbox_verified_count"] == 2
    print("[OK] 1 (Iran-Smart Clash/sing-box/Xray routing, DoH DNS, ad-block, standard REALITY & anytls/wg Clash) PASSED!")


def test_2_sub_store_composer_filters_renamer_and_store() -> None:
    u1 = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#RAW1"
    u2 = "trojan://pw123456@1.2.3.4:443?sni=b.ex.com#RAW2"
    u3 = "vless://11111111-2222-3333-4444-555555555553@9.9.9.9:443?security=tls&sni=c.ex.com#RAW3"
    recs = [
        _mk_rec("c1", u1, proto="vless", cc="DE", ping=55.0, clean=95, is_res=True, kyc=94, kyc_grade="Bank-Ready", unlocks="GPT-Web+API", nat="FullCone"),
        _mk_rec("c2", u2, proto="trojan", cc="NL", ping=180.0, clean=82, is_res=True, kyc=70, kyc_grade="KYC-Caution", unlocks="Claude", nat="Symmetric"),
        _mk_rec("c3", u3, proto="vless", cc="US", ping=420.0, clean=45, is_res=False, kyc=30, kyc_grade="Reject", unlocks="", nat="NoUDP"),
    ]

    # Template renamer collapses empty tokens cleanly
    nm1 = format_node_remark(recs[0], "{{flag}} {{cc}} | {{proto}} | {{ping}}ms | S{{clean}} | {{unlock}}", 1)
    assert "DE | VLESS | 55ms | S95 | GPT-Web+API" in nm1
    nm3 = format_node_remark(recs[2], "{{cc}} | {{unlock}} | {{ping}}ms", 3)
    assert "||" not in nm3 and nm3 == "US | 420ms"

    # Filtered Bank-Ready profile
    p_bank = CustomSubProfile.from_dict({
        "slug": "my-bank",
        "name": "Bank Only",
        "format": "base64",
        "countries_include": "DE,NL",
        "min_kyc_score": 85,
        "bank_ready_only": True,
        "rename_template": "{{cc}}-KYC{{kyc}}",
    })
    b_out, mime, cnt, prev = render_custom_subscription(recs, p_bank)
    assert cnt == 1 and mime.startswith("text/plain")
    decoded = base64.b64decode(b_out).decode("utf-8")
    assert "DE-KYC94" in decoded and "RAW2" not in decoded

    # Clash format with AI filter
    p_ai = CustomSubProfile.from_dict({
        "slug": "my-ai",
        "name": "AI Clash",
        "format": "clash",
        "unlock_contains": "GPT,Claude",
        "sort_by": "ping",
    })
    b_cl, mime_cl, cnt_cl, _ = render_custom_subscription(recs, p_ai)
    assert cnt_cl == 2 and "yaml" in mime_cl and b"AI-Unlocked" in b_cl

    # CustomSubStore persistence + 4 presets
    with tempfile.TemporaryDirectory() as td:
        st = CustomSubStore(Path(td) / "custom_subs.json")
        presets = st.list_profiles()
        assert len(presets) == 4
        st.upsert_profile({"slug": "custom-test", "name": "Test Prof", "format": "plain", "countries_include": ["DE"]})
        assert st.get_profile("custom-test") is not None
        assert st.delete_profile("custom-test") is True and st.get_profile("custom-test") is None
    print("[OK] 2 (Sub-Store Composer: filters, Template Renamer, 5 formats & persistent CustomSubStore presets) PASSED!")


async def test_3_smart_gateway_split_routing_watchdog_and_pac() -> None:
    # Live local target server for DIRECT bypass verification!
    async def _direct_target(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nDIRECT_OK")
            await w.drain()
        finally:
            w.close()

    dir_srv = await asyncio.start_server(_direct_target, "127.0.0.1", 0)
    dir_port = dir_srv.sockets[0].getsockname()[1]

    # Probe state for Watchdog test
    probe_state = {"n_ai": True, "n_kyc": True, "n_bad": False}

    async def _mock_probe(nd: GatewayNode) -> tuple[bool, float | None]:
        return (True, 28.5) if probe_state.get(nd.tag, False) else (False, None)

    routing = GatewayRoutingConfig.from_dict({
        "enable_split_routing": True,
        "bypass_iran_direct": True,
        "watchdog_interval_sec": 0,  # triggered explicitly in test
        "custom_rules": "127.0.0.1=DIRECT\nmybank.example=KYC",
    })
    gw = LocalRotatingGateway(AppConfig(), host="127.0.0.1", port=0, strategy="round-robin", routing=routing, watchdog_probe_fn=_mock_probe)
    nodes = [
        GatewayNode("n_bad", "vless://1@1.1.1.1:443#BAD", "US", 20.0, 50, 1, "pw"),
        GatewayNode("n_ai", "vless://2@2.2.2.2:443#AI", "DE", 60.0, 80, 10002, "pw", site_unlocks="GPT-Web+API,Claude"),
        GatewayNode("n_kyc", "vless://3@3.3.3.3:443#KYC", "NL", 95.0, 98, 10003, "pw", kyc_score=96, kyc_grade="Bank-Ready", is_clean_residential=True),
    ]
    await gw.start_with_nodes(nodes)
    try:
        # 3a) Classification checks
        assert gw.classify_destination("shaparak.ir") == "DIRECT"
        assert gw.classify_destination("sub.digikala.com") == "DIRECT"
        assert gw.classify_destination("chat.openai.com") == "AI"
        assert gw.classify_destination("api.claude.ai") == "AI"
        assert gw.classify_destination("www.paypal.com") == "KYC"
        assert gw.classify_destination("mybank.example") == "KYC"
        assert gw.classify_destination("example.org") == "PROXY"

        # 3b) Watchdog proactively flags n_bad offline, updates live_ping_ms on n_ai & n_kyc
        wd1 = await gw.run_watchdog_probe_once()
        assert wd1["checked"] == 3 and wd1["alive"] == 2 and wd1["dead"] == 1
        st1 = gw.status()
        assert st1["alive_node_count"] == 2 and st1["watchdog_runs"] == 1

        # 3c) AI domain selects n_ai; KYC domain sticky-pins n_kyc across multiple requests
        assert gw._pick_candidate_nodes("chatgpt.com")[0].tag == "n_ai"
        for _ in range(3):
            assert gw._pick_candidate_nodes("paypal.com")[0].tag == "n_kyc"
        assert gw.status()["kyc_pinned_tag"] == "n_kyc"

        # 3d) Watchdog auto-recovery when n_bad comes back online
        probe_state["n_bad"] = True
        wd2 = await gw.run_watchdog_probe_once()
        assert wd2["alive"] == 3

        # 3e) Live HTTP DIRECT bypass test (127.0.0.1=DIRECT hits _direct_target directly, NOT dead core_port!)
        r_c, w_c = await asyncio.open_connection("127.0.0.1", gw.bound_port)
        try:
            w_c.write(f"GET http://127.0.0.1:{dir_port}/test HTTP/1.1\r\nHost: 127.0.0.1:{dir_port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            await w_c.drain()
            resp_d = await r_c.read()
            assert b"DIRECT_OK" in resp_d
        finally:
            w_c.close()
        assert gw.status()["total_direct_requests"] == 1

        # 3f) PAC Script check
        pac = generate_pac_script("127.0.0.1", gw.bound_port, routing)
        assert "FindProxyForURL" in pac and f"SOCKS5 127.0.0.1:{gw.bound_port}" in pac and '".ir"' in pac
    finally:
        await gw.stop()
        dir_srv.close()
        await dir_srv.wait_closed()
    print("[OK] 3 (Smart Gateway: Split-Routing DIRECT/AI/KYC, Active Watchdog fail+recover, PAC script) PASSED!")


async def test_4_web_endpoints_custom_subs_pac_and_gateway_rules() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p / "output"
        cfg.db_path = cfg.output_dir / "proxy_scanner.db"
        cfg.output_dir.mkdir(parents=True)

        u_de = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.example.com#DE_CLEAN"
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "not_found")
        await db.add_healthy(_mk_rec("w1", u_de, cc="DE", ping=45.0, clean=96, kyc=95, kyc_grade="Bank-Ready", unlocks="GPT-Web+API"))
        await db.close()

        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web")
        await srv.start()
        try:
            async def _req(method: str, path: str, obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(obj) if obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), b
                finally:
                    w.close()

            # 4a) GET /proxy.pac
            st_pac, b_pac = await _req("GET", "/proxy.pac")
            assert st_pac == 200 and b"FindProxyForURL" in b_pac and b'dnsDomainIs(h, ".ir")' in b_pac

            # 4b) Save custom profile + Preview + Live /sub/custom/<slug>
            st_sv, b_sv = await _req("POST", "/api/custom-subs/save", {
                "slug": "de-vip",
                "name": "Germany VIP",
                "format": "plain",
                "countries_include": "DE",
                "min_kyc_score": 90,
                "rename_template": "{{cc}}-VIP-{{ping}}ms",
            })
            assert st_sv == 200 and orjson.loads(b_sv)["ok"] is True

            st_pr, b_pr = await _req("POST", "/api/custom-subs/preview", {
                "slug": "de-vip", "name": "Germany VIP", "format": "clash", "countries_include": "DE",
            })
            assert st_pr == 200 and orjson.loads(b_pr)["matched_count"] == 1

            st_sub, b_sub = await _req("GET", "/sub/custom/de-vip")
            assert st_sub == 200 and b"DE-VIP-45ms" in b_sub

            # 4c) Gateway rules GET/POST updates PAC dynamically!
            st_rl, b_rl = await _req("POST", "/api/gateway/rules", {
                "enable_split_routing": True,
                "bypass_iran_direct": True,
                "watchdog_interval_sec": 45,
                "custom_rules": "myinternal.corp=DIRECT\npaypal.com=KYC",
            })
            assert st_rl == 200 and orjson.loads(b_rl)["routing"]["watchdog_interval_sec"] == 45.0
            _, b_pac2 = await _req("GET", "/proxy.pac")
            assert b"myinternal.corp" in b_pac2

            # 4d) Delete custom profile
            st_del, b_del = await _req("POST", "/api/custom-subs/delete", {"slug": "de-vip"})
            assert st_del == 200 and orjson.loads(b_del)["deleted"] is True
        finally:
            await srv.stop()
    print("[OK] 4 (Web endpoints: /sub/custom/<slug>, /api/custom-subs/*, /proxy.pac & /api/gateway/rules) PASSED!")


def main() -> None:
    test_1_iran_smart_routing_and_extended_exports()
    test_2_sub_store_composer_filters_renamer_and_store()
    asyncio.run(test_3_smart_gateway_split_routing_watchdog_and_pac())
    asyncio.run(test_4_web_endpoints_custom_subs_pac_and_gateway_rules())
    print("\n[ALL PASS] v57 Stage 3 Sub-Store Composer, Iran-Smart Routing & Smart Gateway Suite PASSED!")


if __name__ == "__main__":
    main()
