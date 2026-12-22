"""Comprehensive v58 Stage 4 test suite:
1) Pure-Python RFC 7748 X25519 (verified against RFC 7748 official test vector),
   Cloudflare WARP auto-registration (live mock server), WARP Endpoint Scanner,
   AmneziaWG (.conf + amneziawg:// URI + S1+56!=S2) & WARP-in-WARP (WoW) sing-box JSON
2) Captcha & Financial Surface Probes (scanner/unlock_checker.py):
   Google reCAPTCHA (G-Clean vs G-Captcha), Cloudflare Turnstile (CF-Clean vs CF-Challenge),
   PayPal, Stripe, Wise & Binance (including HTTP 451 geo-block detection)
3) Anti-Detect Bulk Exporter (utils/antidetect_exporter.py):
   Dolphin{anty} CSV, AdsPower CSV, GoLogin JSON & Bundle JSON with Country->IANA Timezone fallback
4) Smart uTLS Fingerprint Rotator (utils/utls_rotator.py + cores/batch_builder.py) & 2026 Protocols:
   amneziawg:// / awg:// parser (with Xray FinalMask UDP noise), AnyTLS padding_scheme,
   2026 VLESS XHTTP flat query params (xPaddingBytes / scMaxEachPostBytes / noGRPCHeader)
5) Live WebDashboardServer endpoints:
   /api/warp/amneziawg, /api/antidetect/export & /sub/antidetect/{dolphin,adspower,gologin,json}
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
from cores.batch_builder import prepare_outbound_for_runtime
from models.schemas import HealthyProxyRecord
from parsers.extra_protocols import is_record_strict_secure
from parsers.registry import parse_uri
from scanner.unlock_checker import UnlockProbeResponse, run_deep_unlock_checks
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.antidetect_exporter import (
    build_antidetect_profile_items,
    export_antidetect_bundle,
    render_adspower_csv,
    render_dolphin_csv,
    render_gologin_json,
)
from utils.utls_rotator import (
    apply_utls_to_outbound,
    pick_utls_fingerprint,
    rewrite_uri_utls,
)
from utils.warp_toolkit import (
    WarpEndpointResult,
    build_amneziawg_uri,
    build_warp_in_warp_singbox,
    decode_client_id_reserved,
    generate_amneziawg_params,
    generate_x25519_keypair,
    load_warp_account,
    register_warp_account,
    render_amneziawg_conf,
    scan_warp_endpoints,
    x25519_scalarmult,
)
from web_server import WebDashboardServer


async def test_1_x25519_rfc7748_warp_register_scanner_and_amneziawg() -> None:
    # 1a) Official RFC 7748 Section 6.1 X25519 test vector (Alice private * Bob public -> shared secret)
    alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub_expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    basepoint = (9).to_bytes(32, "little")
    assert x25519_scalarmult(alice_priv, basepoint) == alice_pub_expected

    priv_b64, pub_b64 = generate_x25519_keypair()
    assert len(base64.b64decode(priv_b64)) == 32 and len(base64.b64decode(pub_b64)) == 32
    assert decode_client_id_reserved(base64.b64encode(bytes([18, 52, 86])).decode("ascii")) == [18, 52, 86]

    # 1b) Live mock Cloudflare WARP registration server
    async def _mock_warp_api(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            raw_h = await r.readuntil(b"\r\n\r\n")
            cl = 0
            for ln in raw_h.splitlines()[1:]:
                if ln.lower().startswith(b"content-length:"):
                    cl = int(ln.split(b":", 1)[1].strip())
            body = await r.readexactly(cl) if cl > 0 else b""
            req_j = orjson.loads(body)
            assert len(base64.b64decode(req_j["key"])) == 32
            resp = orjson.dumps({
                "id": "dev_v58_test",
                "token": "tok_v58_secret",
                "account": {"license": "LIC-1234-5678"},
                "config": {
                    "client_id": base64.b64encode(bytes([10, 20, 30])).decode("ascii"),
                    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}},
                    "peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": {"v4": "162.159.192.1:2408"}}],
                },
            })
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(resp)).encode() + b"\r\n\r\n" + resp)
            await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(_mock_warp_api, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory() as td:
            out_d = Path(td)
            acct = await register_warp_account(api_url=f"http://127.0.0.1:{port}/reg", save_path=out_d / "warp_account.json")
            assert acct.device_id == "dev_v58_test" and acct.reserved == [10, 20, 30] and acct.local_v4 == "172.16.0.2/32"
            loaded = load_warp_account(out_d / "warp_account.json")
            assert loaded is not None and loaded.private_key == acct.private_key

            # 1c) WARP Endpoint Scanner with deterministic mock probe
            async def _fake_probe(ip: str, pt: int) -> WarpEndpointResult | None:
                last_oct = int(ip.split(".")[-1])
                return WarpEndpointResult(ip=ip, port=pt, latency_ms=20.0 + (last_oct % 40), loss_pct=0.0) if last_oct % 2 == 0 else None

            sc = await scan_warp_endpoints(sample_size=24, top_n=5, output_dir=out_d, probe_fn=_fake_probe)
            assert sc["tested"] == 24 and sc["reachable"] > 0 and sc["best_endpoint"]
            assert (out_d / "warp_endpoints.txt").is_file()

            # 1d) AmneziaWG (.conf + URI + standalone S1+56!=S2) & WARP-in-WARP (WoW)
            awg_cf = generate_amneziawg_params(for_cloudflare_warp=True, seed=42)
            assert awg_cf.jc >= 4 and awg_cf.s1 == 0 and awg_cf.h1 == 1
            awg_priv = generate_amneziawg_params(for_cloudflare_warp=False, seed=42)
            assert awg_priv.s1 + 56 != awg_priv.s2 and len({awg_priv.h1, awg_priv.h2, awg_priv.h3, awg_priv.h4}) == 4

            conf_txt = render_amneziawg_conf(acct, awg_cf, endpoint_override=sc["best_endpoint"])
            assert "Jc =" in conf_txt and acct.private_key in conf_txt and sc["best_endpoint"] in conf_txt
            awg_uri = build_amneziawg_uri(acct, awg_cf, endpoint_override=sc["best_endpoint"])
            assert awg_uri.startswith("amneziawg://")

            # Parse generated amneziawg:// URI back through registry!
            rec_awg, ob_awg = parse_uri(awg_uri, enable_dual_core=True)
            assert rec_awg.protocol == "amneziawg" and rec_awg.has_finalmask is True
            assert ob_awg["protocol"] == "wireguard" and ob_awg["streamSettings"]["finalmask"]["udp"][0]["type"] == "noise"
            assert is_record_strict_secure(rec_awg)[0] is True

            wow = build_warp_in_warp_singbox(acct, entry_endpoint=sc["best_endpoint"])
            obs = {o["tag"]: o for o in wow["outbounds"]}
            assert obs["warp-exit"]["detour"] == "warp-entry" and obs["warp-entry"]["reserved"] == [10, 20, 30]
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 1 (RFC 7748 X25519, WARP Auto-Register, Endpoint Scanner, AmneziaWG .conf/URI/Parser & WoW) PASSED!")


async def test_2_captcha_finance_probes_and_antidetect_exporter() -> None:
    # 2a) Captcha & Financial surface unlock probes
    async def _mock_fetch(url: str) -> UnlockProbeResponse:
        if "google.com/search" in url:
            return UnlockProbeResponse(200, {}, "<html>Google Search Results</html>")
        if "dash.cloudflare.com" in url:
            return UnlockProbeResponse(403, {"cf-mitigated": "challenge"}, "Just a moment...")
        if "paypal.com" in url:
            return UnlockProbeResponse(200, {}, "<html>Log in to your PayPal account</html>")
        if "api.stripe.com" in url:
            return UnlockProbeResponse(401, {}, '{"error":{"message":"You did not provide an API key"}}')
        if "wise.com" in url:
            return UnlockProbeResponse(200, {}, "<html>Wise international money transfer</html>")
        if "api.binance.com" in url:
            return UnlockProbeResponse(451, {}, '{"code":0,"msg":"Service unavailable from a restricted location"}')
        return UnlockProbeResponse(200, {}, "ok")

    res = await run_deep_unlock_checks(("google_captcha", "cf_turnstile", "paypal", "stripe", "wise", "binance"), _mock_fetch)
    assert "G-Clean" in res and "CF-Challenge" in res
    assert "PayPal" in res and "Stripe" in res and "Wise" in res and "Binance" not in res

    # Verify Google Sorry / reCAPTCHA detection
    async def _mock_sorry(_url: str) -> UnlockProbeResponse:
        return UnlockProbeResponse(429, {"location": "https://www.google.com/sorry/index"}, "Our systems have detected unusual traffic from your computer network")

    res_cap = await run_deep_unlock_checks(("google_captcha",), _mock_sorry)
    assert res_cap == ["G-Captcha"]

    # 2b) Anti-Detect Bulk Exporter (Dolphin CSV, AdsPower CSV, GoLogin JSON, Bundle JSON)
    rec = HealthyProxyRecord(
        canonical_hash="ad1", raw_uri="vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls#DE",
        working_uri="vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls#DE",
        protocol="vless", remark="DE", server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443,
        transport="tcp", security="tls", allow_insecure=False, core_engine="xray", json_filename="t",
        outbound_tag="p_ad1", exit_ipv4="79.210.15.88", country_code="DE", colo="FRA", tcp_ms=20.0,
        ping_ms=48.0, warm_ping_ms=48.0, probe_source="cf", rescue_pass=0, clean_score=95, clean_grade="Elite",
        is_clean_residential=True, kyc_score=96, kyc_grade="Bank-Ready", kyc_timezone="", site_unlocks="G-Clean,PayPal,Stripe",
    )
    items = build_antidetect_profile_items([rec], gateway_port=10888)
    assert len(items) == 1 and items[0]["timezone"] == "Europe/Berlin"
    assert "Profile name" in render_dolphin_csv(items) and "127.0.0.1:10888" in render_dolphin_csv(items)
    assert "proxytype" in render_adspower_csv(items) and "Europe/Berlin" in render_adspower_csv(items)
    gl = orjson.loads(render_gologin_json(items))
    assert gl["profiles"][0]["timezone"]["timezone"] == "Europe/Berlin" and gl["profiles"][0]["webRTC"]["mode"] == "alerted"

    with tempfile.TemporaryDirectory() as td:
        ex = export_antidetect_bundle(Path(td), [rec], gateway_port=10888)
        assert ex["count"] == 1 and (Path(td) / "exports" / "antidetect_gologin.json").is_file()
    print("[OK] 2 (Captcha/Financial Probes: Google/Turnstile/PayPal/Stripe/Wise/Binance + Anti-Detect Bulk Exporter) PASSED!")


def test_3_utls_rotator_and_2026_protocols() -> None:
    # 3a) uTLS fingerprint rotation diversity + exclude + outbound & URI rewriting
    fps = {pick_utls_fingerprint(f"node_hash_{i}") for i in range(40)}
    assert len(fps) >= 4, f"Expected diverse uTLS fingerprints, got {fps}"
    assert pick_utls_fingerprint("same_hash", exclude="chrome") != "chrome"

    u_vless = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=example.com&fp=chrome#V1"
    u_rot = rewrite_uri_utls(u_vless, "firefox")
    assert "fp=firefox" in u_rot and "fp=chrome" not in u_rot

    rec_v, ob_v = parse_uri(u_vless, enable_dual_core=False)
    prep_v = prepare_outbound_for_runtime(rec_v, ob_v, utls_rotate=True)
    assert prep_v["streamSettings"]["tlsSettings"]["fingerprint"] in {"chrome", "firefox", "safari", "edge", "ios", "randomized"}
    apply_utls_to_outbound(prep_v, "safari")
    assert prep_v["streamSettings"]["tlsSettings"]["fingerprint"] == "safari"

    # 3b) 2026 VLESS XHTTP flat query params -> xhttpSettings.extra
    u_xh = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?type=xhttp&mode=stream-up&path=/x&security=tls&sni=example.com&xPaddingBytes=100-1000&scMaxEachPostBytes=1000000&noGRPCHeader=1#XH26"
    rec_xh, ob_xh = parse_uri(u_xh, enable_dual_core=False)
    xh_cfg = ob_xh["streamSettings"]["xhttpSettings"]
    assert xh_cfg["mode"] == "stream-up" and xh_cfg["extra"]["xPaddingBytes"] == "100-1000" and xh_cfg["extra"]["noGRPCHeader"] is True

    # 3c) AnyTLS 2026 padding_scheme support
    u_any = "anytls://secretpass123@1.2.3.4:443?sni=example.com&padding_scheme=stop=8;0=30-30#ANY26"
    rec_any, ob_any = parse_uri(u_any, enable_dual_core=True)
    assert rec_any.protocol == "anytls" and ob_any["padding_scheme"] == ["stop=8", "0=30-30"]
    print("[OK] 3 (uTLS Rotator, batch_builder utls_rotate, 2026 XHTTP params & AnyTLS padding_scheme) PASSED!")


async def test_4_web_endpoints_warp_amneziawg_and_antidetect() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p / "output"
        cfg.db_path = cfg.output_dir / "proxy_scanner.db"
        cfg.output_dir.mkdir(parents=True)

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "not_found")
        await db.add_healthy(HealthyProxyRecord(
            canonical_hash="w_ad1", raw_uri="vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls#NL",
            working_uri="vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls#NL",
            protocol="vless", remark="NL", server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443,
            transport="tcp", security="tls", allow_insecure=False, core_engine="xray", json_filename="t",
            outbound_tag="p_w_ad1", exit_ipv4="84.24.10.5", country_code="NL", colo="AMS", tcp_ms=20.0,
            ping_ms=52.0, warm_ping_ms=52.0, probe_source="cf", rescue_pass=0, clean_score=94, clean_grade="Elite",
            is_clean_residential=True, kyc_score=93, kyc_grade="Bank-Ready",
        ))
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

            st_awg, b_awg = await _req("POST", "/api/warp/amneziawg", {"endpoint": "162.159.192.1:2408", "for_cloudflare_warp": True})
            assert st_awg == 200 and orjson.loads(b_awg)["uri"].startswith("amneziawg://")

            st_exp, b_exp = await _req("POST", "/api/antidetect/export", {})
            assert st_exp == 200 and orjson.loads(b_exp)["antidetect"]["count"] == 1

            st_dl, b_dl = await _req("GET", "/sub/antidetect/dolphin")
            assert st_dl == 200 and b"Europe/Amsterdam" in b_dl
            st_gl, b_gl = await _req("GET", "/sub/antidetect/gologin")
            assert st_gl == 200 and orjson.loads(b_gl)["profiles"][0]["timezone"]["timezone"] == "Europe/Amsterdam"
        finally:
            await srv.stop()
    print("[OK] 4 (Web endpoints: /api/warp/amneziawg, /api/antidetect/export & /sub/antidetect/*) PASSED!")


def main() -> None:
    asyncio.run(test_1_x25519_rfc7748_warp_register_scanner_and_amneziawg())
    asyncio.run(test_2_captcha_finance_probes_and_antidetect_exporter())
    test_3_utls_rotator_and_2026_protocols()
    asyncio.run(test_4_web_endpoints_warp_amneziawg_and_antidetect())
    print("\n[ALL PASS] v58 Stage 4 WARP Toolkit, AmneziaWG, Anti-Detect & 2026 uTLS Suite PASSED!")


if __name__ == "__main__":
    main()
