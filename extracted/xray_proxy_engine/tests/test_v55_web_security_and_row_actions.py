"""Comprehensive v55 Stage 1 Web Security, Secret Masking & Gateway Pin / Row Actions test suite:
1) Pure web_security unit tests: mask_secret_value, sanitize_settings_for_browser, prepare_web_settings_update
   (preserves secrets on empty/masked input, deletes on clear_secrets), strict local CORS (blocks evil.com, allows 127.0.0.1/localhost),
   and constant-time token auth (X-Auth-Token, Bearer, ?token=, auto-generation)
2) Live WebDashboardServer with auth_token:
   - Unauthenticated /api/bootstrap & /sub/verified -> 401 Unauthorized
   - /api/auth/check works safely (authorized=False vs True)
   - Authenticated /api/bootstrap NEVER leaks plaintext API keys in JSON (only masked secrets_meta)
   - POST /api/settings with empty secret preserves saved secret; POST with clear_secrets deletes it from disk & .env
   - Strict CORS header check: evil.example gets NO Access-Control-Allow-Origin; 127.0.0.1 gets exact Origin + nosniff/SAMEORIGIN
3) LocalRotatingGateway pin_node() / unpin_node() + live HTTP POST /api/gateway/pin & /api/gateway/unpin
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

from config import AppConfig
from utils import json_compat as orjson
from utils import web_security as ws
from utils.local_gateway import GatewayNode, LocalRotatingGateway
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_web_security_pure_helpers() -> None:
    # Masking
    assert ws.mask_secret_value("") == ""
    assert ws.mask_secret_value("abc") == "••••"
    assert ws.mask_secret_value("SECRET_KEY_9876") == "••••9876"

    # Sanitize settings for browser
    raw = {
        "upstream": "socks5://127.0.0.1:10808",
        "ip2location_key": "MY_IP2_SECRET_1234",
        "ipqs_key": "MY_IPQS_SECRET_ABCD",
        "github_token": "",
    }
    safe, meta = ws.sanitize_settings_for_browser(raw)
    assert safe["upstream"] == "socks5://127.0.0.1:10808"
    assert safe["ip2location_key"] == "" and safe["ipqs_key"] == ""
    assert meta["ip2location_key"]["configured"] is True and meta["ip2location_key"]["masked"] == "••••1234"
    assert meta["ipqs_key"]["configured"] is True and meta["ipqs_key"]["masked"] == "••••ABCD"
    assert meta["github_token"]["configured"] is False and meta["github_token"]["masked"] == ""

    # prepare_web_settings_update preserves existing secrets on empty/masked input, updates new values, clears explicit
    upd = ws.prepare_web_settings_update(
        {
            "upstream": "socks5://127.0.0.1:2080",
            "ip2location_key": "",             # empty -> MUST NOT overwrite existing!
            "ipqs_key": "••••ABCD",            # masked -> MUST NOT overwrite existing!
            "github_token": "ghp_NEW_TOKEN",   # new -> MUST save!
            "clear_secrets": ["abuseipdb_key"],
        },
        raw,
    )
    assert upd["upstream"] == "socks5://127.0.0.1:2080"
    assert "ip2location_key" not in upd and "ipqs_key" not in upd
    assert upd["github_token"] == "ghp_NEW_TOKEN"
    assert upd["abuseipdb_key"] == ""

    # Strict CORS
    assert ws.resolve_cors_origin("https://evil.example.com", server_host="127.0.0.1", bound_port=8765) is None
    assert ws.resolve_cors_origin("null", server_host="127.0.0.1", bound_port=8765) is None
    assert ws.resolve_cors_origin("http://127.0.0.1:8765", server_host="127.0.0.1", bound_port=8765) == "http://127.0.0.1:8765"
    assert ws.resolve_cors_origin("http://localhost:8765", server_host="127.0.0.1", bound_port=8765) == "http://localhost:8765"
    assert ws.resolve_cors_origin("http://100.64.0.5:8765", server_host="100.64.0.5", bound_port=8765) == "http://100.64.0.5:8765"

    # Auth token resolution & constant-time check
    auto_tok, was_auto = ws.resolve_web_auth_token("auto")
    assert was_auto is True and len(auto_tok) >= 24
    assert ws.is_request_authorized("s3cr3t", headers={"x-auth-token": "s3cr3t"}, query={}) is True
    assert ws.is_request_authorized("s3cr3t", headers={"authorization": "Bearer s3cr3t"}, query={}) is True
    assert ws.is_request_authorized("s3cr3t", headers={}, query={"token": ["s3cr3t"]}) is True
    assert ws.is_request_authorized("s3cr3t", headers={"x-auth-token": "wrong"}, query={}) is False
    assert ws.is_request_authorized("", headers={}, query={}) is True
    print("[OK] 1 (web_security pure helpers: masking, secret preservation, strict CORS, constant-time auth) PASSED!")


async def test_2_live_web_server_auth_cors_and_secret_masking() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)
        (out_d / "verified.txt").write_text("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#V1\n", encoding="utf-8")

        store = SettingsStore(project_root=td_p)
        store.save({"ip2location_key": "SUPER_SECRET_IP2_9999", "ipqs_key": "SUPER_SECRET_IPQS_7777"})

        srv = WebDashboardServer(
            host="127.0.0.1",
            port=0,
            project_root=td_p,
            web_dir=ROOT / "web",
            settings_store=store,
            auth_token="TOKEN_V55_LOCKED",
        )
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None, extra_hdrs: dict[str, str] | None = None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw_b = orjson.dumps(body_obj) if body_obj is not None else b""
                    hdr_lines = [
                        f"{method} {path} HTTP/1.1",
                        f"Host: 127.0.0.1:{srv.bound_port}",
                        "Content-Type: application/json",
                        f"Content-Length: {len(raw_b)}",
                        "Connection: close",
                    ]
                    if extra_hdrs:
                        for k, v in extra_hdrs.items():
                            hdr_lines.append(f"{k}: {v}")
                    w.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + raw_b)
                    await w.drain()
                    resp = await r.read()
                    hdr_b, _, bdy = resp.partition(b"\r\n\r\n")
                    lines = hdr_b.split(b"\r\n")
                    st = int(lines[0].split(b" ", 2)[1])
                    rh = {}
                    for hl in lines[1:]:
                        k, sep, v = hl.partition(b":")
                        if sep:
                            rh[k.strip().lower().decode("ascii")] = v.strip().decode("latin-1")
                    return st, rh, bdy
                finally:
                    w.close()

            # 2a) Unauthenticated /api/bootstrap & /sub/verified -> 401
            st_u, rh_u, _ = await _req("GET", "/api/bootstrap", extra_hdrs={"Origin": "https://evil.example.com"})
            assert st_u == 401
            assert "access-control-allow-origin" not in rh_u, f"Evil origin got CORS header: {rh_u}"
            assert rh_u.get("x-content-type-options") == "nosniff" and rh_u.get("x-frame-options") == "SAMEORIGIN"

            st_sub_u, _, _ = await _req("GET", "/sub/verified")
            assert st_sub_u == 401

            # 2b) /api/auth/check reports auth_required=True without leaking data
            st_ac0, _, b_ac0 = await _req("GET", "/api/auth/check")
            assert st_ac0 == 200 and orjson.loads(b_ac0) == {"ok": True, "auth_required": True, "authorized": False}
            st_ac1, _, b_ac1 = await _req("GET", "/api/auth/check", extra_hdrs={"X-Auth-Token": "TOKEN_V55_LOCKED"})
            assert st_ac1 == 200 and orjson.loads(b_ac1) == {"ok": True, "auth_required": True, "authorized": True}

            # 2c) Authenticated /api/bootstrap with local Origin -> 200, exact CORS, ZERO plaintext secret leakage!
            local_orig = f"http://127.0.0.1:{srv.bound_port}"
            st_ok, rh_ok, b_ok = await _req(
                "GET", "/api/bootstrap",
                extra_hdrs={"X-Auth-Token": "TOKEN_V55_LOCKED", "Origin": local_orig},
            )
            assert st_ok == 200 and rh_ok.get("access-control-allow-origin") == local_orig
            assert b"SUPER_SECRET_IP2_9999" not in b_ok and b"SUPER_SECRET_IPQS_7777" not in b_ok
            bj = orjson.loads(b_ok)
            assert bj["auth_required"] is True
            assert bj["settings"]["ip2location_key"] == "" and bj["settings"]["ipqs_key"] == ""
            assert bj["secrets_meta"]["ip2location_key"]["masked"] == "••••9999"
            assert bj["secrets_meta"]["ipqs_key"]["masked"] == "••••7777"

            # 2d) Authenticated /sub/verified via ?token= works!
            st_sub_ok, _, b_sub_ok = await _req("GET", "/sub/verified?token=TOKEN_V55_LOCKED")
            assert st_sub_ok == 200 and b"vless://" in b_sub_ok

            # 2e) POST /api/settings with empty ip2location_key preserves it; clear_secrets removes ipqs_key!
            st_sv, _, b_sv = await _req(
                "POST", "/api/settings",
                body_obj={"min_clean_score": 82, "ip2location_key": "", "clear_secrets": ["ipqs_key"]},
                extra_hdrs={"Authorization": "Bearer TOKEN_V55_LOCKED"},
            )
            assert st_sv == 200 and b"SUPER_SECRET_IP2_9999" not in b_sv
            sj = orjson.loads(b_sv)
            assert sj["secrets_meta"]["ip2location_key"]["configured"] is True
            assert sj["secrets_meta"]["ipqs_key"]["configured"] is False
            reloaded = store.load()
            assert reloaded["ip2location_key"] == "SUPER_SECRET_IP2_9999"
            assert reloaded["ipqs_key"] == "" and reloaded["min_clean_score"] == 82
        finally:
            await srv.stop()
    print("[OK] 2 (Live WebDashboardServer: 401 enforcement, strict CORS, masked secrets, preserve/clear secrets) PASSED!")


async def test_3_local_gateway_pin_and_web_endpoints() -> None:
    cfg = AppConfig()
    gw = LocalRotatingGateway(cfg, host="127.0.0.1", port=0, strategy="round-robin")
    nodes = [
        GatewayNode("tag_de", "vless://a@1.1.1.1:443#DE", "DE", 50.0, 95, 10001, "pw1"),
        GatewayNode("tag_nl", "vless://b@2.2.2.2:443#NL", "NL", 90.0, 99, 10002, "pw2"),
    ]
    await gw.start_with_nodes(nodes)
    try:
        # Pin second node (NL) -> _pick_candidate_nodes MUST always put NL first!
        ok_p, st_p = gw.pin_node(uri="vless://b@2.2.2.2:443#NL")
        assert ok_p is True and st_p["pinned_node"]["tag"] == "tag_nl"
        for _ in range(4):
            picked = gw._pick_candidate_nodes("paypal.com")
            assert picked[0].tag == "tag_nl"

        # Unpin -> returns to round-robin
        st_u = gw.unpin_node()
        assert st_u["pinned_node"] is None

        # Test WebDashboardServer /api/gateway/pin & /api/gateway/unpin directly against active gateway
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web")
            srv._gateway = gw
            await srv.start()
            try:
                async def _post(path: str, obj: dict):
                    r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                    try:
                        b = orjson.dumps(obj)
                        w.write(
                            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode("ascii") + b
                        )
                        await w.drain()
                        resp = await r.read()
                        hdr, _, body = resp.partition(b"\r\n\r\n")
                        return int(hdr.split(b" ", 2)[1]), orjson.loads(body)
                    finally:
                        w.close()

                st1, j1 = await _post("/api/gateway/pin", {"uri": "vless://a@1.1.1.1:443#DE"})
                assert st1 == 200 and j1["ok"] is True and j1["gateway"]["pinned_node"]["tag"] == "tag_de"

                st2, j2 = await _post("/api/gateway/unpin", {})
                assert st2 == 200 and j2["ok"] is True and j2["gateway"]["pinned_node"] is None
            finally:
                srv._gateway = None
                await srv.stop()
    finally:
        await gw.stop()
    print("[OK] 3 (LocalRotatingGateway pin_node/unpin_node + /api/gateway/pin & /unpin endpoints) PASSED!")


def main() -> None:
    test_1_web_security_pure_helpers()
    asyncio.run(test_2_live_web_server_auth_cors_and_secret_masking())
    asyncio.run(test_3_local_gateway_pin_and_web_endpoints())
    print("\n[ALL PASS] v55 Stage 1 Web Security, Secret Masking & Gateway Pin / Row Actions Suite PASSED!")


if __name__ == "__main__":
    main()
