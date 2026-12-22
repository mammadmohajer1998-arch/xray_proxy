"""Comprehensive Test Suite for v106 Live API Keys Validator (4 IP Providers + GitHub + Telegram).

Verifies:
1) Unit tests for all 6 providers in utils/api_key_tester.py (valid, invalid, quota, not_configured,
   network_error, target filtering, and strict zero-leak secret sanitization).
2) Live HTTP integration test against WebDashboardServer POST /api/keys/test using saved keys,
   unsaved form overrides, scope filtering ("ip" / "services"), and ScanEventBus log mirroring.
3) UI wiring inside mtSettings -> stKeys (buttons, shared live tester card, JS handlers, zero dup IDs).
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

import utils.api_key_tester as akt
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


async def test_1_unit_all_six_providers_and_secret_sanitization() -> None:
    """Tests all 6 services across ok, invalid, quota, not_configured, network_error & zero secret leakage."""
    raw_keys = {
        "ip2location_key": "IP2L_SUPER_SECRET_9911",
        "proxycheck_key": "PCHK_SUPER_SECRET_8822",
        "ipapi_key": "IPAPI_SUPER_SECRET_7733",
        "abuseipdb_key": "ABUSE_SUPER_SECRET_6644",
        "github_token": "ghp_SUPER_SECRET_55555555",
        "telegram_bot_token": "123456789:AAH_SUPER_SECRET_4466",
    }

    # 1a) All 6 valid
    async def mock_fetch_ok(method: str, url: str, *, headers: dict[str, str] | None = None, **_kw):
        hdrs = headers or {}
        if "api.ip2location.io" in url:
            assert "IP2L_SUPER_SECRET_9911" in url
            return 200, {}, json.dumps({"ip": "1.1.1.1", "country_code": "AU", "proxy": {"is_vpn": False}}).encode(), ""
        if "proxycheck.io" in url:
            assert "PCHK_SUPER_SECRET_8822" in url
            return 200, {}, json.dumps({"status": "ok", "1.1.1.1": {"proxy": "no"}}).encode(), ""
        if "api.ipapi.is" in url:
            assert hdrs.get("Authorization") == "Bearer IPAPI_SUPER_SECRET_7733"
            return 200, {}, json.dumps({"ip": "1.1.1.1", "elapsed_ms": 1.2}).encode(), ""
        if "abuseipdb.com" in url:
            assert hdrs.get("Key") == "ABUSE_SUPER_SECRET_6644"
            return (
                200,
                {"x-ratelimit-remaining": "998", "x-ratelimit-limit": "1000"},
                json.dumps({"data": {"ipAddress": "1.1.1.1", "abuseConfidenceScore": 0}}).encode(),
                "",
            )
        if "api.github.com/rate_limit" in url:
            assert hdrs.get("Authorization") == "Bearer ghp_SUPER_SECRET_55555555"
            return (
                200,
                {"x-oauth-scopes": "gist, repo"},
                json.dumps(
                    {"resources": {"core": {"limit": 5000, "remaining": 4995}, "search": {"limit": 30, "remaining": 30}}}
                ).encode(),
                "",
            )
        if "api.telegram.org/bot" in url and url.endswith("/getMe"):
            assert "123456789:AAH_SUPER_SECRET_4466" in url
            return (
                200,
                {},
                json.dumps({"ok": True, "result": {"id": 123456789, "username": "xray_engine_bot"}}).encode(),
                "",
            )
        raise AssertionError(f"Unexpected URL: {url}")

    rep = await akt.test_api_keys_live(raw_keys, fetch_fn=mock_fetch_ok)
    assert rep["ok"] is True
    assert rep["tested_total"] == 6
    assert rep["configured_count"] == 6
    assert rep["valid_count"] == 6
    assert rep["failed_count"] == 0

    by_svc = {r["service"]: r for r in rep["results"]}
    assert by_svc["ip2location"]["status"] == "ok" and "پلن کامل" in by_svc["ip2location"]["detail"]
    assert by_svc["proxycheck"]["status"] == "ok"
    assert by_svc["ipapi_is"]["status"] == "ok"
    assert by_svc["abuseipdb"]["status"] == "ok" and by_svc["abuseipdb"]["quota_info"] == "998/1000"
    assert by_svc["github"]["status"] == "ok" and "Core 4995/5000" in by_svc["github"]["quota_info"]
    assert by_svc["telegram"]["status"] == "ok" and "@xray_engine_bot" in by_svc["telegram"]["detail"]

    # Zero raw secret leakage in serialized response
    serialized = json.dumps(rep, ensure_ascii=False)
    for raw_val in raw_keys.values():
        assert raw_val not in serialized, f"RAW SECRET LEAKED IN REPORT: {raw_val}"

    # 1b) Mixed error cases (invalid, quota, network_error, not_configured) + echoed secret scrubbing
    async def mock_fetch_mixed(method: str, url: str, **_kw):
        if "api.ip2location.io" in url:
            return 400, {}, json.dumps({"error": {"error_code": 10000, "error_message": "Invalid API key IP2L_SUPER_SECRET_9911"}}).encode(), ""
        if "proxycheck.io" in url:
            return 200, {}, json.dumps({"status": "denied", "message": "Your daily query limit has been exhausted"}).encode(), ""
        if "api.ipapi.is" in url:
            return 403, {}, json.dumps({"error_code": "ERR_FORBIDDEN_INVALID_API_KEY", "error": "Invalid key"}).encode(), ""
        if "abuseipdb.com" in url:
            return 429, {"x-ratelimit-remaining": "0", "x-ratelimit-limit": "1000"}, json.dumps({"errors": [{"detail": "Daily rate limit exceeded"}]}).encode(), ""
        if "api.github.com" in url:
            return 0, {}, b"", "connect_timeout"
        raise AssertionError(f"Should not call unconfigured telegram: {url}")

    mixed_keys = dict(raw_keys)
    mixed_keys["telegram_bot_token"] = ""
    rep2 = await akt.test_api_keys_live(mixed_keys, fetch_fn=mock_fetch_mixed)
    assert rep2["configured_count"] == 5 and rep2["valid_count"] == 0 and rep2["failed_count"] == 5
    b2 = {r["service"]: r for r in rep2["results"]}
    assert b2["ip2location"]["status"] == "invalid"
    assert "IP2L_SUPER_SECRET_9911" not in b2["ip2location"]["detail"], "Echoed secret was not scrubbed!"
    assert b2["proxycheck"]["status"] == "quota"
    assert b2["ipapi_is"]["status"] == "invalid"
    assert b2["abuseipdb"]["status"] == "quota"
    assert b2["github"]["status"] == "network_error"
    assert b2["telegram"]["status"] == "not_configured" and b2["telegram"]["configured"] is False

    print("[OK] 1 (All 6 providers: ok/invalid/quota/network_error/not_configured + zero secret leak) PASSED!")


async def test_2_web_api_keys_test_route_e2e() -> None:
    """Tests POST /api/keys/test through live WebDashboardServer (saved keys + form overrides + target scope)."""
    orig_fetch = akt.http_fetch_raw
    seen_calls: list[tuple[str, str]] = []

    async def fake_http_fetch_raw(method: str, url: str, *, headers: dict[str, str] | None = None, **_kw):
        seen_calls.append((method, url))
        hdrs = headers or {}
        if "api.github.com/rate_limit" in url:
            if hdrs.get("Authorization") == "Bearer ghp_SAVED_GH_1111":
                return 200, {}, json.dumps({"resources": {"core": {"limit": 5000, "remaining": 4900}}}).encode(), ""
            return 401, {}, json.dumps({"message": "Bad credentials"}).encode(), ""
        if "api.telegram.org/bot" in url:
            if "999:TYPED_TG_OVERRIDE_2222" in url:
                return 200, {}, json.dumps({"ok": True, "result": {"id": 999, "username": "typed_override_bot"}}).encode(), ""
            return 401, {}, json.dumps({"ok": False, "description": "Unauthorized"}).encode(), ""
        if "api.ip2location.io" in url:
            return 200, {}, json.dumps({"ip": "1.1.1.1", "country_code": "US"}).encode(), ""
        if "proxycheck.io" in url:
            return 200, {}, json.dumps({"status": "ok"}).encode(), ""
        if "api.ipapi.is" in url:
            return 200, {}, json.dumps({"ip": "1.1.1.1"}).encode(), ""
        if "abuseipdb.com" in url:
            return 200, {"x-ratelimit-remaining": "950", "x-ratelimit-limit": "1000"}, json.dumps({"data": {"ipAddress": "1.1.1.1"}}).encode(), ""
        return 404, {}, b"", ""

    akt.http_fetch_raw = fake_http_fetch_raw  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store = SettingsStore(td_p)
            store.save(
                {
                    "ip2location_key": "IP2L_SAVED_0001",
                    "github_token": "ghp_SAVED_GH_1111",
                    "telegram_bot_token": "111:OLD_INVALID_TG",
                }
            )
            srv = WebDashboardServer(project_root=td_p, host="127.0.0.1", port=0)
            srv._store = store
            await srv.start()
            port = srv.bound_port
            try:
                async def post_json(path: str, payload: dict) -> tuple[int, dict]:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    raw_b = json.dumps(payload).encode("utf-8")
                    req = (
                        f"POST {path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(raw_b)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + raw_b
                    writer.write(req)
                    await writer.drain()
                    resp = await reader.read()
                    writer.close()
                    await writer.wait_closed()
                    head, _, body_b = resp.partition(b"\r\n\r\n")
                    st_code = int(head.splitlines()[0].split()[1])
                    return st_code, json.loads(body_b.decode("utf-8"))

                # Test A: scope="services" with typed telegram override + saved github_token
                st1, j1 = await post_json(
                    "/api/keys/test",
                    {
                        "targets": "services",
                        "keys": {"telegram_bot_token": "999:TYPED_TG_OVERRIDE_2222"},
                        "use_upstream": False,
                    },
                )
                assert st1 == 200 and j1["ok"] is True
                assert j1["tested_total"] == 2 and j1["valid_count"] == 2 and j1["failed_count"] == 0
                raw_j1 = json.dumps(j1)
                assert "ghp_SAVED_GH_1111" not in raw_j1
                assert "999:TYPED_TG_OVERRIDE_2222" not in raw_j1
                m1 = {r["service"]: r for r in j1["results"]}
                assert "@typed_override_bot" in m1["telegram"]["detail"]
                assert "4900/5000" in m1["github"]["detail"]

                # Test B: scope="ip" tests only the 4 IP providers (1 configured saved + 3 not_configured)
                st2, j2 = await post_json("/api/keys/test", {"targets": "ip", "use_upstream": False})
                assert st2 == 200 and j2["ok"] is True
                assert j2["tested_total"] == 4 and j2["configured_count"] == 1 and j2["valid_count"] == 1
                assert [r["service"] for r in j2["results"]] == ["ip2location", "proxycheck", "ipapi_is", "abuseipdb"]

                # Verify ScanEventBus received summary log without secrets
                snap = srv._bus.get_snapshot()
                logs = " ".join(str(x.get("message", "")) for x in snap.get("logs", []))
                assert "تست زنده کلیدهای API" in logs
                assert "ghp_SAVED_GH_1111" not in logs and "999:TYPED_TG_OVERRIDE_2222" not in logs
            finally:
                await srv.stop()
    finally:
        akt.http_fetch_raw = orig_fetch  # type: ignore[assignment]
    print("[OK] 2 (Live WebDashboardServer POST /api/keys/test e2e: saved keys, overrides, scopes, zero leak) PASSED!")


def test_3_ui_controls_inside_settings_stKeys_and_zero_loss() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)

    m_st = re.search(r'<div class="main-pane" id="mtSettings">', body)
    m_ae = re.search(r'<div class="main-pane" id="mtAether">', body)
    assert m_st and m_ae
    mt_settings = body[m_st.start():m_ae.start()]
    st_keys = mt_settings[mt_settings.index('id="stKeys"'):mt_settings.index('id="stAdvancedAll"')]

    for tok in (
        'id="btnTestApiKeys"',
        "testApiKeysLiveUI('all')",
        'id="keysLiveTestCard"',
        'id="btnTestAllApiKeys"',
        'id="btnTestIpApiKeys"',
        "testApiKeysLiveUI('ip')",
        'id="btnTestSvcApiKeys"',
        "testApiKeysLiveUI('services')",
        'id="keysTestUseUpstream"',
        'id="keysTestStatusPill"',
        'id="keysTestResultBox"',
        'id="keysTestResultGrid"',
    ):
        assert tok in st_keys, f"Missing live API key test token in stKeys: {tok}"

    # Shared live tester card must sit below all 3 inner tabs inside keysSharedNoteWrap
    assert st_keys.index('id="keysSubServices"') < st_keys.index('id="keysSharedNoteWrap"') < st_keys.index('id="keysLiveTestCard"')

    for js_tok in (
        "function renderApiKeysTestResults(",
        "async function testApiKeysLiveUI(",
        "'/api/keys/test'",
    ):
        assert js_tok in js, f"Missing JS handler token: {js_tok}"

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    assert len(re.findall(r"<div\b", mt_settings)) == len(re.findall(r"</div>", mt_settings))
    print("[OK] 3 (UI live API key test controls inside mtSettings -> stKeys + JS + zero dup IDs) PASSED!")


def main() -> None:
    asyncio.run(test_1_unit_all_six_providers_and_secret_sanitization())
    asyncio.run(test_2_web_api_keys_test_route_e2e())
    test_3_ui_controls_inside_settings_stKeys_and_zero_loss()
    print("\n[ALL PASS] v106 Live API Keys Validator Suite PASSED!")


if __name__ == "__main__":
    main()
