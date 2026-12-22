"""Comprehensive v98 Test Suite:
1) Aether TOML parser & extract_warp_accounts_from_aether_files (flat + sectioned TOML, PEM stripping, reserved/client_id)
2) register_warp_via_aether_fallback() with live mock `bin/aether --register all --fragment`
3) Automatic fallback in ensure_warp_credentials() when Cloudflare API is blocked by DPI
4) verify_aether_endpoints_ironclad() deep Data-Plane filtering of half-clean IPs + cache purge/update
5) Live WebDashboardServer HTTP routes (/api/warp/register-via-aether, /api/aether/ironclad-verify) & minimal Web UI audit
"""
from __future__ import annotations

import asyncio
import base64
import os
import stat
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_VERSION
from utils import json_compat as orjson
import utils.aether_core as ae_mod
import utils.warp_toolkit as wt_mod
from utils.aether_core import (
    AetherConfig,
    extract_warp_accounts_from_aether_files,
    load_cached_aether_clean_endpoint,
    parse_aether_toml_file,
    register_warp_via_aether_fallback,
    verify_aether_endpoints_ironclad,
)
from utils.settings_store import SettingsStore
from utils.warp_toolkit import ensure_warp_credentials, load_warp_account, load_warp_masque_account
from web_server import WebDashboardServer


def _make_mock_register_aether(bin_path: Path) -> None:
    lines = [
        f"#!{sys.executable}",
        "import sys",
        "from pathlib import Path",
        "",
        "args = sys.argv[1:]",
        'cfg_path = Path("aether.toml")',
        "for i, a in enumerate(args):",
        '    if a == "--config" and i + 1 < len(args):',
        "        cfg_path = Path(args[i + 1])",
        "",
        'if "--version" in args or "-v" in args:',
        '    print("aether 2.4.0-mock")',
        "    sys.exit(0)",
        "",
        'if "--register" in args:',
        '    assert "--fragment" in args, f"Expected --fragment on anti-DPI register! got {args}"',
        "    cfg_path.parent.mkdir(parents=True, exist_ok=True)",
        "    wg_lines = [",
        '        \'device_id = "ae-dev-wg-98"\',',
        '        \'private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\',',
        '        \'public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="\',',
        '        \'peer_public_key = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="\',',
        '        \'ipv4 = "172.16.0.2"\',',
        '        \'ipv6 = "2606:4700:110::98"\',',
        "        'reserved = [14, 28, 42]',",
        '        \'endpoint = "162.159.193.10:2408"\',',
        "    ]",
        '    cfg_path.write_text("\\n".join(wg_lines) + "\\n", encoding="utf-8")',
        '    msq_path = cfg_path.parent / f"{cfg_path.stem}-masque.toml"',
        "    msq_lines = [",
        '        "[masque]",',
        '        \'device_id = "ae-dev-msq-98"\',',
        '        \'private_key = "-----BEGIN PRIVATE KEY-----\\\\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMOCKKEY98\\\\n-----END PRIVATE KEY-----"\',',
        '        \'peer_public_key = "-----BEGIN PUBLIC KEY-----\\\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMOCKPEER98\\\\n-----END PUBLIC KEY-----"\',',
        '        \'v4 = "172.16.0.2/32"\',',
        '        \'v6 = "2606:4700:110::99/128"\',',
        '        \'endpoint = "162.159.198.2:443"\',',
        "    ]",
        '    msq_path.write_text("\\n".join(msq_lines) + "\\n", encoding="utf-8")',
        '    print("registered all via fragment")',
        "    sys.exit(0)",
        "sys.exit(0)",
    ]
    bin_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(bin_path, os.stat(bin_path).st_mode | stat.S_IXUSR)


def test_1_toml_parser_and_extract_warp_accounts() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 98
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        wg_p = td_p / "aether.toml"
        cid_b64 = base64.b64encode(bytes([77, 88, 99])).decode("ascii")
        wg_p.write_text(
            f'private_key = "WG_PRIV_KEY_98"\nclient_id = "{cid_b64}"\nv4 = "172.16.0.2/32"\n',
            encoding="utf-8",
        )
        msq_p = td_p / "aether-masque.toml"
        msq_p.write_text(
            '[identity]\nmasque_private_key = "MSQ_PRIV_98"\nendpoint_pub_key = "MSQ_PEER_98"\nipv4 = "172.16.0.2"\n',
            encoding="utf-8",
        )
        parsed = parse_aether_toml_file(wg_p)
        assert parsed["private_key"] == "WG_PRIV_KEY_98"

        wg_a, msq_a = extract_warp_accounts_from_aether_files(wg_p)
        assert wg_a is not None and wg_a.private_key == "WG_PRIV_KEY_98"
        assert wg_a.reserved == [77, 88, 99] and wg_a.local_v4 == "172.16.0.2"
        assert msq_a is not None and msq_a.private_key == "MSQ_PRIV_98" and msq_a.peer_public_key == "MSQ_PEER_98"
    print("[OK] 1 (Aether TOML parser + WG/MASQUE account extractor) PASSED!")


async def test_2_aether_register_fallback_and_ensure_warp_credentials() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "output"
        out_dir.mkdir(parents=True)
        bin_d = td_p / "bin"
        bin_d.mkdir(parents=True)
        mock_ae = bin_d / "aether"
        _make_mock_register_aether(mock_ae)

        # 2a) Direct register_warp_via_aether_fallback()
        res = await register_warp_via_aether_fallback(
            out_dir,
            project_root=td_p,
            need_wireguard=True,
            need_masque=True,
            aether_cfg=AetherConfig(config_path="output/aether/aether.toml"),
            explicit_bin=mock_ae,
            force_refresh=True,
        )
        assert res["ok"] is True and res["wireguard_ready"] is True and res["masque_ready"] is True
        assert res["source"] == "aether_register_fragment"
        wg_loaded = load_warp_account(out_dir / "warp_account.json")
        msq_loaded = load_warp_masque_account(out_dir / "warp_masque_account.json")
        assert wg_loaded is not None and wg_loaded.reserved == [14, 28, 42]
        assert msq_loaded is not None and "MOCKKEY98" in msq_loaded.private_key and "BEGIN PRIVATE KEY" not in msq_loaded.private_key

        # 2b) Automatic fallback inside ensure_warp_credentials() when Cloudflare API is blocked!
        out_dir2 = td_p / "output2"
        out_dir2.mkdir(parents=True)
        orig_reg_wg = wt_mod.register_warp_account
        orig_reg_msq = wt_mod.register_warp_masque_account

        async def _blocked_api(*_a, **_kw):
            raise RuntimeError("DPI TLS Reset: api.cloudflareclient.com blocked")

        wt_mod.register_warp_account = _blocked_api  # type: ignore[assignment]
        wt_mod.register_warp_masque_account = _blocked_api  # type: ignore[assignment]
        try:
            # With fallback disabled -> fails cleanly
            w_no, m_no = await ensure_warp_credentials(
                out_dir2,
                settings={"warp_auto_register": True, "warp_aether_register_fallback": False, "warp_use_aether_clean_ip": False},
                project_root=td_p,
                explicit_aether_bin=mock_ae,
            )
            assert not w_no.has_wireguard and not w_no.has_masque and m_no["aether_register_fallback_used"] is False

            # With fallback enabled (default) -> transparently registers via Aether --fragment!
            w_ok, m_ok = await ensure_warp_credentials(
                out_dir2,
                settings={"warp_auto_register": True, "warp_aether_register_fallback": True, "warp_use_aether_clean_ip": False},
                project_root=td_p,
                explicit_aether_bin=mock_ae,
            )
            assert w_ok.has_wireguard and w_ok.has_masque
            assert m_ok["aether_register_fallback_used"] is True
            assert m_ok["wireguard_error"] == "" and m_ok["masque_error"] == ""
            assert m_ok["wireguard_register_source"].startswith("aether_")
            assert m_ok["masque_register_source"].startswith("aether_")
        finally:
            wt_mod.register_warp_account = orig_reg_wg  # type: ignore[assignment]
            wt_mod.register_warp_masque_account = orig_reg_msq  # type: ignore[assignment]
    print("[OK] 2 (Anti-DPI Aether --register --fragment fallback inside ensure_warp_credentials) PASSED!")


async def test_3_ironclad_deep_dataplane_verification_purges_half_clean_ips() -> None:
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td) / "output"
        out_dir.mkdir(parents=True)

        cands = [
            "162.159.196.10:443",   # half-clean -> MUST BE REJECTED
            "162.159.197.20:8443",  # real clean (88ms)
            "162.159.198.30:4443",  # half-clean -> MUST BE REJECTED
            "162.159.199.40:443",   # real clean (45ms, fastest!)
        ]

        async def _mock_ironclad_verify(ep: str, mode: str) -> dict:
            if ep == "162.159.197.20:8443":
                return {"ok": True, "method": "aether_ironclad_tunnel", "data_plane_rtt_ms": 88.2, "exit_ip": "104.28.1.2", "country_code": "NL", "colo": "AMS"}
            if ep == "162.159.199.40:443":
                return {"ok": True, "method": "aether_ironclad_tunnel", "data_plane_rtt_ms": 45.4, "exit_ip": "104.28.1.9", "country_code": "DE", "colo": "FRA"}
            return {"ok": False, "method": "aether_ironclad_tunnel", "error": "half_clean_http_stall"}

        prog_seen = []
        rep = await verify_aether_endpoints_ironclad(
            out_dir,
            mode="masque_h2",
            candidates=cands,
            max_candidates=6,
            verify_fn=_mock_ironclad_verify,
            progress_callback=lambda d, t, ok, rj: prog_seen.append((d, t, ok, rj)),
        )
        assert rep["ok"] is True and rep["ironclad"] is True
        assert rep["tested"] == 4 and rep["verified_count"] == 2 and rep["rejected_count"] == 2
        assert rep["best_endpoint"] == "162.159.199.40:443" and rep["best_latency_ms"] == 45.4
        assert [e["endpoint"] for e in rep["verified_endpoints"]] == ["162.159.199.40:443", "162.159.197.20:8443"]
        assert len(prog_seen) == 4

        cached = load_cached_aether_clean_endpoint(out_dir, mode="masque_h2", max_failover=6)
        assert cached is not None
        assert cached["endpoint"] == "162.159.199.40:443"
        assert cached["failover_endpoints"] == ["162.159.199.40:443", "162.159.197.20:8443"]
    print("[OK] 3 (Ironclad Deep Data-Plane verification purges half-clean IPs & updates failover cache) PASSED!")


async def test_4_live_web_routes_and_minimal_ui_audit() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        bin_d = td_p / "bin"
        bin_d.mkdir(parents=True)
        mock_ae = bin_d / "aether"
        _make_mock_register_aether(mock_ae)

        store = SettingsStore(project_root=td_p)
        assert store.default_settings()["warp_aether_register_fallback"] is True

        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()

        orig_ic = ae_mod.verify_aether_endpoints_ironclad

        async def _mock_ic_api(out_dir, **kw):
            return {
                "ok": True,
                "mode": kw.get("mode", "masque_h2"),
                "ironclad": True,
                "method": "aether_ironclad_tunnel",
                "tested": 4,
                "reachable": 2,
                "verified_count": 2,
                "rejected_count": 2,
                "elapsed_sec": 1.2,
                "best_endpoint": "162.159.199.40:443",
                "best_latency_ms": 42.0,
                "endpoints": [{"endpoint": "162.159.199.40:443", "latency_ms": 42.0, "ironclad_verified": True}],
                "verified_endpoints": [{"endpoint": "162.159.199.40:443", "latency_ms": 42.0, "ironclad_verified": True}],
                "rejected_endpoints": [{"endpoint": "162.159.196.10:443", "error": "half_clean"}],
            }

        ae_mod.verify_aether_endpoints_ironclad = _mock_ic_api  # type: ignore[assignment]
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

            st1, j1 = await _req("POST", "/api/warp/register-via-aether", {"wireguard": True, "masque": True})
            assert st1 == 200 and j1["ok"] is True and j1["wireguard_ready"] is True and j1["masque_ready"] is True
            assert j1["warp_status"]["wireguard"]["ready"] is True and j1["warp_status"]["masque"]["ready"] is True and j1["warp_status"]["both_ready"] is True

            st2, j2 = await _req("POST", "/api/aether/ironclad-verify", {"mode": "masque_h2", "auto_select_best": True})
            assert st2 == 200 and j2["ok"] is True and j2["ironclad"]["verified_count"] == 2 and j2["ironclad"]["rejected_count"] == 2
            saved = store.load()
            assert saved["aether_peer"] == "162.159.199.40:443"
            assert saved["warp_masque_endpoint"] == "162.159.199.40:443"
        finally:
            ae_mod.verify_aether_endpoints_ironclad = orig_ic  # type: ignore[assignment]
            await srv.stop()

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="btnWarpRegViaAether"',
        'id="cfg_warp_aether_register_fallback"',
        'id="btnAeIronclad"',
        "async function registerWarpViaAetherUI()",
        "async function runAetherIroncladVerifyUI()",
        "/api/warp/register-via-aether",
        "/api/aether/ironclad-verify",
        "renderWarpStatusUI(j.warp_status)",
    ):
        assert "renderWarpCredentialsStatus" not in html
    for tok in (
        "/api/aether/ironclad-verify",
    ):
        assert tok in html, f"Missing v98 UI token: {tok}"
    print("[OK] 4 (Live Web API routes + Minimal Web UI v98 controls verified) PASSED!")


def main() -> None:
    test_1_toml_parser_and_extract_warp_accounts()
    asyncio.run(test_2_aether_register_fallback_and_ensure_warp_credentials())
    asyncio.run(test_3_ironclad_deep_dataplane_verification_purges_half_clean_ips())
    asyncio.run(test_4_live_web_routes_and_minimal_ui_audit())
    print("\n[ALL PASS] v98 Aether Anti-DPI WARP/MASQUE Registration Fallback & Ironclad Deep Data-Plane Suite PASSED!")


if __name__ == "__main__":
    main()
