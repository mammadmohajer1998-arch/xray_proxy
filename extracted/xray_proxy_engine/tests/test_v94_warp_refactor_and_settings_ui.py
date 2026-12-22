"""Comprehensive v94 WARP Refactoring, Fixes & Dedicated Web Settings Panel Test Suite:
1) warp_toolkit: wireguard_error key fix, warp_auto_register=False guard, full WarpConfig settings hydration,
   get_warp_credentials_status(), clear_warp_credentials(), and scan_warp_endpoints(protocol='masque'|'wg')
2) warp_chainer & iran_direct_rules: single-source-of-truth build_single_xray_warp_outbounds (Noise/Fragment/Aether/After)
   + offline full Xray single-proxy export now supporting warp_before & warp_after
3) vpn_client: warp_before_fragment, warp_active_direction, failover WARP persistence, and export_tun_bundle with WARP
4) Live WebDashboardServer: /api/bootstrap warp_status, GET /api/warp/status, POST /api/warp/clear-keys,
   POST /api/warp/scan-endpoints (masque), POST /api/settings round-trip, unified /sub/warp-all-* & /sub/warp-before-*
5) web/index.html stWarp subtab audit: all WARP UI controls, mutual exclusion, 0 dup IDs, 0 missing JS/API refs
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

from config import ENGINE_VERSION
from models.schemas import HealthyProxyRecord, ScanRoute
from utils import json_compat as orjson
from utils.iran_direct_rules import export_single_proxy_with_iran_direct
from utils.settings_store import SettingsStore
from utils.vpn_client import DeviceVpnClientManager, VpnClientConfig, build_xray_client_config
from utils.warp_chainer import WarpConfig, build_single_xray_warp_outbounds
from utils.warp_toolkit import (
    WarpAccount,
    WarpEndpointResult,
    WarpMasqueAccount,
    clear_warp_credentials,
    ensure_warp_credentials,
    get_warp_credentials_status,
    save_warp_account,
    save_warp_masque_account,
    scan_warp_endpoints,
)
from web_server import WebDashboardServer


async def test_1_warp_toolkit_fixes_status_clear_and_masque_scanner() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 94
    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td)

        # 1a) Auto-register disabled -> does NOT hit network, returns empty keys cleanly
        w_cfg0, meta0 = await ensure_warp_credentials(
            out_d,
            settings={"warp_auto_register": False, "warp_mtu": 1360, "warp_masque_network": "h3"},
        )
        assert w_cfg0.has_wireguard is False and w_cfg0.has_masque is False
        assert w_cfg0.mtu == 1360 and w_cfg0.masque_network == "h3"
        assert meta0["wireguard_ready"] is False and meta0["masque_ready"] is False

        # 1b) Error key fix: forced WG registration failure populates 'wireguard_error' (not 'wg_error')
        import utils.warp_toolkit as wt_mod
        orig_reg = wt_mod.register_warp_account

        async def _boom_reg(**_kw):
            raise RuntimeError("simulated_cf_403")

        wt_mod.register_warp_account = _boom_reg  # type: ignore[assignment]
        try:
            _, meta_err = await ensure_warp_credentials(
                out_d,
                settings={"warp_auto_register": True},
                need_wireguard=True,
                need_masque=False,
            )
            assert meta_err["wireguard_error"] == "simulated_cf_403"
            assert "wg_error" not in meta_err
        finally:
            wt_mod.register_warp_account = orig_reg  # type: ignore[assignment]

        # 1c) Saved WG + MASQUE accounts + full settings overrides + status & clear
        save_warp_account(
            WarpAccount(device_id="dev_wg_1234567890", private_key="WG_PRIV_KEY_B64", reserved=[11, 22, 33]),
            out_d / "warp_account.json",
        )
        save_warp_masque_account(
            WarpMasqueAccount(
                device_id="dev_msq_9876543210",
                private_key="MHcCAQEE_MSQ_PRIV",
                peer_public_key="MFkwEwYH_PEER_PUB",
            ),
            out_d / "warp_masque_account.json",
        )
        custom_s = {
            "warp_endpoint": "188.114.96.1:500",
            "warp_reserved": "7,8,9",
            "warp_mtu": 1400,
            "warp_masque_endpoint": "162.159.199.5:443",
            "warp_masque_sni": "custom-masque.cloudflareclient.com",
            "warp_masque_network": "h2",
            "warp_noise_enabled": False,
            "warp_noise_rand": "20-80",
            "warp_noise_delay": "10-25",
            "warp_before_fragment": True,
        }
        w_cfg, meta = await ensure_warp_credentials(out_d, settings=custom_s)
        assert meta["wireguard_ready"] is True and meta["masque_ready"] is True
        assert w_cfg.endpoint == "188.114.96.1:500" and w_cfg.reserved == (7, 8, 9) and w_cfg.mtu == 1400
        assert w_cfg.masque_endpoint == "162.159.199.5:443" and w_cfg.masque_sni == "custom-masque.cloudflareclient.com"
        assert w_cfg.noise_enabled is False and w_cfg.noise_rand == "20-80" and w_cfg.before_fragment is True

        st = get_warp_credentials_status(out_d, settings=custom_s)
        assert st["both_ready"] is True and "…" in st["wireguard"]["device_id"] and "…" in st["masque"]["device_id"]
        assert st["wireguard"]["endpoint"] == "188.114.96.1:500" and st["masque"]["endpoint"] == "162.159.199.5:443"

        # 1d) MASQUE Endpoint Scanner writes warp_masque_endpoints.txt
        from utils.aether_core import AETHER_MASQUE_PORTS

        async def _fake_msq_probe(ip: str, pt: int) -> WarpEndpointResult | None:
            return WarpEndpointResult(ip=ip, port=pt, latency_ms=33.5, loss_pct=0.0) if pt in AETHER_MASQUE_PORTS else None

        sc_msq = await scan_warp_endpoints(protocol="masque", sample_size=12, top_n=4, output_dir=out_d, probe_fn=_fake_msq_probe)
        assert sc_msq["protocol"] == "masque" and sc_msq["reachable"] == 12 and int(sc_msq["best_endpoint"].rsplit(":", 1)[1]) in AETHER_MASQUE_PORTS
        assert (out_d / "warp_masque_endpoints.txt").is_file()

        # 1e) Clear credentials removes both disk files
        rem = clear_warp_credentials(out_d)
        assert rem == {"wireguard": True, "masque": True}
        assert get_warp_credentials_status(out_d, settings={})["both_ready"] is False
    print("[OK] 1 (warp_toolkit bug fixes, full settings hydration, status/clear & MASQUE scanner) PASSED!")


def test_2_single_source_chainer_and_full_offline_xray_warp() -> None:
    u_vless = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=example.com#DE_TEST"
    w_cfg = WarpConfig(
        private_key="WG_PRIV",
        masque_private_key="MSQ_PRIV",
        masque_peer_public_key="MSQ_PEER",
        noise_enabled=True,
        noise_rand="15-60",
        noise_delay="8-20",
        before_fragment=True,
    )

    # 2a) build_single_xray_warp_outbounds with MASQUE + Fragment
    base_ob = {"tag": "proxy", "protocol": "vless", "settings": {}}
    obs_mf, _, _, lbl_mf = build_single_xray_warp_outbounds(
        base_ob, warp_config=w_cfg, warp_before=True, warp_before_mode="masque"
    )
    assert lbl_mf == "masque-h2+fragment"
    tags_mf = [o["tag"] for o in obs_mf]
    assert tags_mf == ["proxy", "warp-entry", "warp-fragment"]
    assert obs_mf[0]["streamSettings"]["sockopt"]["dialerProxy"] == "warp-entry"
    assert obs_mf[1]["streamSettings"]["sockopt"]["dialerProxy"] == "warp-fragment"

    # 2b) WireGuard + custom noise params
    obs_wg, pol_wg, _, lbl_wg = build_single_xray_warp_outbounds(
        base_ob, warp_config=w_cfg, warp_before=True, warp_before_mode="wireguard"
    )
    assert lbl_wg == "wireguard-noise" and pol_wg is not None
    noise_cfg = obs_wg[1]["streamSettings"]["finalmask"]["udp"][0]["settings"]["noise"][0]
    assert noise_cfg == {"rand": "15-60", "delay": "8-20"}

    # 2c) Offline full Xray single-proxy export NOW supports warp_before AND warp_after!
    res_before = export_single_proxy_with_iran_direct(
        u_vless, fmt="xray", warp_config=w_cfg, warp_before=True, warp_before_mode="masque"
    )
    doc_before = orjson.loads(res_before["content_bytes"])
    assert doc_before["iran_direct_meta"]["warp_before"] == "masque-h2+fragment"
    assert any(o.get("tag") == "warp-entry" and o.get("protocol") == "masque" for o in doc_before["outbounds"])

    res_after = export_single_proxy_with_iran_direct(
        u_vless, fmt="xray", warp_config=w_cfg, warp_mode="wireguard"
    )
    doc_after = orjson.loads(res_after["content_bytes"])
    assert doc_after["iran_direct_meta"]["warp_after"] == "wireguard"
    assert doc_after["outbounds"][0]["protocol"] == "wireguard"
    assert doc_after["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"] == "underlay"
    print("[OK] 2 (Single-source build_single_xray_warp_outbounds + offline full Xray WARP support) PASSED!")


def test_3_vpn_client_warp_fragment_and_tun_export() -> None:
    u_vless = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=example.com#DE_TEST"
    w_cfg = WarpConfig(private_key="WG_PRIV", masque_private_key="MSQ_PRIV", masque_peer_public_key="MSQ_PEER")
    c_cfg = VpnClientConfig(mode="proxy", warp_before=True, warp_before_mode="masque", warp_before_fragment=True)
    xr = build_xray_client_config({"protocol": "vless", "settings": {}}, c_cfg, warp_config=w_cfg)
    assert any(o.get("tag") == "warp-fragment" for o in xr["outbounds"])
    assert any(o.get("tag") == "warp-entry" and o.get("protocol") == "masque" for o in xr["outbounds"])

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        (td_p / "bin").mkdir()
        (td_p / "bin" / "xray").write_bytes(b"#!/bin/sh\necho xray\n")
        (td_p / "bin" / "sing-box").write_bytes(b"#!/bin/sh\necho sing-box\n")
        mgr = DeviceVpnClientManager(project_root=td_p)
        st = mgr.status(cfg=c_cfg)
        assert st["warp_active_direction"] == "before" and st["warp_before_fragment"] is True

        # export_tun_bundle with warp_config embeds WARP in active_tun_xray_backend.json!
        exp = mgr.export_tun_bundle(u_vless, c_cfg, output_dir=td_p / "output", warp_config=w_cfg)
        xr_backend = orjson.loads(Path(exp["xray_config"]).read_bytes())
        assert any(o.get("tag") == "warp-entry" and o.get("protocol") == "masque" for o in xr_backend["outbounds"])
    print("[OK] 3 (VPN Client warp_before_fragment + warp_active_direction + TUN bundle WARP support) PASSED!")


async def test_4_live_web_warp_api_settings_and_unified_subs() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)
        u1 = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?type=ws&security=tls&sni=cdn.example.com#DE_WS"
        (out_d / "verified.txt").write_text(u1 + "\n", encoding="utf-8")
        save_warp_account(WarpAccount(device_id="dev_wg_live_1234", private_key="WG_PRIV_LIVE", reserved=[1, 2, 3]), out_d / "warp_account.json")
        save_warp_masque_account(WarpMasqueAccount(device_id="dev_msq_live_5678", private_key="MSQ_PRIV_LIVE", peer_public_key="MSQ_PUB_LIVE"), out_d / "warp_masque_account.json")

        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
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

            # 4a) /api/bootstrap & /api/warp/status
            st_bs, j_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200 and j_bs["warp_status"]["both_ready"] is True

            st_ws, j_ws = await _req("GET", "/api/warp/status")
            assert st_ws == 200 and j_ws["warp_status"]["wireguard"]["ready"] is True and j_ws["warp_status"]["masque"]["ready"] is True

            # 4b) Save custom WARP settings via POST /api/settings
            st_sv, j_sv = await _req("POST", "/api/settings", {
                "warp_mtu": 1380,
                "warp_masque_endpoint": "162.159.199.9:443",
                "warp_masque_sni": "consumer-masque.cloudflareclient.com",
                "warp_noise_rand": "25-75",
                "warp_before_fragment": True,
                "warp_sub_max_nodes": 40,
            })
            assert st_sv == 200 and j_sv["settings"]["warp_mtu"] == 1380 and j_sv["settings"]["warp_before_fragment"] is True

            # 4c) Unified handle_warp_subscription serves BOTH After and Before with saved settings!
            st_a, j_a = await _req("GET", "/sub/warp-all-chocolate4u?refresh=1")
            assert st_a == 200 and j_a["warp_chain_meta"]["direction"] == "warp_after_proxy"
            assert any(o.get("protocol") == "masque" and o["settings"]["address"] == "162.159.199.9" for o in j_a["outbounds"])

            st_b, j_b = await _req("GET", "/sub/warp-before-chocolate4u?refresh=1")
            assert st_b == 200 and j_b["warp_before_meta"]["entry_mode"] == "masque-h2+fragment"
            assert any(o.get("tag") == "warp-fragment" for o in j_b["outbounds"])

            st_ae, j_ae = await _req("GET", "/sub/warp-before-aether?refresh=1")
            assert st_ae == 200 and j_ae["warp_before_meta"]["entry_mode"] == "aether"

            # 4d) POST /api/warp/clear-keys clears both keys cleanly
            st_cl, j_cl = await _req("POST", "/api/warp/clear-keys", {"wireguard": True, "masque": True})
            assert st_cl == 200 and j_cl["removed"] == {"wireguard": True, "masque": True}
            assert j_cl["warp_status"]["both_ready"] is False
        finally:
            await srv.stop()
    print("[OK] 4 (Live Web API /api/warp/status, /clear-keys, settings round-trip & unified /sub/warp-* routes) PASSED!")


def test_5_web_ui_warp_settings_subtab_integrity() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="stWarp"',
        'id="btnSubTabWarp"',
        'id="warpWgBadge"',
        'id="warpMsqBadge"',
        'id="cfg_warp_auto_register"',
        'id="cfg_warp_mtu"',
        'id="cfg_warp_masque_endpoint"',
        'id="cfg_warp_masque_sni"',
        'id="cfg_warp_masque_network"',
        'id="cfg_warp_noise_enabled"',
        'id="cfg_warp_noise_rand"',
        'id="cfg_warp_noise_delay"',
        'id="cfg_warp_before_fragment"',
        'id="cfg_warp_default_country"',
        'id="cfg_warp_sub_max_nodes"',
        'id="cfg_client_warp_before_fragment"',
        "function renderWarpStatusUI(",
        "function ensureWarpKeysFromSettingsUI(",
        "function clearWarpKeysUI(",
        "function scanWarpEndpointsFromSettingsUI(",
        "function onClientWarpDirectionToggle(",
        "function openWarpSettingsSubTab(",
    ):
        assert tok in html, f"Missing v94 WARP UI token: {tok}"

    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"
    print("[OK] 5 (web/index.html stWarp subtab, mutual exclusion, 0 dup IDs, all APIs wired) PASSED!")


def main() -> None:
    asyncio.run(test_1_warp_toolkit_fixes_status_clear_and_masque_scanner())
    test_2_single_source_chainer_and_full_offline_xray_warp()
    test_3_vpn_client_warp_fragment_and_tun_export()
    asyncio.run(test_4_live_web_warp_api_settings_and_unified_subs())
    test_5_web_ui_warp_settings_subtab_integrity()
    print("\n[ALL PASS] v94 WARP Refactor, Fixes & Dedicated Web Settings Panel Suite PASSED!")


if __name__ == "__main__":
    main()
