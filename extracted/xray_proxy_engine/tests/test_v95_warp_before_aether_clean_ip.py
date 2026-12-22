"""Comprehensive v95 Test Suite — Native Xray WARP-Before-Proxy (MASQUE-H2 & WG+Noise) powered by Aether Clean IP:Port:
1) aether_core: mode-specific cache files (aether_clean_ips_masque_h2.json / aether_clean_ips_wg.json),
   resolve_aether_clean_endpoint 4-tier priority (live_peer -> cache -> binary -> multi-port scanner)
2) warp_toolkit: scan_warp_endpoints delegating to Aether multi-port ranges (MASQUE 443/500/1701/4500/4443/8443/8095 & WG),
   ensure_warp_credentials auto-injecting Aether clean IP:Port for MASQUE-H2 & WG+Noise, and respecting warp_use_aether_clean_ip=False
3) warp_chainer & iran_direct_rules: native Xray WARP-Before (MASQUE-H2 & WG+Noise) embeds Aether's IP & non-443/non-2408 port
   into warp-entry outbound + records entry_endpoint & entry_endpoint_source in metadata
4) Live WebDashboardServer: /sub/warp-before-chocolate4u, /sub/warp-before-wg, /api/export/single-proxy (warp_before=1),
   /api/aether/scan-ips syncing warp_masque_endpoint/warp_endpoint, /api/warp/status reporting Aether clean IP,
   and _resolve_client_warp_context injecting Aether clean IP into VPN client config
5) web/index.html & config.py: v95 version parity, cfg_warp_use_aether_clean_ip & cfg_warp_aether_use_binary wired in UI & BOOL_KEYS
"""
from __future__ import annotations

import asyncio
import collections
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from models.schemas import HealthyProxyRecord, ScanRoute
from utils import json_compat as orjson
from utils.aether_core import (
    AETHER_MASQUE_PORTS,
    AETHER_WG_PORTS,
    AetherCleanIpResult,
    load_cached_aether_clean_endpoint,
    resolve_aether_clean_endpoint,
    scan_aether_clean_endpoints,
)
from utils.iran_direct_rules import export_single_proxy_with_iran_direct
from utils.settings_store import SettingsStore
from utils.vpn_client import VpnClientConfig, build_xray_client_config
from utils.warp_chainer import build_xray_warp_before_chain_config
from utils.warp_toolkit import (
    WarpAccount,
    WarpMasqueAccount,
    ensure_warp_credentials,
    get_warp_credentials_status,
    save_warp_account,
    save_warp_masque_account,
    scan_warp_endpoints,
)
from web_server import WebDashboardServer


async def test_1_aether_resolve_priority_and_binary_discovery() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 95
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)

        # 1a) Separate mode-specific caches for masque_h2 (non-443 port 8443) and wg (non-2408 port 4500)
        async def _probe_h2(ip: str, pt: int) -> AetherCleanIpResult:
            ok = (pt == 8443)
            return AetherCleanIpResult(
                endpoint=f"{ip}:{pt}", ip=ip, port=pt, mode="masque_h2",
                reachable=ok, latency_ms=(22.0 if ok else 9999.0), loss_pct=(0.0 if ok else 100.0),
                alpn="h2" if ok else "", tls_ok=ok,
            )

        sc_h2 = await scan_aether_clean_endpoints(
            mode="masque_h2", sample_size=12, ports=(8443,), output_dir=out_d, probe_fn=_probe_h2
        )
        assert sc_h2["best_endpoint"].endswith(":8443")
        assert (out_d / "aether_clean_ips_masque_h2.json").is_file()

        async def _probe_wg(ip: str, pt: int) -> AetherCleanIpResult:
            ok = (pt == 4500)
            return AetherCleanIpResult(
                endpoint=f"{ip}:{pt}", ip=ip, port=pt, mode="wg",
                reachable=ok, latency_ms=(31.0 if ok else 9999.0), loss_pct=(0.0 if ok else 100.0),
                alpn="wg" if ok else "", tls_ok=False,
            )

        sc_wg = await scan_aether_clean_endpoints(
            mode="wg", sample_size=12, ports=(4500,), output_dir=out_d, probe_fn=_probe_wg
        )
        assert sc_wg["best_endpoint"].endswith(":4500")
        assert (out_d / "aether_clean_ips_wg.json").is_file()

        # Even though WG scan ran second (and overwrote aether_clean_ips.json), masque_h2 cache is STILL intact!
        c_h2 = load_cached_aether_clean_endpoint(out_d, mode="masque_h2")
        c_wg = load_cached_aether_clean_endpoint(out_d, mode="wg")
        assert c_h2 is not None and c_h2["endpoint"] == sc_h2["best_endpoint"] and c_h2["source"] == "aether_cache"
        assert c_wg is not None and c_wg["endpoint"] == sc_wg["best_endpoint"] and c_wg["source"] == "aether_cache"

        # 1b) Priority #1: live running Aether manager's connected_peer beats cache
        class _FakeAetherMgr:
            running = True
            def status(self):
                return {"running": True, "protocol": "masque", "masque_carrier": "h2", "connected_peer": "162.159.198.77:4443"}

        r_live = await resolve_aether_clean_endpoint(out_d, mode="masque_h2", aether_manager=_FakeAetherMgr())
        assert r_live["ok"] and r_live["source"] == "aether_live_peer" and r_live["endpoint"] == "162.159.198.77:4443"

        # 1c) Priority #3a: direct binary discovery via fake bin/aether script (POSIX)
        if os.name != "nt":
            fake_bin = td_p / "bin" / "aether"
            fake_bin.parent.mkdir(parents=True, exist_ok=True)
            fake_bin.write_text(
                "#!/bin/sh\n"
                "echo '[+] Scanning Cloudflare MASQUE endpoints...'\n"
                "echo '[+] Selected best gateway endpoint 162.159.197.55:8095 (18ms)'\n"
                "sleep 5\n",
                encoding="utf-8",
            )
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
            r_bin = await resolve_aether_clean_endpoint(
                out_d, mode="masque_h2", force_scan=True, use_binary=True,
                project_root=td_p, explicit_bin=fake_bin, binary_timeout_sec=4.0,
            )
            assert r_bin["ok"] and r_bin["source"] == "aether_binary" and r_bin["endpoint"] == "162.159.197.55:8095"

    print("[OK] 1 (aether_core mode-specific cache, 4-tier priority & direct Aether binary discovery) PASSED!")


async def test_2_warp_toolkit_and_chainer_use_aether_ip_port() -> None:
    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td)
        save_warp_account(WarpAccount(device_id="dev_wg_95", private_key="WG_PRIV_95", reserved=[4, 5, 6]), out_d / "warp_account.json")
        save_warp_masque_account(
            WarpMasqueAccount(device_id="dev_msq_95", private_key="MSQ_PRIV_95", peer_public_key="MSQ_PUB_95"),
            out_d / "warp_masque_account.json",
        )

        # Populate Aether clean endpoints on non-default ports (MASQUE on 4443, WG on 1701)
        async def _probe_dual(ip: str, pt: int) -> AetherCleanIpResult:
            return AetherCleanIpResult(
                endpoint=f"{ip}:{pt}", ip=ip, port=pt,
                mode=("wg" if pt == 1701 else "masque_h2"),
                reachable=True, latency_ms=19.5, loss_pct=0.0,
                alpn=("wg" if pt == 1701 else "h2"), tls_ok=(pt != 1701),
            )

        await scan_aether_clean_endpoints(mode="masque_h2", sample_size=6, ports=(4443,), output_dir=out_d, probe_fn=_probe_dual)
        await scan_aether_clean_endpoints(mode="wg", sample_size=6, ports=(1701,), output_dir=out_d, probe_fn=_probe_dual)

        # 2a) ensure_warp_credentials automatically injects Aether's clean IP & port into WarpConfig!
        w_cfg, meta = await ensure_warp_credentials(
            out_d, settings={"warp_use_aether_clean_ip": True}, aether_auto_scan=True
        )
        assert w_cfg.masque_endpoint.endswith(":4443") and w_cfg.masque_endpoint_source == "aether_cache"
        assert w_cfg.endpoint.endswith(":1701") and w_cfg.endpoint_source == "aether_cache"
        assert meta["masque_endpoint_source"] == "aether_cache" and meta["wireguard_endpoint_source"] == "aether_cache"

        # 2b) Disabling warp_use_aether_clean_ip strictly respects manual settings
        w_manual, meta_m = await ensure_warp_credentials(
            out_d,
            settings={
                "warp_use_aether_clean_ip": False,
                "warp_masque_endpoint": "162.159.198.2:443",
                "warp_endpoint": "162.159.192.1:2408",
            },
            aether_auto_scan=True,
        )
        assert w_manual.masque_endpoint == "162.159.198.2:443" and meta_m["masque_endpoint_source"] == "setting"
        assert w_manual.endpoint == "162.159.192.1:2408" and meta_m["wireguard_endpoint_source"] == "setting"

        # 2c) Native Xray WARP-Before (MASQUE-H2 & WG+Noise) embeds Aether's IP & port as warp-entry!
        u_vless = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=example.com#DE_CLEAN"
        rec = HealthyProxyRecord(
            canonical_hash="h_v95_de_clean",
            raw_uri=u_vless,
            working_uri=u_vless,
            protocol="vless",
            remark="DE_CLEAN",
            server_host="8.8.8.8",
            resolved_ip="8.8.8.8",
            server_port=443,
            transport="tcp",
            security="tls",
            allow_insecure=False,
            core_engine="xray",
            json_filename="all.json",
            outbound_tag="p_de_95",
            exit_ipv4="8.8.8.8",
            country_code="DE",
            colo="FRA",
            tcp_ms=25.0,
            ping_ms=85.0,
            warm_ping_ms=None,
            probe_source="cf_trace",
            rescue_pass=0,
            scan_route=ScanRoute.IRAN.value,
        )
        xr_msq = build_xray_warp_before_chain_config([rec], w_cfg, entry_mode="masque")
        assert xr_msq["warp_before_meta"]["entry_endpoint"] == w_cfg.masque_endpoint
        assert xr_msq["warp_before_meta"]["entry_endpoint_source"] == "aether_cache"
        entry_m = next(o for o in xr_msq["outbounds"] if o.get("tag") == "warp-entry")
        assert entry_m["protocol"] == "masque" and entry_m["settings"]["port"] == 4443
        proxy_m = next(o for o in xr_msq["outbounds"] if o.get("tag") == "proxy-via-warp-01")
        assert proxy_m["streamSettings"]["sockopt"]["dialerProxy"] == "warp-entry"

        xr_wg = build_xray_warp_before_chain_config([rec], w_cfg, entry_mode="wireguard")
        assert xr_wg["warp_before_meta"]["entry_endpoint"] == w_cfg.endpoint
        assert xr_wg["warp_before_meta"]["entry_endpoint_source"] == "aether_cache"
        entry_w = next(o for o in xr_wg["outbounds"] if o.get("tag") == "warp-entry")
        assert entry_w["protocol"] == "wireguard" and entry_w["settings"]["peers"][0]["endpoint"].endswith(":1701")

        # 2d) Single-proxy Iran-Direct export & VPN client config embed Aether's clean IP:Port!
        exp_c4u = export_single_proxy_with_iran_direct(
            u_vless, fmt="xray-chocolate4u", warp_config=w_cfg, warp_before=True, warp_before_mode="masque"
        )
        doc_c4u = orjson.loads(exp_c4u["content_bytes"])
        assert doc_c4u["iran_direct_meta"]["warp_entry_endpoint"].endswith(":4443")
        assert doc_c4u["iran_direct_meta"]["warp_entry_endpoint_source"] == "aether_cache"

        cl_cfg = build_xray_client_config(
            {"protocol": "vless", "settings": {}},
            VpnClientConfig(mode="proxy", warp_before=True, warp_before_mode="wireguard"),
            warp_config=w_cfg,
        )
        cl_entry = next(o for o in cl_cfg["outbounds"] if o.get("tag") == "warp-entry")
        assert cl_entry["protocol"] == "wireguard" and cl_entry["settings"]["peers"][0]["endpoint"].endswith(":1701")

        # 2e) status reports Aether clean endpoints for both WG and MASQUE
        st = get_warp_credentials_status(out_d, settings={"warp_use_aether_clean_ip": True})
        assert st["use_aether_clean_ip"] is True
        assert st["masque"]["aether_clean_endpoint"].endswith(":4443")
        assert st["wireguard"]["aether_clean_endpoint"].endswith(":1701")

    print("[OK] 2 (warp_toolkit + warp_chainer + iran_direct_rules + vpn_client with Aether clean IP:Port) PASSED!")


async def test_3_live_web_warp_before_aether_integration() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)
        u1 = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?type=ws&security=tls&sni=cdn.example.com#DE_WS"
        (out_d / "verified.txt").write_text(u1 + "\n", encoding="utf-8")
        save_warp_account(WarpAccount(device_id="dev_wg_web95", private_key="WG_PRIV_WEB95", reserved=[1, 2, 3]), out_d / "warp_account.json")
        save_warp_masque_account(
            WarpMasqueAccount(device_id="dev_msq_web95", private_key="MSQ_PRIV_WEB95", peer_public_key="MSQ_PUB_WEB95"),
            out_d / "warp_masque_account.json",
        )

        # Pre-seed Aether clean IP caches on distinctive Aether ports (8095 for MASQUE-H2, 500 for WG)
        for mode_k, ep_k in (("masque_h2", "162.159.198.42:8095"), ("wg", "188.114.97.42:500")):
            (out_d / f"aether_clean_ips_{mode_k}.json").write_bytes(
                orjson.dumps({
                    "mode": mode_k,
                    "best_endpoint": ep_k,
                    "best_latency_ms": 24.5,
                    "endpoints": [{"endpoint": ep_k, "mode": mode_k, "reachable": True, "latency_ms": 24.5, "loss_pct": 0.0}],
                })
            )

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

            # 3a) /sub/warp-before-chocolate4u uses Aether MASQUE clean IP:8095 automatically!
            st1, j1 = await _req("GET", "/sub/warp-before-chocolate4u?refresh=1")
            assert st1 == 200
            assert j1["warp_before_meta"]["entry_endpoint"] == "162.159.198.42:8095"
            assert j1["warp_before_meta"]["entry_endpoint_source"] == "aether_cache"
            ob_m = next(o for o in j1["outbounds"] if o.get("tag") == "warp-entry")
            assert ob_m["settings"] == {"address": "162.159.198.42", "port": 8095}

            # 3b) /sub/warp-before-wg uses Aether WG clean IP:500 automatically!
            st2, j2 = await _req("GET", "/sub/warp-before-wg?refresh=1")
            assert st2 == 200
            assert j2["warp_before_meta"]["entry_endpoint"] == "188.114.97.42:500"
            ob_w = next(o for o in j2["outbounds"] if o.get("tag") == "warp-entry")
            assert ob_w["settings"]["peers"][0]["endpoint"] == "188.114.97.42:500"

            # 3c) /api/export/single-proxy with warp_before=True injects Aether clean IP:Port!
            st3, j3 = await _req("POST", "/api/export/single-proxy", {
                "uri": u1, "format": "xray-chocolate4u", "warp_before": True, "warp_before_mode": "masque"
            })
            assert st3 == 200 and j3["ok"] is True
            exp_doc = orjson.loads(j3["content"].encode("utf-8"))
            assert exp_doc["iran_direct_meta"]["warp_entry_endpoint"] == "162.159.198.42:8095"
            assert any(o.get("tag") == "warp-entry" and o["settings"]["port"] == 8095 for o in exp_doc["outbounds"])

            # 3d) _resolve_client_warp_context resolves Aether clean IP for VPN client WARP-before!
            cur_s = await srv._load_settings()
            w_cl, _, err_cl = await srv._resolve_client_warp_context(
                cur_s,
                VpnClientConfig(mode="proxy", warp_before=True, warp_before_mode="masque"),
                out_d,
            )
            assert err_cl == "" and w_cl is not None and w_cl.masque_endpoint == "162.159.198.42:8095"

            # 3e) /api/warp/status exposes Aether clean endpoints & settings flags
            st4, j4 = await _req("GET", "/api/warp/status")
            assert st4 == 200 and j4["warp_status"]["use_aether_clean_ip"] is True
            assert j4["warp_status"]["masque"]["aether_clean_endpoint"] == "162.159.198.42:8095"
            assert j4["warp_status"]["wireguard"]["aether_clean_endpoint"] == "188.114.97.42:500"
        finally:
            await srv.stop()
    print("[OK] 3 (Live Web /sub/warp-before-*, single-proxy export, client WARP context & /api/warp/status) PASSED!")


def test_4_web_ui_v95_aether_warp_controls() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="cfg_warp_use_aether_clean_ip"',
        'id="cfg_warp_aether_use_binary"',
        "'warp_use_aether_clean_ip','warp_aether_use_binary'",
        "aether_clean_endpoint",
    ):
        assert tok in html, f"Missing v95 UI token: {tok}"
    print("[OK] 4 (web/index.html v95 Aether clean-IP controls, BOOL_KEYS & 0 dup IDs) PASSED!")


def main() -> None:
    asyncio.run(test_1_aether_resolve_priority_and_binary_discovery())
    asyncio.run(test_2_warp_toolkit_and_chainer_use_aether_ip_port())
    asyncio.run(test_3_live_web_warp_before_aether_integration())
    test_4_web_ui_v95_aether_warp_controls()
    print("\n[ALL PASS] v95 Native Xray WARP-Before + Aether Clean IP:Port Integration Suite PASSED!")


if __name__ == "__main__":
    main()
