"""Comprehensive v96 Test Suite — Multi-Endpoint Aether Clean IP:Port Auto-Failover for Native Xray WARP-Before-Proxy:
1) aether_core: select_diverse_aether_endpoints() anti-correlated /24 & port selection + cache/resolver failover_endpoints
2) warp_toolkit: ensure_warp_credentials() & get_warp_credentials_status() hydrating failover_endpoints (even after endpoint sync)
   & honoring warp_before_failover_enabled / warp_before_failover_count
3) warp_chainer: build_warp_before_entry_outbounds(), build_single_xray_warp_outbounds(), apply_xray_warp_before_failover_routing(),
   build_xray_warp_before_chain_config() & Chocolate4U Lite wrapper (MASQUE-H2, MASQUE-H2+Fragment, WG+Noise, single-endpoint fallback)
4) vpn_client & iran_direct_rules: build_xray_client_config() + export_single_proxy_with_iran_direct() (chocolate4u & full xray)
   emitting observatory + warp-entry-balancer + proxy/proxy-w02..0K + warp-entry/warp-entry-02..0K with fixed exit proxy
5) Live WebDashboardServer: settings round-trip, /api/warp/status, /sub/warp-before-chocolate4u, /sub/warp-before-wg & /api/export/single-proxy
6) web/index.html & config.py: v96 version parity, failover UI controls, BOOL_KEYS/VAL_KEYS & 0 duplicate HTML IDs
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
from models.schemas import HealthyProxyRecord, ScanRoute
from utils import json_compat as orjson
from utils.aether_core import (
    load_cached_aether_clean_endpoint,
    resolve_aether_clean_endpoint,
    select_diverse_aether_endpoints,
)
from utils.iran_direct_rules import export_single_proxy_with_iran_direct
from utils.settings_store import SettingsStore
from utils.vpn_client import VpnClientConfig, build_xray_client_config
from utils.warp_chainer import (
    WarpConfig,
    _wrap_xray_warp_before_as_chocolate4u,
    apply_xray_warp_before_failover_routing,
    build_single_xray_warp_outbounds,
    build_warp_before_entry_outbounds,
    build_xray_warp_before_chain_config,
)
from utils.warp_toolkit import (
    WarpAccount,
    WarpMasqueAccount,
    ensure_warp_credentials,
    get_warp_credentials_status,
    save_warp_account,
    save_warp_masque_account,
)
from web_server import WebDashboardServer


def _mk_rec(idx: int = 1) -> HealthyProxyRecord:
    u = f"vless://11111111-2222-3333-4444-5555555555{idx:02d}@8.8.8.{idx}:443?type=ws&security=tls&sni=cdn{idx}.example.com#DE_CLEAN_{idx}"
    return HealthyProxyRecord(
        canonical_hash=f"h_v96_{idx}",
        raw_uri=u,
        working_uri=u,
        protocol="vless",
        remark=f"DE_CLEAN_{idx}",
        server_host=f"8.8.8.{idx}",
        resolved_ip=f"8.8.8.{idx}",
        server_port=443,
        transport="ws",
        security="tls",
        allow_insecure=False,
        core_engine="xray",
        json_filename="all.json",
        outbound_tag=f"p_de_96_{idx}",
        exit_ipv4=f"8.8.8.{idx}",
        country_code="DE",
        colo="FRA",
        tcp_ms=22.0 + idx,
        ping_ms=75.0 + idx,
        warm_ping_ms=None,
        probe_source="cf_trace",
        rescue_pass=0,
        scan_route=ScanRoute.IRAN.value,
    )


async def test_1_diverse_aether_endpoint_selection_and_cache() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 96
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    raw_eps = [
        {"endpoint": "162.159.198.10:443", "reachable": True, "latency_ms": 18.0},
        {"endpoint": "162.159.198.11:443", "reachable": True, "latency_ms": 19.0},   # same /24 & same port -> deprioritized!
        {"endpoint": "162.159.198.12:8443", "reachable": True, "latency_ms": 20.0},  # same /24, diff port
        {"endpoint": "162.159.197.20:8443", "reachable": True, "latency_ms": 22.0},  # diff /24 & diff port -> Pass 1!
        {"endpoint": "162.159.196.30:4443", "reachable": True, "latency_ms": 24.0},  # diff /24 & diff port -> Pass 1!
        {"endpoint": "162.159.199.40:8095", "reachable": True, "latency_ms": 26.0},  # diff /24 & diff port -> Pass 1!
        {"endpoint": "162.159.195.99:443", "reachable": False, "latency_ms": 9999.0}, # unreachable -> must be ignored!
    ]
    picked = select_diverse_aether_endpoints(raw_eps, max_count=4)
    assert picked == [
        "162.159.198.10:443",
        "162.159.197.20:8443",
        "162.159.196.30:4443",
        "162.159.199.40:8095",
    ], f"Unexpected diverse selection: {picked}"
    # All 4 /24 subnets and all 4 ports must be distinct!
    assert len({".".join(e.split(":")[0].split(".")[:3]) for e in picked}) == 4
    assert len({e.split(":")[1] for e in picked}) == 4

    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td)
        (out_d / "aether_clean_ips_masque_h2.json").write_bytes(
            orjson.dumps({"mode": "masque_h2", "best_endpoint": "162.159.198.10:443", "best_latency_ms": 18.0, "endpoints": raw_eps})
        )
        c = load_cached_aether_clean_endpoint(out_d, mode="masque_h2", max_failover=4)
        assert c is not None and c["failover_endpoints"] == picked

        r = await resolve_aether_clean_endpoint(out_d, mode="masque_h2", max_failover=3, auto_scan=False)
        assert r["ok"] and len(r["failover_endpoints"]) == 3 and r["failover_endpoints"] == picked[:3]
    print("[OK] 1 (select_diverse_aether_endpoints anti-correlated /24 + port diversity & cache/resolver) PASSED!")


async def test_2_warp_chainer_single_and_multi_failover_configs() -> None:
    w_cfg = WarpConfig(
        private_key="WG_PRIV_96",
        endpoint="188.114.96.10:500",
        reserved=(1, 2, 3),
        failover_endpoints=("188.114.96.10:500", "188.114.97.20:1701", "162.159.192.30:4500"),
        masque_private_key="MSQ_PRIV_96",
        masque_peer_public_key="MSQ_PUB_96",
        masque_endpoint="162.159.198.10:443",
        masque_failover_endpoints=("162.159.198.10:443", "162.159.197.20:8443", "162.159.196.30:4443", "162.159.199.40:8095"),
        before_failover_enabled=True,
        before_failover_count=4,
        before_failover_strategy="leastPing",
        before_failover_probe_interval="20s",
    )

    # 2a) MASQUE-H2 + Fragment entry outbounds -> 4 distinct warp-entry* + 1 shared warp-fragment
    e_obs, _, lbl = build_warp_before_entry_outbounds("masque", w_cfg, use_fragment=True)
    assert lbl == "masque-h2+fragment"
    e_tags = [o["tag"] for o in e_obs]
    assert e_tags == ["warp-entry", "warp-entry-02", "warp-entry-03", "warp-entry-04", "warp-fragment"]
    assert [o["settings"]["port"] for o in e_obs[:4]] == [443, 8443, 4443, 8095]
    assert all(o["streamSettings"]["sockopt"]["dialerProxy"] == "warp-fragment" for o in e_obs[:4])

    # 2b) WG+Noise entry outbounds -> 3 distinct warp-entry* with noise finalmask
    wg_obs, wg_pol, wg_lbl = build_warp_before_entry_outbounds("wireguard", w_cfg)
    assert wg_lbl == "wireguard-noise" and wg_pol is not None
    assert [o["tag"] for o in wg_obs] == ["warp-entry", "warp-entry-02", "warp-entry-03"]
    assert [o["settings"]["peers"][0]["endpoint"] for o in wg_obs] == [
        "188.114.96.10:500", "188.114.97.20:1701", "162.159.192.30:4500"
    ]

    # 2c) Single-proxy VPN Client & Iran-Direct exports -> 4 proxy variants + observatory + warp-entry-balancer (NO loopback!)
    rec1 = _mk_rec(1)
    base_ob = {"protocol": "vless", "settings": {"vnext": [{"address": "8.8.8.1", "port": 443}]}}
    p_obs, _, _, wb_lbl = build_single_xray_warp_outbounds(base_ob, warp_config=w_cfg, warp_before=True, warp_before_mode="masque")
    assert wb_lbl == "masque-h2"
    assert [o["tag"] for o in p_obs] == [
        "proxy", "proxy-w02", "proxy-w03", "proxy-w04",
        "warp-entry", "warp-entry-02", "warp-entry-03", "warp-entry-04",
    ]
    assert [o["streamSettings"]["sockopt"]["dialerProxy"] for o in p_obs[:4]] == [
        "warp-entry", "warp-entry-02", "warp-entry-03", "warp-entry-04"
    ]

    cl_cfg = build_xray_client_config(
        base_ob, VpnClientConfig(mode="proxy", warp_before=True, warp_before_mode="masque"), warp_config=w_cfg
    )
    assert cl_cfg["observatory"]["subjectSelector"] == ["proxy"]
    assert cl_cfg["observatory"]["probeInterval"] == "20s"
    assert cl_cfg["routing"]["balancers"][0]["tag"] == "warp-entry-balancer"
    assert cl_cfg["routing"]["balancers"][0]["fallbackTag"] == "proxy-w02"
    assert any(r.get("balancerTag") == "warp-entry-balancer" for r in cl_cfg["routing"]["rules"])
    assert len(cl_cfg["inbounds"]) == 2  # zero extra loopback ports!

    # Single-proxy Iran-Direct exports (both chocolate4u and full offline xray)
    for fmt_k in ("xray-chocolate4u", "xray"):
        exp = export_single_proxy_with_iran_direct(
            rec1.working_uri, fmt=fmt_k, warp_config=w_cfg, warp_before=True, warp_before_mode="masque"
        )
        doc = orjson.loads(exp["content_bytes"])
        assert doc["iran_direct_meta"]["warp_entry_failover_active"] is True
        assert doc["iran_direct_meta"]["warp_entry_failover_count"] == 4
        assert len(doc["iran_direct_meta"]["warp_entry_endpoints"]) == 4
        assert doc["observatory"]["subjectSelector"] == ["proxy"]
        assert doc["routing"]["balancers"][0]["tag"] == "warp-entry-balancer"

    # 2d) Multi-proxy WARP-Before subscription & Chocolate4U wrapper preserve all 4 warp-entry* outbounds
    recs = [_mk_rec(1), _mk_rec(2)]
    xr_multi = build_xray_warp_before_chain_config(recs, w_cfg, entry_mode="masque")
    assert xr_multi["warp_before_meta"]["entry_failover_count"] == 4
    assert xr_multi["warp_before_meta"]["source_proxies"] == 2
    assert xr_multi["warp_before_meta"]["total_nodes"] == 8  # 2 proxies x 4 clean Aether endpoints
    c4u_multi = _wrap_xray_warp_before_as_chocolate4u(xr_multi, remarks="Test Multi Failover")
    c4u_tags = {o["tag"] for o in c4u_multi["outbounds"]}
    for et in ("warp-entry", "warp-entry-02", "warp-entry-03", "warp-entry-04"):
        assert et in c4u_tags, f"Missing {et} in Chocolate4U wrapped config!"
    assert c4u_multi["observatory"]["probeInterval"] == "20s"

    # 2e) Single-endpoint fallback when before_failover_enabled=False -> NO observatory/balancers on single client
    w_single = WarpConfig(
        masque_private_key="MSQ_PRIV_96",
        masque_endpoint="162.159.198.10:443",
        masque_failover_endpoints=("162.159.198.10:443", "162.159.197.20:8443"),
        before_failover_enabled=False,
    )
    cl_single = build_xray_client_config(
        base_ob, VpnClientConfig(mode="proxy", warp_before=True, warp_before_mode="masque"), warp_config=w_single
    )
    assert "observatory" not in cl_single
    assert "balancers" not in cl_single["routing"]
    assert [o["tag"] for o in cl_single["outbounds"][:2]] == ["proxy", "warp-entry"]

    print("[OK] 2 (warp_chainer + vpn_client + iran_direct_rules multi-endpoint failover & single fallback) PASSED!")


async def test_3_live_web_multi_endpoint_failover_integration() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)
        u1 = _mk_rec(1).working_uri
        u2 = _mk_rec(2).working_uri
        (out_d / "verified.txt").write_text(f"{u1}\n{u2}\n", encoding="utf-8")
        save_warp_account(WarpAccount(device_id="dev_wg_96", private_key="WG_PRIV_WEB96", reserved=[7, 8, 9]), out_d / "warp_account.json")
        save_warp_masque_account(
            WarpMasqueAccount(device_id="dev_msq_96", private_key="MSQ_PRIV_WEB96", peer_public_key="MSQ_PUB_WEB96"),
            out_d / "warp_masque_account.json",
        )

        # Seed diverse Aether clean IP caches for MASQUE-H2 (4 distinct /24 + ports) & WG (3 distinct /24 + ports)
        (out_d / "aether_clean_ips_masque_h2.json").write_bytes(
            orjson.dumps({
                "mode": "masque_h2",
                "best_endpoint": "162.159.198.42:8095",
                "best_latency_ms": 21.0,
                "endpoints": [
                    {"endpoint": "162.159.198.42:8095", "mode": "masque_h2", "reachable": True, "latency_ms": 21.0},
                    {"endpoint": "162.159.198.43:8095", "mode": "masque_h2", "reachable": True, "latency_ms": 22.0},
                    {"endpoint": "162.159.197.15:8443", "mode": "masque_h2", "reachable": True, "latency_ms": 25.0},
                    {"endpoint": "162.159.196.28:4443", "mode": "masque_h2", "reachable": True, "latency_ms": 28.0},
                    {"endpoint": "162.159.199.11:443", "mode": "masque_h2", "reachable": True, "latency_ms": 31.0},
                ],
            })
        )
        (out_d / "aether_clean_ips_wg.json").write_bytes(
            orjson.dumps({
                "mode": "wg",
                "best_endpoint": "188.114.97.42:500",
                "best_latency_ms": 23.0,
                "endpoints": [
                    {"endpoint": "188.114.97.42:500", "mode": "wg", "reachable": True, "latency_ms": 23.0},
                    {"endpoint": "188.114.98.18:1701", "mode": "wg", "reachable": True, "latency_ms": 27.0},
                    {"endpoint": "162.159.192.55:4500", "mode": "wg", "reachable": True, "latency_ms": 30.0},
                ],
            })
        )

        # Verify ensure_warp_credentials still populates failover endpoints even when warp_masque_endpoint is already synced & aether_auto_scan=False
        w_sync, meta_sync = await ensure_warp_credentials(
            out_d,
            settings={
                "warp_use_aether_clean_ip": True,
                "warp_masque_endpoint": "162.159.198.42:8095",
                "warp_before_failover_enabled": True,
                "warp_before_failover_count": 3,
            },
            aether_auto_scan=False,
        )
        assert len(meta_sync["masque_failover_endpoints"]) == 3
        assert meta_sync["masque_failover_endpoints"] == [
            "162.159.198.42:8095", "162.159.197.15:8443", "162.159.196.28:4443"
        ]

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

            # 3a) Save v96 failover settings (3 endpoints, leastLoad, 20s)
            st_sv, j_sv = await _req("POST", "/api/settings", {
                "warp_before_failover_enabled": True,
                "warp_before_failover_count": 3,
                "warp_before_failover_strategy": "leastLoad",
                "warp_before_failover_probe_interval": "20s",
            })
            assert st_sv == 200 and j_sv["settings"]["warp_before_failover_count"] == 3

            # 3b) /api/warp/status reports failover endpoints & config
            st_ws, j_ws = await _req("GET", "/api/warp/status")
            assert st_ws == 200
            ws = j_ws["warp_status"]
            assert ws["before_failover_enabled"] is True and ws["before_failover_count"] == 3
            assert ws["before_failover_strategy"] == "leastLoad" and ws["before_failover_probe_interval"] == "20s"
            assert ws["masque"]["aether_failover_endpoints"] == [
                "162.159.198.42:8095", "162.159.197.15:8443", "162.159.196.28:4443"
            ]
            assert ws["wireguard"]["aether_failover_endpoints"] == [
                "188.114.97.42:500", "188.114.98.18:1701", "162.159.192.55:4500"
            ]

            # 3c) /sub/warp-before-chocolate4u includes 3 diverse MASQUE warp-entry* + leastLoad + 20s
            st_c4u, j_c4u = await _req("GET", "/sub/warp-before-chocolate4u?refresh=1")
            assert st_c4u == 200
            assert j_c4u["warp_before_meta"]["entry_failover_count"] == 3
            assert j_c4u["warp_before_meta"]["entry_failover_strategy"] == "leastLoad"
            assert j_c4u["observatory"]["probeInterval"] == "20s"
            assert j_c4u["routing"]["balancers"][0]["strategy"]["type"] == "leastLoad"
            entry_ports = [o["settings"]["port"] for o in j_c4u["outbounds"] if str(o.get("tag", "")).startswith("warp-entry")]
            assert entry_ports == [8095, 8443, 4443]

            # 3d) /sub/warp-before-wg includes 3 diverse WG+Noise warp-entry*
            st_wg, j_wg = await _req("GET", "/sub/warp-before-wg?refresh=1")
            assert st_wg == 200 and j_wg["warp_before_meta"]["entry_failover_count"] == 3
            wg_eps = [o["settings"]["peers"][0]["endpoint"] for o in j_wg["outbounds"] if str(o.get("tag", "")).startswith("warp-entry")]
            assert wg_eps == ["188.114.97.42:500", "188.114.98.18:1701", "162.159.192.55:4500"]

            # 3e) /api/export/single-proxy (warp_before=True) includes 3 proxy variants + 3 warp-entry* + balancer
            st_sp, j_sp = await _req("POST", "/api/export/single-proxy", {
                "uri": u1, "format": "xray-chocolate4u", "warp_before": True, "warp_before_mode": "masque"
            })
            assert st_sp == 200 and j_sp["ok"] is True
            sp_doc = orjson.loads(j_sp["content"].encode("utf-8"))
            assert sp_doc["iran_direct_meta"]["warp_entry_failover_active"] is True
            assert sp_doc["iran_direct_meta"]["warp_entry_failover_count"] == 3
            assert sp_doc["routing"]["balancers"][0]["strategy"]["type"] == "leastLoad"
            assert sp_doc["observatory"]["probeInterval"] == "20s"
        finally:
            await srv.stop()
    print("[OK] 3 (Live Web settings, /api/warp/status, /sub/warp-before-* & /api/export/single-proxy failover) PASSED!")


def test_4_web_ui_v96_failover_controls() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="cfg_warp_before_failover_enabled"',
        'id="cfg_warp_before_failover_count"',
        'id="cfg_warp_before_failover_strategy"',
        'id="cfg_warp_before_failover_probe_interval"',
        "'warp_before_failover_enabled'",
        "'warp_before_failover_count','warp_before_failover_strategy','warp_before_failover_probe_interval'",
        "aether_failover_endpoints",
    ):
        assert tok in html, f"Missing v96 UI token: {tok}"
    print("[OK] 4 (web/index.html v96 Multi-Endpoint Failover controls, BOOL_KEYS/VAL_KEYS & 0 dup IDs) PASSED!")


def main() -> None:
    asyncio.run(test_1_diverse_aether_endpoint_selection_and_cache())
    asyncio.run(test_2_warp_chainer_single_and_multi_failover_configs())
    asyncio.run(test_3_live_web_multi_endpoint_failover_integration())
    test_4_web_ui_v96_failover_controls()
    print("\n[ALL PASS] v96 Multi-Endpoint Aether Clean IP:Port Auto-Failover for Xray WARP-Before Suite PASSED!")


if __name__ == "__main__":
    main()
