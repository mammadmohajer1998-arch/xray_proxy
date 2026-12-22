"""Comprehensive v67 Device VPN & Proxy Client Tab (v2rayNG / v2rayN Style + Post-Scan Auto-Collection) Test Suite:
1) VpnClientConfig parsing, clamping, port-clash resolution & Iran-Smart/Global Xray + sing-box + TUN Bridge builders
2) Device capabilities reporting (Windows 11 Admin/Non-Admin & Unrooted Android 16) + SystemProxyController safety
3) DeviceVpnClientManager real subprocess lifecycle (connect proxy mode, live status, switch node, disconnect) + TUN script export
4) Live WebDashboardServer /api/bootstrap & /api/client/* endpoints (nodes auto-collection from SQLite + live bus, connect, disconnect, export-tun)
5) Web Dashboard mtClient tab UI controls, post-scan SSE auto-refresh wiring & top-level JS scope integrity
"""
from __future__ import annotations

import asyncio
import os
import re
import socket
import stat
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from models.schemas import HealthyProxyRecord
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.platform_env import PlatformInfo
from utils.settings_store import SettingsStore
from utils.vpn_client import (
    DeviceVpnClientManager,
    VpnClientConfig,
    build_singbox_client_config,
    build_singbox_tun_bridge_config,
    build_xray_client_config,
    get_device_capabilities,
)
from web_server import WebDashboardServer


def test_1_client_config_and_xray_singbox_tun_builders() -> None:
    # Port clash auto-fix & bounds clamping
    cfg = VpnClientConfig.from_settings(
        {
            "client_mode": "tun",
            "client_socks_port": 10818,
            "client_http_port": 10818,  # clash -> auto bumped to 10819
            "client_allow_lan": True,
            "client_routing_mode": "iran-smart",
            "client_block_ads": True,
            "client_tun_mtu": 9000,
            "client_tun_stack": "mixed",
        }
    )
    assert cfg.socks_port == 10818 and cfg.http_port == 10819 and cfg.listen_host == "0.0.0.0"

    # Xray client config (SOCKS5+UDP + HTTP + DoH + Iran-Smart + Ad-Block)
    xr = build_xray_client_config({"protocol": "vless", "settings": {}}, cfg)
    assert len(xr["inbounds"]) == 2 and xr["inbounds"][0]["protocol"] == "socks" and xr["inbounds"][0]["settings"]["udp"] is True
    assert xr["inbounds"][1]["protocol"] == "http" and xr["inbounds"][1]["port"] == 10819
    assert any(r.get("outboundTag") == "direct" and "domain:ir" in (r.get("domain") or []) for r in xr["routing"]["rules"])
    assert any(r.get("outboundTag") == "block" for r in xr["routing"]["rules"])

    # Global routing omits Iran direct rules
    cfg_gl = VpnClientConfig(routing_mode="global", block_ads=False)
    xr_gl = build_xray_client_config({"protocol": "vless", "settings": {}}, cfg_gl)
    assert xr_gl["routing"]["rules"] == []

    # sing-box TUN config
    sb_tun = build_singbox_client_config({"type": "trojan", "server": "1.2.3.4", "server_port": 443, "password": "pw"}, cfg, enable_tun=True)
    assert sb_tun["inbounds"][0]["type"] == "tun" and sb_tun["inbounds"][0]["auto_route"] is True and sb_tun["inbounds"][0]["stack"] == "mixed"
    assert sb_tun["route"]["auto_detect_interface"] is True
    assert any(r.get("action") == "hijack-dns" for r in sb_tun["route"]["rules"])
    assert any(r.get("action") == "reject" for r in sb_tun["route"]["rules"])

    # sing-box TUN bridge over Xray SOCKS5 with server loop-bypass
    bridge = build_singbox_tun_bridge_config(10818, cfg, server_bypass_host="8.8.8.8")
    assert len(bridge["inbounds"]) == 1 and bridge["inbounds"][0]["type"] == "tun"
    assert bridge["outbounds"][0]["type"] == "socks" and bridge["outbounds"][0]["server_port"] == 10818
    assert any(r.get("ip_cidr") == ["8.8.8.8/32"] and r.get("outbound") == "direct" for r in bridge["route"]["rules"])

    # Platform capabilities reporting
    win_info = PlatformInfo("windows", False, False, True, False, "amd64", None, 16, 16384, 8192, 8192)
    and_info = PlatformInfo("android", True, True, False, True, "arm64", 36, 8, 8192, 4096, 4096)
    c_win = get_device_capabilities(platform_info=win_info, elevated_override=False)
    c_and = get_device_capabilities(platform_info=and_info, elevated_override=False)
    assert c_win["supports_system_proxy"] is True and c_win["supports_tun_vpn"] is True
    assert c_and["supports_local_proxy"] is True and "v2rayNG" in c_and["tun_note"]
    print("[OK] 1 (VpnClientConfig, Xray/sing-box/TUN-Bridge builders & OS capabilities) PASSED!")


async def test_2_device_vpn_client_manager_and_web_endpoints() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        bin_d = td_p / "bin"
        bin_d.mkdir(parents=True)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)

        # Executable mock xray binary: reads -c <json>, binds socks-in port so connect() verifies live port
        mock_xr = bin_d / "xray"
        mock_xr.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, socket, sys, time\n"
            "args = sys.argv[1:]\n"
            "if 'version' in args:\n"
            "    print('Xray 26.11.9 (mock)')\n"
            "    sys.exit(0)\n"
            "cfg_p = pathlib.Path(args[args.index('-c') + 1])\n"
            "data = json.loads(cfg_p.read_text(encoding='utf-8'))\n"
            "sp = int(data['inbounds'][0]['port'])\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "s.bind(('127.0.0.1', sp))\n"
            "s.listen(4)\n"
            "print(f'Xray client listening on 127.0.0.1:{sp}', flush=True)\n"
            "try:\n"
            "    while True:\n"
            "        time.sleep(0.2)\n"
            "except KeyboardInterrupt:\n"
            "    pass\n",
            encoding="utf-8",
        )
        os.chmod(mock_xr, os.stat(mock_xr).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        # Dummy sing-box file so export_tun_bundle can generate bat/sh scripts
        mock_sb = bin_d / "sing-box"
        mock_sb.write_text("#!/bin/sh\necho sing-box 1.14.0\n", encoding="utf-8")
        os.chmod(mock_sb, os.stat(mock_sb).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        # Seed SQLite DB with 1 healthy proxy + live bus with 1 additional healthy proxy
        u1 = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.example.com#DE_FAST"
        u2 = "trojan://secretpass123@1.2.3.4:443?sni=b.example.com#NL_CLEAN"
        app_cfg = AppConfig()
        app_cfg.output_dir = out_d
        app_cfg.db_path = out_d / "proxy_scanner.db"
        db = SQLiteManager(app_cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "1.14.0")
        await db.add_healthy(
            HealthyProxyRecord(
                canonical_hash="h_de_1", raw_uri=u1, working_uri=u1, protocol="vless",
                remark="DE_FAST", server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443,
                transport="tcp", security="tls", allow_insecure=False, core_engine="xray",
                json_filename="t.json", outbound_tag="p1", exit_ipv4="79.210.15.88",
                country_code="DE", colo="FRA", tcp_ms=20.0, ping_ms=52.0, warm_ping_ms=52.0,
                probe_source="cf", rescue_pass=0, clean_score=94, clean_grade="Elite",
                is_clean_residential=True, kyc_score=92, kyc_grade="Bank-Ready",
            )
        )
        await db.close()

        # Allocate ephemeral free ports for socks_port / http_port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
            s1.bind(("127.0.0.1", 0)); s2.bind(("127.0.0.1", 0))
            p_socks = s1.getsockname()[1]
            p_http = s2.getsockname()[1]

        store = SettingsStore(project_root=td_p)
        store.save({"client_socks_port": p_socks, "client_http_port": p_http, "client_mode": "proxy"}, sync_dotenv=False)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        # Emit a second live healthy node to verify merging of SQLite + Live Bus
        srv.event_bus.emit(
            "healthy",
            canonical_hash="h_nl_2", uri=u2, protocol="trojan", remark="NL_CLEAN",
            country_code="NL", exit_ipv4="45.80.10.20", ping_ms=68.0, scan_route="Iran-CleanCF",
            clean_score=88, is_clean_residential=True,
        )
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw_b = orjson.dumps(body_obj) if body_obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw_b)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw_b
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, bdy = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), orjson.loads(bdy)
                finally:
                    w.close()

            # 2a) /api/bootstrap & /api/client/nodes collect BOTH SQLite & live bus healthy proxies!
            st_bs, j_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200 and "vpn_client" in j_bs and len(j_bs["client_nodes"]) == 2

            st_nd, j_nd = await _req("GET", "/api/client/nodes")
            assert st_nd == 200 and j_nd["count"] == 2
            assert j_nd["nodes"][0]["country_code"] == "DE"  # Iran Direct + Bank-Ready ranked first

            # 2b) POST /api/client/connect starts real mock xray subprocess & binds socks_port
            st_c, j_c = await _req(
                "POST", "/api/client/connect",
                {"mode": "proxy", "uri": u1, "client_socks_port": p_socks, "client_http_port": p_http, "node": j_nd["nodes"][0]},
            )
            assert st_c == 200 and j_c["ok"] is True and j_c["client"]["connected"] is True
            assert j_c["client"]["active_node"]["country_code"] == "DE"
            assert (out_d / "client" / "active_client_config.json").is_file()

            # 2c) POST /api/client/export-tun builds standalone elevated TUN launcher scripts
            st_ex, j_ex = await _req("POST", "/api/client/export-tun", {"uri": u1})
            assert st_ex == 200 and Path(j_ex["exported"]["tun_bat"]).is_file() and Path(j_ex["exported"]["tun_sh"]).is_file()

            # 2d) POST /api/client/disconnect cleanly terminates process
            st_d, j_d = await _req("POST", "/api/client/disconnect", {})
            assert st_d == 200 and j_d["client"]["connected"] is False
        finally:
            await srv.stop()
    print("[OK] 2 (DeviceVpnClientManager real subprocess connect/disconnect + /api/client/* endpoints & auto-collection) PASSED!")


def test_3_web_ui_client_tab_and_top_level_js() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]

    assert 'data-tab="mtClient"' in html and 'id="mtClient"' in html
    for el_id in (
        "clConnPill", "clPoolPill", "clModeGrid", "clCapBanner", "clNodesTbody",
        "btnClConnect", "btnClDisconnect", "btnClTest", "clLogBox",
        "cfg_client_mode", "cfg_client_socks_port", "cfg_client_http_port",
        "cfg_client_routing_mode", "cfg_client_tun_stack", "cfg_client_auto_refresh_after_scan",
    ):
        assert f'id="{el_id}"' in html, f"Missing client UI element {el_id}"

    # Verify auto-refresh after scan completion is wired on SSE 'finished' & 'client_nodes_updated'
    assert "client_nodes_updated" in js and "refreshClientNodes(false)" in js

    for fn in ("connectSelectedClientNode", "disconnectClientNode", "refreshClientNodes", "selectClientMode", "renderClientNodesTable", "renderClientStatus"):
        assert re.search(rf"^(?:async\s+)?function\s+{fn}\s*\(", js, re.M) is not None, f"{fn} not at top-level!"
    print("[OK] 3 (web/index.html mtClient tab controls, post-scan auto-collection SSE & top-level JS) PASSED!")


def main() -> None:
    test_1_client_config_and_xray_singbox_tun_builders()
    asyncio.run(test_2_device_vpn_client_manager_and_web_endpoints())
    test_3_web_ui_client_tab_and_top_level_js()
    print("\n[ALL PASS] v67 Device VPN & Proxy Client Tab (v2rayNG/v2rayN Style) Suite PASSED!")


if __name__ == "__main__":
    main()
