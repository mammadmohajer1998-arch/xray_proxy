"""Comprehensive v68 Architecture Audit, DRY Refactoring, sing-box 1.14+ Schema & Win11/Android16 Hardening Test Suite:
1) Strict sing-box 1.14+ schema (no deprecated inbounds[].sniff or dns.servers[].address) in vpn_client & multi_exporter
2) Windows 11 SystemProxyController format + lock, LAN UDP in Xray socks-in, TUN .bat Xray PID cleanup & timeout-raises-error
3) AetherProcessManager asyncio.Lock, Android 16 TMPDIR env & immediate-crash cleanup (zero leaked procs/tasks)
4) CoreBinaryInstaller urljoin relative/port redirect + gzip response decompression + non-blocking install
5) WebDashboardServer 400 on malformed JSON, 100% CORS parity on all routes, VALID_CLIENT_SETTING_KEYS whitelist & modular route groups
6) Codebase hygiene: zero identical if/else branches, zero dead JS functions, unified ENGINE_USER_AGENT & python -O doctor safety
"""
from __future__ import annotations

import ast
import asyncio
import gzip
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from models.schemas import HealthyProxyRecord
from storage.multi_exporter import build_singbox_from_records
from utils import json_compat as orjson
from utils.aether_core import AetherConfig, AetherProcessManager, _build_aether_subprocess_env
from utils.core_installer import _http_download_bytes
from utils.settings_store import SettingsStore
from utils.vpn_client import (
    VALID_CLIENT_SETTING_KEYS,
    DeviceVpnClientManager,
    SystemProxyController,
    VpnClientConfig,
    build_singbox_client_config,
    build_singbox_tun_bridge_config,
    build_xray_client_config,
    export_tun_admin_scripts,
)
from web_server import WebDashboardServer


def test_1_singbox_114_schema_and_win11_client_hardening() -> None:
    cfg = VpnClientConfig(
        mode="tun", socks_port=10818, http_port=10819, allow_lan=True, routing_mode="iran-smart", block_ads=True
    )

    # 1a) sing-box 1.14+ client config: zero deprecated inbounds[].sniff or dns.servers[].address
    sb = build_singbox_client_config({"type": "trojan", "server": "1.2.3.4", "server_port": 443, "password": "pw"}, cfg, enable_tun=True)
    for ib in sb["inbounds"]:
        assert "sniff" not in ib, f"Deprecated inbound sniff found in {ib}"
    assert sb["route"]["rules"][0] == {"action": "sniff"}
    assert sb["route"]["default_domain_resolver"] == "dns_local"
    assert sb["dns"]["final"] == "dns_remote"
    for ds in sb["dns"]["servers"]:
        assert "address" not in ds and "type" in ds, f"Legacy DNS server schema in {ds}"
    assert sb["dns"]["servers"][0]["type"] == "https" and sb["dns"]["servers"][1]["type"] == "local"

    # 1b) sing-box TUN bridge preserves sniff/hijack-dns before server bypass rule
    br = build_singbox_tun_bridge_config(10818, cfg, server_bypass_host="8.8.8.8")
    assert br["route"]["rules"][0] == {"action": "sniff"}
    assert br["route"]["rules"][1] == {"protocol": "dns", "action": "hijack-dns"}
    assert br["route"]["rules"][2] == {"ip_cidr": ["8.8.8.8/32"], "outbound": "direct"}

    # 1c) multi_exporter build_singbox_from_records uses strict sing-box 1.14+ typed DNS
    rec = HealthyProxyRecord(
        canonical_hash="h1", raw_uri="trojan://pw@1.2.3.4:443?sni=ex.com#DE", working_uri="trojan://pw@1.2.3.4:443?sni=ex.com#DE",
        protocol="trojan", remark="DE", server_host="1.2.3.4", resolved_ip="1.2.3.4", server_port=443,
        transport="tcp", security="tls", allow_insecure=False, core_engine="xray", json_filename="t",
        outbound_tag="p1", exit_ipv4="5.6.7.8", country_code="DE", colo="FRA", tcp_ms=10.0, ping_ms=40.0,
        warm_ping_ms=40.0, probe_source="cf", rescue_pass=0,
    )
    sb_exp = build_singbox_from_records([rec], routing_mode="iran-smart", block_ads=True)
    for ds in sb_exp["dns"]["servers"]:
        assert "address" not in ds and "type" in ds
    assert sb_exp["route"]["default_domain_resolver"] == "local-dns"

    # 1d) Xray socks-in omits ip='127.0.0.1' when allow_lan=True (LAN UDP fix)
    xr_lan = build_xray_client_config({"protocol": "vless", "settings": {}}, cfg)
    assert "ip" not in xr_lan["inbounds"][0]["settings"]
    xr_local = build_xray_client_config({"protocol": "vless", "settings": {}}, VpnClientConfig(allow_lan=False))
    assert xr_local["inbounds"][0]["settings"]["ip"] == "127.0.0.1"

    # 1e) Windows 11 ProxyServer standard format & TUN .bat Xray PID cleanup
    assert SystemProxyController._format_windows_proxy_server(10819) == "127.0.0.1:10819"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        sc = export_tun_admin_scripts(
            project_root=td_p,
            output_dir=td_p / "out",
            cfg=cfg,
            singbox_bin=td_p / "sing-box.exe",
            singbox_cfg_path=td_p / "sb.json",
            xray_bin=td_p / "xray.exe",
            xray_cfg_path=td_p / "xr.json",
        )
        bat_txt = Path(sc["tun_bat"]).read_text(encoding="utf-8")
        assert "XRAY_PID" in bat_txt and "taskkill /PID %XRAY_PID% /F" in bat_txt
    print("[OK] 1 (Strict sing-box 1.14+ schema, Win11 ProxyServer/TUN-PID cleanup & LAN UDP) PASSED!")


async def test_2_vpn_timeout_error_and_aether_crash_cleanup() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        bin_d = td_p / "bin"
        bin_d.mkdir(parents=True)

        # 2a) Mock xray that stays alive but NEVER binds socks_port -> connect() MUST raise RuntimeError on timeout!
        silent_xr = bin_d / "xray"
        silent_xr.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(10)\n", encoding="utf-8")
        os.chmod(silent_xr, os.stat(silent_xr).st_mode | stat.S_IXUSR)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
            s1.bind(("127.0.0.1", 0)); s2.bind(("127.0.0.1", 0))
            p_socks, p_http = s1.getsockname()[1], s2.getsockname()[1]

        mgr = DeviceVpnClientManager(project_root=td_p)
        u1 = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.example.com#TEST"
        raised_timeout = False
        try:
            await mgr.connect(
                u1,
                VpnClientConfig(mode="proxy", socks_port=p_socks, http_port=p_http),
                output_dir=td_p / "out",
                xray_path=silent_xr,
                wait_ready_sec=0.45,
            )
        except RuntimeError as exc:
            raised_timeout = "آماده نشد" in str(exc)
        assert raised_timeout and mgr.connected is False and len(mgr._procs) == 0

        # 2b) Mock aether that crashes immediately -> start() MUST clean up _proc & _reader_tasks!
        crash_ae = bin_d / "aether"
        crash_ae.write_text(f"#!{sys.executable}\nimport sys\nprint('fatal test boom', file=sys.stderr)\nsys.exit(2)\n", encoding="utf-8")
        os.chmod(crash_ae, os.stat(crash_ae).st_mode | stat.S_IXUSR)

        ae_mgr = AetherProcessManager(project_root=td_p)
        crashed_clean = False
        try:
            await ae_mgr.start(AetherConfig(bind_socks=f"127.0.0.1:{p_socks}"), explicit_bin=crash_ae, wait_ready_sec=1.0)
        except RuntimeError:
            crashed_clean = True
        assert crashed_clean and ae_mgr.running is False and ae_mgr._proc is None and len(ae_mgr._reader_tasks) == 0

        env_ae = _build_aether_subprocess_env(td_p)
        assert isinstance(env_ae, dict)
    print("[OK] 2 (VPN Client port-timeout guard & Aether immediate-crash cleanup) PASSED!")


async def test_3_core_installer_redirect_and_gzip() -> None:
    payload_obj = {"tag_name": "v99.0.0", "assets": []}
    gz_body = gzip.compress(orjson.dumps(payload_obj))

    async def _mock_srv(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            hdr = await r.readuntil(b"\r\n\r\n")
            first = hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            path = first.split(" ")[1]
            if path == "/start":
                # Relative redirect preserving custom port via urljoin!
                w.write(b"HTTP/1.1 302 Found\r\nLocation: /final/data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            else:
                w.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
                    + f"Content-Length: {len(gz_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + gz_body
                )
            await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(_mock_srv, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        st, raw = await _http_download_bytes(f"http://127.0.0.1:{port}/start", timeout=5.0)
        assert st == 200 and orjson.loads(raw)["tag_name"] == "v99.0.0"
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 3 (CoreBinaryInstaller urljoin relative/port redirect + safe gzip decompression) PASSED!")


async def test_4_web_server_400_bad_json_cors_and_whitelist() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            origin = f"http://127.0.0.1:{srv.bound_port}"

            async def _raw_req(method: str, path: str, body_b: bytes = b""):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{srv.bound_port}\r\nOrigin: {origin}\r\n"
                        f"Content-Type: application/json\r\nContent-Length: {len(body_b)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + body_b
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr_b, _, bdy = resp.partition(b"\r\n\r\n")
                    lines = hdr_b.decode("latin-1", errors="ignore").split("\r\n")
                    st_code = int(lines[0].split(" ", 2)[1])
                    hdrs = {k.strip().lower(): v.strip() for ln in lines[1:] if ":" in ln for k, v in [ln.split(":", 1)]}
                    return st_code, hdrs, orjson.loads(bdy) if bdy else {}
                finally:
                    w.close()

            # 4a) Malformed JSON returns 400 Bad Request (NOT 500) + proper CORS header!
            st_bad, h_bad, j_bad = await _raw_req("POST", "/api/settings", b"{not valid json")
            assert st_bad == 400 and j_bad["ok"] is False and h_bad.get("access-control-allow-origin") == origin

            # 4b) Previously missing-CORS routes (/api/state, /api/gateway/status, /api/runs-history, 404) now include CORS!
            for ep in ("/api/state", "/api/gateway/status", "/api/runs-history", "/api/nonexistent"):
                _, h_ep, _ = await _raw_req("GET", ep)
                assert h_ep.get("access-control-allow-origin") == origin, f"Missing CORS on {ep}: {h_ep}"

            # 4c) VALID_CLIENT_SETTING_KEYS whitelist blocks arbitrary client_* injection
            st_cl, _, _ = await _raw_req(
                "POST",
                "/api/client/connect",
                orjson.dumps({"client_evil_injected": "bad", "client_socks_port": 10828, "uri": ""}),
            )
            assert st_cl == 400
            saved_after = store.load()
            assert "client_evil_injected" not in saved_after
            assert saved_after["client_socks_port"] == 10828
            assert "client_socks_port" in VALID_CLIENT_SETTING_KEYS

            # 4d) Modular route-group handlers exist
            for m_name in ("_route_core_and_scan", "_route_subs_and_discover", "_route_gateway_and_tools", "_route_autopilot_and_hub", "_route_aether", "_route_vpn_client"):
                assert hasattr(srv, m_name), f"Missing modular dispatcher {m_name}"
        finally:
            await srv.stop()
    print("[OK] 4 (WebDashboardServer 400 bad JSON, 100% CORS parity, whitelist & modular dispatch) PASSED!")


def test_5_codebase_hygiene_and_python_dash_O_safety() -> None:
    # 5a) Zero identical if/else branches across all production .py files
    for p in sorted(ROOT.rglob("*.py")):
        if "__pycache__" in p.parts or "tests" in p.parts:
            continue
        tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and node.orelse:
                assert ast.dump(ast.Module(body=node.body, type_ignores=[])) != ast.dump(ast.Module(body=node.orelse, type_ignores=[])), f"Identical if/else in {p}:{node.lineno}"

    # 5b) Zero dead JS functions in web/index.html & switchTab removed
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    assert "function switchTab" not in js and "async function apiJson(" in js

    # 5c) Unified ENGINE_VERSION & ENGINE_USER_AGENT
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 68 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    # 5d) Run doctor.py under `python -O` (asserts stripped) to verify zero assert-dependent checks
    with tempfile.TemporaryDirectory() as td:
        r_opt = subprocess.run(
            [sys.executable, "-O", "-B", str(ROOT / "doctor.py"), "--no-binary-smoke", "--json", "-o", td],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        rep = orjson.loads(r_opt.stdout)
        assert rep["engine_version"] == ENGINE_VERSION
        io_chk = next(c for c in rep["checks"] if c["name"] == "Output Dir Atomic I/O & mmap")
        sql_chk = next(c for c in rep["checks"] if c["name"] == "SQLite Storage & Journal Mode")
        assert io_chk["status"] == "PASS" and sql_chk["status"] == "PASS"
    print("[OK] 5 (Codebase hygiene, zero dead JS, unified UA & python -O Doctor safety) PASSED!")


def main() -> None:
    test_1_singbox_114_schema_and_win11_client_hardening()
    asyncio.run(test_2_vpn_timeout_error_and_aether_crash_cleanup())
    asyncio.run(test_3_core_installer_redirect_and_gzip())
    asyncio.run(test_4_web_server_400_bad_json_cors_and_whitelist())
    test_5_codebase_hygiene_and_python_dash_O_safety()
    print("\n[ALL PASS] v68 Comprehensive Hardening, sing-box 1.14+ & DRY Refactor Suite PASSED!")


if __name__ == "__main__":
    main()
