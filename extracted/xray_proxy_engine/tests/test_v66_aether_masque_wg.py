"""Comprehensive v66 CluvexStudio/Aether Core (MASQUE H2/H3 + WireGuard + Clean IP Scanner + Upstream Tab) Test Suite:
1) AetherConfig parsing, strict validation (domain SNI, ip:port peer, ranges), CLI args for MASQUE H3/H2,
   WireGuard, Gool, Gool Classic, MIM, Fragment, ECH, BoringSSL TLS fingerprint, API, Routing, --register & env map
2) Built-in Clean IP Scanner: stratified MASQUE & WG candidate sampling, 1200B QUIC v2/v1 & 148B WG probe packets,
   mocked & real local UDP echo scan_aether_clean_endpoints(), ranking by loss/ALPN/latency & TXT/JSON export
3) CoreBinaryInstaller for CluvexStudio/Aether on Windows 11 x64 (.zip -> aether.exe) & Android 16 ARM64 (.tar.gz -> aether)
   + SettingsStore.import_binary("aether", ...) + export_aether_launch_bundle (.json / .bat / .sh)
4) AetherProcessManager real subprocess lifecycle (register_identity, start, live stdout peer detection, status, stop)
5) Live WebDashboardServer /api/bootstrap & /api/aether/* REST endpoints (status, scan-ips, use-as-upstream, export-config)
6) Web Dashboard mtAether tab UI & JS top-level scope integrity check
"""
from __future__ import annotations

import asyncio
import io
import os
import re
import socket
import stat
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from utils import json_compat as orjson
import utils.aether_core as ac
from utils.aether_core import (
    AetherCleanIpResult,
    AetherConfig,
    AetherProcessManager,
    _build_quic_initial_packet,
    _build_wg_handshake_probe,
    export_aether_launch_bundle,
    is_valid_domain_name,
    parse_host_port,
    sample_aether_candidates,
    scan_aether_clean_endpoints,
)
from utils.core_installer import extract_core_binary_from_archive, select_release_asset
from utils.platform_env import PlatformInfo
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_aether_config_validation_cli_and_env() -> None:
    assert is_valid_domain_name("www.cloudflare.com") is True
    assert is_valid_domain_name("consumer-masque.cloudflareclient.com") is True
    assert is_valid_domain_name("162.159.198.1") is False
    assert is_valid_domain_name("") is False
    assert parse_host_port("162.159.198.1:443") == ("162.159.198.1", 443)
    assert parse_host_port("[2606:4700:d0::a29f:c001]:2408") == ("2606:4700:d0::a29f:c001", 2408)
    assert parse_host_port("162.159.198.1") is None

    # Invalid SNI (IP) & invalid peer (missing port) MUST fail validation
    bad_cfg = AetherConfig(masque_sni="1.1.1.1", peer="162.159.198.1", tls_server_padding=70000)
    errs = bad_cfg.validate()
    assert len(errs) >= 3, f"Expected >=3 validation errors, got {errs}"

    # Full MASQUE HTTP/2 + Fragment + ECH + TLS fingerprint + API + Routing CLI args
    cfg_h2 = AetherConfig.from_settings(
        {
            "aether_protocol": "masque",
            "aether_masque_carrier": "h2",
            "aether_masque_sni": "www.cloudflare.com",
            "aether_fragment": True,
            "aether_fragment_size": 40,
            "aether_fragment_delay": 10,
            "aether_noize": "firewall",
            "aether_scan_mode": "ironclad",
            "aether_ip_family": "dual",
            "aether_bind_socks": "127.0.0.1:1819",
            "aether_http_proxy": "127.0.0.1:1820",
            "aether_peer": "162.159.198.1:443",
            "aether_perf": "high",
            "aether_quick_reconnect": True,
            "aether_ech_mode": "auto",
            "aether_ech_dns": "https://1.1.1.1/dns-query",
            "aether_ech_domain": "cloudflare-ech.com",
            "aether_tls_groups": "X25519MLKEM768:X25519:P-256",
            "aether_tls_cert_compression": "brotli",
            "aether_tls_alps": "new",
            "aether_tls_server_padding": 6000,
            "aether_disable_grease": True,
            "aether_api_address": "162.159.137.105",
            "aether_route_direct": "private,bank.ir",
            "aether_route_block": "port:25",
            "aether_use_as_upstream_proto": "http",
        }
    )
    assert cfg_h2.validate() == []
    assert cfg_h2.upstream_proxy_url() == "http://127.0.0.1:1820"
    argv_h2 = cfg_h2.build_cli_args("bin/aether")
    for flag in (
        "--masque", "--h2", "--masque-sni", "www.cloudflare.com", "--dual",
        "--scan", "ironclad", "--noize", "firewall", "--bind", "127.0.0.1:1819",
        "--http-proxy", "127.0.0.1:1820", "--peer", "162.159.198.1:443",
        "--perf", "high", "--quick-reconnect", "--fragment", "--fragment-size", "40",
        "--fragment-delay", "10", "--ech", "auto", "--ech-dns", "--ech-domain",
        "--tls-groups", "--tls-cert-compression", "brotli", "--tls-alps", "new",
        "--tls-server-padding", "6000", "--disable-grease", "--api-address", "162.159.137.105",
        "--route-direct", "private,bank.ir", "--route-block", "port:25",
    ):
        assert flag in argv_h2, f"Missing flag {flag} in {argv_h2}"

    env_h2 = cfg_h2.build_env_map()
    assert env_h2["AETHER_PROTOCOL"] == "masque" and env_h2["AETHER_MASQUE_HTTP2"] == "1" and env_h2["AETHER_ECH"] == "auto"

    # MASQUE HTTP/3 with --no-quic-v2 & WireGuard & Gool Classic & --register
    cfg_h3 = AetherConfig(protocol="masque", masque_carrier="h3", quic_v2=False, quick_reconnect=False)
    argv_h3 = cfg_h3.build_cli_args("bin/aether")
    assert "--masque" in argv_h3 and "--h2" not in argv_h3 and "--no-quic-v2" in argv_h3 and "--no-quick-reconnect" in argv_h3
    assert cfg_h3.upstream_proxy_url() == "socks5://127.0.0.1:1819"

    cfg_wg = AetherConfig(protocol="wg", keepalive=12, peer="162.159.192.1:2408")
    argv_wg = cfg_wg.build_cli_args("bin/aether")
    assert "--wg" in argv_wg and "--keepalive" in argv_wg and "12" in argv_wg and "--h2" not in argv_wg

    cfg_gc = AetherConfig(protocol="gool-classic", wiw_outer="162.159.192.1:2408", wiw_inner="188.114.96.1:2408")
    argv_gc = cfg_gc.build_cli_args("bin/aether")
    assert "--gool-classic" in argv_gc and "--wiw-outer" in argv_gc and "--wiw-inner" in argv_gc
    assert cfg_gc.build_env_map()["AETHER_GOOL_MODE"] == "classic"

    argv_reg = cfg_h2.build_cli_args("bin/aether", register_target="masque")
    assert "--register" in argv_reg and "masque" in argv_reg and "--bind" not in argv_reg
    print("[OK] 1 (AetherConfig validation, MASQUE H2/H3, WG, Gool-Classic, ECH/TLS, --register & env map) PASSED!")


async def test_2_clean_ip_scanner_packets_ranking_and_local_udp() -> None:
    # Packet format checks (RFC 9000/9369 1200B QUIC Initial + 148B WG Type-1)
    q_v1 = _build_quic_initial_packet(version=0x00000001)
    q_v2 = _build_quic_initial_packet(version=0x6B3343CF)
    wg_p = _build_wg_handshake_probe()
    assert len(q_v1) == 1200 and q_v1[1:5] == b"\x00\x00\x00\x01"
    assert len(q_v2) == 1200 and q_v2[1:5] == b"\x6b\x33\x43\xcf"
    assert len(wg_p) == 148 and wg_p[0] == 1

    # Stratified sampling checks
    c_m = sample_aether_candidates("masque_h2", sample_size=30, seed=42)
    c_w = sample_aether_candidates("wg", sample_size=30, seed=42)
    assert len(c_m) == 30 and c_m[0] == ("162.159.198.1", 443)
    assert len(c_w) == 30 and c_w[0] == ("162.159.192.1", 2408)

    # Ranking + output file exports using deterministic mock probe_fn
    with tempfile.TemporaryDirectory() as td:
        out_d = Path(td) / "out"

        async def _mock_probe(ip: str, port: int) -> AetherCleanIpResult:
            if ip == "162.159.198.2" and port == 443:
                return AetherCleanIpResult(f"{ip}:{port}", ip, port, "masque_h2", True, 48.5, 0.0, alpn="h2", tls_ok=True, detail="h2 fast")
            if ip == "162.159.198.1" and port == 443:
                return AetherCleanIpResult(f"{ip}:{port}", ip, port, "masque_h2", True, 110.0, 0.0, alpn="h2", tls_ok=True, detail="h2 slower")
            if ip == "162.159.199.1" and port == 443:
                return AetherCleanIpResult(f"{ip}:{port}", ip, port, "masque_h2", True, 35.0, 50.0, alpn="h2", tls_ok=True, detail="lossy")
            return AetherCleanIpResult(f"{ip}:{port}", ip, port, "masque_h2", False, 9999.0, 100.0)

        prog_events: list[tuple[int, int, int]] = []
        sc = await scan_aether_clean_endpoints(
            mode="masque_h2",
            sample_size=20,
            top_n=10,
            output_dir=out_d,
            progress_callback=lambda d, tot, ok_n: prog_events.append((d, tot, ok_n)),
            probe_fn=_mock_probe,
        )
        assert sc["reachable"] == 3 and sc["best_endpoint"] == "162.159.198.2:443"
        assert sc["endpoints"][1]["endpoint"] == "162.159.198.1:443"
        assert sc["endpoints"][2]["endpoint"] == "162.159.199.1:443"  # 50% loss ranked after 0% loss
        assert prog_events and prog_events[-1][0] == 20
        assert (out_d / "aether_clean_ips.txt").is_file() and (out_d / "aether_clean_ips.json").is_file()

    # Real local UDP echo probe verifying _probe_udp_aether_endpoint with QUIC v2 + QUIC v1
    class _MockQuicResponder(asyncio.DatagramProtocol):
        def connection_made(self, tr): self.tr = tr
        def datagram_received(self, data, addr):
            if len(data) == 1200:
                self.tr.sendto(b"\xc0\x00\x00\x00\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08", addr)

    loop = asyncio.get_running_loop()
    udp_tr, _ = await loop.create_datagram_endpoint(_MockQuicResponder, local_addr=("127.0.0.1", 0), family=socket.AF_INET)
    udp_port = udp_tr.get_extra_info("sockname")[1]
    try:
        res_u = await ac._probe_udp_aether_endpoint("127.0.0.1", udp_port, mode="masque_h3", quic_v2_opener=True, timeout_sec=1.0, rounds=1)
        assert res_u.reachable is True and res_u.alpn == "h3" and "QUIC Version-Neg" in res_u.detail
    finally:
        udp_tr.close()
    print("[OK] 2 (Aether Clean IP Scanner: QUIC/WG packets, stratified sampling, loss/latency ranking & real UDP probe) PASSED!")


def test_3_core_installer_win11_android16_and_launch_bundle() -> None:
    assets = [
        {"name": "aether-v2.4.0-windows-x86_64.zip", "browser_download_url": "https://example.com/win.zip"},
        {"name": "aether-v2.4.0-android-arm64.tar.gz", "browser_download_url": "https://example.com/android.tar.gz"},
        {"name": "aether-v2.4.0-linux-x86_64.tar.gz", "browser_download_url": "https://example.com/linux.tar.gz"},
    ]
    win_info = PlatformInfo(os_family="windows", is_android=False, is_termux=False, is_windows=True, is_posix=False, arch="amd64", cpu_cores=16, total_ram_mb=16384, nofile_soft=8192, nofile_hard=8192, android_api_level=None)
    and_info = PlatformInfo(os_family="android", is_android=True, is_termux=True, is_windows=False, is_posix=True, arch="arm64", cpu_cores=8, total_ram_mb=8192, nofile_soft=4096, nofile_hard=4096, android_api_level=36)

    p_win = select_release_asset("aether", assets, win_info)
    p_and = select_release_asset("aether", assets, and_info)
    assert p_win == ("aether-v2.4.0-windows-x86_64.zip", "https://example.com/win.zip")
    assert p_and == ("aether-v2.4.0-android-arm64.tar.gz", "https://example.com/android.tar.gz")

    # Archive extraction checks for Windows zip & Android tar.gz
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("aether-win/aether.exe", b"MZ_FAKE_AETHER_WIN")
    assert extract_core_binary_from_archive("aether", "aether-windows-x86_64.zip", zbuf.getvalue(), is_windows=True) == b"MZ_FAKE_AETHER_WIN"

    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
        raw_elf = b"\x7fELF_FAKE_AETHER_ANDROID"
        ti = tarfile.TarInfo("aether-android/aether")
        ti.size = len(raw_elf)
        tf.addfile(ti, io.BytesIO(raw_elf))
    assert extract_core_binary_from_archive("aether", "aether-android-arm64.tar.gz", tbuf.getvalue(), is_windows=False) == b"\x7fELF_FAKE_AETHER_ANDROID"

    # SettingsStore.import_binary("aether", ...) & export_aether_launch_bundle
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        imp = store.import_binary("aether", "aether", b"#!/bin/sh\necho aether 2.4.0\n")
        assert imp["core"] == "aether" and Path(imp["saved_path"]).is_file()
        assert store.get_binaries_status()["aether"]["found"] is True

        bundle = export_aether_launch_bundle(
            AetherConfig(protocol="masque", masque_carrier="h2", fragment=True),
            output_dir=td_p / "output",
            project_root=td_p,
        )
        assert Path(bundle["profile_json"]).is_file()
        assert "--h2" in Path(bundle["run_bat"]).read_text(encoding="utf-8")
        assert "--fragment" in Path(bundle["run_sh"]).read_text(encoding="utf-8")
    print("[OK] 3 (Aether CoreInstaller Win11/Android16 asset selection, archive extract, import_binary & scripts) PASSED!")


async def test_4_aether_process_manager_and_web_endpoints() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        bin_d = td_p / "bin"
        bin_d.mkdir(parents=True)
        # Executable mock Aether script (prints version on -v, writes .toml on --register, opens TCP listener on --bind)
        mock_bin = bin_d / "aether"
        mock_bin.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, socket, sys, time\n"
            "args = sys.argv[1:]\n"
            "if '-v' in args:\n"
            "    print('aether 2.4.0-mock')\n"
            "    sys.exit(0)\n"
            "cfg_p = pathlib.Path(args[args.index('--config') + 1]) if '--config' in args else pathlib.Path('aether.toml')\n"
            "if '--register' in args:\n"
            "    cfg_p.parent.mkdir(parents=True, exist_ok=True)\n"
            "    cfg_p.write_text('[masque]\\nregistered = true\\n', encoding='utf-8')\n"
            "    print('[+] Registered Cloudflare WARP/MASQUE identity')\n"
            "    sys.exit(0)\n"
            "bind_v = args[args.index('--bind') + 1] if '--bind' in args else '127.0.0.1:0'\n"
            "h, p = bind_v.rsplit(':', 1)\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "s.bind((h, int(p)))\n"
            "s.listen(4)\n"
            "print('[+] Selected best gateway 162.159.198.1:443', flush=True)\n"
            "print(f'[+] SOCKS5 listening on {h}:{p}', flush=True)\n"
            "try:\n"
            "    while True:\n"
            "        time.sleep(0.2)\n"
            "except KeyboardInterrupt:\n"
            "    pass\n",
            encoding="utf-8",
        )
        os.chmod(mock_bin, os.stat(mock_bin).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        # Pick an ephemeral free port for --bind
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_tmp:
            s_tmp.bind(("127.0.0.1", 0))
            free_p = s_tmp.getsockname()[1]

        mgr = AetherProcessManager(project_root=td_p)
        cfg = AetherConfig(protocol="masque", masque_carrier="h2", bind_socks=f"127.0.0.1:{free_p}", http_proxy="")

        # 4a) Register free identity -> creates output/aether/aether.toml
        reg = await mgr.register_identity(cfg, target="all")
        assert reg["ok"] is True and "aether.toml" in reg["identity_files"]

        # 4b) Start -> running=True, PID assigned, connected_peer parsed from stdout -> Stop cleanly
        st_run = await mgr.start(cfg, wait_ready_sec=3.0)
        assert st_run["running"] is True and st_run["pid"] is not None
        await asyncio.sleep(0.15)
        st_live = mgr.status(cfg=cfg)
        assert st_live["connected_peer"] == "162.159.198.1:443"
        st_stop = await mgr.stop()
        assert st_stop["running"] is False

        # 4c) Live WebDashboardServer /api/bootstrap & /api/aether/* endpoints
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()

        orig_scan = ac.scan_aether_clean_endpoints
        async def _fake_web_scan(**kw):
            return {
                "mode": kw.get("mode", "masque_h2"),
                "sni": kw.get("sni", "www.cloudflare.com"),
                "tested": 10,
                "reachable": 1,
                "elapsed_sec": 0.1,
                "best_endpoint": "162.159.198.1:443",
                "best_latency_ms": 45.0,
                "endpoints": [{"endpoint": "162.159.198.1:443", "ip": "162.159.198.1", "port": 443, "mode": "masque_h2", "reachable": True, "latency_ms": 45.0, "loss_pct": 0.0, "alpn": "h2", "tls_ok": True, "detail": "ok"}],
            }

        import web_server as ws_mod
        ws_mod.scan_aether_clean_endpoints = _fake_web_scan  # type: ignore[assignment]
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

            st_bs, j_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200 and j_bs["aether"]["binary"]["found"] is True and j_bs["binaries"]["aether"]["found"] is True

            st_sc, j_sc = await _req("POST", "/api/aether/scan-ips", {"mode": "masque_h2", "sample_size": 10, "auto_select_best": True})
            assert st_sc == 200 and j_sc["scan"]["best_endpoint"] == "162.159.198.1:443"
            assert store.load()["aether_peer"] == "162.159.198.1:443"

            st_up, j_up = await _req("POST", "/api/aether/use-as-upstream", {"aether_bind_socks": f"127.0.0.1:{free_p}", "aether_use_as_upstream_proto": "socks5"})
            assert st_up == 200 and j_up["upstream"] == f"socks5://127.0.0.1:{free_p}"
            assert store.load()["upstream"] == f"socks5://127.0.0.1:{free_p}"

            st_ex, j_ex = await _req("POST", "/api/aether/export-config", {})
            assert st_ex == 200 and Path(j_ex["exported"]["profile_json"]).is_file()
        finally:
            ws_mod.scan_aether_clean_endpoints = orig_scan  # type: ignore[assignment]
            await srv.stop()
    print("[OK] 4 (AetherProcessManager lifecycle + live WebDashboardServer /api/aether/* endpoints) PASSED!")


def test_5_web_ui_aether_tab_and_top_level_js() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]

    assert 'data-tab="mtAether"' in html and 'id="mtAether"' in html
    for el_id in (
        "cfg_aether_protocol", "cfg_aether_masque_carrier", "cfg_aether_masque_sni",
        "cfg_aether_quic_v2", "cfg_aether_fragment", "cfg_aether_noize", "cfg_aether_scan_mode",
        "cfg_aether_bind_socks", "cfg_aether_http_proxy", "cfg_aether_peer",
        "cfg_aether_ech_mode", "cfg_aether_tls_groups", "aeScanModeSel", "btnAeScan",
        "btnAeStart", "btnAeStop", "btnAeTest", "btnAeUseUp", "aeCleanIpTbody", "aeCliPreview", "aeLogBox",
    ):
        assert f'id="{el_id}"' in html, f"Missing UI element {el_id} in web/index.html"

    # Regression check: Aether JS functions MUST be top-level, NOT nested inside submitAuthToken()
    m_sub = re.search(r"async function submitAuthToken\(\)\{.*?^}", js, re.S | re.M)
    assert m_sub is not None and "switchAetherSubTab" not in m_sub.group(0)
    for fn in ("startAetherCore", "stopAetherCore", "scanAetherCleanIps", "useAetherAsUpstream", "pickAetherPeer"):
        assert re.search(rf"^(?:async\s+)?function\s+{fn}\s*\(", js, re.M) is not None, f"{fn} not at top-level!"
    print("[OK] 5 (web/index.html mtAether tab controls + top-level JS scope regression check) PASSED!")


def main() -> None:
    test_1_aether_config_validation_cli_and_env()
    asyncio.run(test_2_clean_ip_scanner_packets_ranking_and_local_udp())
    test_3_core_installer_win11_android16_and_launch_bundle()
    asyncio.run(test_4_aether_process_manager_and_web_endpoints())
    test_5_web_ui_aether_tab_and_top_level_js()
    print("\n[ALL PASS] v66 CluvexStudio/Aether MASQUE H2/H3 + WireGuard + Clean IP Scanner Suite PASSED!")


if __name__ == "__main__":
    main()
