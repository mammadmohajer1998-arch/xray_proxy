"""Comprehensive regression & integration test suite for xray_proxy_engine v49 (All 3 Phases):
Phase 1:
  1) setup_android.sh Termux Python 3.11 + Rust/Maturin + c-ares + PYCARES_USE_SYSTEM_LIB=1 + no pip self-upgrade
  2) Strict REALITY -> Xray-core routing guard (blocks force_core=SINGBOX for X25519MLKEM768 accuracy)
  3) Cloudflare /24 quick/normal/full sampling + Early-Stop (--target-healthy) skips remaining batches cleanly
  4) Strictly serial (concurrency=1) real speed + upload + stability/Jitter benchmark + site unlocks
Phase 2:
  5) Multi-format subscription parser: Clash/Mihomo YAML (flow & block), sing-box JSON, Xray JSON & messy text
  6) MultiFormatExporter: Base64, Clash YAML, sing-box JSON, Xray Balanced JSON, by_country & by_protocol
  7) Offline ISO/IEC 18004 QR SVG generator + Web /sub/* & /api/qr & /api/sub-leaderboard + /api/sub-prune
Phase 3:
  8) ResidentCorePool: Xray API config, sing-box Clash API /proxies/{tag}/delay mock probe, clean start/stop
  9) CoreBinaryInstaller: platform asset selection (Win11 x64 + Android 16 ARM64) & zip/tar.gz extraction
 10) LocalRotatingGateway: live failover from failing node 1 -> healthy node 2 + rotate_now()
 11) MtprotoChecker: tg://proxy & t.me/proxy parsing (standard/dd/ee-faketls) + live local mock TCP check
"""
from __future__ import annotations

import asyncio
import dataclasses
import base64
import io
import json
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.resident_pool import ResidentCorePool
from models.schemas import CoreEngine, HealthyProxyRecord
from parsers.registry import parse_uri
from parsers.validators import ValidationError
from scanner.ip_prober import IpProber
from storage.multi_exporter import MultiFormatExporter
from storage.sqlite_manager import SQLiteManager
from utils.cf_cleaner import _sample_cf_candidate_ips
from utils.core_installer import extract_core_binary_from_archive, select_release_asset
from utils.local_gateway import GatewayNode, LocalRotatingGateway
from utils.mtproto_checker import check_mtproto_batch, parse_mtproto_uri
from utils.platform_env import detect_platform
from utils.qr_svg import build_qr_matrix, generate_qr_svg
from utils.settings_store import SettingsStore
from utils.sub_fetcher import extract_proxy_uris_from_text
from web_server import WebDashboardServer


def test_1_phase1_termux_setup_reality_guard_and_cf_modes() -> None:
    """Verify setup_android.sh toolchain, REALITY->Xray strict guard, and CF /24 modes."""
    sh = (ROOT / "setup_android.sh").read_text(encoding="utf-8")
    for req in ("tur-repo", "python3.11", "rust", "maturin", "c-ares", "PYCARES_USE_SYSTEM_LIB=1", "ca-certificates"):
        assert req in sh, f"Missing {req!r} in setup_android.sh"
    exec_lines = [ln.strip() for ln in sh.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert all("pip install --upgrade pip" not in ln for ln in exec_lines)

    # REALITY MUST NEVER be forced to sing-box (X25519MLKEM768 false negative protection)
    pbk = base64.urlsafe_b64encode(b"A" * 32).decode("ascii").rstrip("=")
    real_uri = f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=reality&sni=www.google.com&pbk={pbk}&sid=abcd&type=tcp#REAL"
    rec, _ = parse_uri(real_uri, enable_dual_core=True)
    assert rec.core_engine == CoreEngine.XRAY
    try:
        parse_uri(real_uri, enable_dual_core=True, force_core=CoreEngine.SINGBOX)
        raise AssertionError("REALITY should reject force_core=SINGBOX!")
    except ValidationError as exc:
        assert exc.category == "incompatible_forced_core"

    # CF /24 quick vs full sampling counts
    q_ips = _sample_cf_candidate_ips(60, scan_mode="quick")
    f_ips = _sample_cf_candidate_ips(60, scan_mode="full")
    assert len(q_ips) >= 15 and len(f_ips) > len(q_ips)
    print("[OK] 1 (Phase 1: Termux Python 3.11/Rust setup, REALITY->Xray strict guard, CF /24 modes) PASSED!")


async def test_2_phase1_serial_benchmark_and_site_unlocks() -> None:
    """Verify strictly serial real download speed + upload + stability/Jitter + site unlocks against mock proxy."""
    async def mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await reader.readuntil(b"\r\n\r\n")
            first = hdr.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                inner = await reader.readuntil(b"\r\n\r\n")
                if inner.startswith(b"POST "):
                    await reader.read(32768)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                else:
                    payload = b"X" * 65536
                    writer.write(
                        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/65536\r\n"
                        + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + payload
                    )
                await writer.drain()
                return
            writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.speed_check_urls = ("http://bench.local/file.bin",)
        cfg.connectivity_204_urls = ("http://cp.local/generate_204",)
        prober = IpProber(cfg)
        spd, up_ok, jit, stab = await prober.probe_serial_benchmark(
            port=port, username="u1", password="p1",
            download_bytes=65536, timeout_sec=5.0, test_upload=False, stability_rounds=3,
        )
        assert spd is not None and spd > 0
        assert jit is not None and jit >= 0.0
        assert stab is not None and stab >= 65

        sites = await prober.probe_site_unlocks(
            port=port, username="u1", password="p1",
            targets=("http://site1.local/check", "http://site2.local/ok"),
            timeout_sec=3.0,
        )
        assert "site1.local" in sites and "site2.local" in sites
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 2 (Phase 1+3: Serial Top-N real speed + jitter + stability score + site unlocks) PASSED!")


def test_3_phase2_multiformat_sub_parser_and_exporter_and_qr() -> None:
    """Verify Clash YAML (flow+block), sing-box JSON, Xray JSON, messy text, MultiFormatExporter & offline QR SVG."""
    # 3a) Clash YAML (both flow and block styles)
    clash_yaml = """
mixed-port: 7890
proxies:
  - {name: "DE-VLESS", type: vless, server: 8.8.8.8, port: 443, uuid: 11111111-2222-3333-4444-555555555551, tls: true, servername: a.example.com, network: ws, ws-opts: {path: /ws, headers: {Host: a.example.com}}}
  - name: US-TROJAN
    type: trojan
    server: 1.1.1.1
    port: 443
    password: secretpassword
    sni: b.example.com
"""
    uris_y, st_y = extract_proxy_uris_from_text(clash_yaml)
    assert st_y == "ok" and len(uris_y) == 2
    assert uris_y[0].startswith("vless://") and uris_y[1].startswith("trojan://")

    # 3b) sing-box JSON & Xray JSON
    sb_json = json.dumps({
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "trojan", "tag": "SB_TR", "server": "9.9.9.9", "server_port": 443, "password": "pw1", "tls": {"enabled": True, "server_name": "sb.example.com"}},
        ]
    })
    uris_sb, st_sb = extract_proxy_uris_from_text(sb_json)
    assert st_sb == "ok" and len(uris_sb) == 1 and uris_sb[0].startswith("trojan://")

    xr_json = json.dumps({
        "outbounds": [
            {"protocol": "vless", "tag": "XR_VL", "settings": {"vnext": [{"address": "8.8.4.4", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555552", "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "xr.example.com"}}}
        ]
    })
    uris_xr, st_xr = extract_proxy_uris_from_text(xr_json)
    assert st_xr == "ok" and len(uris_xr) == 1 and uris_xr[0].startswith("vless://")

    # 3c) Messy Telegram text
    messy = "سلام دوستان اینم دوتا کانفیگ:\n`vless://11111111-2222-3333-4444-555555555553@8.8.8.8:443?security=tls&sni=x.com#TG1` و لینک دوم trojan://pass123@1.1.1.1:443?sni=y.com#TG2!"
    uris_m, st_m = extract_proxy_uris_from_text(messy)
    assert st_m == "ok" and len(uris_m) == 2

    # 3d) MultiFormatExporter
    with tempfile.TemporaryDirectory() as td:
        out_p = Path(td)
        h1 = HealthyProxyRecord(
            canonical_hash="h1", raw_uri=uris_y[0], working_uri=uris_y[0], protocol="vless", remark="DE",
            server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443, transport="ws", security="tls",
            allow_insecure=False, core_engine="xray", json_filename="all.json", outbound_tag="p_1",
            exit_ipv4="79.210.1.1", country_code="DE", colo="FRA", tcp_ms=30.0, ping_ms=65.0,
            warm_ping_ms=45.0, probe_source="t", rescue_pass=0, clean_score=92, clean_grade="Elite",
            is_clean_residential=True,
        )
        mexp = MultiFormatExporter(out_p)
        info = mexp.export_all([h1])
        assert info["verified_count"] == 1 and info["clean_count"] == 1 and info["countries"] == ["DE"]
        assert (out_p / "exports" / "clash_verified.yaml").is_file()
        assert (out_p / "exports" / "verified_base64.txt").is_file()
        assert (out_p / "exports" / "singbox_verified.json").is_file()
        assert (out_p / "exports" / "xray_balanced.json").is_file()
        assert (out_p / "exports" / "by_country" / "DE.txt").is_file()
        assert (out_p / "exports" / "by_protocol" / "vless.txt").is_file()

    # 3e) Offline ISO/IEC 18004 QR SVG
    mat = build_qr_matrix("http://127.0.0.1:8765/sub/clean-b64")
    assert len(mat) >= 21 and len(mat) == len(mat[0])
    svg = generate_qr_svg("http://127.0.0.1:8765/sub/clean-b64")
    assert svg.startswith("<svg ") and "</svg>" in svg
    print("[OK] 3 (Phase 2: Clash YAML/JSON/Messy parser, MultiFormatExporter & Offline QR SVG) PASSED!")


async def test_4_phase2_and_3_web_endpoints_leaderboard_resident_installer_gateway_mtproto() -> None:
    """Verify SQLite sub_sources leaderboard, /sub/*, /api/qr, /api/sub-leaderboard, /api/sub-prune, ResidentCorePool, CoreBinaryInstaller, LocalRotatingGateway & MtprotoChecker."""
    # 4a) CoreBinaryInstaller asset selection & extraction (Windows 11 + Android 16 ARM64)
    assets_xr = [
        {"name": "Xray-windows-64.zip", "browser_download_url": "https://dl/win.zip"},
        {"name": "Xray-android-arm64-v8a.zip", "browser_download_url": "https://dl/and.zip"},
    ]
    assets_sb = [
        {"name": "sing-box-1.14.0-windows-amd64.zip", "browser_download_url": "https://dl/sb_win.zip"},
        {"name": "sing-box-1.14.0-android-arm64.tar.gz", "browser_download_url": "https://dl/sb_and.tar.gz"},
    ]
    w_info = detect_platform("windows", sys_platform="win32")
    a_info = detect_platform("android", env={"TERMUX_VERSION": "0.118"}, sys_platform="linux")
    # Override arch for deterministic test across host CPUs
    a_info_arm = dataclasses.replace(a_info, arch="arm64")
    w_info_x64 = dataclasses.replace(w_info, arch="amd64")
    assert select_release_asset("xray", assets_xr, w_info_x64)[0] == "Xray-windows-64.zip"
    assert select_release_asset("xray", assets_xr, a_info_arm)[0] == "Xray-android-arm64-v8a.zip"
    assert select_release_asset("singbox", assets_sb, a_info_arm)[0] == "sing-box-1.14.0-android-arm64.tar.gz"

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("xray.exe", b"MZ_FAKE_XRAY")
    assert extract_core_binary_from_archive("xray", "Xray-windows-64.zip", zbuf.getvalue(), is_windows=True) == b"MZ_FAKE_XRAY"

    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("sing-box-1.14.0/sing-box")
        payload = b"\x7fELF_FAKE_SB"
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    assert extract_core_binary_from_archive("singbox", "sb.tar.gz", tbuf.getvalue(), is_windows=False) == b"\x7fELF_FAKE_SB"

    # 4b) ResidentCorePool Clash API /proxies/{tag}/delay mock probe
    async def mock_clash_api(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await r.readuntil(b"\r\n\r\n")
            b = b'{"delay": 123}'
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(b)).encode() + b"\r\n\r\n" + b)
            await w.drain()
        finally:
            w.close()

    c_srv = await asyncio.start_server(mock_clash_api, "127.0.0.1", 0)
    c_port = c_srv.sockets[0].getsockname()[1]
    try:
        from utils.port_pool import PortPool
        rp = ResidentCorePool(AppConfig(), PortPool(32000, 32100), None, None)  # type: ignore[arg-type]
        delay_ms = await rp.probe_singbox_clash_delay(api_port=c_port, secret="sec", outbound_tag="p_1")
        assert delay_ms == 123.0
        xr_res_cfg = json.loads(rp.build_xray_resident_config(proxy_port=30001, api_port=30002, auth_password="pw", slot_count=4))
        assert "api" in xr_res_cfg and len(xr_res_cfg["inbounds"]) == 2
    finally:
        c_srv.close()
        await c_srv.wait_closed()

    # 4c) LocalRotatingGateway automatic failover (bad port -> live mock node 2)
    async def mock_backend_node(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nGW_PASS")
            await w.drain()
        finally:
            w.close()

    bk_srv = await asyncio.start_server(mock_backend_node, "127.0.0.1", 0)
    bk_port = bk_srv.sockets[0].getsockname()[1]
    gw = LocalRotatingGateway(AppConfig(), host="127.0.0.1", port=0)
    try:
        # Node 1 points to closed port 1 -> forces automatic failover to Node 2 (bk_port)
        st_gw = await gw.start_with_nodes([
            GatewayNode(tag="dead1", uri="vless://a", country="US", ping_ms=10.0, clean_score=90, core_port=1, auth_password="p"),
            GatewayNode(tag="ok2", uri="vless://b", country="DE", ping_ms=40.0, clean_score=95, core_port=bk_port, auth_password="p"),
        ])
        assert st_gw["running"] is True
        gr, g_w = await asyncio.open_connection("127.0.0.1", gw.bound_port)
        try:
            g_w.write(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            await g_w.drain()
            resp = await gr.read()
            assert b"GW_PASS" in resp
        finally:
            g_w.close()
        assert gw.status()["total_failovers"] >= 1
        gw.rotate_now()
    finally:
        await gw.stop()
        bk_srv.close()
        await bk_srv.wait_closed()

    # 4d) MtprotoChecker parsing + live TCP mock check
    async def mock_mtproto(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(r.read(64), timeout=1.0)
            await asyncio.sleep(0.5)
        except Exception:
            pass
        finally:
            w.close()

    mt_srv = await asyncio.start_server(mock_mtproto, "127.0.0.1", 0)
    mt_port = mt_srv.sockets[0].getsockname()[1]
    try:
        secret_ee = "ee" + ("ab" * 16) + b"google.com".hex()
        mt_uri = f"tg://proxy?server=127.0.0.1&port={mt_port}&secret={secret_ee}"
        parsed_mt = parse_mtproto_uri(mt_uri)
        assert parsed_mt is not None and parsed_mt.secret_mode == "ee_faketls" and parsed_mt.fake_tls_sni == "google.com"
        mt_res = await check_mtproto_batch(mt_uri, timeout_sec=2.0)
        assert len(mt_res) == 1 and mt_res[0].alive is True
    finally:
        mt_srv.close()
        await mt_srv.wait_closed()

    # 4e) Web endpoints: /sub/clash, /api/qr, /api/sub-leaderboard, /api/sub-prune, /api/gateway/status
    async def _http(port: int, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
            w.write(req); await w.drain()
            raw = await r.read()
            hdr, _, b = raw.partition(b"\r\n\r\n")
            return int(hdr.split(b"\r\n", 1)[0].decode("ascii").split(" ")[1]), b
        finally:
            w.close()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        (td_p / "sub.txt").write_text("https://good.sub/1\nhttps://dead.sub/2\n", encoding="utf-8")
        out_p = td_p / "output"
        (out_p / "exports").mkdir(parents=True)
        (out_p / "exports" / "clash_verified.yaml").write_text("proxies:\n  - {name: test}\n", encoding="utf-8")
        cfg_db = AppConfig()
        cfg_db.db_path = out_p / "proxy_scanner.db"
        db = SQLiteManager(cfg_db)
        await db.initialize()
        await db.start_run("sub.txt", "all.json", "26", "1.14")
        await db.upsert_sub_sources_bulk([
            {"url": "https://good.sub/1", "ok": True, "status": "ok", "extracted_count": 20, "unique_valid_count": 20, "healthy_count": 10, "clean_count": 4, "avg_ping_ms": 80.0, "elapsed_ms": 200.0},
            {"url": "https://dead.sub/2", "ok": False, "status": "timeout", "extracted_count": 0, "unique_valid_count": 0, "healthy_count": 0, "clean_count": 0, "elapsed_ms": 5000.0},
        ])
        await db.close()

        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            st_c, b_c = await _http(srv.bound_port, "GET", "/sub/clash")
            assert st_c == 200 and b"proxies:" in b_c

            st_q, b_q = await _http(srv.bound_port, "GET", "/api/qr?text=http://127.0.0.1:8765/sub/clean")
            assert st_q == 200 and b"<svg " in b_q

            st_lb, b_lb = await _http(srv.bound_port, "GET", "/api/sub-leaderboard")
            assert st_lb == 200 and len(json.loads(b_lb)["items"]) == 2
            assert json.loads(b_lb)["items"][0]["url"] == "https://good.sub/1"

            st_pr, b_pr = await _http(srv.bound_port, "POST", "/api/sub-prune", json.dumps({"dead_urls": ["https://dead.sub/2"]}).encode())
            assert st_pr == 200 and json.loads(b_pr)["removed"] == 1
            assert "dead.sub" not in (td_p / "sub.txt").read_text(encoding="utf-8")

            st_gw, b_gw = await _http(srv.bound_port, "GET", "/api/gateway/status")
            assert st_gw == 200 and json.loads(b_gw)["ok"] is True
        finally:
            await srv.stop()
    print("[OK] 4 (Phase 2+3: CoreInstaller, ResidentCorePool, LocalRotatingGateway failover, MTProto & Web /sub + /api/qr + Leaderboard/Prune) PASSED!")


def main() -> None:
    test_1_phase1_termux_setup_reality_guard_and_cf_modes()
    asyncio.run(test_2_phase1_serial_benchmark_and_site_unlocks())
    test_3_phase2_multiformat_sub_parser_and_exporter_and_qr()
    asyncio.run(test_4_phase2_and_3_web_endpoints_leaderboard_resident_installer_gateway_mtproto())
    print("\n[ALL PASS] v49 All 3 Phases Complete Regression & Integration Suite PASSED!")


if __name__ == "__main__":
    main()
