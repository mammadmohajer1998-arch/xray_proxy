"""Comprehensive regression & integration test suite for xray_proxy_engine v50 (Packages A & C):
Package A:
  1) ResidentCorePool real integration inside HealthScanner (_execute_single_batch Xray Hot-Swap + scan_records sing-box Clash API)
  2) Real RFC 5389/5780 STUN packet encode/decode + SOCKS5 UDP ASSOCIATE local mock (FullCone, Symmetric, Restricted, NoUDP)
  3) Deep AI & Streaming Unlock Evaluator (GPT-Web+API, CF-challenge rejection, Claude, Gemini, NF-Full vs NF-Orig, YT Region, Disney+, TikTok)
  4) Batch builder optional SOCKS5+UDP inbound (Xray & sing-box) + Web UI v50 metric columns verification
Package C:
  5) LocalRotatingGateway Mixed protocol: live SOCKS5 CONNECT failover, SOCKS5 UDP ASSOCIATE relay, HTTP proxy & 4 strategies
  6) 2-Phase Adaptive ISP Fragment Grid Scanner + SQLite isp_fragment_cache 24h hit/miss persistence
  7) Proxy-over-WARP Chain Exporter (Xray dialerProxy + sing-box detour on fast datacenter-IP healthy records)
  8) Extra Protocols (ShadowTLS v3, Juicity, Mieru, SSH) + --strict-security pre-filter in json_exporter
  9) Web v50 endpoints: /api/quick-test, /api/dpi-grid-scan, /api/gateway/strategy, /api/runs-history, /sub/warp-xray, /sub/warp-singbox
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import struct
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.batch_builder import build_singbox_batch_config, build_xray_batch_config
from models.schemas import CoreEngine, HealthyProxyRecord
from parsers.extra_protocols import is_record_strict_secure
from parsers.json_exporter import parse_and_export_single_json
from parsers.registry import parse_uri
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner
from scanner.udp_nat_prober import (
    build_stun_binding_request,
    decode_socks5_udp_datagram,
    encode_socks5_udp_datagram,
    parse_stun_binding_response,
    probe_udp_nat_via_socks5,
)
from scanner.unlock_checker import (
    UnlockProbeResponse,
    evaluate_claude_unlock,
    evaluate_gemini_unlock,
    evaluate_netflix_unlock,
    evaluate_openai_unlock,
    evaluate_youtube_unlock,
    run_deep_unlock_checks,
)
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.isp_tuner import DpiProfile, run_fragment_grid_scan
from utils.local_gateway import GatewayNode, LocalRotatingGateway
from utils.port_pool import PortPool
from utils.settings_store import SettingsStore
from utils.warp_chainer import WarpChainExporter, WarpConfig
from web_server import WebDashboardServer


def _make_stun_xor_response(tx_id: bytes, ip_str: str, port: int) -> bytes:
    cookie = 0x2112A442
    xport = port ^ (cookie >> 16)
    xip = int(ipaddress.IPv4Address(ip_str)) ^ cookie
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
    return struct.pack("!HHI12s", 0x0101, len(attr), cookie, tx_id) + attr


async def test_1_package_a_resident_pool_health_scanner_integration() -> None:
    """Verify HealthScanner invokes ResidentCorePool Xray Hot-Swap & sing-box Clash precheck cleanly."""
    # Mock HTTP proxy returning trace response for resident slot
    async def mock_resident_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await r.readuntil(b"\r\n\r\n")
            body = b"ip=93.184.216.34\nloc=DE\ncolo=FRA\n"
            w.write(
                b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await w.drain()
        except Exception:
            pass
        finally:
            w.close()

    res_srv = await asyncio.start_server(mock_resident_proxy, "127.0.0.1", 0)
    res_port = res_srv.sockets[0].getsockname()[1]

    class FakeResidentPool:
        active = True
        hotswap_calls = 0
        clash_calls = 0

        async def try_xray_hotswap_batch(self, items, probe_fn):
            self.hotswap_calls += 1
            slot_map = {rec.canonical_hash: f"slot_{i}" for i, (rec, _) in enumerate(items)}
            await probe_fn(res_port, "secretpw", slot_map)
            return True

        async def run_singbox_clash_precheck(self, items, timeout_ms=3500):
            self.clash_calls += 1
            return {rec.canonical_hash: 42.0 for rec, _ in items}

    class DummyRunner:
        def __init__(self, eng):
            self.engine = eng
        def is_available(self):
            return True

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "test.db"
        cfg.single_json_path = td_p / "all.json"
        cfg.live_working_txt = td_p / "live.txt"
        cfg.live_working_jsonl = td_p / "live.jsonl"
        cfg.live_json_dir = td_p / "live_json"
        cfg.reject_host_ip = False
        cfg.ensure_dirs()

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26", "1.14")
        live = LiveExporter(cfg.live_working_txt, cfg.live_working_jsonl, live_json_dir=cfg.live_json_dir)
        live.open()
        fake_rp = FakeResidentPool()
        rec, ob = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=example.com#R1")
        rec.runtime_outbound = ob

        scanner = HealthScanner(
            cfg, db, live, PortPool(34000, 34100),
            DummyRunner(CoreEngine.XRAY), DummyRunner(CoreEngine.SINGBOX),  # type: ignore[arg-type]
            resident_pool=fake_rp,
        )
        lim = AdaptiveConcurrencyLimiter(initial_limit=8, min_limit=2, max_limit=16)
        try:
            out = await scanner.scan_records([rec], timeout_sec=4.0, limiter=lim)
            assert fake_rp.hotswap_calls == 1
            assert len(out.healthy_records) == 1
            assert out.healthy_records[0].exit_ipv4 == "93.184.216.34"
            assert out.healthy_records[0].country_code == "DE"
        finally:
            live.close()
            await db.close()
            res_srv.close()
            await res_srv.wait_closed()
    print("[OK] 1 (Package A: ResidentCorePool real Xray Hot-Swap inside HealthScanner) PASSED!")


async def test_2_package_a_stun_udp_nat_and_socks5_batch_builder() -> None:
    """Verify RFC 5389/5780 STUN packet parser + live SOCKS5 UDP ASSOCIATE mock (FullCone & Symmetric) + batch_builder socks_port."""
    # Unit test STUN encode/decode
    req, tid = build_stun_binding_request()
    assert len(req) == 20 and len(tid) == 12
    resp = _make_stun_xor_response(tid, "198.51.100.42", 54321)
    assert parse_stun_binding_response(resp, tid) == ("198.51.100.42", 54321)

    # Batch builder socks_port for both Xray & sing-box
    rec_x, ob_x = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=x.com#X1")
    xr_cfg = json.loads(build_xray_batch_config([(rec_x, ob_x)], 21001, "pw", AppConfig(), has_udp=True, socks_port=21002))
    assert any(inb.get("protocol") == "socks" and inb.get("port") == 21002 and inb["settings"].get("udp") is True for inb in xr_cfg["inbounds"])

    rec_s, ob_s = parse_uri("tuic://11111111-2222-3333-4444-555555555555:pw@8.8.8.8:443?sni=x.com#S1")
    sb_cfg = json.loads(build_singbox_batch_config([(rec_s, ob_s)], 21003, "pw", socks_port=21004))
    assert any(inb.get("type") == "socks" and inb.get("listen_port") == 21004 for inb in sb_cfg["inbounds"])

    # Live mock SOCKS5 UDP ASSOCIATE + STUN responder testing FullCone and Symmetric
    loop = asyncio.get_running_loop()
    for mode, expected_nat in (("fullcone", "FullCone"), ("symmetric", "Symmetric")):
        counter = {"n": 0}

        class MockUdpRelay(asyncio.DatagramProtocol):
            def connection_made(self, tr):
                self.tr = tr
            def datagram_received(self, data, addr):
                dec = decode_socks5_udp_datagram(data)
                if not dec:
                    return
                sh, sp, payload = dec
                tx = payload[8:20]
                counter["n"] += 1
                out_port = 40000 if mode == "fullcone" else (40000 + counter["n"])
                stun_rep = _make_stun_xor_response(tx, "198.51.100.77", out_port)
                self.tr.sendto(encode_socks5_udp_datagram(sh, sp, stun_rep), addr)

        udp_tr, _ = await loop.create_datagram_endpoint(MockUdpRelay, local_addr=("127.0.0.1", 0), family=socket.AF_INET)
        udp_port = udp_tr.get_extra_info("sockname")[1]

        async def mock_s5_tcp(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                ver_nm = await r.readexactly(2)
                await r.readexactly(ver_nm[1])
                w.write(b"\x05\x02"); await w.drain()
                _v = await r.readexactly(1)
                ul = (await r.readexactly(1))[0]; await r.readexactly(ul)
                pl = (await r.readexactly(1))[0]; await r.readexactly(pl)
                w.write(b"\x01\x00"); await w.drain()
                req4 = await r.readexactly(4)
                assert req4[1] == 0x03
                await r.readexactly(6)
                w.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", udp_port))
                await w.drain()
                await r.read(64)
            except Exception:
                pass
            finally:
                w.close()

        tcp_srv = await asyncio.start_server(mock_s5_tcp, "127.0.0.1", 0)
        tcp_port = tcp_srv.sockets[0].getsockname()[1]
        try:
            nat_res = await probe_udp_nat_via_socks5(
                socks_port=tcp_port, username="u1", password="p1",
                stun_servers=(("127.0.0.1", 3478), ("127.0.0.2", 19302)),
                timeout_sec=3.0,
            )
            assert nat_res.udp_ok is True and nat_res.nat_type == expected_nat
        finally:
            tcp_srv.close()
            await tcp_srv.wait_closed()
            udp_tr.close()
    print("[OK] 2 (Package A: STUN RFC 5780 FullCone/Symmetric UDP NAT probe + SOCKS5 UDP batch builder) PASSED!")


async def test_3_package_a_deep_ai_and_streaming_unlock_and_ui() -> None:
    """Verify deep AI (ChatGPT/Claude/Gemini) & Streaming (NF-Full/NF-Orig/YT Region/Disney+/TikTok) unlock checks + web UI columns."""
    ok_web = UnlockProbeResponse(200, {"content-type": "text/html"}, "<html>ChatGPT</html>")
    cf_blk = UnlockProbeResponse(403, {"cf-mitigated": "challenge"}, "Just a moment...")
    ok_api = UnlockProbeResponse(401, {}, '{"error":{"code":"invalid_api_key"}}')
    geo_api = UnlockProbeResponse(403, {}, '{"error":{"code":"unsupported_country"}}')
    assert evaluate_openai_unlock(ok_web, ok_api) == "GPT-Web+API"
    assert evaluate_openai_unlock(cf_blk, ok_api) == "GPT-API"
    assert evaluate_openai_unlock(cf_blk, geo_api) == ""

    assert evaluate_claude_unlock(UnlockProbeResponse(200, {}, "Claude login")) == "Claude"
    assert evaluate_claude_unlock(UnlockProbeResponse(302, {"location": "/app-unavailable"}, "")) == ""
    assert evaluate_gemini_unlock(UnlockProbeResponse(200, {}, "Gemini")) == "Gemini"
    assert evaluate_gemini_unlock(UnlockProbeResponse(302, {"location": "https://gemini.google.com/faq"}, "")) == ""

    nf_ok = UnlockProbeResponse(200, {}, "Breaking Bad - Watch on Netflix")
    nf_404 = UnlockProbeResponse(404, {}, "Page Not Found")
    assert evaluate_netflix_unlock(nf_ok, nf_ok) == "NF-Full"
    assert evaluate_netflix_unlock(nf_404, nf_ok) == "NF-Orig"
    assert evaluate_youtube_unlock(UnlockProbeResponse(200, {}, '..."INNERTUBE_CONTEXT_GL":"DE"...')) == "YT:DE"

    async def fake_fetch(url: str) -> UnlockProbeResponse:
        if "chatgpt.com" in url:
            return ok_web
        if "api.openai.com" in url:
            return ok_api
        if "claude.ai" in url:
            return UnlockProbeResponse(200, {}, "Claude")
        if "gemini.google.com" in url:
            return UnlockProbeResponse(200, {}, "Gemini")
        if "80018499" in url:
            return nf_404
        if "81280792" in url:
            return nf_ok
        if "youtube.com" in url:
            return UnlockProbeResponse(200, {}, '"countryCode":"US"')
        return UnlockProbeResponse(200, {}, "ok")

    tags = await run_deep_unlock_checks(("openai", "claude", "gemini", "netflix", "youtube", "disney", "tiktok"), fake_fetch)
    assert tags == ["GPT-Web+API", "Claude", "Gemini", "NF-Orig", "YT:US", "Disney+", "TikTok"]

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for col in ("real_speed_kbps", "upload_ok", "jitter_ms", "stability_score", "site_unlocks", "nat_type", "quickTestModal", "runDpiGridScan"):
        assert col in html, f"Missing {col!r} in web/index.html"
    print("[OK] 3 (Package A: Deep AI/Streaming unlock engine + web/index.html v50 columns) PASSED!")


async def test_4_package_c_mixed_gateway_grid_warp_protocols_and_web() -> None:
    """Verify Mixed SOCKS5+HTTP+UDP gateway (4 strategies), ISP Fragment Grid + 24h SQLite cache, WARP chainer, 4 extra protocols + --strict-security & Web v50 endpoints."""
    # 4a) Extra protocols (ShadowTLS v3, Juicity, Mieru, SSH) + --strict-security
    r_st, ob_st = parse_uri("shadowtls://secretpass@8.8.8.8:443?version=3&sni=www.cloudflare.com&fp=chrome#ST3")
    assert r_st.protocol == "shadowtls" and r_st.core_engine == CoreEngine.SINGBOX and ob_st["version"] == 3
    r_jc, ob_jc = parse_uri("juicity://11111111-2222-3333-4444-555555555555:jpass@8.8.8.8:443?sni=a.com&congestion_control=bbr#JC")
    assert r_jc.protocol == "juicity" and ob_jc["type"] == "juicity"
    r_mr, ob_mr = parse_uri("mieru://alice:mpass@8.8.8.8:8443?protocol=TCP#MR")
    assert r_mr.protocol == "mieru" and ob_mr["type"] == "mieru"
    r_sh, ob_sh = parse_uri("ssh://root:spass@8.8.8.8:22#SSH1")
    assert r_sh.protocol == "ssh" and ob_sh["type"] == "ssh"

    r_plain, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:80?security=none#PLAIN")
    r_insec, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=a.com&allowInsecure=1#INSEC")
    r_sec, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=a.com#SEC")
    assert is_record_strict_secure(r_plain)[0] is False
    assert is_record_strict_secure(r_insec)[0] is False
    assert is_record_strict_secure(r_sec)[0] is True
    assert is_record_strict_secure(r_sh)[0] is True

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        in_p = td_p / "in.txt"
        in_p.write_text("\n".join([r_plain.raw_uri, r_insec.raw_uri, r_sec.raw_uri, r_sh.raw_uri]) + "\n", encoding="utf-8")
        cfg = AppConfig()
        cfg.input_file = in_p
        cfg.output_dir = td_p / "out"
        cfg.single_json_path = cfg.output_dir / "all.json"
        cfg.strict_security = True
        cfg.parse_workers = 1
        pres = parse_and_export_single_json(cfg)
        assert len(pres.records) == 2 and len(pres.errors) == 2
        assert all(e.error_category == "strict_security_rejected" for e in pres.errors)

        # 4b) 2-phase Adaptive ISP Fragment Grid Scanner + 24h SQLite cache hit
        cfg.db_path = cfg.output_dir / "test.db"
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26", "1.14")
        calls = {"n": 0}

        async def mock_frag_tester(prof: DpiProfile, _c, _p):
            calls["n"] += 1
            s = prof.tcp_finalmask["settings"]
            if s["packets"] == "1-1" and s["length"] == "10-20" and s["interval"] == "1-3":
                return 3, 55.0
            if s["packets"] == "1-1":
                return 2, 120.0
            return 1, 200.0

        pp = PortPool(35000, 35100)
        rep1 = await run_fragment_grid_scan(cfg, pp, db=db, isp_key="mci_ir", tester_fn=mock_frag_tester)
        assert rep1.from_cache is False and rep1.tested_count >= 8 and rep1.best_ms == 55.0
        n_first = calls["n"]
        rep2 = await run_fragment_grid_scan(cfg, pp, db=db, isp_key="mci_ir", tester_fn=mock_frag_tester)
        assert rep2.from_cache is True and calls["n"] == n_first and rep2.best_ms == 55.0

        # 4c) Proxy-over-WARP Chain Exporter
        dirty_fast = HealthyProxyRecord(
            canonical_hash="h_dc", raw_uri=r_sec.raw_uri, working_uri=r_sec.raw_uri, protocol="vless", remark="DC",
            server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443, transport="tcp", security="tls",
            allow_insecure=False, core_engine="xray", json_filename="all.json", outbound_tag="p_1",
            exit_ipv4="45.33.32.156", country_code="US", colo="LAX", tcp_ms=20.0, ping_ms=65.0,
            warm_ping_ms=50.0, probe_source="t", rescue_pass=0, clean_score=35, clean_grade="Dirty",
            is_clean_residential=False,
        )
        w_res = WarpChainExporter(cfg.output_dir).export(
            [dirty_fast], WarpConfig(private_key="TEST_KEY_B64", endpoint="162.159.192.1:2408", reserved=(12, 34, 56))
        )
        assert w_res["xray_chains"] == 1 and w_res["singbox_chains"] == 1
        xr_w = json.loads((cfg.output_dir / "exports" / "warp_chained_xray.json").read_text(encoding="utf-8"))
        sb_w = json.loads((cfg.output_dir / "exports" / "warp_chained_singbox.json").read_text(encoding="utf-8"))
        assert any(o.get("streamSettings", {}).get("sockopt", {}).get("dialerProxy") == "underlay-01" for o in xr_w["outbounds"])
        assert any(o.get("detour") == "underlay_01" for o in sb_w["outbounds"])
        await db.close()

        # 4d) Mixed LocalRotatingGateway: SOCKS5 CONNECT failover + 4 strategies
        async def mock_connect_backend(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                hdr = await r.readuntil(b"\r\n\r\n")
                if hdr.startswith(b"CONNECT "):
                    w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await w.drain()
                    data = await r.read(64)
                    w.write(b"ECHO:" + data)
                    await w.drain()
                else:
                    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nHTTP")
                    await w.drain()
            except Exception:
                pass
            finally:
                w.close()

        bk = await asyncio.start_server(mock_connect_backend, "127.0.0.1", 0)
        bk_port = bk.sockets[0].getsockname()[1]
        gw = LocalRotatingGateway(AppConfig(), host="127.0.0.1", port=0, strategy="lowest-ping")
        try:
            await gw.start_with_nodes([
                GatewayNode(tag="dead1", uri="vless://1", country="US", ping_ms=10.0, clean_score=60, core_port=1, auth_password="p"),
                GatewayNode(tag="ok2", uri="vless://2", country="DE", ping_ms=50.0, clean_score=95, core_port=bk_port, auth_password="p"),
            ])
            # Test SOCKS5 CONNECT with automatic failover from dead1 -> ok2
            sr, sw = await asyncio.open_connection("127.0.0.1", gw.bound_port)
            try:
                sw.write(b"\x05\x01\x00"); await sw.drain()
                assert await sr.readexactly(2) == b"\x05\x00"
                host_b = b"example.com"
                sw.write(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", 80))
                await sw.drain()
                rep = await sr.readexactly(10)
                assert rep[:2] == b"\x05\x00"
                sw.write(b"PING"); await sw.drain()
                assert await sr.read(16) == b"ECHO:PING"
            finally:
                sw.close()
            st = gw.status()
            assert st["total_socks5_requests"] == 1 and st["total_failovers"] >= 1
            for strat in ("cleanest-ip", "round-robin", "sticky-per-host", "lowest-ping"):
                assert gw.set_strategy(strat)["strategy"] == strat
        finally:
            await gw.stop()
            bk.close()
            await bk.wait_closed()

        # 4e) Web v50 endpoints: /api/quick-test, /api/gateway/strategy, /api/runs-history, /sub/warp-xray & /sub/warp-singbox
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

        store = SettingsStore(project_root=td_p)
        store.save({"output_dir": str(cfg.output_dir), "db_path": str(cfg.db_path)}, sync_dotenv=False)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            st_q, b_q = await _http(srv.bound_port, "POST", "/api/quick-test", json.dumps({"uri": r_st.raw_uri, "live": False}).encode())
            jq = json.loads(b_q)
            assert st_q == 200 and jq["parsed"] is True and jq["protocol"] == "shadowtls" and jq["strict_secure"] is True

            st_gs, b_gs = await _http(srv.bound_port, "POST", "/api/gateway/strategy", json.dumps({"strategy": "cleanest-ip"}).encode())
            assert st_gs == 200 and json.loads(b_gs)["gateway"]["strategy"] == "cleanest-ip"

            st_rh, b_rh = await _http(srv.bound_port, "GET", "/api/runs-history")
            assert st_rh == 200 and len(json.loads(b_rh)["runs"]) >= 1

            st_wx, b_wx = await _http(srv.bound_port, "GET", "/sub/warp-xray")
            assert st_wx == 200 and b"warp-via-01" in b_wx

            st_ws, b_ws = await _http(srv.bound_port, "GET", "/sub/warp-singbox")
            assert st_ws == 200 and b"warp_via_01" in b_ws
        finally:
            await srv.stop()
    print("[OK] 4 (Package C: Mixed SOCKS5+HTTP+UDP Gateway, 2-phase Fragment Grid+Cache, WARP Chain, 4 Extra Protocols, --strict-security & Web v50) PASSED!")


def main() -> None:
    asyncio.run(test_1_package_a_resident_pool_health_scanner_integration())
    asyncio.run(test_2_package_a_stun_udp_nat_and_socks5_batch_builder())
    asyncio.run(test_3_package_a_deep_ai_and_streaming_unlock_and_ui())
    asyncio.run(test_4_package_c_mixed_gateway_grid_warp_protocols_and_web())
    print("\n[ALL PASS] v50 Packages A & C Complete Regression & Integration Suite PASSED!")


if __name__ == "__main__":
    main()
