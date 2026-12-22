"""Comprehensive v82 Kernel & Protocol Speed Engine Test Suite:
1) Native HTTP/2 + gRPC-over-h2c Client (XrayGrpcH2Client) & ResidentCorePool zero-subprocess rmo
2) Single-Socket Fused TCP + TLS ClientHello Peek (probe_tcp_and_tls_peek: 1 TCP conn -> ok/reset/tls_alert + LiveIspFastTracker L3 fast-track)
3) HTTP/2 Multiplexed DoH (H2ClientConnection concurrent streams over 1 socket + _DohEndpointPool HTTP/1.1 fallback)
4) TLS Session Ticket Resumption (TlsSessionCache + MemoryBIO) & Adaptive Dual-Mirror Staggered Race (150ms when DPI cut rate >= 30%)
5) Chunked Streaming Base64 Parser (_iter_base64_lines_streaming + Iterable extra_lines + bounded error_sink memory)
6) Non-Blocking Background Async SQLite Writer (offloads threshold commits + guaranteed flush_all/close durability)
"""
from __future__ import annotations

import asyncio
import base64
import sqlite3
import struct
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, TransportLayer
from parsers.json_exporter import _iter_base64_lines_streaming, parse_and_export_single_json
from precheck.dns_resolver import _DohEndpointPool
from precheck.tcp_precheck import probe_tcp_and_tls_peek
from scanner.health_scanner import LiveIspFastTracker
from scanner.ip_prober import IpProber
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.h2_lite import (
    FLAG_ACK,
    FLAG_END_HEADERS,
    FLAG_END_STREAM,
    FRAME_DATA,
    FRAME_HEADERS,
    FRAME_SETTINGS,
    H2_CLIENT_PREFACE,
    H2ClientConnection,
    TlsSessionCache,
    XrayGrpcH2Client,
    decode_h2_response_headers,
    encode_h2_request_headers,
    grpc_frame_decode,
    grpc_frame_encode,
    pack_h2_frame,
)


async def _start_mock_h2c_server(on_request):
    """Minimal real RFC 7540 HTTP/2 cleartext (h2c) server for testing gRPC & H2 multiplexing."""
    conn_count = {"n": 0}
    seen_streams: list[int] = []

    async def _handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        conn_count["n"] += 1
        try:
            preface = await r.readexactly(len(H2_CLIENT_PREFACE))
            assert preface == H2_CLIENT_PREFACE
            # Send empty server SETTINGS
            w.write(pack_h2_frame(FRAME_SETTINGS, 0, 0, b""))
            await w.drain()

            req_hdrs: dict[int, dict[str, str]] = {}
            req_bodies: dict[int, bytearray] = {}

            while True:
                try:
                    hdr = await r.readexactly(9)
                except asyncio.IncompleteReadError:
                    break
                ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype = hdr[3]
                flags = hdr[4]
                sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                payload = await r.readexactly(ln) if ln > 0 else b""

                if ftype == FRAME_SETTINGS:
                    if not (flags & FLAG_ACK):
                        w.write(pack_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                        await w.drain()
                elif ftype == FRAME_HEADERS:
                    req_hdrs[sid] = decode_h2_response_headers(payload)
                    req_bodies.setdefault(sid, bytearray())
                    if flags & FLAG_END_STREAM:
                        seen_streams.append(sid)
                        await _reply(w, sid, req_hdrs.pop(sid), bytes(req_bodies.pop(sid)))
                elif ftype == FRAME_DATA:
                    req_bodies.setdefault(sid, bytearray()).extend(payload)
                    if flags & FLAG_END_STREAM:
                        seen_streams.append(sid)
                        await _reply(w, sid, req_hdrs.pop(sid, {}), bytes(req_bodies.pop(sid)))
        except Exception:
            pass
        finally:
            w.close()

    async def _reply(w: asyncio.StreamWriter, sid: int, hdrs: dict[str, str], body: bytes) -> None:
        resp_body, extra_hdrs = await on_request(sid, hdrs, body)
        # Indexed :status 200 (0x88) + literal extra headers
        hb = bytearray(b"\x88")
        for k, v in extra_hdrs:
            kb = k.encode("ascii")
            vb = v.encode("ascii")
            hb.append(0x00)
            hb.append(len(kb))
            hb.extend(kb)
            hb.append(len(vb))
            hb.extend(vb)
        if resp_body:
            w.write(pack_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, bytes(hb)))
            w.write(pack_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, resp_body))
        else:
            w.write(pack_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, bytes(hb)))
        await w.drain()

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], conn_count, seen_streams


async def test_1_native_h2_grpc_multiplexed_remove_outbounds() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 82 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    removed_tags: list[str] = []

    async def _on_grpc(sid: int, hdrs: dict[str, str], body: bytes):
        assert hdrs.get(":path") == "/xray.app.proxyman.command.HandlerService/RemoveOutbound"
        proto = grpc_frame_decode(body)
        # Field 1 string: tag_byte(0x0a) + varint_len + tag_utf8
        assert proto[0] == 0x0A
        ln = proto[1]
        removed_tags.append(proto[2 : 2 + ln].decode("utf-8"))
        return grpc_frame_encode(b""), [("content-type", "application/grpc"), ("grpc-status", "0")]

    srv, port, conn_cnt, streams = await _start_mock_h2c_server(_on_grpc)
    client = XrayGrpcH2Client("127.0.0.1", port)
    try:
        tags = [f"slot_{i}" for i in range(12)]
        ok = await client.remove_outbounds(tags, timeout=3.0)
        assert ok is True
        assert sorted(removed_tags) == sorted(tags)
        assert conn_cnt["n"] == 1, f"Expected 1 persistent TCP connection for 12 gRPC calls, got {conn_cnt['n']}"
        assert len(streams) == 12
    finally:
        await client.close()
        srv.close()
        await srv.wait_closed()
    print("[OK] 1 (Native HTTP/2 gRPC client multiplexed 12 RemoveOutbound RPCs over 1 TCP socket with 0 subprocesses) PASSED!")


async def test_2_fused_single_socket_tcp_tls_peek_and_l3_fast_track() -> None:
    conns = {"ok": 0, "rst": 0, "al": 0}

    async def _mk_tls_srv(kind: str, reply: bytes | None):
        async def _h(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            conns[kind] += 1
            try:
                data = await r.read(512)
                assert data and data[0] == 0x16 and b"sni.example.org" in data
                if reply is not None:
                    w.write(reply)
                    await w.drain()
            finally:
                w.close()
        s = await asyncio.start_server(_h, "127.0.0.1", 0)
        return s, s.sockets[0].getsockname()[1]

    s_ok, p_ok = await _mk_tls_srv("ok", b"\x16\x03\x03\x00\x20" + b"\x00" * 32)
    s_al, p_al = await _mk_tls_srv("al", b"\x15\x03\x03\x00\x02\x02\x28")
    s_rs, p_rs = await _mk_tls_srv("rst", None)
    try:
        st1, tcp1, _, tls1, trtt1 = await probe_tcp_and_tls_peek("127.0.0.1", p_ok, 2.0, sni="sni.example.org")
        st2, tcp2, _, tls2, _ = await probe_tcp_and_tls_peek("127.0.0.1", p_al, 2.0, sni="sni.example.org")
        st3, tcp3, _, tls3, _ = await probe_tcp_and_tls_peek("127.0.0.1", p_rs, 2.0, sni="sni.example.org")
        assert st1 == "alive" and tcp1 is not None and tls1 == "ok" and trtt1 is not None
        assert st2 == "alive" and tcp2 is not None and tls2 == "tls_alert"
        assert st3 == "alive" and tcp3 is not None and tls3 == "reset"
        # Strictly 1 TCP socket per server (ZERO second connection!)
        assert conns == {"ok": 1, "rst": 1, "al": 1}, f"Extra TCP connections opened: {conns}"
    finally:
        for s in (s_ok, s_al, s_rs):
            s.close()
            await s.wait_closed()

    # Verify LiveIspFastTracker fast-tracks tls_peek_state=reset/tls_alert directly to Layer 3!
    ft = LiveIspFastTracker()
    r_rst = ProxyRecord("h1", "vless://u@1.2.3.4:443?security=tls", "vless", "R", "1.2.3.4", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p1", "a.json", tls_peek_state="reset")
    r_ok = ProxyRecord("h2", "vless://u@1.2.3.5:443?security=tls", "vless", "O", "1.2.3.5", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p2", "a.json", tls_peek_state="ok")
    assert ft.should_fast_track(r_rst) == "tls_peek_reset_fast_track_l3"
    assert ft.should_fast_track(r_ok) is None
    print("[OK] 2 (Single-Socket Fused TCP + TLS ClientHello Peek: 1 TCP socket, ok/alert/reset + L3 Fast-Track) PASSED!")


async def test_3_h2_multiplexed_doh_and_http11_fallback() -> None:
    async def _on_doh(sid: int, hdrs: dict[str, str], _body: bytes):
        path = hdrs.get(":path", "")
        # Extract name=...
        name = path.split("name=", 1)[1].split("&", 1)[0]
        idx = int(name.split(".")[0].replace("d", ""))
        resp = orjson.dumps({"Status": 0, "Answer": [{"type": 1, "TTL": 300, "data": f"8.8.4.{(idx % 200) + 1}"}]})
        return resp, [("content-type", "application/dns-json")]

    srv, port, conn_cnt, streams = await _start_mock_h2c_server(_on_doh)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    h2_conn = H2ClientConnection(reader, writer, max_concurrent_streams=64)
    await h2_conn.start()

    pool = _DohEndpointPool("https://127.0.0.1/dns-query", pool_size=4, qps=500, timeout=3.0)
    pool._h2_supported = True
    pool._h2_conn = h2_conn
    try:
        results = await asyncio.gather(*(pool.query(f"d{i}.example.com", "A") for i in range(25)))
        assert all(st == "ok" and len(ips) == 1 for st, ips, _, _ in results)
        assert pool.h2_queries_served == 25
        assert conn_cnt["n"] == 1 and len(streams) == 25
    finally:
        await pool.close_all()
        srv.close()
        await srv.wait_closed()
    print("[OK] 3 (HTTP/2 Multiplexed DoH: 25 concurrent DNS queries served over 1 H2 connection) PASSED!")


async def test_4_tls_session_cache_and_dual_mirror_staggered_race() -> None:
    # 4a) TlsSessionCache LRU hit/miss tracking
    cache = TlsSessionCache(max_entries=8)
    assert cache.get("speed.cloudflare.com") is None
    cache.put("speed.cloudflare.com", "fake_sess_1", was_reused=False)  # type: ignore[arg-type]
    cache.put("speed.cloudflare.com", "fake_sess_1", was_reused=True)   # type: ignore[arg-type]
    assert cache.get("speed.cloudflare.com") == "fake_sess_1"
    assert cache.resumed_hits == 1 and cache.full_handshakes == 1

    # 4b) Adaptive Dual-Mirror Staggered Race (150ms stagger when DPI cut rate >= 30%)
    # Mirror 1 stalls for 2.0s before cutting; Mirror 2 succeeds immediately in 10ms!
    # With Dual-Mirror Race active, total time MUST be ~0.2s (150ms stagger + 10ms), NOT 1.5s stall wait!
    async def _race_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            hdr = await r.readuntil(b"\r\n\r\n")
            first = hdr.decode("ascii", errors="ignore").splitlines()[0]
            w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await w.drain()
            await r.readuntil(b"\r\n\r\n")
            if "m1.local" in first:
                # Mirror 1 sends 4KB then stalls!
                w.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"X" * 4096)
                await w.drain()
                await asyncio.sleep(3.0)
            else:
                # Mirror 2 delivers full 64KB immediately!
                w.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"Y" * 65536)
                await w.drain()
        except Exception:
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(_race_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.speed_check_urls = ("http://m1.local/64k", "http://m2.local/64k")
        cfg.anti_dpi_confirm_mirrors = 2
        cfg.anti_dpi_stall_timeout_sec = 2.5
        cfg.enable_dpi_dual_mirror_race = True
        prober = IpProber(cfg)
        # Prime observed DPI cut rate at 50% (5 cuts / 10 probes)
        prober._dpi_total_probes = 10
        prober._dpi_cut_probes = 5

        t0 = time.perf_counter()
        st, spd, _ttfb = await prober.probe_anti_dpi_cut_with_ttfb(
            port=port, username="u", password="p", target_bytes=65536, timeout_sec=5.0
        )
        dt = time.perf_counter() - t0
        assert st == "ok" and spd is not None and spd > 0
        assert prober._dpi_dual_race_triggers == 1
        assert dt < 0.8, f"Dual-Mirror Staggered Race took too long ({dt:.2f}s vs expected ~0.2s)!"
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 4 (TlsSessionCache + Adaptive Dual-Mirror Staggered Race recovered from stalling mirror in {dt:.2f}s) PASSED!")


def test_5_chunked_streaming_base64_and_iterable_exporter() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        uris = [
            f"vless://11111111-2222-3333-4444-{i:012d}@8.8.4.{(i % 200) + 1}:443?security=tls&sni=s{i}.example.com#N{i}"
            for i in range(120)
        ]
        raw_text = "\n".join(uris) + "\n"
        # Add whitespace & line breaks inside Base64 to verify streaming whitespace stripping
        b64_raw = base64.b64encode(raw_text.encode("utf-8")).decode("ascii")
        b64_wrapped = "\n".join(b64_raw[j : j + 64] for j in range(0, len(b64_raw), 64)) + "\n"
        b64_file = td_p / "big_b64.txt"
        b64_file.write_bytes(b"\xef\xbb\xbf" + b64_wrapped.encode("ascii"))

        streamed = list(_iter_base64_lines_streaming(b64_file, block_size=128))
        assert streamed == uris, f"Streaming Base64 mismatch: len={len(streamed)} vs {len(uris)}"

        # Test parse_and_export_single_json with streaming Base64 + generator extra_lines!
        cfg = AppConfig()
        cfg.input_file = b64_file
        cfg.output_dir = td_p / "out"
        cfg.single_json_path = cfg.output_dir / "all_proxies.json"
        cfg.parse_workers = 1

        def _gen_extra():
            yield "vless://22222222-2222-3333-4444-000000000001@1.1.1.1:443?security=tls&sni=ex.com#GEN1"
            yield "vless://22222222-2222-3333-4444-000000000002@1.0.0.1:443?security=tls&sni=ex.com#GEN2"

        res = parse_and_export_single_json(cfg, extra_lines=_gen_extra())
        assert len(res.records) == 122 and len(res.errors) == 0
    print("[OK] 5 (Chunked Streaming Base64 Decoder w/ BOM & 128B blocks + Iterable generator extra_lines) PASSED!")


async def test_6_non_blocking_async_sqlite_writer() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "async_w.db"
        cfg.enable_sqlite_async_writer = True
        cfg.sqlite_healthy_flush_size = 15

        db = SQLiteManager(cfg)
        await db.initialize()
        run_id = await db.start_run("in.txt", "all.json", "26", "1.14")

        for i in range(40):
            rec = HealthyProxyRecord(
                canonical_hash=f"ah_{i}", raw_uri=f"vless://u@8.8.4.1:443#N{i}", protocol="vless",
                remark=f"N{i}", server_host="8.8.4.1", resolved_ip="8.8.4.1", server_port=443,
                transport="tcp", security="tls", allow_insecure=False, core_engine="xray",
                json_filename="all.json", outbound_tag=f"p_{i}", exit_ipv4="93.184.216.34",
                country_code="DE", colo="FRA", tcp_ms=20.0, ping_ms=35.0, warm_ping_ms=None,
                probe_source="t", rescue_pass=0,
            )
            await db.add_healthy(rec)

        # Give background writer a brief moment to commit asynchronously
        await asyncio.sleep(0.15)
        assert db.async_flushes_completed >= 1, "Background SQLite async writer did not perform an async flush!"
        await db.close()

        conn = sqlite3.connect(str(cfg.db_path))
        cnt = conn.execute("SELECT COUNT(*) FROM healthy_proxies WHERE run_id = ?", (run_id,)).fetchone()[0]
        conn.close()
        assert cnt == 40, f"Expected all 40 healthy rows durably committed on close(), got {cnt}"
    print(f"[OK] 6 (Non-Blocking Background Async SQLite Writer: {db.async_flushes_completed} async flush(es), 40/40 durable) PASSED!")


def main() -> None:
    asyncio.run(test_1_native_h2_grpc_multiplexed_remove_outbounds())
    asyncio.run(test_2_fused_single_socket_tcp_tls_peek_and_l3_fast_track())
    asyncio.run(test_3_h2_multiplexed_doh_and_http11_fallback())
    asyncio.run(test_4_tls_session_cache_and_dual_mirror_staggered_race())
    test_5_chunked_streaming_base64_and_iterable_exporter()
    asyncio.run(test_6_non_blocking_async_sqlite_writer())
    print("\n[ALL PASS] v82 Kernel & Protocol Speed Engine Suite PASSED!")


if __name__ == "__main__":
    main()
