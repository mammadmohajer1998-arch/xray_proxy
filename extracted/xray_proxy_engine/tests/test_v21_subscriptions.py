"""Standalone regression test suite for xray_proxy_engine v21 (sub.txt native subscription mode).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v21_subscriptions.py
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import gzip
import json
import os
import sqlite3
import sys
import tempfile
import zlib
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine
from utils.sub_fetcher import (
    extract_proxy_uris_from_text,
    fetch_subscriptions_detailed,
    load_subscription_urls_file,
)

P1 = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=a.ex.com#Node1"
P2 = "trojan://secretpass@8.8.4.4:443?sni=b.ex.com#Node2"
P3 = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.1.1.1:443?security=tls&sni=c.ex.com#Node3"
P1_DUP_REMARK = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=a.ex.com#DifferentRemark"


def test_load_subscription_urls_file_and_extract() -> None:
    """Test sub.txt parsing (BOM, CRLF, comments, root URLs, dedup, invalid lines) and URI extraction."""
    with tempfile.TemporaryDirectory() as td:
        sub_p = Path(td) / "sub.txt"
        raw_content = (
            "\ufeff# Full-line comment\r\n"
            "// Another comment\r\n"
            "; Semicolon comment\r\n"
            "\r\n"
            "https://sub.root-domain.example.com/\r\n"
            "https://raw.example.com/a/list.txt   # inline comment\r\n"
            "- https://raw.example.com/b/list.txt#frag_kept\r\n"
            "https://raw.example.com/a/list.txt\r\n"
            "vless://not-a-sub@1.2.3.4:443#Ignored\r\n"
            "http://bad-port.example.com:99999/sub\r\n"
        )
        sub_p.write_bytes(raw_content.encode("utf-8"))
        loaded = load_subscription_urls_file(sub_p)
        assert loaded.urls == [
            "https://sub.root-domain.example.com/",
            "https://raw.example.com/a/list.txt",
            "https://raw.example.com/b/list.txt#frag_kept",
        ], f"Unexpected loaded URLs: {loaded.urls}"
        assert loaded.duplicate_urls_skipped == 1
        assert loaded.invalid_lines_skipped == 2

    # Extraction: Plaintext + nested sub skipped + real http proxy kept
    plain_src = f"# header\n- {P1}\nhttp://user:pass@8.8.8.8:8080#RealHttp\nhttps://nested.ex.com/sub/secret\n"
    ex_plain, st_plain = extract_proxy_uris_from_text(plain_src)
    assert st_plain == "ok" and len(ex_plain) == 2 and ex_plain[0] == P1 and ex_plain[1].startswith("http://user:pass@")

    # Extraction: URL-safe Base64 without padding + MIME newlines
    b64_single = base64.urlsafe_b64encode(f"{P1}\n{P2}\n".encode("utf-8")).decode("ascii").rstrip("=")
    wrapped = "\n".join(b64_single[i : i + 24] for i in range(0, len(b64_single), 24))
    ex_b64, st_b64 = extract_proxy_uris_from_text(wrapped)
    assert st_b64 == "ok" and ex_b64 == [P1, P2]

    # Extraction: Double-Base64
    b64_double = base64.b64encode(b64_single.encode("ascii")).decode("ascii")
    ex_d, st_d = extract_proxy_uris_from_text(b64_double)
    assert st_d == "ok" and ex_d == [P1, P2]

    # Extraction: HTML & Clash YAML diagnostics
    assert extract_proxy_uris_from_text("<!DOCTYPE html><html><body>Blocked</body></html>") == ([], "html_page")
    assert extract_proxy_uris_from_text("port: 7890\nproxies:\n  - name: a\n") == ([], "clash_yaml_unsupported")
    assert extract_proxy_uris_from_text('{"outbounds":[{"protocol":"vless"}]}') == ([], "json_config_unsupported")
    assert extract_proxy_uris_from_text("   \n ") == ([], "empty")
    print("[OK] sub.txt loader & Plaintext/Base64/Double-Base64/HTML/Clash extractor PASSED!")


async def test_fetch_subscriptions_http_features() -> None:
    """Test redirects, gzip, deflate+chunked, transient 503 retry, permanent 404 no-retry, loop guard, Unicode URL."""
    hits: dict[str, int] = {}

    async def sub_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            req_line = raw_hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/"
            hits[path] = hits.get(path, 0) + 1

            if path == "/plain_keepopen":
                body = f"{P1}\n".encode("utf-8")
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                await writer.drain()
                # Keep socket open intentionally to prove client honors Content-Length & doesn't stall!
                await asyncio.sleep(5.0)
                return

            if path == "/redir":
                writer.write(b"HTTP/1.1 302 Found\r\nLocation: /gzip_b64\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return

            if path == "/gzip_b64":
                b64 = base64.b64encode(f"{P2}\n".encode("utf-8"))
                gz = gzip.compress(b64)
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                    + f"Content-Length: {len(gz)}\r\n\r\n".encode()
                    + gz
                )
                await writer.drain()
                return

            if path == "/chunked_deflate":
                raw = base64.b64encode(base64.b64encode(f"{P3}\n".encode("utf-8")))
                comp = zlib.compress(raw)
                mid = len(comp) // 2
                c1 = f"{mid:x}\r\n".encode() + comp[:mid] + b"\r\n"
                c2 = f"{len(comp) - mid:x}\r\n".encode() + comp[mid:] + b"\r\n0\r\n\r\n"
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n" + c1)
                await writer.drain()
                await asyncio.sleep(0.01)
                writer.write(c2)
                await writer.drain()
                return

            if path == "/flaky503":
                if hits[path] == 1:
                    writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                else:
                    body = f"{P1}\n".encode("utf-8")
                    writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                await writer.drain()
                return

            if path == "/perm404":
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return

            if path == "/loop":
                writer.write(b"HTTP/1.1 301 Moved Permanently\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return

            if path == "/html":
                b = b"<html><body>Captcha</body></html>"
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
                await writer.drain()
                return

            if path.startswith("/sub%20"):
                b = f"{P2}\n".encode("utf-8")
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
                await writer.drain()
                return

            if path == "/auth_chunked_cl":
                expected_auth = "Basic " + base64.b64encode(b"myuser:mypass").decode("ascii")
                if expected_auth.encode("ascii") not in raw_hdr:
                    writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                body_b = f"{P3}\n".encode("utf-8")
                chunked = f"{len(body_b):x}\r\n".encode() + body_b + b"\r\n0\r\n\r\n"
                # Intentionally send bogus small Content-Length alongside Transfer-Encoding: chunked (RFC 7230 test)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n" + chunked)
                await writer.drain()
                return

            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(sub_server, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    base = f"http://127.0.0.1:{port}"

    urls = [
        f"{base}/plain_keepopen",
        f"{base}/redir",
        f"{base}/chunked_deflate",
        f"{base}/flaky503",
        f"{base}/perm404",
        f"{base}/loop",
        f"{base}/html",
        f"{base}/sub فارسی/list.txt?q=تست",
        f"http://myuser:mypass@127.0.0.1:{port}/auth_chunked_cl",
    ]

    prog_events: list[tuple[int, int, int, int, int]] = []
    summary = await fetch_subscriptions_detailed(
        urls,
        concurrency=4,
        timeout=3.0,
        retries=1,
        progress_callback=lambda d, t, ok, fl, pr: prog_events.append((d, t, ok, fl, pr)),
    )
    srv.close()
    await srv.wait_closed()

    assert summary.total_urls == 9
    assert summary.succeeded_urls == 6, f"Expected 6 OK subs, got {summary}"
    assert summary.failed_urls == 3
    assert len(summary.extracted_lines) == 6
    assert [it.status for it in summary.items] == [
        "ok", "ok", "ok", "ok", "http_404", "redirect_loop", "html_page", "ok", "ok"
    ], f"Unexpected statuses: {[it.status for it in summary.items]}"
    assert hits.get("/perm404") == 1, f"Permanent 404 should NOT be retried! hits={hits.get('/perm404')}"
    assert hits.get("/flaky503") == 2, f"Transient 503 should be retried once! hits={hits.get('/flaky503')}"
    assert prog_events and prog_events[-1][:4] == (9, 9, 6, 3)
    print("[OK] HTTP sub fetcher (Content-Length, 302+gzip, chunked+deflate+double-b64, 503 retry, 404 fast-fail, loop guard, Unicode URL) PASSED!")


async def test_e2e_sub_only_combined_and_auto_fallback() -> None:
    """End-to-End run_pipeline tests for:
    1) Pure --sub sub.txt mode (NO proxies.txt present!)
    2) Combined -i proxies.txt --sub sub.txt mode
    3) Empty/failed sub.txt closes scan_runs cleanly (H-5 safe)
    4) Auto-fallback to sub.txt when proxies.txt does not exist
    """
    import main as main_mod

    async def sub_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            path = raw_hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore").split(" ")[1]
            if path == "/sub1":
                b = f"{P1}\n{P2}\n".encode("utf-8")
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            elif path == "/sub2":
                b = base64.b64encode(f"{P1_DUP_REMARK}\n{P3}\n".encode("utf-8"))
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            else:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    async def mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                req1 = await reader.readuntil(b"\r\n\r\n")
                if b"Range:" in req1:
                    writer.write(
                        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n"
                        + b"G" * 65536
                    )
                    await writer.drain()
                    return
                for i in range(4):
                    if i > 0 and not await reader.readuntil(b"\r\n\r\n"):
                        break
                    ch = b"close" if i == 3 else b"keep-alive"
                    writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: " + ch + b"\r\n\r\n")
                    await writer.drain()
                return
            body = b"ip=8.8.4.4\nloc=DE\ncolo=FRA\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    sub_srv = await asyncio.start_server(sub_http, "127.0.0.1", 0)
    sub_port = sub_srv.sockets[0].getsockname()[1]
    px_srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    px_port = px_srv.sockets[0].getsockname()[1]

    class _MX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c): self._c = c
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            return CoreInstanceHandle(CoreEngine.XRAY, px_port, pw, None)
        async def stop_instance(self, h): return None

    class _MS(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    o_xr, o_sb, o_ver, o_hip, o_bc = (
        main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
        main_mod.detect_host_public_ips, main_mod._build_config,
    )
    main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _MS
    main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
    async def _fhip(*a, **kw): return frozenset({"5.200.100.99"})
    main_mod.detect_host_public_ips = _fhip

    def _cbc(ns):
        cfg, up = o_bc(ns)
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.rescue_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ("http://w.local/generate_204",)
        cfg.speed_check_urls = ("http://m1.local/f",)
        cfg.enable_isp_preflight = False
        cfg.enable_clean_cf_revival = False
        cfg.enable_finalmask_rescue = False
        cfg.enable_tcp_precheck = False
        cfg.enable_ip_quality_check = False
        return cfg, up
    main_mod._build_config = _cbc

    def _mk_ns(inp, sub_p, out_d, fake_xray):
        return argparse.Namespace(
            input=inp, sub=sub_p, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_d, json_out=None, db=None,
            xray=fake_xray, singbox=out_d / "missing-sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None, no_preflight=True,
            no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, use_204_gate=False, no_204_gate=False, retain_runs=20,
            fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=False, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            calibrate_gold=0,
        )

    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
            sub_f = td_p / "sub.txt"
            sub_f.write_text(
                f"# My Subscriptions\nhttp://127.0.0.1:{sub_port}/sub1\nhttp://127.0.0.1:{sub_port}/sub2\nhttp://127.0.0.1:{sub_port}/dead404\n",
                encoding="utf-8",
            )

            # 1) Pure --sub sub.txt mode (NO proxies.txt anywhere!)
            out1 = td_p / "out_sub_only"
            rc1 = await main_mod.run_pipeline(_mk_ns(None, sub_f, out1, fake_xray))
            assert rc1 == 0
            assert (out1 / "sub_fetched_proxies.txt").exists()
            fetched_lines = (out1 / "sub_fetched_proxies.txt").read_text(encoding="utf-8").splitlines()
            assert len(fetched_lines) == 4
            ver1 = (out1 / "verified.txt").read_text(encoding="utf-8").splitlines()
            assert len(ver1) == 3, f"Expected 3 unique verified proxies (1 canonical dup removed), got {len(ver1)}"
            conn = sqlite3.connect(str(out1 / "proxy_scanner.db"))
            sr1 = conn.execute("SELECT input_file, total_lines, unique_after_dedup, duplicate_count, parse_error_count, healthy_count FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone()
            conn.close()
            assert sr1[0].startswith("sub:") and sr1[1:] == (4, 3, 1, 0, 3), f"Unexpected scan_runs row: {sr1}"

            # 2) Combined -i proxies.txt --sub sub.txt mode
            px_f = td_p / "proxies.txt"
            px_extra = "vless://99999999-2222-3333-4444-555555555555@9.9.9.9:443?security=tls&sni=d.ex.com#LocalNode"
            px_f.write_text(f"{P1}\n{px_extra}\n", encoding="utf-8")
            out2 = td_p / "out_combined"
            rc2 = await main_mod.run_pipeline(_mk_ns(px_f, sub_f, out2, fake_xray))
            assert rc2 == 0
            ver2 = (out2 / "verified.txt").read_text(encoding="utf-8").splitlines()
            assert len(ver2) == 4, f"Expected 4 unique verified proxies in combined mode, got {len(ver2)}"
            conn = sqlite3.connect(str(out2 / "proxy_scanner.db"))
            sr2 = conn.execute("SELECT input_file, unique_after_dedup, duplicate_count, healthy_count FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone()
            conn.close()
            assert "+ sub:" in sr2[0] and sr2[1:] == (4, 2, 4), f"Unexpected combined scan_runs: {sr2}"

            # 3) All-failed sub.txt closes scan_runs cleanly & removes stale sub_fetched_proxies.txt
            dead_sub = td_p / "dead_sub.txt"
            dead_sub.write_text(f"http://127.0.0.1:{sub_port}/dead404\n", encoding="utf-8")
            out3 = td_p / "out_empty_sub"
            out3.mkdir(parents=True)
            (out3 / "sub_fetched_proxies.txt").write_text("stale\n", encoding="utf-8")
            rc3 = await main_mod.run_pipeline(_mk_ns(None, dead_sub, out3, fake_xray))
            assert rc3 == 0
            assert not (out3 / "sub_fetched_proxies.txt").exists()
            conn = sqlite3.connect(str(out3 / "proxy_scanner.db"))
            fin3 = conn.execute("SELECT finished_at FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone()[0]
            conn.close()
            assert fin3 is not None, "Empty sub.txt run left scan_runs.finished_at NULL!"

            # 4) Auto-fallback test in _build_config when cwd has ONLY sub.txt (no proxies.txt)
            auto_dir = td_p / "auto_cwd"; auto_dir.mkdir()
            (auto_dir / "sub.txt").write_text(f"http://127.0.0.1:{sub_port}/sub1\n", encoding="utf-8")
            prev_cwd = os.getcwd()
            try:
                os.chdir(auto_dir)
                cfg_auto, _ = o_bc(_mk_ns(None, None, auto_dir / "out", fake_xray))
                assert cfg_auto.sub_file == Path("sub.txt") and cfg_auto.read_proxy_input_file is False
            finally:
                os.chdir(prev_cwd)

        print("[OK] E2E sub-only (--sub sub.txt), combined (-i + --sub), empty-sub graceful exit, and auto-fallback PASSED!")
    finally:
        main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
        main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
        sub_srv.close(); await sub_srv.wait_closed()
        px_srv.close(); await px_srv.wait_closed()


def main() -> None:
    test_load_subscription_urls_file_and_extract()
    asyncio.run(test_fetch_subscriptions_http_features())
    asyncio.run(test_e2e_sub_only_combined_and_auto_fallback())
    print("\n[ALL PASS] v21 complete subscription (sub.txt) regression suite PASSED!")


if __name__ == "__main__":
    main()
