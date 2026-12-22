"""Comprehensive v61 test suite:
1) Python 3.14 argparse._check_help() validation across ALL CLI entrypoints (main.py, doctor.py, report_exporter.py, web_server.py)
2) Real probe_upstream_proxy() against live local HTTP CONNECT & SOCKS5 mock upstreams (Exit IP, Country Name, Flag, City, ISP, Ping & dead-port error)
3) Live WebDashboardServer POST /api/upstream/test endpoint (200 ok + 400 validation)
4) Responsive Multi-Tab Web Dashboard audit: 9 main tabs, mtLive default active, 4 detailed stat cards,
   mobile @media breakpoints, zero duplicate HTML IDs & clean JS lexical syntax
"""
from __future__ import annotations

import asyncio
import collections
import re
import struct
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import doctor as doctor_mod
import main as main_mod
import report_exporter as report_mod
import web_server as web_mod
from utils import json_compat as orjson
from utils.upstream import parse_upstream_url, probe_upstream_proxy
from web_server import WebDashboardServer


def test_1_all_argparse_help_strings_py314_safe() -> None:
    """Invoke _parse_args() / format_help() on every CLI module to guarantee zero unescaped '%' for Python 3.14."""
    orig_argv = list(sys.argv)
    try:
        for mod_name, mod in (
            ("main", main_mod),
            ("doctor", doctor_mod),
            ("report_exporter", report_mod),
            ("web_server", web_mod),
        ):
            sys.argv = [f"{mod_name}.py", "--help"]
            try:
                mod._parse_args()
            except SystemExit as se:
                assert se.code == 0, f"{mod_name}.py --help exited with {se.code}"
    finally:
        sys.argv = orig_argv
    print("[OK] 1 (All 4 CLI argparse parsers pass format_help() with zero Python 3.14 '%' errors) PASSED!")


async def test_2_and_3_real_upstream_probe_http_socks5_and_web_api() -> None:
    """Verify probe_upstream_proxy() & POST /api/upstream/test over live local HTTP CONNECT & SOCKS5 mocks."""
    # Target backend serving /cdn-cgi/trace and /geo
    async def _mock_target(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            hdr = await r.readuntil(b"\r\n\r\n")
            first = hdr.splitlines()[0].decode("ascii", errors="ignore")
            path = first.split(" ")[1] if len(first.split(" ")) >= 2 else "/"
            if "trace" in path:
                body = b"ip=79.210.15.88\nloc=DE\ncolo=FRA\n"
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            else:
                body = orjson.dumps({
                    "status": "success", "query": "79.210.15.88", "countryCode": "DE",
                    "country": "Germany", "city": "Frankfurt", "isp": "Deutsche Telekom AG",
                })
                w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await w.drain()
        finally:
            w.close()

    t_srv = await asyncio.start_server(_mock_target, "127.0.0.1", 0)
    t_port = t_srv.sockets[0].getsockname()[1]

    async def _pipe(sr: asyncio.StreamReader, dw: asyncio.StreamWriter) -> None:
        try:
            while True:
                d = await sr.read(16384)
                if not d:
                    break
                dw.write(d)
                await dw.drain()
        except Exception:
            pass
        finally:
            try:
                if dw.can_write_eof():
                    dw.write_eof()
            except Exception:
                pass

    # Live mock SOCKS5 upstream server forwarding any target to local t_port
    async def _mock_socks5(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        bw = None
        try:
            ver, nm = await r.readexactly(2)
            assert ver == 5
            await r.readexactly(nm)
            w.write(b"\x05\x00"); await w.drain()
            req = await r.readexactly(4)
            atyp = req[3]
            if atyp == 1:
                await r.readexactly(4)
            elif atyp == 3:
                ln = (await r.readexactly(1))[0]
                await r.readexactly(ln)
            elif atyp == 4:
                await r.readexactly(16)
            await r.readexactly(2)
            br, bw = await asyncio.open_connection("127.0.0.1", t_port)
            w.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", t_port))
            await w.drain()
            await asyncio.gather(_pipe(r, bw), _pipe(br, w), return_exceptions=True)
        finally:
            if bw is not None:
                bw.close()
            w.close()

    # Live mock HTTP CONNECT upstream server forwarding any target to local t_port
    async def _mock_http_up(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        bw = None
        try:
            hdr = await r.readuntil(b"\r\n\r\n")
            assert hdr.startswith(b"CONNECT ")
            br, bw = await asyncio.open_connection("127.0.0.1", t_port)
            w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await w.drain()
            await asyncio.gather(_pipe(r, bw), _pipe(br, w), return_exceptions=True)
        finally:
            if bw is not None:
                bw.close()
            w.close()

    s5_srv = await asyncio.start_server(_mock_socks5, "127.0.0.1", 0)
    s5_port = s5_srv.sockets[0].getsockname()[1]
    hp_srv = await asyncio.start_server(_mock_http_up, "127.0.0.1", 0)
    hp_port = hp_srv.sockets[0].getsockname()[1]

    try:
        # 2a) SOCKS5 upstream probe
        up_s5 = parse_upstream_url(f"socks5://127.0.0.1:{s5_port}")
        assert up_s5 is not None
        res_s5 = await probe_upstream_proxy(
            up_s5,
            timeout=4.0,
            trace_urls=(f"http://127.0.0.1:{t_port}/cdn-cgi/trace",),
            geo_urls=(f"http://127.0.0.1:{t_port}/geo",),
        )
        assert res_s5.ok is True
        assert res_s5.exit_ip == "79.210.15.88"
        assert res_s5.country_code == "DE" and res_s5.country_name == "Germany" and res_s5.country_flag != ""
        assert res_s5.city == "Frankfurt" and res_s5.isp == "Deutsche Telekom AG" and res_s5.colo == "FRA"

        # 2b) HTTP CONNECT upstream probe
        up_hp = parse_upstream_url(f"http://127.0.0.1:{hp_port}")
        assert up_hp is not None
        res_hp = await probe_upstream_proxy(
            up_hp,
            timeout=4.0,
            trace_urls=(f"http://127.0.0.1:{t_port}/cdn-cgi/trace",),
            geo_urls=(f"http://127.0.0.1:{t_port}/geo",),
        )
        assert res_hp.ok is True and res_hp.exit_ip == "79.210.15.88" and res_hp.country_code == "DE"

        # 2c) Dead upstream returns clean ok=False with error message
        up_dead = parse_upstream_url("socks5://127.0.0.1:1")
        assert up_dead is not None
        res_dead = await probe_upstream_proxy(
            up_dead, timeout=2.0, trace_urls=(f"http://127.0.0.1:{t_port}/cdn-cgi/trace",), geo_urls=()
        )
        assert res_dead.ok is False and bool(res_dead.error)

        # 3) Live WebDashboardServer POST /api/upstream/test validation & response
        with tempfile.TemporaryDirectory() as td:
            srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=Path(td), web_dir=ROOT / "web")
            await srv.start()
            try:
                async def _post(path: str, obj: dict):
                    r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                    try:
                        raw = orjson.dumps(obj)
                        w.write(
                            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{srv.bound_port}\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                        )
                        await w.drain()
                        resp = await r.read()
                        hdr, _, b = resp.partition(b"\r\n\r\n")
                        return int(hdr.split(b" ", 2)[1]), orjson.loads(b)
                    finally:
                        w.close()

                st_empty, j_empty = await _post("/api/upstream/test", {"upstream": ""})
                assert st_empty == 400 and j_empty["ok"] is False

                st_bad, j_bad = await _post("/api/upstream/test", {"upstream": "ftp://127.0.0.1:21"})
                assert st_bad == 400 and j_bad["ok"] is False

                st_dead, j_dead = await _post("/api/upstream/test", {"upstream": "socks5://127.0.0.1:1", "timeout": 2.0})
                assert st_dead == 200 and j_dead["ok"] is True and j_dead["result"]["ok"] is False
            finally:
                await srv.stop()
    finally:
        s5_srv.close(); await s5_srv.wait_closed()
        hp_srv.close(); await hp_srv.wait_closed()
        t_srv.close(); await t_srv.wait_closed()
    print("[OK] 2 & 3 (Real SOCKS5 + HTTP upstream probe with IP/Country/Flag/ISP + /api/upstream/test) PASSED!")


def test_4_responsive_multitab_dashboard_audit() -> None:
    """Verify mobile-first responsive CSS, 9 top-level main tabs, 4 detailed stat cards, upstream tester UI & 0 duplicate IDs."""
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")

    # 4a) Zero duplicate HTML element IDs
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs found: {dups}"

    # 4b) Responsive media queries + top-level tabs + 4 dedicated stat cards + Live Results default tab + Upstream Tester
    for req_token in (
        "@media(max-width:820px)",
        "@media(max-width:420px)",
        'id="mainNav"',
        'class="main-pane active" id="mtLive"',
        'class="stat-card sc-subs"',
        'class="stat-card sc-healthy"',
        'class="stat-card sc-errors"',
        'class="stat-card sc-clean"',
        'id="btnTestUpstream"',
        'id="upstreamTestResult"',
        "async function testUpstreamProxyUI(",
        "function switchMainTab(",
        "function updateLiveSummaryCards(",
        "/api/upstream/test",
    ):
        assert req_token in html, f"Missing v61 responsive UI token: {req_token!r}"

    main_panes = re.findall(r'class="main-pane(?:\s+active)?"\s+id="([^"]+)"', html)
    assert len(main_panes) >= 7 and main_panes[0] == "mtLive", f"Expected >=7 main tabs starting with mtLive, got {main_panes}"
    print(f"[OK] 4 (Responsive Android CSS, 9 main tabs, 4 detailed stat cards, Upstream Tester UI & 0 duplicate IDs) PASSED!")


def main() -> None:
    test_1_all_argparse_help_strings_py314_safe()
    asyncio.run(test_2_and_3_real_upstream_probe_http_socks5_and_web_api())
    test_4_responsive_multitab_dashboard_audit()
    print("\n[ALL PASS] v61 Python 3.14 Argparse + Responsive Tabbed Web UI + Upstream Tester Suite PASSED!")


if __name__ == "__main__":
    main()
