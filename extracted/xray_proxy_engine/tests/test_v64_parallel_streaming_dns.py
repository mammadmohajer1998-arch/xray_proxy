"""Comprehensive v64 Parallel Streaming DNS Resolution alongside Proxy Scanning Suite:
1) Proves run_dns_precheck(on_records_ready=...) emits literal-IP + cached records immediately,
   emits fast domains BEFORE slow domains finish, and withholds confirmed NXDOMAIN failures
2) Proves 3-stage run_streaming_tcp_precheck() delivers alive TCP endpoints & UDP bypasses
   BEFORE slow DNS queries complete, handles late duplicate endpoints cleanly without double emission
3) End-to-End run_pipeline() with enable_parallel_dns=True proves Core Scan starts scanning &
   discovering healthy proxies WHILE DNS is still resolving slow domains (both Branch B & Branch A),
   saves SQLite dns_cache + NXDOMAIN failures + emits live dns_progress SSE events, and verifies
   --no-parallel-dns falls back to sequential Stage 2 DNS
4) Web Dashboard / Settings / CLI parity + zero duplicate IDs + JS syntax validation
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from pipeline.events import ScanEventBus
from precheck.dns_resolver import run_dns_precheck
from precheck.tcp_precheck import run_streaming_tcp_precheck
from utils.settings_store import SettingsStore


def _mk_rec(h: str, host: str, port: int = 443, layer: TransportLayer = TransportLayer.TCP) -> ProxyRecord:
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=f"vless://11111111-2222-3333-4444-555555555555@{host}:{port}#{h}",
        protocol="vless",
        remark=h,
        server_host=host,
        server_port=port,
        transport="tcp",
        security="tls",
        transport_layer=layer,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="all.json",
    )


async def test_1_dns_streaming_emits_before_slow_domain_finishes() -> None:
    """Fast & cached/IP records MUST be emitted while slow.ex.test is still awaiting DoH."""
    async def mock_doh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            req_line = raw.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            if "name=fast.ex.test" in req_line:
                body = json.dumps({"Status": 0, "Answer": [{"name": "fast.ex.test", "type": 1, "TTL": 300, "data": "1.1.1.1"}]}).encode()
            elif "name=slow.ex.test" in req_line:
                await asyncio.sleep(0.35)
                body = json.dumps({"Status": 0, "Answer": [{"name": "slow.ex.test", "type": 1, "TTL": 300, "data": "8.8.4.4"}]}).encode()
            elif "name=dead.nx.test" in req_line:
                body = json.dumps({"Status": 3}).encode()
            else:
                body = json.dumps({"Status": 2}).encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_doh, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.doh_endpoints = (f"http://127.0.0.1:{port}/dns-query",)
        cfg.dns_mode = "doh"

        r_ip = _mk_rec("ip1", "8.8.8.8")
        r_cached = _mk_rec("cac1", "cached.ex.test")
        r_fast = _mk_rec("fast1", "fast.ex.test")
        r_slow = _mk_rec("slow1", "slow.ex.test")
        r_dead = _mk_rec("dead1", "dead.nx.test")

        emitted_times: dict[str, float] = {}
        t0 = time.perf_counter()

        async def _on_ready(recs: list[ProxyRecord]) -> None:
            now = time.perf_counter() - t0
            for r in recs:
                emitted_times[r.canonical_hash] = now

        res = await run_dns_precheck(
            [r_ip, r_cached, r_fast, r_slow, r_dead],
            cfg,
            cached_dns={"cached.ex.test": (("9.9.9.9",), False, False)},
            on_records_ready=_on_ready,
        )

        assert "ip1" in emitted_times and "cac1" in emitted_times
        assert "fast1" in emitted_times and "slow1" in emitted_times
        assert "dead1" not in emitted_times, "Confirmed NXDOMAIN must NEVER be emitted!"
        assert emitted_times["slow1"] - emitted_times["fast1"] >= 0.20, (
            f"fast1 was NOT streamed before slow1 finished! times={emitted_times}"
        )
        assert emitted_times["ip1"] <= emitted_times["fast1"] + 0.05
        assert r_fast.resolved_ip == "1.1.1.1" and r_slow.resolved_ip == "8.8.4.4"
        assert res.cache_hits == 1 and res.resolved_domains == 2 and res.nxdomain_domains == 1
        assert len(res.passed_records) == 4 and len(res.failures) == 1
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 1 (Streaming DNS emitted IP+cache+fast >=200ms before slow finished & blocked NXDOMAIN) PASSED!")


async def test_2_three_stage_streaming_dns_into_tcp() -> None:
    """run_streaming_tcp_precheck emits TCP-alive & UDP records WHILE DNS producer is still running."""
    async def _tcp_echo(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.close()

    tcp_srv = await asyncio.start_server(_tcp_echo, "127.0.0.1", 0)
    tcp_port = tcp_srv.sockets[0].getsockname()[1]

    try:
        cfg = AppConfig()
        cfg.enable_tcp_precheck = True
        cfg.tcp_precheck_concurrency = 16
        cfg.tcp_precheck_timeout_sec = 1.5

        r_fast = _mk_rec("t_fast", "fast.local", port=tcp_port)
        r_dup = _mk_rec("t_dup", "dup.local", port=tcp_port)
        r_udp = _mk_rec("t_udp", "udp.local", port=tcp_port, layer=TransportLayer.UDP)
        r_slow = _mk_rec("t_slow", "slow.local", port=tcp_port)

        t0 = time.perf_counter()
        scan_arrival: dict[str, float] = {}
        arrival_counts: collections.Counter[str] = collections.Counter()

        async def _dns_producer(on_dns_ready):
            r_fast.resolved_ip = "127.0.0.1"
            r_udp.resolved_ip = "127.0.0.1"
            await on_dns_ready([r_fast, r_udp])
            await asyncio.sleep(0.28)
            # Late arrival sharing the EXACT same (127.0.0.1, tcp_port) endpoint!
            r_dup.resolved_ip = "127.0.0.1"
            r_slow.resolved_ip = "127.0.0.1"
            await on_dns_ready([r_dup, r_slow])
            return "dns_done"

        async def _on_scan_ready(recs: list[ProxyRecord]) -> None:
            now = time.perf_counter() - t0
            for r in recs:
                scan_arrival[r.canonical_hash] = now
                arrival_counts[r.canonical_hash] += 1

        prod_res, tcp_res = await run_streaming_tcp_precheck(
            upstream_producer_factory=_dns_producer,
            config=cfg,
            on_records_ready=_on_scan_ready,
        )

        assert prod_res == "dns_done"
        assert set(scan_arrival.keys()) == {"t_fast", "t_udp", "t_dup", "t_slow"}
        assert all(v == 1 for v in arrival_counts.values()), f"Duplicate emission detected: {arrival_counts}"
        assert scan_arrival["t_slow"] - scan_arrival["t_fast"] >= 0.18, (
            f"t_fast did not pass TCP before slow DNS finished! arrival={scan_arrival}"
        )
        assert tcp_res.udp_bypassed_count == 1 and tcp_res.unique_endpoints_tested == 1
        assert len(tcp_res.passed_records) == 4
    finally:
        tcp_srv.close()
        await tcp_srv.wait_closed()
    print("[OK] 2 (3-stage streaming DNS -> TCP emitted fast+UDP before slow DNS & deduped late endpoint) PASSED!")


async def test_3_e2e_pipeline_parallel_dns_concurrency_and_fallback() -> None:
    """E2E run_pipeline: verify proxy scanning starts BEFORE slow DNS finishes + emits dns_progress SSE."""
    dns_done_ts = {"val": 0.0}
    first_scan_ts = {"val": 0.0}
    t0 = time.perf_counter()

    async def mock_doh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            req_line = raw.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            if "name=slow-domain.test" in req_line:
                await asyncio.sleep(0.45)
                body = json.dumps({"Status": 0, "Answer": [{"name": "slow-domain.test", "type": 1, "TTL": 300, "data": "1.1.1.1"}]}).encode()
                dns_done_ts["val"] = time.perf_counter() - t0
            elif "name=nx-dead.test" in req_line:
                body = json.dumps({"Status": 3}).encode()
            else:
                body = json.dumps({"Status": 0, "Answer": [{"name": "fast-domain.test", "type": 1, "TTL": 300, "data": "8.8.4.4"}]}).encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    async def mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if first_scan_ts["val"] == 0.0:
                first_scan_ts["val"] = time.perf_counter() - t0
            raw = await reader.readuntil(b"\r\n\r\n")
            first = raw.decode("ascii", errors="ignore").splitlines()[0]
            if first.startswith("CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                req1 = await reader.readuntil(b"\r\n\r\n")
                if b"Range:" in req1:
                    writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"G" * 65536)
                    await writer.drain()
                    return
                writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            body = b"ip=93.184.216.34\nloc=DE\ncolo=FRA\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    doh_srv = await asyncio.start_server(mock_doh, "127.0.0.1", 0)
    doh_port = doh_srv.sockets[0].getsockname()[1]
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

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray.exe"; fake_xr.write_bytes(b"mock")
        in_f = td_p / "proxies.txt"
        in_f.write_text(
            "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=ip.ex.com#LITERAL_IP\n"
            "vless://11111111-2222-3333-4444-555555555552@fast-domain.test:443?security=tls&sni=fast.ex.com#FAST_DOM\n"
            "vless://11111111-2222-3333-4444-555555555553@slow-domain.test:443?security=tls&sni=slow.ex.com#SLOW_DOM\n"
            "vless://11111111-2222-3333-4444-555555555554@nx-dead.test:443?security=tls&sni=nx.ex.com#DEAD_NX\n",
            encoding="utf-8",
        )
        out_dir = td_p / "out_par"

        o_xr, o_sb, o_ver, o_hip, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _ok_hip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _ok_hip

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.doh_endpoints = (f"http://127.0.0.1:{doh_port}/dns-query",)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            c.enable_ip_quality_check = False
            c.stream_min_batch_size = 1
            c.stream_fill_max_wait_sec = 0.05
            return c, up
        main_mod._build_config = _cbc

        bus = ScanEventBus()
        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None, quiet_live=True, db=None,
            xray=fake_xr, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=False, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=False, no_parallel_dns=False, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=2, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
        )
        try:
            rc = await main_mod.run_pipeline(ns, event_bus=bus)
            assert rc == 0
            # CORE PROOF: First proxy scan happened BEFORE slow-domain.test finished DNS!
            assert first_scan_ts["val"] > 0.0 and dns_done_ts["val"] > 0.0
            assert first_scan_ts["val"] < dns_done_ts["val"] - 0.10, (
                f"Proxy scan did NOT run in parallel with slow DNS! first_scan={first_scan_ts['val']:.3f}s vs dns_done={dns_done_ts['val']:.3f}s"
            )

            ver = (out_dir / "verified.txt").read_text(encoding="utf-8").splitlines()
            assert len(ver) == 3, f"Expected 3 verified proxies (1 NXDOMAIN filtered), got {ver}"

            conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
            dns_cached_cnt = conn.execute("SELECT COUNT(*) FROM dns_cache").fetchone()[0]
            nx_fails = conn.execute("SELECT COUNT(*) FROM scan_failures WHERE failure_stage='dns'").fetchone()[0]
            conn.close()
            assert dns_cached_cnt == 2, f"Expected 2 domains saved to dns_cache, got {dns_cached_cnt}"
            assert nx_fails == 1, f"Expected 1 DNS NXDOMAIN failure in SQLite, got {nx_fails}"

            snap = bus.get_snapshot()
            assert snap["dns_progress"]["parallel"] is True and snap["dns_progress"]["resolved"] == 2
            assert snap["dns_progress"]["nxdomain"] == 1 and snap["dns_progress"]["active"] is False

            # Now test --no-parallel-dns: first scan MUST happen AFTER slow DNS finishes!
            first_scan_ts["val"] = 0.0
            dns_done_ts["val"] = 0.0
            t0 = time.perf_counter()
            ns_seq = argparse.Namespace(**{**vars(ns), "output_dir": td_p / "out_seq", "no_parallel_dns": True})
            rc2 = await main_mod.run_pipeline(ns_seq)
            assert rc2 == 0
            assert first_scan_ts["val"] >= dns_done_ts["val"] - 0.02, (
                f"--no-parallel-dns should wait for DNS! first_scan={first_scan_ts['val']:.3f}s vs dns_done={dns_done_ts['val']:.3f}s"
            )
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            doh_srv.close(); await doh_srv.wait_closed()
            px_srv.close(); await px_srv.wait_closed()

    print("[OK] 3 (E2E Parallel DNS+Scan ran concurrently before slow DNS finished, saved dns_cache/NXDOMAIN, & --no-parallel-dns verified) PASSED!")


def test_4_web_ui_settings_and_cli_parity() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws = (ROOT / "web_server.py").read_text(encoding="utf-8")

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    for tok in (
        'id="cfg_enable_parallel_dns"',
        'id="dnsLivePill"',
        "enable_parallel_dns",
        "--no-parallel-dns",
        "function updateDnsProgressUI(",
        "addEventListener('dns_progress'",
    ):
        assert tok in html, f"Missing v64 Web UI token: {tok}"

    assert "no_parallel_dns" in ws
    with tempfile.TemporaryDirectory() as td:
        defs = SettingsStore(project_root=Path(td)).default_settings()
        assert defs.get("enable_parallel_dns") is True

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js)
            tmp_js = Path(tf.name)
        try:
            r_node = subprocess.run([node_bin, "--check", str(tmp_js)], capture_output=True, text=True)
            assert r_node.returncode == 0, f"node --check failed:\n{r_node.stderr}"
        finally:
            tmp_js.unlink(missing_ok=True)
    print("[OK] 4 (Web UI cfg_enable_parallel_dns, dnsLivePill, SettingsStore, web_server & JS syntax) PASSED!")


def main() -> None:
    asyncio.run(test_1_dns_streaming_emits_before_slow_domain_finishes())
    asyncio.run(test_2_three_stage_streaming_dns_into_tcp())
    asyncio.run(test_3_e2e_pipeline_parallel_dns_concurrency_and_fallback())
    test_4_web_ui_settings_and_cli_parity()
    print("\n[ALL PASS] v64 Parallel Streaming DNS alongside Proxy Scanning Suite PASSED!")


if __name__ == "__main__":
    main()
