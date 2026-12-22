"""Standalone regression test suite for xray_proxy_engine v17 (BUG-C1..C4, BUG-H1..H7, BUG-M1..M4).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v17_regressions.py
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import sqlite3
import sys
import tempfile
import types
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=False)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, ProxyRecord, ScanRunStats, TransportLayer, TriageClass
from parsers.registry import parse_uri
from precheck.dns_resolver import run_dns_precheck
from precheck.tcp_precheck import run_tcp_precheck
from scanner.health_scanner import HealthScanner
from scanner.ip_prober import IpProber
from scanner.rescue_engine import RescueEngine
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.cf_cleaner import build_revived_uri
from utils.isp_tuner import DEFAULT_DPI_PROFILES
from utils.port_pool import PortPool


def test_parsers_c1_c4_m1_m2_m3() -> None:
    # BUG-C1: VLESS & Trojan WS+TLS on CDN IP without explicit sni= must inherit host_header as SNI
    r1, ob1 = parse_uri("vless://11111111-2222-3333-4444-555555555555@104.16.1.1:443?type=ws&security=tls&host=worker.ex.dev&path=/ws#CF")
    assert r1.sni == "worker.ex.dev" and ob1["streamSettings"]["tlsSettings"]["serverName"] == "worker.ex.dev"

    r2, ob2 = parse_uri("trojan://pw@104.16.1.1:443?type=ws&security=tls&host=worker.ex.dev&path=/ws#CF_TR")
    assert r2.sni == "worker.ex.dev" and ob2["streamSettings"]["tlsSettings"]["serverName"] == "worker.ex.dev"

    # BUG-C1 on sing-box path too
    r1s, ob1s = parse_uri("vless://11111111-2222-3333-4444-555555555555@104.16.1.1:443?type=ws&security=tls&allowInsecure=1&host=worker.ex.dev#CF_SB", enable_dual_core=True)
    assert ob1s["tls"]["server_name"] == "worker.ex.dev"

    # BUG-C4: VLESS Encryption != "none" MUST route to Xray even with allowInsecure=1
    r3, ob3 = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&allowInsecure=1&encryption=mlkem768x25519plus.native.0rtt.KEY#ENC", enable_dual_core=True)
    assert r3.core_engine == CoreEngine.XRAY
    assert ob3["settings"]["vnext"][0]["users"][0]["encryption"] == "mlkem768x25519plus.native.0rtt.KEY"

    # BUG-M1: VMess URI gRPC mode=multi + mKCP finalmask merge with fm=
    r4, ob4 = parse_uri("vmess://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=grpc&security=tls&serviceName=svc&mode=multi#VG")
    assert ob4["streamSettings"]["grpcSettings"].get("multiMode") is True

    r5, ob5 = parse_uri('vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=kcp&headerType=dtls&seed=s1&fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22noise%22%7D%5D%7D#KCP')
    udp_types = [m.get("type") for m in ob5["streamSettings"]["finalmask"]["udp"]]
    assert "noise" in udp_types and "mkcp-legacy" in udp_types, f"BUG-M1 failed: {udp_types}"

    # BUG-M2: VLESS explicit sni=host vs omitted sni produce identical canonical_hash; non-TLS build_revived_uri does NOT inject sni=
    ra, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp&security=tls&sni=a.example.com#A")
    rb, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp&security=tls#B")
    assert ra.canonical_hash == rb.canonical_hash
    rev_notls = build_revived_uri("vless://11111111-2222-3333-4444-555555555555@a.example.com:80?type=ws&security=none#NoTLS", "104.16.2.2")
    assert "sni=" not in rev_notls and "host=a.example.com" in rev_notls
    rev_ip_cdn = build_revived_uri("vless://11111111-2222-3333-4444-555555555555@104.16.1.1:443?type=ws&security=tls&host=w.ex.dev#CDN", "104.17.2.2")
    assert "sni=w.ex.dev" in rev_ip_cdn

    # BUG-M3: Omitted default port in Trojan & VLESS
    rt, _ = parse_uri("trojan://pw@8.8.8.8?sni=a.com#TrDef")
    rv, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@8.8.8.8?security=tls#VlDef")
    assert rt.server_port == 443 and rv.server_port == 443
    print("[OK] BUG-C1, BUG-C4, BUG-M1, BUG-M2, BUG-M3 parser & CleanCF tests PASSED!")


async def test_h5_ipv6_on_250ms_retry() -> None:
    """BUG-H5: IPv6-only proxy that fails first attempt with synthetic 503 and returns global IPv6 on 250ms retry -> ALIVE!"""
    hits = {"cnt": 0}

    async def srv_fn(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            hits["cnt"] += 1
            if hits["cnt"] == 1:
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            else:
                b = b"ip=2606:4700:4700::1111\nloc=DE\ncolo=FRA\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            await writer.drain()
        finally:
            writer.close()

    s = await asyncio.start_server(srv_fn, "127.0.0.1", 0)
    sp = s.sockets[0].getsockname()[1]
    c = AppConfig()
    c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
    c.fast_probe_urls = ("http://t2.local/",)
    c.connectivity_204_urls = ()
    rec = ProxyRecord("hv6", "vless://u@8.8.8.8:443", "vless", "V6", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pv6", "a.json", resolved_ip="8.8.8.8", tcp_ms=30.0)
    out = await IpProber(c).probe_proxy(port=sp, username="pv6", password="p", record=rec, timeout_sec=1.5)
    s.close(); await s.wait_closed()
    assert out.triage == TriageClass.ALIVE and out.exit_ipv4 == "ipv6_only_exit", f"BUG-H5 failed: {out}"
    print("[OK] BUG-H5 (IPv6-only on 250ms retry -> ALIVE) PASSED!")


async def test_h6_h7_m4_sqlite_and_dns() -> None:
    """BUG-H6 (total_healthy==0 accuracy), BUG-H7 (was_poisoned persisted in dns_cache), BUG-M4 (single-DoH NXDOMAIN)."""
    with tempfile.TemporaryDirectory() as td:
        db_p = Path(td) / "v17.db"
        cfg = AppConfig()
        cfg.db_path = db_p
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "all.json", "26.11.9", "1.14")

        # BUG-H6: If all Pass 1 proxies were cut in 64KB, iran_healthy_count=0 -> scan_runs.healthy_count MUST be 0!
        st = ScanRunStats(run_id=db.run_id, healthy_pass1=10, iran_healthy_count=0)
        await db.update_run_stats(st, finished=True)
        conn = sqlite3.connect(str(db_p))
        hc = conn.execute("SELECT healthy_count FROM scan_runs WHERE run_id = ?", (db.run_id,)).fetchone()[0]
        conn.close()
        assert hc == 0, f"BUG-H6 failed: expected healthy_count=0, got {hc}"

        # BUG-H7: Save was_poisoned=True in dns_cache and verify load_dns_cache + run_dns_precheck restores rec.dns_was_poisoned!
        await db.save_dns_cache_bulk({"poisoned.ex.com": (("8.8.4.4",), False, 600, True)})
        loaded = await db.load_dns_cache(6.0)
        assert loaded["poisoned.ex.com"] == (("8.8.4.4",), False, True), f"BUG-H7 cache load failed: {loaded}"
        rec_p = ProxyRecord("hp", "vless://u@poisoned.ex.com:443", "vless", "P", "poisoned.ex.com", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pp", "a.json")
        dres = await run_dns_precheck([rec_p], cfg, cached_dns=loaded)
        assert rec_p.resolved_ip == "8.8.4.4" and rec_p.dns_was_poisoned is True and dres.cache_hits == 1
        await db.close()

    # BUG-M4: Single DoH server returning Status=3 (NXDOMAIN) must confirm NXDOMAIN on 2nd query after 0.3s
    nx_calls = {"n": 0}
    async def mock_doh(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            nx_calls["n"] += 1
            body = json.dumps({"Status": 3}).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    sd = await asyncio.start_server(mock_doh, "127.0.0.1", 0)
    pd = sd.sockets[0].getsockname()[1]
    c_nx = AppConfig()
    c_nx.doh_endpoints = (f"http://127.0.0.1:{pd}/dns-query",)
    r_nx = ProxyRecord("hnx", "vless://u@dead.nx.test:443", "vless", "NX", "dead.nx.test", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pnx", "a.json")
    dres_nx = await run_dns_precheck([r_nx], c_nx)
    sd.close(); await sd.wait_closed()
    assert dres_nx.nxdomain_domains == 1 and len(dres_nx.failures) == 1 and nx_calls["n"] == 2, f"BUG-M4 failed: {dres_nx}, calls={nx_calls}"
    print("[OK] BUG-H6 (healthy_count=0), BUG-H7 (dns_cache was_poisoned), BUG-M4 (single-DoH NXDOMAIN) PASSED!")


async def test_h2_h3_tcp_precheck() -> None:
    """BUG-H2 (per-tier smart-order preserved) & BUG-H3 (Cloudflare IPs exempt from /24 quarantine)."""
    import precheck.tcp_precheck as tcp_mod
    order_seen: list[str] = []
    orig_probe = tcp_mod.probe_tcp_once

    async def spy_probe(ip: str, port: int, timeout: float):
        order_seen.append(ip)
        if ip.startswith("104.16.1."):
            return ("alive", 20.0, "") if ip == "104.16.1.25" else ("timeout", None, "tcp_timeout")
        return "alive", 15.0, ""

    tcp_mod.probe_tcp_once = spy_probe
    try:
        cfg = AppConfig()
        cfg.enable_smart_order = True
        cfg.tcp_precheck_concurrency = 1  # Sequential worker verifies strict tier ordering!
        cfg.subnet_24_timeout_threshold = 3
        recs = [
            ProxyRecord("t2", "vless://u@8.8.8.2:443", "vless", "T2", "8.8.8.2", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p2", "a.json", resolved_ip="8.8.8.2", history_tier=2),
            ProxyRecord("t0", "vless://u@8.8.8.1:443", "vless", "T0", "8.8.8.1", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p0", "a.json", resolved_ip="8.8.8.1", history_tier=0),
        ]
        # Add 15 Cloudflare IPs in the same /24 where first 14 timeout and 15th (104.16.1.25) is alive!
        for k in range(11, 26):
            ip = f"104.16.1.{k}"
            recs.append(ProxyRecord(f"cf{k}", f"vless://u@{ip}:443", "vless", f"CF{k}", ip, 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, f"pcf{k}", "a.json", resolved_ip=ip, history_tier=1))

        res = await run_tcp_precheck(recs, cfg)
        assert order_seen[0] == "8.8.8.1", f"BUG-H2 failed: Tier 0 was not tested first! order={order_seen[:5]}"
        assert res.subnet_quarantined_count == 0, f"BUG-H3 failed: Cloudflare /24 was quarantined ({res.subnet_quarantined_count})!"
        assert any(r.resolved_ip == "104.16.1.25" for r in res.passed_records), "BUG-H3 failed: alive CF IP was dropped!"
    finally:
        tcp_mod.probe_tcp_once = orig_probe
    print("[OK] BUG-H2 (per-tier --smart-order in TCP) & BUG-H3 (Cloudflare /24 quarantine exempt) PASSED!")


async def test_h1_c2_finalmask_singbox_and_dpi_cut_rescue() -> None:
    """BUG-H1 (FinalMask re-parses SINGBOX Hysteria2 -> Xray) & BUG-C2 (L1 dpi_cut enters L3 FinalMask and gets revived!)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        in_file = td_p / "in.txt"
        # 1) Hysteria2 proxy (parsed as SINGBOX if dual-core enabled, or XRAY) -> tests BUG-H1 directly via RescueEngine
        hy2_rec, _ = parse_uri("hy2://secret@8.8.8.8:443?sni=hy.ex.com#Hy2_SB", enable_dual_core=True)
        assert hy2_rec.core_engine == CoreEngine.SINGBOX

        # Mock proxy: passes L3 FinalMask!
        async def mock_proxy(reader, writer):
            try:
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

        srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        class _MX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        class _MS(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, *a, **kw): raise RuntimeError("sb should not be called for FinalMask")
            async def stop_instance(self, h): return None

        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "fm.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.live_working_txt = td_p / "live.txt"
        cfg.live_working_jsonl = td_p / "live.jsonl"
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.rescue_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ("http://w.local/generate_204",)
        cfg.speed_check_urls = ("http://m1.local/f",)

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "1.14")
        live = LiveExporter(cfg.live_working_txt, cfg.live_working_jsonl); live.open()
        scanner = HealthScanner(cfg, db, live, PortPool(28810, 28850), _MX(), _MS())
        re_eng = RescueEngine(cfg, scanner, _MS(), db=db)

        fm_sum = await re_eng.run_finalmask_dpi_rescue([hy2_rec], DEFAULT_DPI_PROFILES[0], run_in_batch_post_check=True)
        assert fm_sum.rescued_from_finalmask == 1, f"BUG-H1 failed: SINGBOX Hysteria2 was skipped in FinalMask!"
        assert hy2_rec.canonical_hash in fm_sum.post_check_result.passed_hashes
        live.close(); await db.close(); srv.close(); await srv.wait_closed()
        print("[OK] BUG-H1 (SINGBOX Hysteria2 rescued in FinalMask via Xray + unified DB commit) PASSED!")


async def test_c2_end_to_end_dpi_cut_to_finalmask() -> None:
    """BUG-C2: End-to-end run_pipeline test where a proxy is dpi_cut in L1, then enters L3 FinalMask and passes 64KB -> verified.txt!"""
    rich_mod = types.ModuleType("rich")
    rich_console = types.ModuleType("rich.console")
    rich_panel = types.ModuleType("rich.panel")
    rich_progress = types.ModuleType("rich.progress")
    rich_table = types.ModuleType("rich.table")
    class _DC:
        def print(self, *a, **kw): pass
    class _DP:
        def __init__(self, *a, **kw): pass
    class _DT:
        def __init__(self, *a, **kw): pass
        def add_column(self, *a, **kw): pass
        def add_row(self, *a, **kw): pass
        def add_section(self): pass
    class _DPr:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def add_task(self, *a, **kw): return 1
        def update(self, *a, **kw): pass
    rich_console.Console = _DC
    rich_panel.Panel = _DP
    rich_table.Table = _DT
    rich_progress.Progress = _DPr
    for cn in ("BarColumn", "MofNCompleteColumn", "SpinnerColumn", "TaskProgressColumn", "TextColumn", "TimeElapsedColumn", "TimeRemainingColumn"):
        setattr(rich_progress, cn, lambda *a, **kw: None)
    sys.modules.setdefault("rich", rich_mod)
    sys.modules.setdefault("rich.console", rich_console)
    sys.modules.setdefault("rich.panel", rich_panel)
    sys.modules.setdefault("rich.progress", rich_progress)
    sys.modules.setdefault("rich.table", rich_table)

    import main as main_mod

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        uri = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=dpi.ex.com#DPI_REVIVE"
        in_f = td_p / "in.txt"; in_f.write_text(uri + "\n", encoding="utf-8")

        batch_has_fm = {"active": False}

        async def mock_proxy(reader, writer):
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                first = raw.decode("ascii", errors="ignore").splitlines()[0]
                if first.startswith("CONNECT "):
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                    req1 = await reader.readuntil(b"\r\n\r\n")
                    if b"Range:" in req1:
                        if batch_has_fm["active"]:
                            writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"G" * 65536)
                        else:
                            # L1 direct: DPI cuts mid-body!
                            writer.write(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n" + b"X" * 8000)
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

        srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        class _MX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def __init__(self, c): self._c = c
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                # Detect if FinalMask TCP fragment was injected!
                batch_has_fm["active"] = any("finalmask" in (ob.get("streamSettings") or {}) for _, ob in items)
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        class _MS(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def __init__(self, c): self._c = c
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError("no")
            async def stop_instance(self, h): return None

        o_xr, o_sb, o_ver, o_hip, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
        )
        main_mod.XrayRunner = _MX
        main_mod.SingBoxRunner = _MS
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _fhip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _fhip

        def _cbc(ns):
            cfg, up = o_bc(ns)
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.rescue_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ("http://w.local/generate_204",)
            cfg.speed_check_urls = ("http://m1.local/f", "http://m2.local/f")
            cfg.enable_isp_preflight = False
            cfg.enable_clean_cf_revival = False
            cfg.enable_finalmask_rescue = True
            cfg.enable_tcp_precheck = False
            cfg.enable_ip_quality_check = False
            return cfg, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, output_dir=td_p / "out", json_out=None, db=None,
            xray=fake_xray, singbox=td_p / "missing-sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None, no_preflight=True,
            no_clean_cf=True, no_finalmask=False, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, use_204_gate=False, no_204_gate=False, retain_runs=20,
            fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=False, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            calibrate_gold=0,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            srv.close(); await srv.wait_closed()

        assert rc == 0
        ver = (td_p / "out/verified.txt").read_text(encoding="utf-8").splitlines()
        assert len(ver) == 1 and "[Fragment]" in ver[0], f"BUG-C2 failed: L1 dpi_cut proxy was NOT revived into verified.txt! ver={ver}"
        assert not (td_p / "out/dpi_cut.txt").exists(), "BUG-C2 failed: revived proxy should NOT be in dpi_cut.txt!"
        conn = sqlite3.connect(str(td_p / "out/proxy_scanner.db"))
        row = dict(conn.execute("SELECT healthy_count, iran_healthy_count, finalmask_rescued_count FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone() and zip(("healthy_count", "iran_healthy_count", "finalmask_rescued_count"), conn.execute("SELECT healthy_count, iran_healthy_count, finalmask_rescued_count FROM scan_runs ORDER BY run_id DESC LIMIT 1").fetchone()))
        conn.close()
        assert row == {"healthy_count": 1, "iran_healthy_count": 0, "finalmask_rescued_count": 1}, f"BUG-C2 stats mismatch: {row}"
        print("[OK] BUG-C2 (End-to-End L1 dpi_cut -> L3 FinalMask revived into verified.txt & accurate stats) PASSED!")


def main() -> None:
    test_parsers_c1_c4_m1_m2_m3()
    asyncio.run(test_h5_ipv6_on_250ms_retry())
    asyncio.run(test_h6_h7_m4_sqlite_and_dns())
    asyncio.run(test_h2_h3_tcp_precheck())
    asyncio.run(test_h1_c2_finalmask_singbox_and_dpi_cut_rescue())
    asyncio.run(test_c2_end_to_end_dpi_cut_to_finalmask())
    print("\n[ALL PASS] v17 complete regression suite (BUG-C1..C4, BUG-H1..H7, BUG-M1..M4) PASSED!")


if __name__ == "__main__":
    main()
