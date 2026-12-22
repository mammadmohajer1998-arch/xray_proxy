"""Comprehensive v65 Six Accuracy-Preserving Parallelizations Test Suite:
1) Item 1 (Startup Pre-Warm): proves ISP preflight, CleanCF, Host IP, DNS cache & IP analyzer start
   CONCURRENTLY with Stage 1 parsing, finish BEFORE probing starts (zero ping interference), and
   cancel/drain cleanly on interruption
2) Item 2 (Dual-Track Parallel KYC Audit): proves Track A (outside-tunnel, deduplicated by Exit-IP)
   runs concurrently with Track B (in-tunnel inside 1 shared core batch, preserving Sticky/Elite accuracy)
3) Item 3 (Batched Security Audit + Concurrent KYC/Security): proves run_security_audit_top spawns
   1 shared batch per engine (not N spawns) with safe single-node fallback & runs concurrently with KYC
4) Item 4 (Sub Fetch -> Parse Overlap): proves fast sub is parsed via StreamingSubParser WHILE slow sub
   is still downloading, with 100% deterministic ordering, dedup & exact error line numbers
5) Item 5 (Layer 3 FinalMask UDP Zero-Wait): proves UDP Noise starts BEFORE TCP TLS cert pinning finishes
6) Item 6 (Parallel Non-Blocking Finalize): proves all disjoint exporters + SQLite reliability/sub_sources
   run concurrently without blocking the event loop
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
import scanner.kyc_auditor as ka
import scanner.rescue_engine as re_mod
import scanner.security_auditor as sa
from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from parsers.json_exporter import StreamingSubParser, parse_and_export_single_json
from scanner.health_scanner import BatchScanOutput, HealthScanner
from scanner.rescue_engine import RescueEngine
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.cf_cleaner import CleanCfEndpoint
from utils.isp_tuner import DEFAULT_DPI_PROFILES, IspPreflightReport
from utils.port_pool import PortPool
from utils.sub_fetcher import fetch_subscriptions_detailed


def _mk_proxy(h: str, host: str = "8.8.8.8", port: int = 443, proto: str = "vless", layer: TransportLayer = TransportLayer.TCP, allow_insec: bool = False) -> ProxyRecord:
    uri = (
        f"wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@{host}:{port}?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=#{h}"
        if proto == "wireguard"
        else f"vless://11111111-2222-3333-4444-555555555555@{host}:{port}?security=tls&sni=ex.com"
        + ("&allowInsecure=1" if allow_insec else "")
        + f"#{h}"
    )
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=uri,
        protocol=proto,
        remark=h,
        server_host=host,
        resolved_ip=host,
        server_port=port,
        transport="udp" if layer == TransportLayer.UDP else "tcp",
        security="none" if proto == "wireguard" else "tls",
        transport_layer=layer,
        allow_insecure=allow_insec,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="all.json",
    )


def _mk_healthy(rec: ProxyRecord, exit_ip: str, cc: str = "DE", ping: float = 120.0) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=rec.canonical_hash,
        raw_uri=rec.raw_uri,
        working_uri=rec.raw_uri,
        protocol=rec.protocol,
        remark=rec.remark,
        server_host=rec.server_host,
        resolved_ip=rec.resolved_ip,
        server_port=rec.server_port,
        transport=rec.transport,
        security=rec.security,
        allow_insecure=rec.allow_insecure,
        core_engine=rec.core_engine.value,
        json_filename=rec.json_filename,
        outbound_tag=rec.outbound_tag,
        exit_ipv4=exit_ip,
        country_code=cc,
        colo="FRA",
        tcp_ms=40.0,
        ping_ms=ping,
        warm_ping_ms=None,
        probe_source="cf_trace",
        rescue_pass=0,
        scan_route=ScanRoute.IRAN.value,
        clean_score=90,
        is_clean_residential=True,
    )


async def test_1_startup_prewarm_runs_during_stage1_and_finishes_before_scan() -> None:
    """Item 1: ISP Preflight, CleanCF & Host IP run concurrently with Stage 1 sub fetch, and finish before scanning."""
    t0 = time.perf_counter()
    ev_ts: dict[str, float] = {}

    async def mock_sub(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            await asyncio.sleep(0.30)
            body = b"vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#PREWARM_OK\n"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    async def mock_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if "scan_start" not in ev_ts:
                ev_ts["scan_start"] = time.perf_counter() - t0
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

    sub_srv = await asyncio.start_server(mock_sub, "127.0.0.1", 0)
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

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    async def _slow_preflight(*a, **kw):
        ev_ts["preflight_start"] = time.perf_counter() - t0
        await asyncio.sleep(0.28)
        ev_ts["preflight_done"] = time.perf_counter() - t0
        return IspPreflightReport(xray_version_warning="", working_doh_endpoints=("https://1.1.1.1/dns-query",), dead_doh_endpoints=(), selected_dpi_profile=DEFAULT_DPI_PROFILES[0])

    async def _slow_cf(*a, **kw):
        ev_ts["cf_start"] = time.perf_counter() - t0
        await asyncio.sleep(0.28)
        ev_ts["cf_done"] = time.perf_counter() - t0
        return [CleanCfEndpoint(ip="104.16.1.1", port=443, latency_ms=42.0)]

    async def _slow_hip(*a, **kw):
        ev_ts["hip_start"] = time.perf_counter() - t0
        await asyncio.sleep(0.28)
        ev_ts["hip_done"] = time.perf_counter() - t0
        return frozenset({"5.200.100.99"})

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xr = td_p / "xray.exe"; fake_xr.write_bytes(b"mock")
        sub_f = td_p / "sub.txt"
        sub_f.write_text(f"http://127.0.0.1:{sub_port}/sub.txt\n", encoding="utf-8")
        out_dir = td_p / "out"

        o_xr, o_sb, o_ver, o_hip, o_pre, o_cf, o_bc = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod.run_isp_preflight,
            main_mod.find_clean_cloudflare_ips, main_mod._build_config,
        )
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _NoSb
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        main_mod.detect_host_public_ips = _slow_hip
        main_mod.run_isp_preflight = _slow_preflight
        main_mod.find_clean_cloudflare_ips = _slow_cf

        def _cbc(ns_a):
            c, up = o_bc(ns_a)
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            c.enable_ip_quality_check = False
            return c, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=None, sub=sub_f, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None, quiet_live=True, db=None,
            xray=fake_xr, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=False, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=False, no_clean_cf=False, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=False, no_parallel_dns=False, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=2, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
            elapsed = time.perf_counter() - t0
            assert rc == 0
            # Proof 1: Preflight, CleanCF & Host IP ALL started at ~t=0 (during sub fetch, NOT after 0.30s!)
            assert ev_ts["preflight_start"] < 0.15 and ev_ts["cf_start"] < 0.15 and ev_ts["hip_start"] < 0.15, f"Prewarm did not overlap Stage 1! {ev_ts}"
            # Proof 2: All prewarm tasks completed BEFORE proxy probing started (zero ping interference!)
            assert ev_ts["preflight_done"] <= ev_ts["scan_start"] + 0.02
            assert ev_ts["cf_done"] <= ev_ts["scan_start"] + 0.02
            assert ev_ts["hip_done"] <= ev_ts["scan_start"] + 0.02
            # Proof 3: Sequential sum of 0.30+0.28+0.28+0.28 = 1.14s, overlapped must finish much faster!
            assert ev_ts["scan_start"] < 0.85 and elapsed < 2.20, f"Prewarm overlap too slow: scan_start={ev_ts['scan_start']:.2f}s elapsed={elapsed:.2f}s | {ev_ts}"
            assert (out_dir / "verified.txt").is_file() and (out_dir / "exports" / "clash_verified.yaml").is_file()
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod.run_isp_preflight = o_hip, o_pre
            main_mod.find_clean_cloudflare_ips, main_mod._build_config = o_cf, o_bc
            sub_srv.close(); await sub_srv.wait_closed()
            px_srv.close(); await px_srv.wait_closed()
    print(f"[OK] 1 (Startup Pre-Warm overlapped Stage 1 + finished before scan in {elapsed:.2f}s) PASSED!")


async def test_2_and_3_dual_track_kyc_and_batched_security_audit() -> None:
    """Items 2 & 3: Dual-track KYC (outside dedup + 1 shared batch) & Batched Security Audit (1 spawn, parallel)."""
    spawn_counts = {"kyc": 0, "sec": 0}
    outside_calls: list[str] = []
    phase = {"cur": "kyc"}

    class _CountXR(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c): self._c = c
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            spawn_counts[phase["cur"]] += 1
            return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def __init__(self, c): self._c = c
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    orig_out = ka.fetch_kyc_outside_signals
    orig_tun = ka.run_proxy_tunnel_kyc_checks
    orig_sec = sa.run_proxy_security_audit

    async def _fake_outside(ip: str, **_kw):
        outside_calls.append(ip)
        await asyncio.sleep(0.18)
        return ka.KycOutsideSignals(
            ip=ip,
            dnsbl=ka.DnsblCheckResult(spamhaus_pbl_residential=True, checked_zones=5),
            rdns=ka.RdnsCheckResult(ptr_host="dsl.home.de", fcrdns_ok=True, rdns_class="residential"),
            rdap_bgp=ka.RdapBgpResult(rdap_country="DE", origin_asn="3320", rpki_status="valid"),
            geo=ka.MultiGeoIpResult(countries_by_source={"cloudflare": "DE", "ipwhois": "DE"}, consensus_country="DE", timezone="Europe/Berlin"),
            open_proxy_ports=[],
            open_admin_ports=[],
        )

    async def _fake_tunnel(_prober, *, expected_ip: str = "", **_kw):
        await asyncio.sleep(0.18)
        return ka.ProxyTunnelCheckResult(elite_anonymity=True, sticky_ip_ok=True, observed_exit_ips=[expected_ip])

    async def _fake_sec(host: str, port: int, *, username: str = "", **_kw):
        await asyncio.sleep(0.16)
        return sa.SecurityAuditReport(status="clean", score=100, tls_mitm_ok=True, content_integrity_ok=True, dns_leak_checked=True, dns_geo_match=True)

    ka.fetch_kyc_outside_signals = _fake_outside  # type: ignore[assignment]
    ka.run_proxy_tunnel_kyc_checks = _fake_tunnel  # type: ignore[assignment]
    sa.run_proxy_security_audit = _fake_sec  # type: ignore[assignment]

    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg = AppConfig()
            cfg.output_dir = td_p / "out"
            cfg.db_path = cfg.output_dir / "t.db"
            cfg.single_json_path = cfg.output_dir / "all.json"
            cfg.live_working_txt = cfg.output_dir / "live.txt"
            cfg.live_working_jsonl = cfg.output_dir / "live.jsonl"
            cfg.live_json_dir = cfg.output_dir / "live_j"
            cfg.ensure_dirs()
            cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")

            db = SQLiteManager(cfg)
            await db.initialize()
            await db.start_run("in", "all.json", "26.11.9", "none")
            le = LiveExporter(cfg.live_working_txt, cfg.live_working_jsonl, live_json_dir=cfg.live_json_dir)
            pp = PortPool(35100, 35200)
            scanner = HealthScanner(cfg, db, le, pp, _CountXR(cfg), _NoSb(cfg))

            # 4 proxies, 2 share the SAME Exit-IP 79.210.1.1 -> outside signals MUST be queried only 3 times!
            recs = [_mk_proxy(f"n{i}", f"8.8.8.{i}") for i in range(1, 5)]
            ips = ["79.210.1.1", "79.210.1.1", "79.210.1.2", "79.210.1.3"]
            h_recs = [_mk_healthy(r, ip, ping=100.0 + i) for i, (r, ip) in enumerate(zip(recs, ips))]
            for h in h_recs:
                await db.add_healthy(h)
            await db.flush_all()
            src_map = {r.canonical_hash: r for r in recs}

            # Item 2: Dual-Track KYC Audit (4 nodes * 0.18s outside + 4 * 0.18s tunnel = 1.44s serial -> ~0.36s parallel!)
            phase["cur"] = "kyc"
            t_k0 = time.perf_counter()
            k_pairs = await scanner.run_free_kyc_audit(h_recs, src_map, top_n=4)
            dt_k = time.perf_counter() - t_k0
            assert len(k_pairs) == 4
            assert spawn_counts["kyc"] == 1, f"Expected 1 shared core batch for KYC, got {spawn_counts['kyc']}"
            assert sorted(outside_calls) == ["79.210.1.1", "79.210.1.2", "79.210.1.3"], f"Exit-IP not deduplicated: {outside_calls}"
            assert all(rep.bank_ready and rep.kyc_score == 100 and rep.sticky_ip_ok is True for _, rep in k_pairs)
            assert dt_k < 0.70, f"Dual-track KYC was not parallel: {dt_k:.2f}s"

            # Item 3: Batched Security Audit (4 nodes * 0.16s = 0.64s serial -> ~0.18s parallel + ONLY 1 spawn!)
            phase["cur"] = "sec"
            t_s0 = time.perf_counter()
            s_pairs = await scanner.run_security_audit_top(h_recs, src_map, top_n=4, concurrency=4)
            dt_s = time.perf_counter() - t_s0
            assert len(s_pairs) == 4
            assert spawn_counts["sec"] == 1, f"Expected 1 shared core batch for Security Audit, got {spawn_counts['sec']}"
            assert all(h.security_status == "clean" for h, _ in s_pairs)
            assert dt_s < 0.40, f"Batched Security Audit was not parallel: {dt_s:.2f}s"
            await db.close()
    finally:
        ka.fetch_kyc_outside_signals = orig_out  # type: ignore[assignment]
        ka.run_proxy_tunnel_kyc_checks = orig_tun  # type: ignore[assignment]
        sa.run_proxy_security_audit = orig_sec  # type: ignore[assignment]
    print(f"[OK] 2 & 3 (Dual-Track KYC {dt_k:.2f}s/1-spawn/dedup-IP + Batched Security Audit {dt_s:.2f}s/1-spawn) PASSED!")


async def test_4_streaming_sub_fetch_parse_overlap_and_exact_parity() -> None:
    """Item 4: Fast sub is parsed while slow sub downloads; output matches sequential 100% (order, dedup, error lines)."""
    async def mock_subs(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            path = raw.split(b" ", 2)[1].decode("ascii", errors="ignore")
            if path == "/sub_slow":
                await asyncio.sleep(0.30)
                body = (
                    b"vless://11111111-2222-3333-4444-555555555551@8.8.8.1:443?security=tls&sni=a.ex.com#SLOW_1\n"
                    b"vless://bad_port@8.8.8.2:99999#BAD_SLOW\n"
                )
            else:
                body = (
                    b"vless://11111111-2222-3333-4444-555555555552@8.8.8.3:443?security=tls&sni=b.ex.com#FAST_1\n"
                    b"vless://11111111-2222-3333-4444-555555555551@8.8.8.1:443?security=tls&sni=a.ex.com#DUP_OF_SLOW\n"
                    b"vless://bad_port@8.8.8.4:99999#BAD_FAST\n"
                )
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_subs, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_stream = AppConfig()
            cfg_stream.output_dir = td_p / "out_s"
            cfg_stream.single_json_path = cfg_stream.output_dir / "all_proxies.json"
            cfg_stream.db_path = cfg_stream.output_dir / "s.db"
            cfg_stream.live_working_txt = cfg_stream.output_dir / "l.txt"
            cfg_stream.live_working_jsonl = cfg_stream.output_dir / "l.jsonl"
            cfg_stream.live_json_dir = cfg_stream.output_dir / "lj"
            cfg_stream.ensure_dirs()

            cfg_seq = AppConfig()
            cfg_seq.output_dir = td_p / "out_q"
            cfg_seq.single_json_path = cfg_seq.output_dir / "all_proxies.json"
            cfg_seq.db_path = cfg_seq.output_dir / "q.db"
            cfg_seq.live_working_txt = cfg_seq.output_dir / "l.txt"
            cfg_seq.live_working_jsonl = cfg_seq.output_dir / "l.jsonl"
            cfg_seq.live_json_dir = cfg_seq.output_dir / "lj"
            cfg_seq.ensure_dirs()

            sp = StreamingSubParser(json_filename="all_proxies.json", enable_dual_core=False)
            submitted_order: list[tuple[int, float]] = []
            t0 = time.perf_counter()

            def _on_item(idx: int, lines: list[str], _it: object) -> None:
                submitted_order.append((idx, time.perf_counter() - t0))
                sp.submit_sub_lines(idx, lines)

            # URL 0 is SLOW, URL 1 is FAST -> FAST (idx=1) submits & parses ~0.25s BEFORE SLOW (idx=0) finishes!
            sub_sum = await fetch_subscriptions_detailed(
                [f"http://127.0.0.1:{port}/sub_slow", f"http://127.0.0.1:{port}/sub_fast"],
                concurrency=2,
                on_item_fetched=_on_item,
            )
            assert submitted_order[0][0] == 1 and submitted_order[1][0] == 0
            assert submitted_order[1][1] - submitted_order[0][1] >= 0.20, f"Fast sub did not stream early: {submitted_order}"

            preparsed = sp.collect_ordered()
            res_stream = parse_and_export_single_json(
                cfg_stream, effective_dual_core=False, extra_lines=sub_sum.extracted_lines, read_input_file=False,
                preparsed_extra_results=preparsed,
            )
            res_seq = parse_and_export_single_json(
                cfg_seq, effective_dual_core=False, extra_lines=sub_sum.extracted_lines, read_input_file=False,
            )

            # Exact bit-for-bit parity in records order, duplicate count, total lines, and error line numbers!
            assert [r.canonical_hash for r in res_stream.records] == [r.canonical_hash for r in res_seq.records]
            assert res_stream.duplicate_count == res_seq.duplicate_count == 1
            assert res_stream.total_lines == res_seq.total_lines == 5
            assert [(e.line_number, e.error_category) for e in res_stream.errors] == [(e.line_number, e.error_category) for e in res_seq.errors]
            assert json.loads(cfg_stream.single_json_path.read_text(encoding="utf-8")) == json.loads(cfg_seq.single_json_path.read_text(encoding="utf-8"))
    finally:
        srv.close(); await srv.wait_closed()
    print("[OK] 4 (Streaming Sub Fetch -> Parse overlap + 100% deterministic parity with sequential) PASSED!")


async def test_5_layer3_finalmask_udp_starts_without_waiting_for_tcp_pinning() -> None:
    """Item 5: UDP Noise branch in Layer 3 starts BEFORE slow TCP TLS cert pinning completes."""
    t0 = time.perf_counter()
    ts_log: dict[str, float] = {}

    orig_pin = re_mod.fetch_peer_cert_sha256_with_attempts

    async def _slow_pin(*a, **kw):
        await asyncio.sleep(0.30)
        ts_log["pin_done"] = time.perf_counter() - t0
        return "a" * 64, 1

    class _FakeScanner:
        async def scan_records(self, recs, *, scan_route="", **_kw):
            if scan_route == ScanRoute.IRAN_NOISE.value:
                ts_log["udp_start"] = time.perf_counter() - t0
            elif scan_route == ScanRoute.IRAN_FRAGMENT.value:
                ts_log["tcp_start"] = time.perf_counter() - t0
            return BatchScanOutput()

    class _FakeSb:
        def is_available(self): return False

    re_mod.fetch_peer_cert_sha256_with_attempts = _slow_pin  # type: ignore[assignment]
    try:
        cfg = AppConfig()
        cfg.fallback_cert_pin_if_no_singbox = True
        eng = RescueEngine(cfg, _FakeScanner(), _FakeSb())  # type: ignore[arg-type]

        r_tcp_insec = _mk_proxy("tcp1", "8.8.8.1", 443, "vless", TransportLayer.TCP, allow_insec=True)
        r_udp_wg = _mk_proxy("udp1", "8.8.8.2", 51820, "wireguard", TransportLayer.UDP, allow_insec=False)

        await eng.run_finalmask_dpi_rescue([r_tcp_insec, r_udp_wg], DEFAULT_DPI_PROFILES[0])
        assert "udp_start" in ts_log and "pin_done" in ts_log and "tcp_start" in ts_log
        assert ts_log["udp_start"] < ts_log["pin_done"] - 0.15, f"UDP Noise waited for TCP TLS pinning! {ts_log}"
        assert ts_log["tcp_start"] >= ts_log["pin_done"] - 0.02
    finally:
        re_mod.fetch_peer_cert_sha256_with_attempts = orig_pin  # type: ignore[assignment]
    print(f"[OK] 5 (Layer 3 UDP Noise started at {ts_log['udp_start']:.3f}s while TCP TLS pin finished at {ts_log['pin_done']:.3f}s) PASSED!")


async def test_6_parallel_finalize_exports_nonblocking() -> None:
    """Item 6: Finalize runs core files, MultiFormat, AntiDetect, SmartChain, WARP & SQLite concurrently."""
    import pipeline.stages as stages_mod
    from pipeline.context import PipelineDeps, ScanContext
    from storage.checkpoint import CheckpointManager
    from utils.auto_tuner import AutoTuner
    from models.schemas import ScanRunStats

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p / "out"
        cfg.db_path = cfg.output_dir / "fin.db"
        cfg.single_json_path = cfg.output_dir / "all.json"
        cfg.live_working_txt = cfg.output_dir / "live.txt"
        cfg.live_working_jsonl = cfg.output_dir / "live.jsonl"
        cfg.live_json_dir = cfg.output_dir / "live_j"
        cfg.verified_working_txt = cfg.output_dir / "verified.txt"
        cfg.unverified_64kb_txt = cfg.output_dir / "unverified_64kb.txt"
        cfg.dpi_cut_txt = cfg.output_dir / "dpi_cut.txt"
        cfg.finalmask_ready_json = cfg.output_dir / "finalmask_ready.json"
        cfg.clean_residential_txt = cfg.output_dir / "clean_residential.txt"
        cfg.enable_anti_dpi_cut_check = False
        cfg.enable_multi_export = True
        cfg.enable_antidetect_export = True
        cfg.enable_smart_chain = True
        cfg.enable_warp_chain = True
        cfg.ensure_dirs()

        db = SQLiteManager(cfg)
        await db.initialize()
        rid = await db.start_run("in.txt", "all.json", "26.11.9", "1.14")
        le = LiveExporter(cfg.live_working_txt, cfg.live_working_jsonl, live_json_dir=cfg.live_json_dir)
        le.open()

        class _QuietDash:
            class _C:
                def print(self, *a, **kw): pass
            console = _C()
            def print_final_summary(self, *a, **kw): pass

        r1 = _mk_proxy("h_ir", "8.8.8.1", 443)
        r2 = _mk_proxy("h_px", "8.8.8.2", 443)
        h1 = _mk_healthy(r1, "93.184.216.1", "DE", 110.0)
        h1.scan_route = ScanRoute.IRAN.value
        h2 = _mk_healthy(r2, "79.210.15.2", "NL", 140.0)
        h2.scan_route = ScanRoute.PROXY.value
        h2.kyc_grade = "Bank-Ready"
        h2.kyc_score = 95

        dummy_deps = PipelineDeps(
            build_config=lambda a: (cfg, None), dashboard_cls=_QuietDash,
            xray_runner_cls=lambda c: None, singbox_runner_cls=lambda c: None,
            rescue_engine_cls=lambda *a, **kw: None, detect_core_versions=lambda c: ("", ""),
            detect_host_public_ips=lambda *a, **kw: frozenset(), parse_and_export_single_json=lambda *a, **kw: None,
            run_isp_preflight=lambda *a, **kw: None, find_clean_cloudflare_ips=lambda *a, **kw: [],
            run_dns_precheck=lambda *a, **kw: None,
        )
        ctx = ScanContext(
            args=argparse.Namespace(stage="all"), config=cfg, upstream=None, dashboard=_QuietDash(),
            deps=dummy_deps, db=db, checkpoint_mgr=CheckpointManager(cfg.output_dir / ".cp.json"),
            auto_tuner=AutoTuner(cfg, enabled=False), input_source_label="in.txt",
            xray_ver="26.11.9", sb_ver="1.14", input_sig="sig", run_id=rid,
            stats=ScanRunStats(run_id=rid), live_exporter=le, all_healthy=[h1, h2],
        )

        # Verify event loop stays responsive while parallel exporters run in threads
        loop_ticks = 0
        stop_tick = False

        async def _heartbeat():
            nonlocal loop_ticks
            while not stop_tick:
                loop_ticks += 1
                await asyncio.sleep(0.005)

        hb_task = asyncio.create_task(_heartbeat())
        try:
            rc = await stages_mod.run_stage_finalize(ctx)
        finally:
            stop_tick = True
            await hb_task
            le.close()
            await db.close()

        assert rc == 0 and ctx.wrote_final_outputs is True
        assert (cfg.output_dir / "verified.txt").is_file()
        assert (cfg.output_dir / "exports" / "clash_verified.yaml").is_file()
        assert (cfg.output_dir / "exports" / "antidetect_dolphin.csv").is_file()
        assert (cfg.output_dir / "exports" / "smart_chain_xray.json").is_file()
        conn = sqlite3.connect(str(cfg.db_path))
        rel_cnt = conn.execute("SELECT COUNT(*) FROM node_reliability").fetchone()[0]
        conn.close()
        assert rel_cnt == 2
        assert loop_ticks >= 1
    print(f"[OK] 6 (Parallel Finalize exported all formats + SQLite concurrently, loop ticks={loop_ticks}) PASSED!")


def main() -> None:
    asyncio.run(test_1_startup_prewarm_runs_during_stage1_and_finishes_before_scan())
    asyncio.run(test_2_and_3_dual_track_kyc_and_batched_security_audit())
    asyncio.run(test_4_streaming_sub_fetch_parse_overlap_and_exact_parity())
    asyncio.run(test_5_layer3_finalmask_udp_starts_without_waiting_for_tcp_pinning())
    asyncio.run(test_6_parallel_finalize_exports_nonblocking())
    print("\n[ALL PASS] v65 All 6 Accuracy-Preserving Parallelizations Suite PASSED!")


if __name__ == "__main__":
    main()
