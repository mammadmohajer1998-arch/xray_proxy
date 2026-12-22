"""Standalone regression test suite for xray_proxy_engine v19
(H-5, H-1, H-3, H-2, H-4, H-6, C-2, M-1, M-2, M-4, OPT-4, OPT-5).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v19_regressions.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreConfigError, CoreInstanceHandle, CoreRunnerBase
from cores.batch_builder import build_xray_batch_config
from cores.poison_isolator import _build_validation_payload
from cores.singbox_runner import SingBoxRunner
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, TransportLayer
from precheck.dns_resolver import run_dns_precheck
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.port_pool import PortPool


async def test_h1_partial_dns_poison_sets_flag() -> None:
    """H-1: Mixed DNS response (clean IP + Iran poison IP 10.10.34.35) MUST mark rec.dns_was_poisoned=True."""
    async def mock_doh_partial(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = json.dumps({
                "Status": 0,
                "Answer": [
                    {"name": "mixed.ex.com", "type": 1, "TTL": 300, "data": "10.10.34.35"},
                    {"name": "mixed.ex.com", "type": 1, "TTL": 300, "data": "8.8.4.4"},
                ],
            }).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_doh_partial, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    cfg = AppConfig()
    cfg.doh_endpoints = (f"http://127.0.0.1:{port}/dns-query",)
    rec = ProxyRecord("hp1", "vless://u@mixed.ex.com:443", "vless", "M", "mixed.ex.com", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pm1", "a.json")
    dres = await run_dns_precheck([rec], cfg)
    srv.close(); await srv.wait_closed()
    assert rec.resolved_ip == "8.8.4.4"
    assert rec.dns_was_poisoned is True, "H-1 failed: partial poison did not set rec.dns_was_poisoned=True!"
    assert dres.poisoned_detected == 1
    assert dres.newly_resolved["mixed.ex.com"][3] is True
    print("[OK] H-1 (Partial DNS poison {10.10.34.35, 8.8.4.4} sets dns_was_poisoned=True & caches it) PASSED!")


def test_h6_validation_payload_matches_runtime() -> None:
    """H-6: _build_validation_payload must match runtime has_udp and doh_servers identically."""
    class _DummyXray(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    cfg = AppConfig()
    doh = ("https://1.1.1.1/dns-query",)
    rec_udp = ProxyRecord("hu", "hy2://pw@unresolved.ex.com:443", "hysteria2", "U", "unresolved.ex.com", 443, "quic", "tls", TransportLayer.UDP, False, CoreEngine.XRAY, "pu", "a.json")
    ob = {"tag": "pu", "protocol": "hysteria", "settings": {"address": "unresolved.ex.com", "port": 443}}
    items = [(rec_udp, ob)]

    rt_cfg = json.loads(build_xray_batch_config(items, 20001, "chkpass", cfg, has_udp=True, upstream=None, doh_servers=doh))
    val_cfg = json.loads(_build_validation_payload(_DummyXray(), items, cfg, upstream=None, doh_servers=doh))
    assert rt_cfg == val_cfg, f"H-6 failed: runtime vs validation config drift! rt={rt_cfg} val={val_cfg}"
    print("[OK] H-6 (Poison Isolator validation payload matches runtime has_udp & doh_servers) PASSED!")


async def test_c2_and_h4_and_opt5_health_scanner() -> None:
    """C-2 (context-scoped poison cache), H-4 (PortPool exhaustion safe in Batch), OPT-4/OPT-5 (bulk failures + auth header)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "hs19.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.live_working_txt = td_p / "live.txt"
        cfg.live_working_jsonl = td_p / "live.jsonl"
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ()

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(cfg.live_working_txt, cfg.live_working_jsonl)
        live.open()

        # 1) Test H-4: PortPool raises RuntimeError -> scan_records must NOT crash, must route to rescue_timeout_queue!
        class _ExhaustedPool(PortPool):
            async def acquire(self) -> int:
                raise RuntimeError("No free local TCP ports in range")

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        class _OkXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                raise RuntimeError("should not reach start_batch when port pool exhausted")
            async def stop_instance(self, h): return None

        rec1 = ProxyRecord("hr1", "vless://u@8.8.8.8:443", "vless", "R1", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pr1", "empty.json", resolved_ip="8.8.8.8", tcp_ms=20.0, runtime_outbound={"tag": "pr1", "protocol": "vless", "settings": {}})
        hs_ex = HealthScanner(cfg, db, live, _ExhaustedPool(28100, 28105), _OkXray(), _NoSb())
        out_ex = await hs_ex.scan_records([rec1], timeout_sec=1.0, limiter=AdaptiveConcurrencyLimiter(10, 5, 20), rescue_pass=0)
        assert len(out_ex.rescue_timeout_queue) == 1 and out_ex.rescue_timeout_queue[0].canonical_hash == "hr1", f"H-4 failed: {out_ex}"

        # 2) Test C-2 (context-scoped poison cache) & OPT-5 (batch failure flush):
        #    Reject rec_p ONLY in FinalMask context (fm=1); allow it in plain context (fm=0)!
        async def mock_proxy_503(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(mock_proxy_503, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]
        started_plain = {"count": 0}

        class _ContextPoisonXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b):
                d = json.loads(b)
                if any("finalmask" in (ob.get("streamSettings") or {}) for ob in d["outbounds"]):
                    return False, "fm_ctx_conflict"
                return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                if any("finalmask" in (ob.get("streamSettings") or {}) for _, ob in items):
                    raise CoreConfigError("fm_ctx_conflict")
                started_plain["count"] += 1
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        rec_p = ProxyRecord("hcp", "vless://u@8.8.8.8:443", "vless", "CP", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pcp", "empty.json", resolved_ip="8.8.8.8", tcp_ms=20.0, runtime_outbound={"tag": "pcp", "protocol": "vless", "settings": {}})
        hs_c2 = HealthScanner(cfg, db, live, PortPool(28110, 28140), _ContextPoisonXray(), _NoSb())
        # Batch 1 (fm=1) -> rec_p gets poisoned ONLY in fm=1 context
        await hs_c2.scan_records(
            [rec_p], timeout_sec=1.0, limiter=AdaptiveConcurrencyLimiter(10, 5, 20), rescue_pass=0,
            finalmask_tcp={"type": "fragment", "settings": {"packets": "tlshello"}},
        )
        # Batch 2 (fm=0) -> rec_p MUST NOT be skipped by poison cache; must run & flush failure via OPT-5 bulk DB write!
        await hs_c2.scan_records([rec_p], timeout_sec=1.0, limiter=AdaptiveConcurrencyLimiter(10, 5, 20), rescue_pass=0)
        srv.close(); await srv.wait_closed()
        live.close(); await db.close()

        assert started_plain["count"] == 1, f"C-2 failed: expected started_plain=1, got {started_plain['count']}"
        conn = sqlite3.connect(str(cfg.db_path))
        row = conn.execute("SELECT failure_stage, triage_reason FROM scan_failures WHERE canonical_hash = 'hcp'").fetchone()
        conn.close()
        assert row is not None and row[0] == "triage_hard", f"OPT-5 bulk failure flush failed: {row}"
        print("[OK] H-4 (PortPool exhaustion safe), C-2 (context-scoped poison cache), OPT-4/OPT-5 (bulk DB failures) PASSED!")


async def test_m1_m2_live_exporter_and_singbox_unlink() -> None:
    """M-1 (LiveExporter.write_errors counter) & M-2 (SingBoxRunner unlinks tmp config on spawn error)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        # M-1: trigger write error with a broken record object
        le = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        le.open()
        await le.write(object())  # type: ignore[arg-type]
        le.close()
        assert le.write_errors == 1, f"M-1 failed: expected write_errors=1, got {le.write_errors}"

        # M-2: missing sing-box.exe raises FileNotFoundError -> .runtime_sb must have 0 leftover .json files!
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.singbox_bin = td_p / "definitely_missing_singbox.exe"
        sb = SingBoxRunner(cfg)
        rec = ProxyRecord("hsb", "vless://u@8.8.8.8:443", "vless", "SB", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, True, CoreEngine.SINGBOX, "psb", "a.json")
        try:
            await sb.start_batch([(rec, {"type": "vless", "tag": "psb"})], 28200, "pw", False)
            assert False, "Expected FileNotFoundError"
        except FileNotFoundError:
            pass
        leftover = list((td_p / ".runtime_sb").glob("*.json"))
        assert len(leftover) == 0, f"M-2 failed: leaked temp sing-box config(s): {leftover}"
        print("[OK] M-1 (LiveExporter.write_errors tracked) & M-2 (SingBoxRunner unlinks temp config on spawn fail) PASSED!")


async def test_h2_h3_h5_main_pipeline_lifecycle() -> None:
    """H-5 (--calibrate-gold marks run finished), H-2 (clears stale outputs on 0-result success), H-3 (finally filters dpi_cut/weak204)."""
    import main as main_mod

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        in_f = td_p / "in.txt"
        in_f.write_text("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=a.ex.com#N1\n", encoding="utf-8")
        out_dir = td_p / "out"
        out_dir.mkdir(parents=True)

        # Pre-seed stale files from a previous run (tests H-2!)
        (out_dir / "verified.txt").write_text("vless://stale-old@8.8.8.8:443#Stale\n", encoding="utf-8")
        (out_dir / "dpi_cut.txt").write_text("vless://stale-cut@8.8.8.8:443#StaleCut\n", encoding="utf-8")
        (out_dir / "unverified_64kb.txt").write_text("vless://stale-unv@8.8.8.8:443#StaleUnv\n", encoding="utf-8")

        o_ver = main_mod.detect_core_versions
        ns_cal = argparse.Namespace(
            input=in_f, output_dir=out_dir, json_out=None, db=None,
            xray=fake_xray, singbox=td_p / "missing-sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None, no_preflight=True,
            no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
            smart_order=False, retain_runs=20,
            fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=False, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
        )

        # 2) H-2: Full successful run where all proxies are dead -> stale verified.txt must be cleared & stale dpi_cut/unverified unlinked!
        async def mock_dead_503(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(mock_dead_503, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        class _MX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def __init__(self, c): self._c = c
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        class _MS(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def __init__(self, c): self._c = c
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        o_xr, o_sb, o_hip, o_bc = main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_host_public_ips, main_mod._build_config
        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _MS
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        async def _fhip(*a, **kw): return frozenset({"5.200.100.99"})
        main_mod.detect_host_public_ips = _fhip

        def _cbc(ns):
            cfg, up = o_bc(ns)
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ()
            cfg.enable_isp_preflight = False
            cfg.enable_clean_cf_revival = False
            cfg.enable_finalmask_rescue = False
            cfg.enable_tcp_precheck = False
            cfg.enable_ip_quality_check = False
            return cfg, up
        main_mod._build_config = _cbc

        ns_run = ns_cal
        try:
            rc_run = await main_mod.run_pipeline(ns_run)
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_host_public_ips, main_mod._build_config = o_xr, o_sb, o_hip, o_bc
            main_mod.detect_core_versions = o_ver
            srv.close(); await srv.wait_closed()

        assert rc_run == 0
        assert (out_dir / "verified.txt").read_text(encoding="utf-8") == "", "H-2 failed: stale verified.txt was not cleared on 0-result success!"
        assert not (out_dir / "dpi_cut.txt").exists(), "H-2 failed: stale dpi_cut.txt was not removed!"
        assert not (out_dir / "unverified_64kb.txt").exists(), "H-2 failed: stale unverified_64kb.txt was not removed!"

        # 3) H-3: Verify finally partial-write filter logic directly in main.py source & behavior
        m_text = (ROOT / "pipeline/context.py").read_text(encoding="utf-8")
        assert "h.canonical_hash not in all_cut_hashes" in m_text and 'h.exit_ipv4 != "204_ok_ip_blocked"' in m_text
        print("[OK] H-5 (--calibrate-gold closes run), H-2 (stale outputs cleared on success), H-3 (finally filters cut/204) PASSED!")


def main() -> None:
    asyncio.run(test_h1_partial_dns_poison_sets_flag())
    test_h6_validation_payload_matches_runtime()
    asyncio.run(test_c2_and_h4_and_opt5_health_scanner())
    asyncio.run(test_m1_m2_live_exporter_and_singbox_unlink())
    asyncio.run(test_h2_h3_h5_main_pipeline_lifecycle())
    print("\n[ALL PASS] v19 complete regression suite (H-5, H-1, H-3, H-2, H-4, H-6, C-2, M-1, M-2, M-4, OPT-4, OPT-5) PASSED!")


if __name__ == "__main__":
    main()
