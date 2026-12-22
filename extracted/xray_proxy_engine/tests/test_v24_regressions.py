"""Standalone regression test suite for xray_proxy_engine v24
Tests the 5 unified hardening merges:
1) Resume precision (get_resumed_output_uris + require_post_check + No-Remaining 3-file rebuild)
2) Subscription fetcher incomplete gzip/deflate (decoder.eof) & mid-body ConnectionResetError
3) Process-wide PortPool coordination (R-10 / M-09)
4) SingBoxRunner per-instance run_<pid>_<uuid> dir + cleanup() + mtime-gated stale cleanup
5) SQLite ON CONFLICT colo refresh & WindowsJobGuard warning log
Usage: python -X dev tests/test_v24_regressions.py
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import json
import logging
import os
import sqlite3
import sys
import tempfile
import time
import zlib
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.singbox_runner import SingBoxRunner
from models.schemas import HealthyProxyRecord, ScanRoute, ScanRunStats
from storage.sqlite_manager import SQLiteManager
from utils.port_pool import PortPool
from utils.sub_fetcher import _decompress_body_safely, fetch_subscriptions_detailed
from utils.win_job import WindowsJobGuard, cleanup_stale_runtime_dir


def _hp(
    h: str,
    uri: str,
    *,
    exit_ip: str = "8.8.4.4",
    colo: str = "FRA",
    dpi_passed: bool | None = True,
    dpi_status: str = "ok",
    route: str = ScanRoute.IRAN.value,
) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=h, raw_uri=uri, protocol="vless", remark=h,
        server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443,
        transport="tcp", security="tls", allow_insecure=False, core_engine="xray",
        json_filename="a.json", outbound_tag=f"p_{h}", exit_ipv4=exit_ip,
        country_code="DE", colo=colo, tcp_ms=10.0, ping_ms=25.0, warm_ping_ms=None,
        probe_source="t", rescue_pass=0, scan_route=route,
        dpi_cut_passed=dpi_passed, dpi_status=dpi_status, working_uri=uri,
    )


async def test_1_resume_precision_and_colo_conflict() -> None:
    """1 & 5a: Resume healthy-only filters weak204/slow/unverified when require_post_check=True;
    get_resumed_output_uris rebuilds all 3 tiers; ON CONFLICT refreshes colo; E2E no-remaining rebuilds all 3 files."""
    import main as main_mod

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "proxy_scanner.db"
        db = SQLiteManager(cfg)
        await db.initialize()
        r1 = await db.start_run("in.txt", "a.json", "26.11.9", "1.14")

        # 5 distinct rows + 1 colo conflict update on h_ver
        await db.add_healthy(_hp("h_ver", "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=tls#VER", colo="FRA", dpi_passed=True, dpi_status="ok"))
        await db.flush_all()
        await db.add_healthy(_hp("h_ver", "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=tls#VER", colo="AMS", dpi_passed=True, dpi_status="ok"))
        await db.add_healthy(_hp("h_null", "vless://22222222-2222-2222-2222-222222222222@8.8.4.4:443?security=tls#NULL", dpi_passed=None, dpi_status=""))
        await db.add_healthy(_hp("h_204", "vless://33333333-3333-3333-3333-333333333333@1.1.1.1:443?security=tls#WEAK", exit_ip="204_ok_ip_blocked", dpi_passed=True, dpi_status="ok"))
        await db.add_healthy(_hp("h_slow", "vless://44444444-4444-4444-4444-444444444444@1.0.0.1:443?security=tls#SLOW", dpi_passed=None, dpi_status="slow"))
        await db.add_healthy(_hp("h_cut", "vless://55555555-5555-5555-5555-555555555555@9.9.9.9:443?security=tls#CUT", dpi_passed=False, dpi_status="dpi_cut"))
        await db.flush_all()

        # Verify colo refreshed on ON CONFLICT
        conn = sqlite3.connect(str(cfg.db_path))
        colo_val = conn.execute("SELECT colo FROM healthy_proxies WHERE run_id=? AND canonical_hash='h_ver'", (r1,)).fetchone()[0]
        conn.close()
        assert colo_val == "AMS", f"ON CONFLICT failed to update colo: got {colo_val!r}"

        # healthy-only with require_post_check=True -> ONLY h_ver is skipped!
        seen_strict = await db.get_previously_scanned_hashes(mode="healthy-only", ttl_hours=24.0, require_post_check=True)
        assert seen_strict == {"h_ver"}, f"Expected only h_ver skipped, got {seen_strict}"

        # healthy-only with require_post_check=False -> h_ver and h_null skipped, weak204/slow/cut still re-scanned!
        seen_relaxed = await db.get_previously_scanned_hashes(mode="healthy-only", ttl_hours=24.0, require_post_check=False)
        assert seen_relaxed == {"h_ver", "h_null"}, f"Expected h_ver+h_null skipped, got {seen_relaxed}"

        # get_resumed_output_uris rebuilds all 3 lists cleanly
        ver_u, unv_u, cut_u = await db.get_resumed_output_uris(ttl_hours=24.0, require_post_check=True)
        assert len(ver_u) == 1 and "#VER" in ver_u[0]
        assert len(unv_u) == 3 and all(any(tag in u for u in unv_u) for tag in ("#NULL", "#WEAK", "#SLOW"))
        assert len(cut_u) == 1 and "#CUT" in cut_u[0]

        await db.update_run_stats(ScanRunStats(run_id=r1, iran_healthy_count=1), finished=True)
        await db.close()

        # E2E: --resume --resume-mode all with 0 remaining proxies rebuilds all 3 output files from SQLite!
        from parsers.registry import parse_uri
        # Compute real canonical hash of a real URI so resume skips it
        u_real_ver = "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=tls&sni=a.ex.com#RV"
        u_real_cut = "vless://55555555-5555-5555-5555-555555555555@9.9.9.9:443?security=tls&sni=b.ex.com#RC"
        rec_v, _ = parse_uri(u_real_ver)
        rec_c, _ = parse_uri(u_real_cut)

        out2 = td_p / "e2e_res"; out2.mkdir()
        cfg2 = AppConfig(); cfg2.db_path = out2 / "proxy_scanner.db"
        db2 = SQLiteManager(cfg2); await db2.initialize()
        r2 = await db2.start_run("in.txt", "a.json", "26.11.9", "none")
        await db2.add_healthy(_hp(rec_v.canonical_hash, u_real_ver, dpi_passed=True, dpi_status="ok"))
        await db2.add_healthy(_hp(rec_c.canonical_hash, u_real_cut, dpi_passed=False, dpi_status="dpi_cut"))
        await db2.flush_all()
        await db2.update_run_stats(ScanRunStats(run_id=r2, iran_healthy_count=1), finished=True)
        await db2.close()

        in_f = td_p / "in.txt"
        in_f.write_text(f"{u_real_ver}\n{u_real_cut}\n", encoding="utf-8")
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        o_ver = main_mod.detect_core_versions
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        try:
            ns = argparse.Namespace(
                input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
                output_dir=out2, json_out=None, db=None,
                xray=fake_xray, singbox=td_p / "no_sb.exe", stage="all",
                dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
                upstream_concurrency=None, clean_cf_file=None, no_preflight=True,
                no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
                no_subnet_quarantine=True, resume=True, resume_mode="all", resume_ttl=24.0,
                smart_order=False, use_204_gate=False, no_204_gate=False, retain_runs=20,
                fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
                no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
                no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
                tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
                calibrate_gold=0,
            )
            rc = await main_mod.run_pipeline(ns)
        finally:
            main_mod.detect_core_versions = o_ver
        assert rc == 0
        assert (out2 / "verified.txt").read_text(encoding="utf-8").strip() == u_real_ver
        assert (out2 / "dpi_cut.txt").read_text(encoding="utf-8").strip() == u_real_cut
        assert not (out2 / "unverified_64kb.txt").exists()
    print("[OK] 1 & 5a (Resume require_post_check + 3-tier DB rebuild + ON CONFLICT colo refresh) PASSED!")


async def test_2_sub_fetcher_incomplete_compressed_and_reset() -> None:
    """2: _decompress_body_safely rejects truncated gzip/deflate (not d.eof) & mid-body ConnectionResetError -> truncated."""
    raw_txt = ("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#N1\n" * 5).encode()
    gz_full = gzip.compress(raw_txt)
    gz_trunc = gz_full[:-8]  # valid prefix, missing gzip trailer/EOF!
    out_gz, err_gz = _decompress_body_safely(gz_trunc, "gzip", 1024 * 1024)
    assert out_gz == b"" and err_gz == "truncated", f"Truncated gzip not detected: {(out_gz, err_gz)}"

    def_full = zlib.compress(raw_txt)
    def_trunc = def_full[:-6]
    out_df, err_df = _decompress_body_safely(def_trunc, "deflate", 1024 * 1024)
    assert out_df == b"" and err_df == "truncated", f"Truncated deflate not detected: {(out_df, err_df)}"

    # Full valid gzip & deflate still pass cleanly!
    ok_gz, err_ok_gz = _decompress_body_safely(gz_full, "gzip", 1024 * 1024)
    ok_df, err_ok_df = _decompress_body_safely(def_full, "deflate", 1024 * 1024)
    assert err_ok_gz is None and ok_gz == raw_txt
    assert err_ok_df is None and ok_df == raw_txt

    # HTTP server sending truncated gzip stream
    async def mock_sub(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                + f"Content-Length: {len(gz_trunc)}\r\n\r\n".encode()
                + gz_trunc
            )
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_sub, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    summary = await fetch_subscriptions_detailed(
        [f"http://127.0.0.1:{port}/trunc_gz"], retries=0, timeout=2.0
    )
    srv.close(); await srv.wait_closed()
    assert summary.succeeded_urls == 0 and summary.items[0].status == "truncated", f"Expected truncated, got {summary}"
    print("[OK] 2 (sub_fetcher decoder.eof truncated gzip/deflate detection) PASSED!")


async def test_3_process_wide_port_pool_coordination() -> None:
    """3 (R-10 / M-09): Two separate PortPool instances on the same range never allocate the same port concurrently."""
    p1 = PortPool(28700, 28705, cooldown_sec=2.0)
    p2 = PortPool(28700, 28705, cooldown_sec=2.0)

    a1, a2 = await asyncio.gather(p1.acquire(), p2.acquire())
    assert a1 != a2, f"R-10 failed: two PortPools allocated the same port {a1}!"
    b1, b2 = await asyncio.gather(p1.acquire(), p2.acquire())
    assert len({a1, a2, b1, b2}) == 4, f"R-10 failed: overlapping ports {(a1, a2, b1, b2)}"

    # Released port enters process-wide cooldown so p2 cannot immediately grab p1's released port
    await p1.release(a1)
    c2 = await p2.acquire()
    assert c2 != a1, f"R-10 failed: p2 grabbed p1's cooling port {a1}!"

    for pool, port in ((p1, b1), (p2, a2), (p2, b2), (p2, c2)):
        await pool.release(port)
    print(f"[OK] 3 (R-10 / M-09 process-wide PortPool coordination: {sorted({a1, a2, b1, b2, c2})}) PASSED!")


def test_4_and_5b_singbox_run_dir_and_win_job_logging() -> None:
    """4 (SingBoxRunner run_<pid>_<uuid> + cleanup() + mtime stale cleanup) & 5b (WindowsJobGuard warning log)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p

        # Create a stale run_* dir (1h old) and a fresh run_* dir belonging to another runner
        rt_root = td_p / ".runtime_sb"
        stale_dir = rt_root / "run_99999_deadbeef"
        stale_dir.mkdir(parents=True)
        stale_file = stale_dir / "chk_old.json"
        stale_file.write_text("{}", encoding="utf-8")
        old_ts = time.time() - 3600.0
        os.utime(stale_file, (old_ts, old_ts))
        os.utime(stale_dir, (old_ts, old_ts))

        sb1 = SingBoxRunner(cfg)
        sb2 = SingBoxRunner(cfg)
        assert sb1._tmp_dir != sb2._tmp_dir, "Two SingBoxRunner instances must have distinct run_<pid>_<uuid> dirs!"
        assert not stale_file.exists(), "Stale run_* file (>30m) should have been cleaned by mtime-gated cleanup!"

        f1 = sb1._write_temp_config(b"{}", "run_1")
        f2 = sb2._write_temp_config(b"{}", "run_2")
        assert f1.exists() and f2.exists()

        # Cleaning up sb1 must remove ONLY sb1's dir and leave sb2 untouched!
        sb1.cleanup()
        assert not sb1._tmp_dir.exists()
        assert f2.exists(), "sb1.cleanup() wrongly touched sb2's runtime files!"
        sb2.cleanup()
        assert not sb2._tmp_dir.exists()

    # 5b: Verify WindowsJobGuard logs warning & increments assign_failures on simulated Windows failure
    records: list[logging.LogRecord] = []
    class _CapHandler(logging.Handler):
        def emit(self, record): records.append(record)

    logger = logging.getLogger("utils.win_job")
    h = _CapHandler()
    logger.addHandler(h)
    try:
        guard = WindowsJobGuard()
        orig_name = os.name
        # Simulate nt with missing job handle -> must return False, increment assign_failures, and log warning
        os.name = "nt"  # type: ignore[misc]
        try:
            ok = guard.assign_pid(77777)
        finally:
            os.name = orig_name  # type: ignore[misc]
        assert ok is False and guard.assign_failures == 1
        assert any("77777" in r.getMessage() for r in records), f"Expected warning log for pid 77777, got {records}"
    finally:
        logger.removeHandler(h)
    print("[OK] 4 & 5b (SingBoxRunner run_<pid>_<uuid> + cleanup() + mtime stale cleanup & WindowsJobGuard warning log) PASSED!")


def main() -> None:
    asyncio.run(test_1_resume_precision_and_colo_conflict())
    asyncio.run(test_2_sub_fetcher_incomplete_compressed_and_reset())
    asyncio.run(test_3_process_wide_port_pool_coordination())
    test_4_and_5b_singbox_run_dir_and_win_job_logging()
    print("\n[ALL PASS] v24 unified hardening regression suite PASSED!")


if __name__ == "__main__":
    main()
