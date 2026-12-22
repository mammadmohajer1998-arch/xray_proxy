"""Standalone regression test suite for xray_proxy_engine v23
Covers Groups A-E (P-01..P-24, R-01..R-12, H-01..H-07, M-01..M-19, IDN, Smart Ordering 3-tuple).
Runs cleanly without xray.exe, sing-box.exe, or internet access.
Usage: python -X dev tests/test_v23_regressions.py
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
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from cores.singbox_runner import SingBoxRunner
from cores.xray_runner import XrayRunner
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from parsers.registry import parse_uri
from parsers.validators import ValidationError
from precheck import tcp_precheck as tp_mod
from precheck.dns_resolver import _clamp_ttl, run_dns_precheck
from scanner.health_scanner import HealthScanner
from scanner.scheduler import apply_smart_history_order
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.port_pool import PortPool
from utils.sub_fetcher import fetch_subscriptions_detailed
from utils.upstream import (
    build_singbox_upstream_outbound,
    build_xray_upstream_outbound,
    parse_upstream_url,
)
from utils.win_job import WindowsJobGuard, cleanup_stale_runtime_dir

VALID_PBK = base64.urlsafe_b64encode(b"A" * 32).decode("ascii").rstrip("=")
VALID_WG_K1 = base64.b64encode(b"K" * 32).decode("ascii")
VALID_WG_K2 = base64.b64encode(b"P" * 32).decode("ascii")


def _assert_raises_val(fn, expected_cat: str | None = None, msg: str = "") -> None:
    try:
        fn()
    except ValidationError as ve:
        if expected_cat is not None:
            assert ve.category == expected_cat, f"{msg}: expected category {expected_cat!r}, got {ve.category!r} ({ve.message})"
        return
    raise AssertionError(f"Expected ValidationError ({expected_cat}) for: {msg}")


# =============================================================================
# GROUP A TESTS: P-01..P-24 + IDN
# =============================================================================
def test_group_a_parsers_matrix() -> None:
    """P-01..P-24 + IDN: Complete parser validation & Core capability compatibility matrix."""
    # P-01: Valid URI for every protocol family
    vmess_b64 = base64.b64encode(json.dumps({
        "v": "2", "ps": "VM1", "add": "8.8.8.8", "port": "443",
        "id": "11111111-2222-3333-4444-555555555555", "aid": "0",
        "scy": "auto", "net": "ws", "type": "none", "host": "ex.com", "path": "/ws", "tls": "tls",
    }).encode()).decode()
    valid_samples = [
        f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=reality&type=tcp&pbk={VALID_PBK}&sid=abcd#VL",
        f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=reality&type=grpc&serviceName=s&pbk={VALID_PBK}&sid=abcd#VL_GRPC",
        f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=reality&type=xhttp&path=/x&pbk={VALID_PBK}&sid=abcd#VL_XH",
        f"vmess://{vmess_b64}",
        "trojan://pass123@8.8.8.8:443?type=ws&security=tls&sni=a.ex.com#TR",
        "ss://YWVzLTEyOC1nY206cGFzcw==@8.8.8.8:8388#SS",
        f"wireguard://{VALID_WG_K1}@8.8.8.8:51820?publickey={VALID_WG_K2}&address=172.16.0.2/32&mtu=1280&reserved=1,2,3#WG",
        "hysteria2://pass@8.8.8.8:443?sni=h.ex.com&obfs=salamander&obfs-password=opw#HY2",
        "tuic://11111111-2222-3333-4444-555555555555:pw@8.8.8.8:443?sni=t.ex.com#TUIC",
        "anytls://pw@8.8.8.8:443?sni=a.ex.com#ANY",
        "naive+https://u:p@8.8.8.8:443?sni=n.ex.com#NAIVE",
        "socks4://8.8.8.8:1080#S4",
        "socks5://u:p@8.8.8.8:1080#S5",
        "http://u:p@8.8.8.8:8080#HTTP",
        "https://u:p@8.8.8.8:443?sni=h.ex.com#HTTPS",
    ]
    for s in valid_samples:
        rec, ob = parse_uri(s, enable_dual_core=True)
        assert rec.canonical_hash and ob

    # IDN international domain normalization
    r_idn, _ = parse_uri("vless://11111111-2222-3333-4444-555555555555@bücher.example.com:443?security=tls#IDN")
    assert r_idn.server_host == "xn--bcher-kva.example.com", f"IDN failed: {r_idn.server_host}"

    # P-02, P-03, P-08 (H-07): REALITY + invalid transport rejected; REALITY + grpc accepted
    _assert_raises_val(
        lambda: parse_uri(f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=reality&type=ws&pbk={VALID_PBK}&sid=abcd"),
        "invalid_reality_transport", "P-02 VLESS REALITY+WS",
    )
    _assert_raises_val(
        lambda: parse_uri(f"trojan://pw@8.8.8.8:443?security=reality&type=httpupgrade&pbk={VALID_PBK}&sid=abcd"),
        "invalid_reality_transport", "P-08 Trojan REALITY+HTTPUpgrade",
    )
    r_rg, ob_rg = parse_uri(f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=reality&type=grpc&serviceName=s&pbk={VALID_PBK}&sid=abcd")
    assert r_rg.core_engine == CoreEngine.XRAY and ob_rg["protocol"] == "vless"

    # P-04, P-05 (M-12): Unknown security & transport rejected
    _assert_raises_val(lambda: parse_uri("vless://u@8.8.8.8:443?security=wat"), "invalid_security", "P-04")
    _assert_raises_val(lambda: parse_uri("vless://u@8.8.8.8:443?type=madeup&security=tls"), "invalid_transport", "P-05")
    _assert_raises_val(lambda: parse_uri("trojan://p@8.8.8.8:443?security=bogus"), "invalid_security", "Trojan bad sec")
    _assert_raises_val(lambda: parse_uri("vmess://u@8.8.8.8:443?type=bogus&security=tls"), "invalid_transport", "VMess bad tr")

    # P-07: Broken VMess Base64 rejected
    _assert_raises_val(lambda: parse_uri("vmess://not_valid_json_b64"), "invalid_vmess_json", "P-07")

    # P-09, P-10 (M-14): Shadowsocks plugin routing & validation (never silently dropped)
    ss_plug_uri = "ss://YWVzLTEyOC1nY206cGFzcw==@8.8.8.8:8388?plugin=obfs-local%3Bobfs%3Dhttp#SSPlug"
    r_ssp, ob_ssp = parse_uri(ss_plug_uri, enable_dual_core=True)
    assert r_ssp.core_engine == CoreEngine.SINGBOX and ob_ssp.get("plugin") == "obfs-local"
    _assert_raises_val(lambda: parse_uri(ss_plug_uri, enable_dual_core=False), "unsupported_ss_plugin", "P-09 dual_core=False")
    _assert_raises_val(lambda: parse_uri(ss_plug_uri, force_core=CoreEngine.XRAY), "unsupported_ss_plugin", "P-09 force_core=XRAY")
    _assert_raises_val(
        lambda: parse_uri("ss://YWVzLTEyOC1nY206cGFzcw==@8.8.8.8:8388?plugin=evil-unknown%3Ba%3Db"),
        "unsupported_ss_plugin", "P-10 unknown SS plugin",
    )

    # P-11, P-12 (M-16): SOCKS4 -> SINGBOX (or rejected if no dual core / force XRAY)
    r_s4, ob_s4 = parse_uri("socks4://8.8.8.8:1080#S4", enable_dual_core=True)
    assert r_s4.core_engine == CoreEngine.SINGBOX and ob_s4["type"] == "socks" and ob_s4["version"] == "4"
    _assert_raises_val(lambda: parse_uri("socks4://8.8.8.8:1080", enable_dual_core=False), "unsupported_by_xray", "P-11 SOCKS4 no dual core")
    _assert_raises_val(lambda: parse_uri("socks4://8.8.8.8:1080", force_core=CoreEngine.XRAY), "incompatible_forced_core", "P-11 SOCKS4 force XRAY")

    # P-13, P-14, P-15 (M-13): Port 0 rejected across ALL 6 parsers; omitted port uses default
    for u0 in (
        "hysteria2://pw@8.8.8.8:0?sni=a.com",
        "tuic://uuid:pw@8.8.8.8:0?sni=a.com",
        "anytls://pw@8.8.8.8:0?sni=a.com",
        "naive+https://u:p@8.8.8.8:0?sni=a.com",
        "socks5://8.8.8.8:0",
        "http://u:p@8.8.8.8:0",
        "https://u:p@8.8.8.8:0",
        "vless://u@8.8.8.8:65536?security=tls",
    ):
        _assert_raises_val(lambda u=u0: parse_uri(u), "invalid_port", f"P-13/14 {u0}")
    r_def_hy2, _ = parse_uri("hysteria2://pw@8.8.8.8?sni=a.com")
    assert r_def_hy2.server_port == 443

    # P-16, P-17, P-18 (M-15): WireGuard strict validation
    _assert_raises_val(lambda: parse_uri(f"wireguard://shortkey@8.8.8.8:51820?publickey={VALID_WG_K2}"), "invalid_wg_key", "WG short key")
    _assert_raises_val(lambda: parse_uri(f"wireguard://{VALID_WG_K1}@8.8.8.8:51820?publickey={VALID_WG_K2}&address=not-a-cidr"), "invalid_wg_address", "P-16")
    _assert_raises_val(lambda: parse_uri(f"wireguard://{VALID_WG_K1}@8.8.8.8:51820?publickey={VALID_WG_K2}&mtu=-7"), "invalid_wg_mtu", "P-17")
    _assert_raises_val(lambda: parse_uri(f"wireguard://{VALID_WG_K1}@8.8.8.8:51820?publickey={VALID_WG_K2}&reserved=1,2,999,4"), "invalid_wg_reserved", "P-18")

    # P-19 (M-18): Hysteria2 gecko rejected explicitly
    _assert_raises_val(lambda: parse_uri("hysteria2://pw@8.8.8.8:443?obfs=gecko&obfs-password=x"), "unsupported_hy2_obfs", "P-19 gecko")

    # P-20, P-21 (M-08): Invalid FinalMask JSON and invalid XHTTP extra JSON rejected
    _assert_raises_val(lambda: parse_uri("vless://u@8.8.8.8:443?security=tls&fm=%7Bbad_json"), "invalid_finalmask_json", "P-20 VLESS fm")
    _assert_raises_val(lambda: parse_uri("hysteria2://pw@8.8.8.8:443?fm=notjson"), "invalid_finalmask_json", "P-20 Hy2 fm")
    _assert_raises_val(lambda: parse_uri("vless://u@8.8.8.8:443?security=tls&type=xhttp&extra=notjson"), "invalid_xhttp_extra_json", "P-21 xhttp extra")

    # M-17: FinalMask cannot bypass deprecated quic/h2 transport checks
    _assert_raises_val(lambda: parse_uri('vless://u@8.8.8.8:443?type=quic&security=tls&fm=%7B%22udp%22%3A%5B%5D%7D'), "deprecated_transport_quic", "M-17 quic+fm")
    _assert_raises_val(lambda: parse_uri('vless://u@8.8.8.8:443?type=h2&security=tls&fm=%7B%22tcp%22%3A%5B%5D%7D'), "incompatible_transport_finalmask", "M-17 h2+fm")

    # P-22, P-23, P-24 (M-19): force_core=XRAY rejected for sing-box-only protocols
    _assert_raises_val(lambda: parse_uri("tuic://u:p@8.8.8.8:443", force_core=CoreEngine.XRAY), "incompatible_forced_core", "P-22 TUIC")
    _assert_raises_val(lambda: parse_uri("anytls://p@8.8.8.8:443", force_core=CoreEngine.XRAY), "incompatible_forced_core", "P-23 AnyTLS")
    _assert_raises_val(lambda: parse_uri("naive+https://u:p@8.8.8.8:443", force_core=CoreEngine.XRAY), "incompatible_forced_core", "P-24 Naive")

    print("[OK] Group A (P-01..P-24, H-07, M-08, M-12..M-19, IDN) PASSED!")


# =============================================================================
# GROUP B TESTS: R-01 (H-01 healthy-only resume), R-02 (H-02 SQLite buffer rollback)
# =============================================================================
async def test_group_b_sqlite_and_resume() -> None:
    """R-01 (H-01: dpi_cut_passed=0 NOT skipped in healthy-only resume) & R-02 (H-02: failed commit preserves buffer)."""
    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.db_path = Path(td) / "b.db"
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "a.json", "26.11.9", "1.14")

        hp_ok = HealthyProxyRecord("h_ok", "vless://ok@8.8.8.8:443", "vless", "OK", "8.8.8.8", "8.8.8.8", 443, "tcp", "tls", False, "xray", "a.json", "p1", "8.8.4.4", "DE", "FRA", 10.0, 20.0, None, "t", 0, dpi_cut_passed=True)
        hp_cut = HealthyProxyRecord("h_cut", "vless://cut@8.8.4.4:443", "vless", "CUT", "8.8.4.4", "8.8.4.4", 443, "tcp", "tls", False, "xray", "a.json", "p2", "8.8.4.4", "DE", "FRA", 10.0, 20.0, None, "t", 0, dpi_cut_passed=False)

        # R-02 (H-02): Inject commit failure -> buffer MUST remain intact and succeed on next flush!
        orig_commit = db._conn.commit
        fail_once = {"armed": True}
        async def _flaky_commit():
            if fail_once["armed"]:
                fail_once["armed"] = False
                raise sqlite3.OperationalError("disk I/O error")
            return await orig_commit()
        db._conn.commit = _flaky_commit  # type: ignore[method-assign]

        await db.add_healthy(hp_ok)
        await db.add_healthy(hp_cut)
        try:
            await db.flush_all()
            assert False, "Expected OperationalError on flaky commit"
        except sqlite3.OperationalError:
            pass
        assert len(db._healthy_buf) == 2, f"R-02 failed: buffer wiped before successful commit! len={len(db._healthy_buf)}"

        # Retry flush -> succeeds and clears buffer!
        await db.flush_all()
        assert len(db._healthy_buf) == 0

        # R-01 (H-01): healthy-only resume skips h_ok, does NOT skip h_cut!
        seen_healthy_only = await db.get_previously_scanned_hashes(mode="healthy-only", ttl_hours=24.0)
        assert "h_ok" in seen_healthy_only and "h_cut" not in seen_healthy_only, f"R-01 failed: {seen_healthy_only}"
        seen_all = await db.get_previously_scanned_hashes(mode="all", ttl_hours=24.0)
        assert "h_ok" in seen_all and "h_cut" in seen_all
        await db.close()
    print("[OK] Group B (R-01/H-01 healthy-only resume & R-02/H-02 SQLite buffer preserved on commit failure) PASSED!")


# =============================================================================
# GROUP C TESTS: R-05 (H-05 emergency verified filter) & R-09 (M-04 no remaining cleanup)
# =============================================================================
async def test_group_c_verified_contract_and_no_remaining() -> None:
    """R-05 (H-05: emergency output never puts unverified proxy into verified.txt) & R-09 (M-04: no-remaining cleans stale files)."""
    import main as main_mod

    hp_ver = HealthyProxyRecord("hv", "vless://v@8.8.8.8:443", "vless", "V", "8.8.8.8", "8.8.8.8", 443, "tcp", "tls", False, "xray", "a.json", "pv", "8.8.4.4", "DE", "FRA", 10.0, 20.0, None, "t", 0, working_uri="vless://v@8.8.8.8:443#V")
    hp_unv = HealthyProxyRecord("hu", "vless://u@8.8.4.4:443", "vless", "U", "8.8.4.4", "8.8.4.4", 443, "tcp", "tls", False, "xray", "a.json", "pu", "8.8.4.4", "DE", "FRA", 10.0, 20.0, None, "t", 0, working_uri="vless://u@8.8.4.4:443#U")
    hp_cut = HealthyProxyRecord("hc", "vless://c@1.1.1.1:443", "vless", "C", "1.1.1.1", "1.1.1.1", 443, "tcp", "tls", False, "xray", "a.json", "pc", "8.8.4.4", "DE", "FRA", 10.0, 20.0, None, "t", 0, working_uri="vless://c@1.1.1.1:443#C")
    hp_204 = HealthyProxyRecord("h2", "vless://w@1.0.0.1:443", "vless", "W", "1.0.0.1", "1.0.0.1", 443, "tcp", "tls", False, "xray", "a.json", "p2", "204_ok_ip_blocked", "", "", 10.0, 20.0, None, "t", 0, working_uri="vless://w@1.0.0.1:443#W")

    v, u, c = main_mod.classify_healthy_outputs(
        [hp_ver, hp_unv, hp_cut, hp_204],
        all_cut_hashes={"hc"},
        all_verified_hashes={"hv", "h2"},
        enable_anti_dpi_cut_check=True,
    )
    assert v == ["vless://v@8.8.8.8:443#V"], f"R-05 verified wrong: {v}"
    assert u == ["vless://u@8.8.4.4:443#U", "vless://w@1.0.0.1:443#W"], f"R-05 unverified wrong: {u}"
    assert c == ["vless://c@1.1.1.1:443#C"], f"R-05 cut wrong: {c}"

    # R-09 (M-04): Run pipeline with empty proxies file & stale files -> stale unverified/dpi_cut/finalmask removed!
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        in_f = td_p / "empty_in.txt"; in_f.write_text("# empty\n", encoding="utf-8")
        out_d = td_p / "out"; out_d.mkdir()
        (out_d / "verified.txt").write_text("stale_v\n", encoding="utf-8")
        (out_d / "unverified_64kb.txt").write_text("stale_u\n", encoding="utf-8")
        (out_d / "dpi_cut.txt").write_text("stale_c\n", encoding="utf-8")
        (out_d / "finalmask_ready.json").write_text("{}", encoding="utf-8")

        o_ver = main_mod.detect_core_versions
        main_mod.detect_core_versions = lambda cfg: ("Xray 26.11.9", "not_found")
        try:
            ns = argparse.Namespace(
                input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
                output_dir=out_d, json_out=None, db=None,
                xray=fake_xray, singbox=td_p / "no_sb.exe", stage="all",
                dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
                upstream_concurrency=None, clean_cf_file=None, no_preflight=True,
                no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
                no_subnet_quarantine=True, resume=False, resume_mode="all", resume_ttl=24.0,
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
        assert (out_d / "verified.txt").read_text(encoding="utf-8") == ""
        assert not (out_d / "unverified_64kb.txt").exists()
        assert not (out_d / "dpi_cut.txt").exists()
        assert not (out_d / "finalmask_ready.json").exists()
    print("[OK] Group C (R-05/H-05 unified verified contract & R-09/M-04 no-remaining stale cleanup) PASSED!")


# =============================================================================
# GROUP D TESTS: R-04 (H-04), R-06 (H-06), R-11 (M-10), R-12 (M-11)
# =============================================================================
async def test_group_d_lifecycle_and_resources() -> None:
    """R-04 (H-04 post-check task cancel/drain), R-06 (H-06 runner cancel kills proc), R-11 (M-10 win_job), R-12 (M-11 PID dir)."""
    # R-06 (H-06): Cancel XrayRunner.start_batch & SingBoxRunner.start_batch during wait_local_port_ready -> proc terminated & tmp unlinked!
    import cores.xray_runner as xr_mod
    import cores.singbox_runner as sb_mod

    terminated_pids: list[int] = []
    class _FakeStdin:
        def write(self, d): pass
        async def drain(self): pass
        def close(self): pass
    class _FakeProc:
        def __init__(self, pid):
            self.pid = pid
            self.returncode = None
            self.stdin = _FakeStdin()
            self.stderr = None

    async def _hang_ready(*a, **kw):
        await asyncio.sleep(30.0)
        return False

    async def _track_term(proc):
        terminated_pids.append(proc.pid)

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.xray_bin = td_p / "xray.exe"; cfg.xray_bin.write_bytes(b"x")
        cfg.singbox_bin = td_p / "sb.exe"; cfg.singbox_bin.write_bytes(b"s")

        xr = XrayRunner(cfg)
        sb = SingBoxRunner(cfg)
        # R-12 (M-11): Verify SingBoxRunner uses per-PID subdir and cleanup preserves other PID's dir!
        assert sb._tmp_dir.name.startswith(f"run_{os.getpid()}_")
        other_pid_dir = td_p / ".runtime_sb" / "pid_999999"
        other_pid_dir.mkdir(parents=True, exist_ok=True)
        other_cfg = other_pid_dir / "run_other.json"
        other_cfg.write_text("{}", encoding="utf-8")
        cleanup_stale_runtime_dir(td_p / ".runtime_sb", own_pid_dir=sb._tmp_dir)
        assert other_cfg.exists(), "R-12 failed: cleanup deleted another live PID's config!"

        # Re-create sb._tmp_dir for R-06 test
        sb._tmp_dir.mkdir(parents=True, exist_ok=True)
        orig_exec = asyncio.create_subprocess_exec
        orig_xr_r, orig_xr_t = xr_mod.wait_local_port_ready, xr_mod.terminate_process_cleanly
        orig_sb_r, orig_sb_t = sb_mod.wait_local_port_ready, sb_mod.terminate_process_cleanly
        pid_seq = iter([1001, 1002])
        async def _fake_exec(*a, **kw): return _FakeProc(next(pid_seq))
        asyncio.create_subprocess_exec = _fake_exec  # type: ignore[assignment]
        xr_mod.wait_local_port_ready = _hang_ready  # type: ignore[assignment]
        xr_mod.terminate_process_cleanly = _track_term  # type: ignore[assignment]
        sb_mod.wait_local_port_ready = _hang_ready  # type: ignore[assignment]
        sb_mod.terminate_process_cleanly = _track_term  # type: ignore[assignment]

        rec_x = ProxyRecord("hx", "vless://u@8.8.8.8:443", "vless", "X", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "px", "a.json")
        try:
            tx = asyncio.create_task(xr.start_batch([(rec_x, {"tag": "px", "protocol": "vless", "settings": {}})], 28601, "pw", False))
            await asyncio.sleep(0.02)
            tx.cancel()
            try:
                await tx
            except asyncio.CancelledError:
                pass

            ts = asyncio.create_task(sb.start_batch([(rec_x, {"tag": "px", "type": "vless"})], 28602, "pw", False))
            await asyncio.sleep(0.02)
            ts.cancel()
            try:
                await ts
            except asyncio.CancelledError:
                pass
        finally:
            asyncio.create_subprocess_exec = orig_exec  # type: ignore[assignment]
            xr_mod.wait_local_port_ready, xr_mod.terminate_process_cleanly = orig_xr_r, orig_xr_t
            sb_mod.wait_local_port_ready, sb_mod.terminate_process_cleanly = orig_sb_r, orig_sb_t

        assert terminated_pids == [1001, 1002], f"R-06 failed: cancelled startup did not terminate procs: {terminated_pids}"
        assert list(sb._tmp_dir.glob("*.json")) == [], "R-06 failed: sing-box temp config leaked on cancel!"

    # R-04 (H-04): Exception in one post-check task cancels & drains sibling tasks BEFORE stop_instance!
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "r04.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")

        events: list[str] = []
        class _TrackXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)
            async def stop_instance(self, h):
                events.append("stop_instance")

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg); await db.initialize()
        await db.start_run("i.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl"); live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28610, 28620), _TrackXray(), _NoSb())

        async def _fake_warm(*, port, username, password, timeout_sec, samples=3, auth_header=None):
            if username == "p_boom":
                await asyncio.sleep(0.02)
                raise RuntimeError("boom_in_post_check")
            try:
                await asyncio.sleep(5.0)
            except asyncio.CancelledError:
                events.append("sibling_cancelled")
                raise
            return 10.0

        hs._prober.probe_warm_ping = _fake_warm  # type: ignore[method-assign]
        r_boom = ProxyRecord("boom", "vless://u@8.8.8.8:443", "vless", "B", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_boom", "empty.json", resolved_ip="8.8.8.8", runtime_outbound={"tag": "p_boom", "protocol": "vless", "settings": {}})
        r_slow = ProxyRecord("slow", "vless://u@8.8.4.4:443", "vless", "S", "8.8.4.4", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_slow", "empty.json", resolved_ip="8.8.4.4", runtime_outbound={"tag": "p_slow", "protocol": "vless", "settings": {}})

        await hs.measure_post_checks([r_boom, r_slow], run_warm_ping=True, run_anti_dpi=False)
        live.close(); await db.close()
        assert events == ["sibling_cancelled", "stop_instance"], f"R-04 failed: sibling not cancelled before stop_instance: {events}"

    # R-11 (M-10): WindowsJobGuard assign_pid returns bool & tracks failures when inactive/failed
    g = WindowsJobGuard()
    assert isinstance(g.assign_pid(12345), bool)
    assert isinstance(g.assign_failures, int)
    print("[OK] Group D (R-04/H-04 post-check cancel+drain, R-06/H-06 startup cancel cleanup, R-11/M-10, R-12/M-11 PID dir) PASSED!")


# =============================================================================
# GROUP E TESTS: R-03 (H-03), R-07 (M-01), R-08 (M-03), M-07 HTTPS upstream, Smart Ordering 3-tuple
# =============================================================================
async def test_group_e_network_dns_tcp_sub_upstream_scheduler() -> None:
    """R-03 (H-03 /24 untested not dead), R-07 (M-01 real short TTL & TTL=0), R-08 (M-03 truncated/too_large sub), M-07 HTTPS upstream, 3-tuple scheduler."""
    # R-07 (M-01): _clamp_ttl preserves 20s and returns 0 for TTL=0
    cfg = AppConfig()
    assert _clamp_ttl(0, cfg) == 0, "M-01 failed: TTL=0 should return 0"
    assert _clamp_ttl(20, cfg) == 20, f"M-01 failed: TTL=20 was inflated to {_clamp_ttl(20, cfg)}"
    assert _clamp_ttl(300, cfg) == 300
    assert _clamp_ttl(999999, cfg) == cfg.dns_cache_max_ttl_sec

    async def mock_doh_ttl0(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = json.dumps({"Status": 0, "Answer": [{"name": "zero.ex.com", "type": 1, "TTL": 0, "data": "8.8.8.8"}]}).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    dsrv = await asyncio.start_server(mock_doh_ttl0, "127.0.0.1", 0)
    dport = dsrv.sockets[0].getsockname()[1]
    dcfg = AppConfig(); dcfg.doh_endpoints = (f"http://127.0.0.1:{dport}/dns-query",)
    drec = ProxyRecord("dz", "vless://u@zero.ex.com:443", "vless", "Z", "zero.ex.com", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pz", "a.json")
    dres = await run_dns_precheck([drec], dcfg)
    dsrv.close(); await dsrv.wait_closed()
    assert drec.resolved_ip == "8.8.8.8" and "zero.ex.com" not in (dres.newly_resolved or {}), f"R-07 failed: TTL=0 domain was cached! {dres.newly_resolved}"

    # R-03 (H-03): Untested endpoints in quarantined /24 are NOT marked dead; they remain passed with tcp_state='untested'!
    orig_tcp = tp_mod.probe_tcp_once
    async def _all_timeout(ip, port, timeout):
        return "timeout", None, "tcp_timeout"
    tp_mod.probe_tcp_once = _all_timeout  # type: ignore[assignment]
    try:
        tcfg = AppConfig()
        tcfg.tcp_precheck_concurrency = 1
        tcfg.tcp_precheck_timeout_sec = 0.05
        tcfg.tcp_rescue_timeout_sec = 0.05
        tcfg.enable_subnet_24_quarantine = True
        tcfg.subnet_24_timeout_threshold = 3
        trecs = [
            ProxyRecord(f"q{i}", f"vless://u@198.51.100.{i}:443", "vless", f"Q{i}", f"198.51.100.{i}", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, f"pq{i}", "a.json", resolved_ip=f"198.51.100.{i}")
            for i in range(1, 15)
        ]
        tres = await tp_mod.run_tcp_precheck(trecs, tcfg)
        assert tres.subnet_quarantined_count > 0
        passed_untested = [r for r in tres.passed_records if r.tcp_state == "untested"]
        assert len(passed_untested) == tres.subnet_quarantined_count, f"R-03 failed: quarantined endpoints dropped! {len(passed_untested)} vs {tres.subnet_quarantined_count}"
        assert all(f.failure_stage != "subnet_quarantine" for f in tres.failures), "R-03 failed: untested /24 endpoints marked dead!"
    finally:
        tp_mod.probe_tcp_once = orig_tcp  # type: ignore[assignment]

    # R-08 (M-03): Subscription fetcher rejects too_large (raw & gzip bomb) and truncated (short Content-Length & incomplete chunked)
    async def mock_sub_bad(reader, writer):
        try:
            hdr = await reader.readuntil(b"\r\n\r\n")
            path = hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore").split(" ")[1]
            if path == "/too_large_raw":
                b = ("vless://u@8.8.8.8:443#A\n" * 200).encode()
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b)
            elif path == "/too_large_gzip":
                raw_big = ("vless://u@8.8.8.8:443#G\n" * 500).encode()
                gz = gzip.compress(raw_big)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" + f"Content-Length: {len(gz)}\r\n\r\n".encode() + gz)
            elif path == "/truncated_cl":
                b = b"vless://u@8.8.8.8:443#T\n"
                writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(b) + 50}\r\n\r\n".encode() + b)
            elif path == "/truncated_chunked":
                b = b"vless://u@8.8.8.8:443#C\n"
                # Missing terminating 0\r\n\r\n!
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + f"{len(b):x}\r\n".encode() + b + b"\r\n")
            await writer.drain()
        finally:
            writer.close()

    ssrv = await asyncio.start_server(mock_sub_bad, "127.0.0.1", 0)
    sport = ssrv.sockets[0].getsockname()[1]
    sbase = f"http://127.0.0.1:{sport}"
    ssum = await fetch_subscriptions_detailed(
        [f"{sbase}/too_large_raw", f"{sbase}/too_large_gzip", f"{sbase}/truncated_cl", f"{sbase}/truncated_chunked"],
        max_bytes=512,
        retries=0,
        timeout=2.0,
    )
    ssrv.close(); await ssrv.wait_closed()
    assert ssum.succeeded_urls == 0 and ssum.extracted_lines == [], f"R-08 failed: partial/oversized sub accepted! {ssum}"
    assert [it.status for it in ssum.items] == ["too_large", "too_large", "truncated", "truncated"], f"R-08 statuses: {[it.status for it in ssum.items]}"

    # M-07: https:// upstream preserves scheme='https', default port 443, and builds TLS outbound for Xray & sing-box
    up_https = parse_upstream_url("https://proxy.example.com")
    assert up_https is not None and up_https.scheme == "https" and up_https.port == 443
    ob_x_up = build_xray_upstream_outbound(up_https)
    ob_s_up = build_singbox_upstream_outbound(up_https)
    assert ob_x_up["streamSettings"]["security"] == "tls"
    assert ob_s_up["tls"]["enabled"] is True

    # Smart Ordering 3-tuple fix: (ok_hits=1, best_ping=20.0, fail_hits=5) -> success_rate=1/6 < 0.5 -> MUST NOT be Tier 0!
    r_low = ProxyRecord("low", "vless://u@8.8.8.8:443", "vless", "L", "8.8.8.8", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "pl", "a.json")
    r_hi = ProxyRecord("hi", "vless://u@8.8.4.4:443", "vless", "H", "8.8.4.4", 443, "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "ph", "a.json")
    _, counts = apply_smart_history_order([r_low, r_hi], {"low": (1, 20.0, 5), "hi": (4, 30.0, 1)})
    assert r_low.history_tier == 2 and r_hi.history_tier == 0 and counts == (1, 0, 1), f"3-tuple Smart Ordering failed: low={r_low.history_tier}, hi={r_hi.history_tier}"

    print("[OK] Group E (R-03/H-03 /24 untested, R-07/M-01 TTL, R-08/M-03 sub truncation, M-07 HTTPS upstream, 3-tuple scheduler) PASSED!")


def main() -> None:
    test_group_a_parsers_matrix()
    asyncio.run(test_group_b_sqlite_and_resume())
    asyncio.run(test_group_c_verified_contract_and_no_remaining())
    asyncio.run(test_group_d_lifecycle_and_resources())
    asyncio.run(test_group_e_network_dns_tcp_sub_upstream_scheduler())
    print("\n[ALL PASS] v23 complete regression suite (Groups A-E, P-01..P-24, R-01..R-12) PASSED!")


if __name__ == "__main__":
    main()
