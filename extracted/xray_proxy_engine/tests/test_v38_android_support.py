"""Regression & integration test suite for xray_proxy_engine v38:
Automatic Android (Termux) Detection, Mobile Profile, Binary Auto-Resolution & Cross-Platform Hardening.
Covers:
1) Automatic Android / Termux / Windows / Linux detection via env vars, sys.platform, and overrides
2) Auto binary discovery (bin/xray, bin/xray-android-arm64, $PREFIX/bin/xray, bin/xray.exe) + chmod +x + noexec staging
3) Adaptive Android Mobile Profile (low/mid/high RAM, RLIMIT_NOFILE cap, parse_workers=1, go_mem_limit, explicit CLI override respect)
4) Android-safe AutoTuner (mobile RAM thresholds, mobile max_xray cap, SELinux /proc/stat CPU fallback)
5) Zero-Rust json_compat + POSIX errno socket congestion detection (EMFILE/ENOBUFS) + POSIX child PID tracking
6) End-to-End pipeline under simulated Android/Termux env (auto-detects Android, auto-finds bin/xray without .exe, scans cleanly!)
"""
from __future__ import annotations

import argparse
import asyncio
import errno
import os
import stat
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine
from utils import json_compat
from utils.auto_tuner import AutoTuner, SystemMetricsSampler, SystemSnapshot, thresholds_for_platform
from utils.platform_env import (
    apply_android_profile,
    detect_platform,
    prepare_executable_binary,
    resolve_core_binary,
)
from utils.win_job import WindowsJobGuard


def test_1_android_and_termux_auto_detection() -> None:
    """Verify automatic Android & Termux detection across env signals and platform overrides."""
    info_termux = detect_platform(
        "auto",
        env={"TERMUX_VERSION": "0.118.1", "PREFIX": "/data/data/com.termux/files/usr"},
        sys_platform="linux",
        total_ram_mb_override=6144.0,
        cpu_cores_override=8,
        nofile_override=(4096, 32768),
    )
    assert info_termux.os_family == "android" and info_termux.is_android and info_termux.is_termux
    assert not info_termux.is_windows and info_termux.is_posix
    assert "Android/Termux" in info_termux.display_label

    info_py313_android = detect_platform(
        "auto",
        env={"ANDROID_ROOT": "/system"},
        sys_platform="android",
        total_ram_mb_override=4096.0,
        cpu_cores_override=8,
        nofile_override=(1024, 4096),
    )
    assert info_py313_android.os_family == "android" and info_py313_android.is_android and not info_py313_android.is_termux

    info_win = detect_platform("auto", env={}, sys_platform="win32", total_ram_mb_override=16384.0, cpu_cores_override=22)
    assert info_win.os_family == "windows" and info_win.is_windows and not info_win.is_android

    info_forced = detect_platform("android", env={}, sys_platform="win32", total_ram_mb_override=8192.0, cpu_cores_override=8)
    assert info_forced.os_family == "android" and info_forced.is_android
    print("[OK] 1 (Android / Termux / Windows automatic platform detection + overrides) PASSED!")


def test_2_binary_auto_resolution_chmod_and_noexec_staging() -> None:
    """Verify OS-aware binary discovery (bin/xray, bin/xray-android-{arch}, $PREFIX/bin/xray, bin/xray.exe), chmod +x, and noexec staging."""
    with tempfile.TemporaryDirectory() as td:
        proj = Path(td)
        bin_dir = proj / "bin"
        bin_dir.mkdir()

        # 2a) Android: bin/xray found automatically without .exe
        xr_android = bin_dir / "xray"
        xr_android.write_bytes(b"#!/bin/sh\necho Xray 26.11.9\n")
        os.chmod(xr_android, 0o644)  # non-executable initially!

        info_and = detect_platform("android", env={}, sys_platform="linux", total_ram_mb_override=6144.0)
        found = resolve_core_binary("xray", None, platform_info=info_and, project_root=proj)
        assert found == xr_android

        # prepare_executable_binary automatically sets +x!
        staged = prepare_executable_binary(found, platform_info=info_and, stage_dir=proj / "exec_cache")
        assert os.access(staged, os.X_OK), "prepare_executable_binary did not make binary executable!"

        # 2b) Android fallback to $PREFIX/bin/sing-box (Termux pkg install)
        termux_prefix = proj / "termux_usr"
        (termux_prefix / "bin").mkdir(parents=True)
        sb_termux = termux_prefix / "bin" / "sing-box"
        sb_termux.write_bytes(b"mock_sb")
        old_pref = os.environ.get("PREFIX")
        os.environ["PREFIX"] = str(termux_prefix)
        try:
            found_sb = resolve_core_binary("sing-box", None, platform_info=info_and, project_root=proj)
            assert found_sb == sb_termux, f"Expected Termux PREFIX binary, got {found_sb}"
        finally:
            if old_pref is None:
                os.environ.pop("PREFIX", None)
            else:
                os.environ["PREFIX"] = old_pref

        # 2c) Android arch-specific binary (bin/xray-android-{arch}) when bin/xray doesn't exist
        xr_android.unlink()
        xr_arch = bin_dir / f"xray-android-{info_and.arch}"
        xr_arch.write_bytes(b"mock_arm64")
        assert resolve_core_binary("xray", None, platform_info=info_and, project_root=proj) == xr_arch

        # 2d) Windows looks for bin/xray.exe
        xr_win = bin_dir / "xray.exe"
        xr_win.write_bytes(b"mock_win")
        info_win = detect_platform("windows", env={}, sys_platform="win32")
        assert resolve_core_binary("xray", None, platform_info=info_win, project_root=proj) == xr_win

        # 2e) Noexec staging: non-executable read-only file staged cleanly into stage_dir with 0o755
        ro_dir = proj / "ro_sim"
        ro_dir.mkdir()
        ro_bin = ro_dir / "xray"
        ro_bin.write_bytes(b"#!/bin/sh\necho ok\n")
        os.chmod(ro_bin, 0o444)
        stage_d = proj / "private_stage"
        # Force staging path by simulating noexec check
        import utils.platform_env as pe_mod
        orig_noexec = pe_mod._is_on_android_noexec_storage
        pe_mod._is_on_android_noexec_storage = lambda p: str(p).startswith(str(ro_dir))
        try:
            staged_bin = prepare_executable_binary(ro_bin, platform_info=info_and, stage_dir=stage_d)
            assert staged_bin.parent == stage_d and staged_bin.is_file()
            assert bool(staged_bin.stat().st_mode & stat.S_IXUSR)
        finally:
            pe_mod._is_on_android_noexec_storage = orig_noexec
    print("[OK] 2 (OS-aware binary discovery + Termux $PREFIX/bin + auto chmod +x + noexec staging) PASSED!")


async def test_3_android_mobile_profile_autotuner_and_selinux_fallback() -> None:
    """Verify Android profile tuning, FD clamping, CLI override respect, mobile AutoTuner & SELinux CPU fallback."""
    # 3a) Low-RAM 4GB Android with tight RLIMIT_NOFILE=512
    info_4g = detect_platform("android", env={}, sys_platform="linux", total_ram_mb_override=3800.0, cpu_cores_override=8, nofile_override=(512, 1024))
    cfg_4g = AppConfig()
    apply_android_profile(cfg_4g, info_4g)
    assert cfg_4g.is_android is True and cfg_4g.parse_workers == 1
    assert cfg_4g.xray_instances == 4 and cfg_4g.singbox_instances == 1
    assert cfg_4g.go_mem_limit == "40MiB" and cfg_4g.batch_size_per_core == 8
    assert cfg_4g.aimd_max_concurrency <= 176 and cfg_4g.tcp_precheck_concurrency <= 48

    # 3b) Flagship 8GB Android + explicit CLI override (--xray-instances 10) MUST be preserved
    info_8g = detect_platform("android", env={}, sys_platform="linux", total_ram_mb_override=8192.0, cpu_cores_override=8, nofile_override=(4096, 32768))
    cfg_8g = AppConfig()
    cfg_8g.xray_instances = 10
    apply_android_profile(cfg_8g, info_8g, explicit_cli_keys={"xray_instances"})
    assert cfg_8g.xray_instances == 10, "Explicit CLI --xray-instances was overwritten!"
    assert cfg_8g.singbox_instances == 2 and cfg_8g.go_mem_limit == "64MiB"

    # 3c) Mobile AutoTuner thresholds: 1100MB free RAM on a 4GB Android phone MUST scale UP (not down!)
    th_mobile = thresholds_for_platform(is_android=True, total_ram_mb=3800.0)
    assert th_mobile.scale_up_ram_avail_min_mb <= 750.0 and th_mobile.min_ram_avail_down_mb <= 500.0

    snap_mobile_ok = SystemSnapshot(
        cpu_pct=30.0, ram_pct=68.0, ram_avail_mb=1100.0, ram_total_mb=3800.0,
        net_util_pct=5.0, cpu_cores=8, sample_ok=True,
    )
    at_mob = AutoTuner(cfg_4g, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_mobile_ok)
    assert at_mob._max_xray <= 12, f"Android AutoTuner max_xray too high: {at_mob._max_xray}"
    ev = await at_mob.step_once(loop_lag_ms=5.0, now=500.0)
    assert ev.action == "up", f"Android 4GB phone with 1100MB free RAM should scale UP, got {ev.action} ({ev.reason})"

    # 3d) SELinux /proc/stat PermissionError fallback in SystemMetricsSampler
    sms = SystemMetricsSampler()
    if os.name != "nt":
        orig_read = Path.read_text

        def _deny_proc_stat(self: Path, *a, **kw):
            if str(self) == "/proc/stat":
                raise PermissionError("SELinux denied /proc/stat")
            return orig_read(self, *a, **kw)

        Path.read_text = _deny_proc_stat  # type: ignore[method-assign]
        try:
            sms._psutil = None
            cpu_val = sms._read_cpu_pct()
            assert cpu_val is not None and 0.0 <= cpu_val <= 100.0, f"SELinux fallback failed: {cpu_val}"
        finally:
            Path.read_text = orig_read  # type: ignore[method-assign]
    print("[OK] 3 (Android mobile profile, FD clamping, CLI overrides, mobile AutoTuner & SELinux /proc/stat fallback) PASSED!")


def test_4_json_compat_posix_errno_and_pid_guard() -> None:
    """Verify json_compat round-trip, POSIX socket congestion errno classification & POSIX PID guard."""
    obj = {"ok": True, "fa": "سلام", "n": [1, 2, 3]}
    raw = json_compat.dumps(obj, option=json_compat.OPT_INDENT_2)
    assert isinstance(raw, bytes) and json_compat.loads(raw) == obj

    # Verify POSIX PID registry in WindowsJobGuard (on POSIX)
    jg = WindowsJobGuard()
    if os.name != "nt":
        assert jg.assign_pid(999999) is True
        assert 999999 in jg._posix_pids
        jg.unassign_pid(999999)
        assert 999999 not in jg._posix_pids

    # Verify POSIX EMFILE is classified as local_err in tcp_precheck._probe_tcp_once
    import precheck.tcp_precheck as tcp_mod

    async def _check_emfile():
        loop = asyncio.get_running_loop()
        orig_cc = loop.create_connection

        async def _raise_emfile(*a, **kw):
            raise OSError(errno.EMFILE, "Too many open files")

        loop.create_connection = _raise_emfile  # type: ignore[method-assign]
        try:
            st, rtt, err = await tcp_mod.probe_tcp_once("1.2.3.4", 443, 1.0)
            assert st == "local_err" and "posix_local_socket_err" in err
        finally:
            loop.create_connection = orig_cc  # type: ignore[method-assign]

    asyncio.run(_check_emfile())
    print("[OK] 4 (json_compat, POSIX EMFILE congestion detection & POSIX child PID guard) PASSED!")


async def test_5_e2e_simulated_android_termux_pipeline() -> None:
    """End-to-End: Simulate Android/Termux env with --xray=None -> auto-detects Android, finds bin/xray, scans cleanly!"""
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
                writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            body = b"ip=79.210.15.88\nloc=DE\ncolo=FRA\n"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    px_srv = await asyncio.start_server(mock_proxy, "127.0.0.1", 0)
    px_port = px_srv.sockets[0].getsockname()[1]

    captured_cfg: dict = {}

    class _MX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def __init__(self, c):
            self._c = c
            captured_cfg["cfg"] = c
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
        (td_p / "bin").mkdir()
        # Android binary WITHOUT .exe!
        fake_xr = td_p / "bin" / "xray"
        fake_xr.write_bytes(b"#!/bin/sh\necho Xray 26.11.9\n")
        in_f = td_p / "proxies.txt"
        in_f.write_text("vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#ANDROID_NODE\n", encoding="utf-8")
        out_dir = td_p / "out"

        old_cwd = Path.cwd()
        old_tv = os.environ.get("TERMUX_VERSION")
        os.environ["TERMUX_VERSION"] = "0.118.1"
        os.chdir(td_p)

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
            c.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            c.connectivity_204_urls = ("http://w.local/generate_204",)
            c.speed_check_urls = ("http://m1.local/f",)
            c.enable_tcp_precheck = False
            return c, up
        main_mod._build_config = _cbc

        ns = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
            xray=None, singbox=None, platform="auto", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=None, singbox_instances=None,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="", proxycheck_key="", ipapi_key="", abuseipdb_key="",
            ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=True,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=None, ip_concurrency=None,
        )
        try:
            rc = await main_mod.run_pipeline(ns)
        finally:
            os.chdir(old_cwd)
            if old_tv is None:
                os.environ.pop("TERMUX_VERSION", None)
            else:
                os.environ["TERMUX_VERSION"] = old_tv
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            px_srv.close(); await px_srv.wait_closed()

        assert rc == 0
        cfg_used: AppConfig = captured_cfg["cfg"]
        assert cfg_used.is_android is True and cfg_used.platform_name == "android"
        assert cfg_used.parse_workers == 1 and cfg_used.xray_instances <= 8
        assert cfg_used.xray_bin.name == "xray" and cfg_used.xray_bin.exists()
        verified_txt = (out_dir / "verified.txt").read_text(encoding="utf-8")
        assert "ANDROID_NODE" in verified_txt
    print("[OK] 5 (E2E simulated Android/Termux auto-detect + bin/xray discovery + scan verified) PASSED!")



async def test_6_android_15_hardening() -> None:
    """Verify Android 15 Termux fixes: SELinux /proc/net/dev AutoTuner scale-up, FUSE SQLite TRUNCATE + mmap fallback, PID unassign, setup_android.sh hygiene."""
    import mmap as mmap_mod
    import sqlite3
    from scanner.health_scanner import _MmapJsonReader
    from storage.sqlite_manager import SQLiteManager
    from utils.platform_env import is_android_shared_storage

    # 6a) Android 15 SELinux blocks /proc/net/dev (net_valid=False) -> Android AutoTuner MUST still scale UP when CPU/RAM/lag are healthy!
    cfg_a15 = AppConfig()
    cfg_a15.is_android = True
    cfg_a15.xray_instances = 4
    snap_a15_no_net = SystemSnapshot(
        cpu_pct=20.0, ram_pct=55.0, ram_avail_mb=2200.0, ram_total_mb=6144.0,
        net_util_pct=0.0, cpu_cores=8, sample_ok=True, net_valid=False,
    )
    at_a15 = AutoTuner(cfg_a15, enabled=True, interval_sec=1.0, sampler_fn=lambda: snap_a15_no_net)
    assert at_a15.max_xray_instances <= 10, f"Android 15 max_xray should stay <=10 for Phantom Process safety, got {at_a15.max_xray_instances}"
    ev_up = await at_a15.step_once(loop_lag_ms=5.0, now=500.0)
    assert ev_up.action == "up", f"Android 15 with SELinux-blocked /proc/net/dev should still scale UP, got {ev_up.action}"

    # 6b) Shared FUSE storage detection + SQLite automatic TRUNCATE fallback when on Android shared storage
    assert is_android_shared_storage(Path("/storage/emulated/0/Download/test.db")) is True
    assert is_android_shared_storage(Path("/sdcard/proxies/proxy_scanner.db")) is True

    import storage.sqlite_manager as sq_mod
    with tempfile.TemporaryDirectory() as td:
        cfg_fuse = AppConfig()
        cfg_fuse.is_android = True
        cfg_fuse.db_path = Path(td) / "fuse_sim.db"
        orig_shared = sq_mod.is_android_shared_storage
        sq_mod.is_android_shared_storage = lambda p: True
        try:
            db = SQLiteManager(cfg_fuse)
            await db.initialize()
            await db.close()
        finally:
            sq_mod.is_android_shared_storage = orig_shared
        conn = sqlite3.connect(str(cfg_fuse.db_path))
        jm = conn.execute("PRAGMA journal_mode;").fetchone()[0].lower()
        conn.close()
        assert jm != "wal", f"Expected non-WAL FUSE-safe journal_mode on Android shared storage, got {jm}"

        # 6c) _MmapJsonReader graceful fallback if mmap.mmap raises OSError on Android FUSE
        jf = Path(td) / "all_proxies.json"
        sample_ob = b'{"protocol":"vless","tag":"p1"}'
        jf.write_bytes(sample_ob)
        from models.schemas import ProxyRecord, TransportLayer
        rec = ProxyRecord(
            canonical_hash="h1", raw_uri="vless://a@1.1.1.1:443", protocol="vless", remark="r",
            server_host="1.1.1.1", server_port=443, transport="tcp", security="tls",
            transport_layer=TransportLayer.TCP, allow_insecure=False, core_engine=CoreEngine.XRAY,
            outbound_tag="p1", json_filename="all_proxies.json", json_offset=0, json_length=len(sample_ob),
        )
        orig_mmap = mmap_mod.mmap
        def _boom_mmap(*a, **kw):
            raise OSError("Simulated Android FUSE mmap ENODEV")
        mmap_mod.mmap = _boom_mmap  # type: ignore[assignment]
        try:
            with _MmapJsonReader(jf) as rdr:
                assert rdr._mm is None
                ob = rdr.read_outbound(rec)
                assert ob["tag"] == "p1"
        finally:
            mmap_mod.mmap = orig_mmap  # type: ignore[assignment]

    # 6d) setup_android.sh MUST NOT run `pip install --upgrade pip` (breaks Termux patched pip!)
    sh_txt = (ROOT / "setup_android.sh").read_text(encoding="utf-8")
    exec_lines = [ln.strip() for ln in sh_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert all("pip install --upgrade pip" not in ln for ln in exec_lines)
    assert "ca-certificates" in sh_txt and "termux-wake-lock" in sh_txt
    print("[OK] 6 (Android 15 hardening: SELinux net_valid, FUSE SQLite TRUNCATE + mmap fallback, Termux setup hygiene) PASSED!")


async def test_7_android_16_unrooted_autotuner() -> None:
    """Verify all unrooted Android 16 (API 36) AutoTuner fixes:
    - Live /proc/self/stat + child PID CPU sampling when /proc/stat & getloadavg are SELinux-blocked
    - Sticky SELinux PermissionError caching (zero repeated syscalls / logcat spam)
    - /proc/meminfo missing MemAvailable fallback + SELinux-blocked /proc/meminfo sysconf fallback
    - Android 16 Doze/suspend pause guard (no false lag scale-down loop)
    - singbox_instances scale-up works on Android (no xray>=16 deadlock or phantom scale-up loop)
    - Smooth Android-proportional scale-down steps & honest NIC=N/A(SELinux) status
    """
    # 7a) Sticky SELinux blocks /proc/stat, os.getloadavg, /proc/net/dev -> falls back cleanly to proc_pid_stat!
    if os.name != "nt":
        stat_calls = {"proc_stat": 0, "proc_net": 0}
        orig_read = Path.read_text
        orig_loadavg = getattr(os, "getloadavg", None)

        def _selinux_a16_read(self: Path, *a, **kw):
            s = str(self)
            if s == "/proc/stat":
                stat_calls["proc_stat"] += 1
                raise PermissionError("Android 16 SELinux denied /proc/stat")
            if s == "/proc/net/dev":
                stat_calls["proc_net"] += 1
                raise PermissionError("Android 16 SELinux denied /proc/net/dev")
            return orig_read(self, *a, **kw)

        def _selinux_a16_loadavg():
            raise PermissionError("Android 16 SELinux denied /proc/loadavg")

        Path.read_text = _selinux_a16_read  # type: ignore[method-assign]
        if orig_loadavg is not None:
            os.getloadavg = _selinux_a16_loadavg  # type: ignore[assignment]
        try:
            sms = SystemMetricsSampler(active_pids_fn=lambda: (os.getpid(),))
            sms._psutil = None
            s1 = sms.sample()
            s2 = sms.sample()
            s3 = sms.sample()
            assert s1 is not None and s2 is not None and s3 is not None
            assert s2.sample_ok is True and s2.net_valid is False
            assert s2.cpu_source == "proc_pid_stat", f"Expected proc_pid_stat on Android 16, got {s2.cpu_source}"
            # Sticky caching: /proc/stat & /proc/net/dev must each only be attempted ONCE (not every tick!)
            assert stat_calls["proc_stat"] == 1, f"/proc/stat retried {stat_calls['proc_stat']} times!"
            assert stat_calls["proc_net"] == 1, f"/proc/net/dev retried {stat_calls['proc_net']} times!"
        finally:
            Path.read_text = orig_read  # type: ignore[method-assign]
            if orig_loadavg is not None:
                os.getloadavg = orig_loadavg  # type: ignore[assignment]

        # 7b) /proc/meminfo missing MemAvailable MUST NOT report 100% RAM / 0MB free!
        def _meminfo_no_avail(self: Path, *a, **kw):
            if str(self) == "/proc/meminfo":
                return "MemTotal:       8388608 kB\nMemFree:        1048576 kB\nBuffers:         524288 kB\nCached:         2097152 kB\n"
            return orig_read(self, *a, **kw)

        Path.read_text = _meminfo_no_avail  # type: ignore[method-assign]
        try:
            sms2 = SystemMetricsSampler(active_pids_fn=lambda: ())
            sms2._psutil = None
            ram_info = sms2._read_ram()
            assert ram_info is not None
            ram_pct, avail_mb, total_mb = ram_info
            assert total_mb == 8192.0 and avail_mb == 3584.0 and ram_pct < 60.0, f"Bad MemAvailable fallback: {ram_info}"
        finally:
            Path.read_text = orig_read  # type: ignore[method-assign]

        # 7c) /proc/meminfo SELinux PermissionError -> falls back safely to SC_PHYS_PAGES * SC_PAGE_SIZE (ram_valid=False)
        def _meminfo_denied(self: Path, *a, **kw):
            if str(self) == "/proc/meminfo":
                raise PermissionError("Android 16 SELinux denied /proc/meminfo")
            return orig_read(self, *a, **kw)

        Path.read_text = _meminfo_denied  # type: ignore[method-assign]
        try:
            sms3 = SystemMetricsSampler(active_pids_fn=lambda: ())
            sms3._psutil = None
            ram_fb = sms3._read_ram()
            assert ram_fb is not None and sms3._last_ram_valid is False and ram_fb[2] > 0
        finally:
            Path.read_text = orig_read  # type: ignore[method-assign]

    # 7d) Android 16 Doze/Suspend pause guard (dt=15s, lag=13000ms -> holds safely, does NOT downscale or poison _lag_ewma!)
    cfg16 = AppConfig()
    cfg16.is_android = True
    cfg16.xray_instances = 6
    cfg16.singbox_instances = 1
    cfg16.aimd_initial_concurrency = 64
    cfg16.aimd_max_concurrency = 128
    cfg16.tcp_precheck_concurrency = 60
    cfg16.batch_size_per_core = 8

    snap_ok = SystemSnapshot(
        cpu_pct=22.0, ram_pct=65.0, ram_avail_mb=2400.0, ram_total_mb=8192.0,
        net_util_pct=0.0, cpu_cores=8, sample_ok=True, net_valid=False, cpu_source="proc_pid_stat",
    )
    at16 = AutoTuner(cfg16, enabled=True, interval_sec=2.0, sampler_fn=lambda: snap_ok)
    assert "NIC=N/A(SELinux)" in at16.format_detailed_status()
    assert "N=SELinux" in at16.format_compact_status()

    ev0 = await at16.step_once(loop_lag_ms=5.0, now=100.0)
    xr_before_doze = at16.params.xray_instances
    # Simulate Android 16 Doze wake-up after 15 seconds!
    ev_doze = await at16.step_once(loop_lag_ms=13000.0, now=115.0)
    assert ev_doze.action == "hold" and ev_doze.reason == "os_suspend_resume"
    assert at16.params.xray_instances == xr_before_doze, "Doze pause must NOT crush xray_instances!"
    assert at16._lag_ewma == 0.0, "Doze pause must reset _lag_ewma so subsequent ticks aren't poisoned!"

    # 7e) singbox_instances MUST scale up from 1 -> 2 on Android 16 (no xray>=16 deadlock / no phantom loop!)
    for t_now in (130.0, 140.0, 150.0, 160.0):
        await at16.step_once(loop_lag_ms=5.0, now=t_now)
    assert at16.params.singbox_instances == 2, f"singbox_instances stuck at {at16.params.singbox_instances} on Android 16!"

    # 7f) Smooth Android scale-down: single high-CPU tick drops xray by 1 (not 3-4!)
    xr_peak = at16.params.xray_instances
    snap_hot = SystemSnapshot(
        cpu_pct=85.0, ram_pct=65.0, ram_avail_mb=2400.0, ram_total_mb=8192.0,
        net_util_pct=0.0, cpu_cores=8, sample_ok=True, net_valid=False, cpu_source="proc_pid_stat",
    )
    at16._sampler_fn = lambda: snap_hot
    ev_dn = await at16.step_once(loop_lag_ms=10.0, now=162.0)
    assert ev_dn.action == "down" and (xr_peak - at16.params.xray_instances) == 1, (
        f"Expected smooth Android step_xr=1, dropped from {xr_peak} to {at16.params.xray_instances}"
    )
    print("[OK] 7 (Android 16 unrooted AutoTuner: live child /proc/stat, sticky SELinux cache, MemAvailable/sysconf RAM, Doze guard, sing-box scale-up & smooth steps) PASSED!")

def main() -> None:
    test_1_android_and_termux_auto_detection()
    test_2_binary_auto_resolution_chmod_and_noexec_staging()
    asyncio.run(test_3_android_mobile_profile_autotuner_and_selinux_fallback())
    test_4_json_compat_posix_errno_and_pid_guard()
    asyncio.run(test_5_e2e_simulated_android_termux_pipeline())
    asyncio.run(test_6_android_15_hardening())
    asyncio.run(test_7_android_16_unrooted_autotuner())
    print("\n[ALL PASS] v38 automatic Android/Termux detection & cross-platform suite PASSED!")


if __name__ == "__main__":
    main()
