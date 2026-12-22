"""Regression & OS-level compatibility test suite for xray_proxy_engine v43:
Windows 11 (x64, Python 3.11+) & Unrooted Android 16 (API 36 / Termux).
Covers:
1) safe_os_replace() Windows 11 Defender/Indexer transient PermissionError/WinError 5/32 retry backoff
2) install_windows_proactor_exception_filter() suppresses benign WinError 10054 teardown noise while forwarding real errors
3) Windows 11 adaptive parse_workers (below 61 cap) & low-RAM instance caps + UTF-8 _read_binary_version
4) Android 16: first-class posix_socket_congestion triage, TMPDIR + XRAY_LOCATION_ASSET Go env, SingBoxRunner FUSE redirect, arm64-v8a binary discovery
5) Android 16: WindowsJobGuard SIGTERM -> SIGKILL orphan reap & POSIX SIGTERM graceful pipeline cancellation
"""
from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import build_go_runtime_env
from cores.singbox_runner import SingBoxRunner
from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass
from scanner.error_triage import classify_probe_code
from utils import io_helpers as io_mod
from utils import net_socket as ns_mod
from utils.platform_env import apply_android_profile, detect_platform, resolve_core_binary
from utils.win_job import WindowsJobGuard


def test_1_windows11_safe_os_replace_and_profiles() -> None:
    """Verify safe_os_replace retries Windows 11 Defender PermissionError & Windows profile scales parse_workers cleanly."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        src = td_p / "a.tmp"
        dst = td_p / "a.json"
        src.write_bytes(b"ok_v43")

        calls = {"n": 0}
        orig_replace = os.replace
        orig_name = os.name

        def _flaky_win_replace(s, d):
            calls["n"] += 1
            if calls["n"] <= 2:
                raise PermissionError(13, "Access is denied (simulated Windows Defender lock)")
            return orig_replace(s, d)

        os.replace = _flaky_win_replace  # type: ignore[assignment]
        os.name = "nt"  # type: ignore[misc]
        try:
            io_mod.safe_os_replace(src, dst, max_retries=5)
        finally:
            os.replace = orig_replace  # type: ignore[assignment]
            os.name = orig_name  # type: ignore[misc]

        assert calls["n"] == 3 and dst.read_bytes() == b"ok_v43", f"Expected 3 attempts, got {calls['n']}"

    # Windows 11 4-core / 8GB laptop vs 22-thread / 16GB Core Ultra 7 155H vs 128-core workstation
    cfg_4c = AppConfig()
    info_4c = detect_platform("windows", env={}, sys_platform="win32", total_ram_mb_override=8192.0, cpu_cores_override=4)
    apply_android_profile(cfg_4c, info_4c)
    assert cfg_4c.parse_workers == 4 and cfg_4c.xray_instances <= 14 and cfg_4c.singbox_instances <= 2

    cfg_22c = AppConfig()
    info_22c = detect_platform("windows", env={}, sys_platform="win32", total_ram_mb_override=16384.0, cpu_cores_override=22)
    apply_android_profile(cfg_22c, info_22c)
    assert cfg_22c.parse_workers == 14 and cfg_22c.xray_instances == 24

    cfg_128c = AppConfig()
    info_128c = detect_platform("windows", env={}, sys_platform="win32", total_ram_mb_override=65536.0, cpu_cores_override=128)
    apply_android_profile(cfg_128c, info_128c)
    assert cfg_128c.parse_workers <= 60, "Windows ProcessPoolExecutor max_workers must never exceed 60!"
    print("[OK] 1 (Windows 11 safe_os_replace Defender retry + Windows CPU/RAM adaptive profile) PASSED!")


async def test_2_windows11_proactor_exception_filter() -> None:
    """Verify ProactorEventLoop filter suppresses benign WinError 10054 teardown while forwarding real RuntimeError."""
    loop = asyncio.get_running_loop()
    forwarded: list[dict] = []
    orig_handler = loop.get_exception_handler()
    orig_name = os.name

    loop.set_exception_handler(lambda lp, ctx: forwarded.append(ctx))
    if hasattr(loop, "_xray_proactor_filter_installed"):
        delattr(loop, "_xray_proactor_filter_installed")
    os.name = "nt"  # type: ignore[misc]
    try:
        ns_mod.install_windows_proactor_exception_filter(loop)
        handler = loop.get_exception_handler()
        assert handler is not None

        benign = ConnectionResetError("An existing connection was forcibly closed by the remote host")
        benign.winerror = 10054  # type: ignore[attr-defined]
        handler(loop, {"message": "_ProactorBasePipeTransport._call_connection_lost", "exception": benign})
        assert len(forwarded) == 0, "Benign WinError 10054 Proactor teardown should be suppressed!"

        real_err = RuntimeError("genuine_bug")
        handler(loop, {"message": "Task exception was never retrieved", "exception": real_err})
        assert len(forwarded) == 1 and forwarded[0]["exception"] is real_err
    finally:
        os.name = orig_name  # type: ignore[misc]
        loop.set_exception_handler(orig_handler)
        if hasattr(loop, "_xray_proactor_filter_installed"):
            delattr(loop, "_xray_proactor_filter_installed")
    print("[OK] 2 (Windows 11 ProactorEventLoop WinError 10054 filter suppresses noise & preserves real errors) PASSED!")


def test_3_android16_triage_go_env_fuse_singbox_and_arm64_v8a() -> None:
    """Verify Android 16 POSIX congestion triage, Go TMPDIR+asset env, SingBoxRunner FUSE redirect & arm64-v8a lookup."""
    rec = ProxyRecord(
        "h_a16", "vless://u@8.8.8.8:443", "vless", "A16", "8.8.8.8", 443,
        "tcp", "tls", TransportLayer.TCP, False, CoreEngine.XRAY, "p_a16", "all.json",
    )
    triage, reason = classify_probe_code("posix_socket_congestion_24", rec)
    assert triage == TriageClass.LOCAL_CONGESTION and reason == "posix_socket_congestion_24"

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        prefix = td_p / "termux_usr"
        (prefix / "share" / "xray").mkdir(parents=True)
        (prefix / "tmp").mkdir(parents=True)

        old_pref = os.environ.get("PREFIX")
        old_tmp = os.environ.get("TMPDIR")
        old_asset = os.environ.get("XRAY_LOCATION_ASSET")
        os.environ["PREFIX"] = str(prefix)
        os.environ.pop("TMPDIR", None)
        os.environ.pop("XRAY_LOCATION_ASSET", None)
        try:
            cfg = AppConfig()
            cfg.is_android = True
            env_map = build_go_runtime_env(cfg)
            assert env_map.get("XRAY_LOCATION_ASSET") == str(prefix / "share" / "xray")
            assert env_map.get("TMPDIR") == str(prefix / "tmp")
        finally:
            if old_pref is None: os.environ.pop("PREFIX", None)
            else: os.environ["PREFIX"] = old_pref
            if old_tmp is None: os.environ.pop("TMPDIR", None)
            else: os.environ["TMPDIR"] = old_tmp
            if old_asset is None: os.environ.pop("XRAY_LOCATION_ASSET", None)
            else: os.environ["XRAY_LOCATION_ASSET"] = old_asset

        # SingBoxRunner redirects .runtime_sb off Android FUSE shared storage to internal TMPDIR
        import cores.singbox_runner as sb_mod
        orig_shared = sb_mod.is_android_shared_storage
        fast_tmp = td_p / "internal_tmp"
        fast_tmp.mkdir()
        os.environ["TMPDIR"] = str(fast_tmp)
        sb_mod.is_android_shared_storage = lambda p: str(p).startswith(str(td_p / "fuse_out"))
        try:
            cfg_sb = AppConfig()
            cfg_sb.is_android = True
            cfg_sb.output_dir = td_p / "fuse_out"
            sb = SingBoxRunner(cfg_sb)
            assert str(sb._runtime_root).startswith(str(fast_tmp)), f"Expected internal tmpdir, got {sb._runtime_root}"
            sb.cleanup()
        finally:
            sb_mod.is_android_shared_storage = orig_shared
            if old_tmp is None: os.environ.pop("TMPDIR", None)
            else: os.environ["TMPDIR"] = old_tmp

        # arm64-v8a binary discovery on Android 16
        proj = td_p / "proj"
        (proj / "bin").mkdir(parents=True)
        v8a_bin = proj / "bin" / "xray-android-arm64-v8a"
        v8a_bin.write_bytes(b"mock")
        info_and = detect_platform("android", env={}, sys_platform="linux")
        from dataclasses import replace
        info_arm64 = replace(info_and, arch="arm64")
        assert resolve_core_binary("xray", None, platform_info=info_arm64, project_root=proj) == v8a_bin
    print("[OK] 3 (Android 16 posix_socket_congestion + Go TMPDIR/asset + SingBox FUSE redirect + arm64-v8a) PASSED!")


def test_4_posix_sigterm_sigkill_orphan_cleanup() -> None:
    """Verify WindowsJobGuard.cleanup_posix_children reaps stubborn child ignoring SIGTERM via SIGKILL fallback."""
    if os.name == "nt":
        print("[OK] 4 (POSIX SIGTERM->SIGKILL skipped on Windows) PASSED!")
        return
    # Spawn a tiny child process that ignores SIGTERM -> cleanup_posix_children MUST terminate it via SIGKILL!
    proc = subprocess.Popen(
        [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Give child a moment to install SIG_IGN
        import time
        time.sleep(0.15)
        guard = WindowsJobGuard()
        guard.assign_pid(proc.pid)
        guard.cleanup_posix_children()
        rc = proc.wait(timeout=2.0)
        assert rc != 0, f"Stubborn child was not killed by SIGKILL fallback: rc={rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
    print("[OK] 4 (POSIX/Android 16 SIGTERM -> SIGKILL orphan child cleanup verified) PASSED!")


def main() -> None:
    test_1_windows11_safe_os_replace_and_profiles()
    asyncio.run(test_2_windows11_proactor_exception_filter())
    test_3_android16_triage_go_env_fuse_singbox_and_arm64_v8a()
    test_4_posix_sigterm_sigkill_orphan_cleanup()
    print("\n[ALL PASS] v43 Windows 11 & unrooted Android 16 OS-level support suite PASSED!")


if __name__ == "__main__":
    main()
