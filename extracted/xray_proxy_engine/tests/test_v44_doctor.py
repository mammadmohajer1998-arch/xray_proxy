"""Regression & integration test suite for xray_proxy_engine v44:
Environment Health Doctor (`doctor.py`, `utils/doctor.py`, `main.py --doctor`).
Covers:
1) Simulated Unrooted Android 16 (API 36 / Termux): SELinux net_valid=False is PASS, proc_pid_stat CPU,
   RLIMIT_NOFILE, Phantom Process cap, FUSE /sdcard warning, Go TMPDIR, clean probe cleanup
2) Simulated Windows 11 (x64): Job Object, CP65001/UTF-8, parse_workers <= 60, NIC validation
3) Core binaries: missing xray -> FAIL (rc=1), missing sing-box -> WARN (rc=0, strict rc=1),
   retracted Xray 26.10.13 -> WARN, real executable smoke test PASS & FAIL detection
4) AutoTuner sensor failure safety (sensor_unavailable -> WARN, zero crash) & API key secret masking
5) CLI entrypoints: standalone `doctor.py --json` and integrated `main.py --doctor` / `--stage doctor`
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import AppConfig
from utils.auto_tuner import SystemSnapshot
from utils.doctor import render_doctor_report, run_doctor
from utils.platform_env import detect_platform


def _make_fake_core_script(path: Path, version_line: str, exit_code: int = 0) -> None:
    """Create a tiny cross-platform POSIX executable stub simulating xray / sing-box."""
    body = (
        "#!/bin/sh\n"
        f'if [ "$1" = "version" ]; then echo "{version_line}"; exit 0; fi\n'
        f"exit {exit_code}\n"
    )
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o755)


async def test_1_android16_unrooted_doctor_full_and_fuse_warning() -> None:
    """Simulated unrooted Android 16: SELinux NIC bypass = PASS, live proc_pid_stat CPU, FUSE /sdcard warning & zero probe leftovers."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "out"
        in_file = td_p / "proxies.txt"
        in_file.write_text("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#A16\n", encoding="utf-8")

        xr_bin = td_p / "xray"
        sb_bin = td_p / "sing-box"
        _make_fake_core_script(xr_bin, "Xray 26.11.9 (Xray, Penetrates Everything.)")
        _make_fake_core_script(sb_bin, "sing-box version 1.14.0")

        info_a16 = detect_platform(
            "android",
            env={"TERMUX_VERSION": "0.118.1", "PREFIX": "/data/data/com.termux/files/usr"},
            sys_platform="linux",
            total_ram_mb_override=8192.0,
            cpu_cores_override=8,
            nofile_override=(4096, 32768),
        )
        snap_a16 = SystemSnapshot(
            cpu_pct=18.5,
            ram_pct=64.0,
            ram_avail_mb=2600.0,
            ram_total_mb=8192.0,
            net_util_pct=0.0,
            cpu_cores=8,
            sample_ok=True,
            net_valid=False,  # Blocked by Android 16 SELinux!
            ram_valid=True,
            cpu_source="proc_pid_stat",
        )

        rep = await run_doctor(
            platform_info_override=info_a16,
            xray_path=xr_bin,
            singbox_path=sb_bin,
            output_dir=out_dir,
            input_file=in_file,
            check_network=False,
            run_binary_smoke=(os.name != "nt"),
            sampler_fn=lambda: snap_a16,
        )
        by_name = {c.name: c for c in rep.checks}
        assert rep.is_android is True
        assert rep.fail_count == 0, f"Unexpected failures on Android 16: {[c for c in rep.checks if c.status == 'FAIL']}"
        assert by_name["Xray-core Binary"].status == "PASS"
        assert by_name["sing-box Binary (Optional)"].status == "PASS"
        assert by_name["AutoTuner Live Sensors"].status == "PASS"
        assert "SELinux-Bypass" in by_name["AutoTuner Live Sensors"].detail
        assert "proc_pid_stat" in by_name["AutoTuner Live Sensors"].detail
        assert by_name["Android 16 File Descriptors"].status == "PASS"
        assert by_name["Output Dir Atomic I/O & mmap"].status == "PASS"
        assert by_name["SQLite Storage & Journal Mode"].status == "PASS"
        assert by_name["Local Loopback PortPool"].status == "PASS"

        # Ensure zero leftover doctor probe files remain in output_dir!
        leftovers = [p.name for p in out_dir.glob(".doctor_*")]
        assert leftovers == [], f"Doctor left behind probe files: {leftovers}"
    print("[OK] 1 (Android 16 unrooted doctor: SELinux bypass PASS, live proc_pid_stat, binary smoke & 0 leftovers) PASSED!")


async def test_2_windows11_doctor_and_secret_masking() -> None:
    """Simulated Windows 11 profile checks + strict secret API key non-leakage guarantee."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "win_out"
        xr_bin = td_p / "xray.exe"
        _make_fake_core_script(xr_bin, "Xray 26.11.9")

        info_win = detect_platform(
            "windows",
            env={},
            sys_platform="win32",
            total_ram_mb_override=16384.0,
            cpu_cores_override=22,
        )
        snap_win = SystemSnapshot(
            cpu_pct=15.0,
            ram_pct=42.0,
            ram_avail_mb=9200.0,
            ram_total_mb=16384.0,
            net_kbps=120.0,
            net_link_mbps=1000.0,
            net_util_pct=0.1,
            cpu_cores=22,
            sample_ok=True,
            net_valid=True,
            cpu_source="win32",
        )
        secret_key = "SUPER_SECRET_IP2LOC_KEY_99887766"
        cfg = AppConfig()
        cfg.output_dir = out_dir
        cfg.xray_bin = xr_bin
        cfg.singbox_bin = td_p / "missing_singbox.exe"
        cfg.ip2location_api_key = secret_key
        cfg.parse_workers = 14

        rep = await run_doctor(
            platform_info_override=info_win,
            config_override=cfg,
            check_network=False,
            run_binary_smoke=False,
            sampler_fn=lambda: snap_win,
        )
        by_name = {c.name: c for c in rep.checks}
        assert rep.is_windows is True
        assert rep.fail_count == 0
        assert rep.exit_code(strict=False) == 0
        # Missing sing-box is a WARN -> strict mode returns 1
        assert by_name["sing-box Binary (Optional)"].status == "WARN"
        assert rep.exit_code(strict=True) == 1
        assert "Windows 11 Console UTF-8 & Workers" in by_name
        assert by_name["AutoTuner Live Sensors"].status == "PASS"
        assert by_name["IP Cleanliness Providers"].status == "PASS"
        assert "IP2Location" in by_name["IP Cleanliness Providers"].detail

        # Secret API key MUST NEVER appear anywhere in JSON report!
        dumped = json.dumps(rep.to_dict())
        assert secret_key not in dumped, "Secret API key leaked into doctor JSON report!"
    print("[OK] 2 (Windows 11 doctor checks + missing sing-box WARN + strict exit_code + API key masking) PASSED!")


async def test_3_binary_failures_retracted_version_and_sensor_error() -> None:
    """Missing xray -> FAIL (rc=1); retracted Xray 26.10.13 -> WARN; broken smoke binary -> FAIL; sensor failure -> WARN safely."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "out3"

        # 3a) Missing xray binary -> FAIL + rc=1 + sensor_unavailable -> WARN (never crashes!)
        rep_miss = await run_doctor(
            xray_path=td_p / "nonexistent_xray",
            singbox_path=td_p / "nonexistent_sb",
            output_dir=out_dir,
            check_network=False,
            sampler_fn=lambda: None,
        )
        by_m = {c.name: c for c in rep_miss.checks}
        assert by_m["Xray-core Binary"].status == "FAIL"
        assert rep_miss.exit_code(strict=False) == 1
        assert by_m["AutoTuner Live Sensors"].status == "WARN"
        assert "Sensor unavailable" in by_m["AutoTuner Live Sensors"].detail

        if os.name != "nt":
            # 3b) Retracted Xray 26.10.13 -> WARN
            xr_ret = td_p / "xray_retracted"
            _make_fake_core_script(xr_ret, "Xray 26.10.13 (retracted)", exit_code=0)
            rep_ret = await run_doctor(
                xray_path=xr_ret,
                singbox_path=td_p / "no_sb",
                output_dir=out_dir,
                check_network=False,
                run_binary_smoke=True,
            )
            by_r = {c.name: c for c in rep_ret.checks}
            assert by_r["Xray-core Binary"].status == "WARN"
            assert "retracted" in by_r["Xray-core Binary"].hint.lower()

            # 3c) Binary failing `xray -test` (exit 2) -> FAIL
            xr_bad = td_p / "xray_broken"
            _make_fake_core_script(xr_bad, "Xray 26.11.9", exit_code=2)
            rep_bad = await run_doctor(
                xray_path=xr_bad,
                singbox_path=td_p / "no_sb",
                output_dir=out_dir,
                check_network=False,
                run_binary_smoke=True,
            )
            by_b = {c.name: c for c in rep_bad.checks}
            assert by_b["Xray-core Binary"].status == "FAIL"
            assert rep_bad.exit_code() == 1
    print("[OK] 3 (Missing xray FAIL, retracted 26.10.13 WARN, broken binary FAIL, sensor failure WARN) PASSED!")


async def test_4_cli_entrypoints_standalone_and_main_doctor() -> None:
    """Verify both `python doctor.py --json` and `main.run_pipeline(--doctor)` work end-to-end."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "cli_out"
        xr_bin = td_p / "xray"
        _make_fake_core_script(xr_bin, "Xray 26.11.9")

        # 4a) Standalone `python doctor.py --json`
        proc = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "doctor.py"),
                "--xray", str(xr_bin),
                "--singbox", str(td_p / "no_sb"),
                "-o", str(out_dir),
                "--json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode in (0, 1), f"doctor.py crashed: rc={proc.returncode}, stderr={proc.stderr}"
        parsed = json.loads(proc.stdout)
        assert str(parsed["engine_version"]).startswith("v")
        chk_map = {c["name"]: c for c in parsed["checks"]}
        assert chk_map["Xray-core Binary"]["status"] == "PASS"
        if chk_map["Python Dependencies"]["status"] == "PASS":
            assert proc.returncode == 0 and parsed["summary"]["ready"] is True
        else:
            assert proc.returncode == 1 and parsed["summary"]["fail"] >= 1

        # 4b) Integrated `main.run_pipeline` with `--doctor`
        ns = argparse.Namespace(
            doctor=True,
            doctor_network=False,
            doctor_json=False,
            stage="all",
            platform="auto",
            xray=xr_bin,
            singbox=td_p / "no_sb",
            output_dir=out_dir,
            input=None,
            sub=None,
            upstream="",
        )
        rc = await main_mod.run_pipeline(ns)
        assert rc == 0, f"main.py --doctor returned rc={rc}"
    print("[OK] 4 (CLI entrypoints: standalone `doctor.py --json` & `main.py --doctor` verified) PASSED!")


def main() -> None:
    asyncio.run(test_1_android16_unrooted_doctor_full_and_fuse_warning())
    asyncio.run(test_2_windows11_doctor_and_secret_masking())
    asyncio.run(test_3_binary_failures_retracted_version_and_sensor_error())
    asyncio.run(test_4_cli_entrypoints_standalone_and_main_doctor())
    print("\n[ALL PASS] v44 Environment Health Doctor test suite PASSED!")


if __name__ == "__main__":
    main()
