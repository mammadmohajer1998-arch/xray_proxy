from __future__ import annotations

import asyncio
import importlib.util
import mmap
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import ENGINE_VERSION, AppConfig
from cores.base_runner import build_go_runtime_env, detect_core_versions
from utils import json_compat as orjson
from utils.auto_tuner import AutoTuner, SystemMetricsSampler
from utils.io_helpers import atomic_write_bytes, load_dotenv_file
from utils.isp_tuner import check_xray_version_warning
from utils.net_socket import detect_host_public_ips, get_shared_ssl_context
from utils.platform_env import (
    PlatformInfo,
    apply_android_profile,
    detect_platform,
    is_android_shared_storage,
    prepare_executable_binary,
    resolve_core_binary,
    tune_posix_fd_limit,
)
from utils.port_pool import PortPool
from utils.upstream import UpstreamProxy, parse_upstream_url
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard


@dataclass(slots=True)
class DoctorCheck:
    """نتیجه یک بررسی مستقل تشخیص سلامت محیط."""

    category: str       # "runtime" | "os_guard" | "binaries" | "storage" | "inputs" | "autotuner" | "network"
    name: str
    status: str         # "PASS" | "WARN" | "FAIL"
    detail: str
    hint: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DoctorReport:
    """گزارش کامل تشخیص سلامت محیط برای Windows 11 و Android 16 بدون روت."""

    engine_version: str
    checked_at: str
    platform_os: str
    platform_label: str
    is_android: bool
    is_windows: bool
    checks: list[DoctorCheck] = field(default_factory=list)

    @property
    def pass_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "PASS")

    @property
    def warn_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "WARN")

    @property
    def fail_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "FAIL")

    def exit_code(self, *, strict: bool = False) -> int:
        if self.fail_count > 0:
            return 1
        if strict and self.warn_count > 0:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_version": self.engine_version,
            "checked_at": self.checked_at,
            "platform_os": self.platform_os,
            "platform_label": self.platform_label,
            "is_android": self.is_android,
            "is_windows": self.is_windows,
            "summary": {
                "pass": self.pass_count,
                "warn": self.warn_count,
                "fail": self.fail_count,
                "ready": self.fail_count == 0,
            },
            "checks": [asdict(c) for c in self.checks],
        }


def _has_module(mod_name: str) -> bool:
    if mod_name in sys.modules:
        return True
    try:
        return importlib.util.find_spec(mod_name) is not None
    except Exception:
        return False


def _probe_binary_smoke(bin_path: Path, core_kind: str, env: dict[str, str], config: AppConfig) -> tuple[bool, str]:
    """
    اجرای تست واقعی سبک روی باینری xray / sing-box پیش از اسکن:
    - روی اندروید ۱۶ بدون روت: خطاهای Exec format error، 16KB ELF alignment یا SELinux/noexec فوراً کشف می‌شوند.
    - روی ویندوز ۱۱: مسدودسازی Windows Defender SmartScreen یا باینری خراب بلافاصله مشخص می‌شود.
    """
    if not bin_path.is_file():
        return False, "binary_missing"
    creationflags = build_subprocess_creationflags(config.below_normal_core_priority)
    tmp_sb_cfg: Path | None = None
    try:
        if core_kind == "xray":
            mini_cfg = orjson.dumps(
                {
                    "log": {"loglevel": "none"},
                    "inbounds": [],
                    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
                }
            )
            proc = subprocess.run(
                [str(bin_path), "run", "-test", "-c", "stdin:"],
                input=mini_cfg,
                capture_output=True,
                timeout=8,
                env=env,
                creationflags=creationflags,
            )
        else:
            sb_dir = config.output_dir / ".doctor_tmp"
            if config.is_android and is_android_shared_storage(config.output_dir):
                t_dir = os.environ.get("TMPDIR", "").strip()
                if t_dir and not is_android_shared_storage(Path(t_dir)):
                    sb_dir = Path(t_dir) / "xray_doctor_tmp"
            sb_dir.mkdir(parents=True, exist_ok=True)
            tmp_sb_cfg = sb_dir / f"sb_smoke_{os.getpid()}_{uuid.uuid4().hex[:6]}.json"
            mini_sb = orjson.dumps(
                {
                    "log": {"disabled": True, "level": "panic"},
                    "inbounds": [],
                    "outbounds": [{"type": "direct", "tag": "direct"}],
                }
            )
            tmp_sb_cfg.write_bytes(mini_sb)
            proc = subprocess.run(
                [str(bin_path), "check", "-c", str(tmp_sb_cfg)],
                capture_output=True,
                timeout=8,
                env=env,
                creationflags=creationflags,
            )
        if proc.returncode == 0:
            return True, "ok"
        err_raw = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip()
        return False, (err_raw[-220:] if err_raw else f"exit_code={proc.returncode}")
    except PermissionError as exc:
        return False, f"permission_denied: {exc}"
    except OSError as exc:
        return False, f"os_error: {exc}"
    except subprocess.TimeoutExpired:
        return False, "timeout (8s)"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        if tmp_sb_cfg is not None:
            try:
                tmp_sb_cfg.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                tmp_sb_cfg.parent.rmdir()
            except OSError:
                pass


def _check_runtime_and_deps(info: PlatformInfo, cfg: AppConfig) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []

    import multiprocessing as _mp

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):
        py_st, py_hint = "PASS", ""
    elif sys.version_info >= (3, 10):
        py_st, py_hint = "WARN", "Python 3.10 works; Python 3.11–3.14+ is recommended for optimal asyncio speed."
    else:
        py_st, py_hint = "FAIL", "Install Python 3.14 (or 3.11+) on Windows or 'pkg install python' on Termux."
    loop_name = type(asyncio.get_running_loop()).__name__
    gil_enabled = bool(getattr(sys, "_is_gil_enabled", lambda: True)())
    gil_lbl = "on" if gil_enabled else "off(free-threaded)"
    try:
        mp_method = _mp.get_start_method(allow_none=True) or _mp.get_start_method()
    except Exception:
        mp_method = "unknown"
    checks.append(
        DoctorCheck(
            category="runtime",
            name="Python & Event Loop",
            status=py_st,
            detail=f"Python {py_ver} ({info.arch}) | loop={loop_name} | GIL={gil_lbl} | mp={mp_method}",
            hint=py_hint,
            metrics={
                "python": py_ver,
                "arch": info.arch,
                "event_loop": loop_name,
                "gil_enabled": gil_enabled,
                "mp_start_method": mp_method,
            },
        )
    )

    page_sz = 4096
    if os.name != "nt":
        try:
            page_sz = int(os.sysconf("SC_PAGE_SIZE"))
        except Exception:
            page_sz = 4096
    page_note = f", page={page_sz // 1024}KB" if os.name != "nt" else ""
    checks.append(
        DoctorCheck(
            category="runtime",
            name="Platform & Adaptive Profile",
            status="PASS",
            detail=(
                f"{info.display_label}{page_note} -> "
                f"xray={cfg.xray_instances}, sb={cfg.singbox_instances}, batch={cfg.batch_size_per_core}, "
                f"tcp={cfg.tcp_precheck_concurrency}, parse_w={cfg.parse_workers}, GOMEMLIMIT={cfg.go_mem_limit}"
            ),
            metrics={
                "os_family": info.os_family,
                "cpu_cores": info.cpu_cores,
                "total_ram_mb": info.total_ram_mb,
                "page_size_bytes": page_sz,
                "xray_instances": cfg.xray_instances,
                "singbox_instances": cfg.singbox_instances,
                "parse_workers": cfg.parse_workers,
            },
        )
    )

    missing_req = [m for m in ("aiosqlite", "rich") if not _has_module(m)]
    opt_present = [m for m in ("orjson", "aiodns", "psutil", "certifi") if _has_module(m)]
    if missing_req:
        install_cmd = "bash setup_android.sh" if info.is_android else "pip install -r requirements.txt"
        checks.append(
            DoctorCheck(
                category="runtime",
                name="Python Dependencies",
                status="FAIL",
                detail=f"Missing required: {', '.join(missing_req)} | optional={opt_present or ['none']}",
                hint=f"Run `{install_cmd}` to install required dependencies.",
                metrics={"missing_required": missing_req, "optional_present": opt_present},
            )
        )
    else:
        json_backend = "orjson (native)" if "orjson" in opt_present else "stdlib json (zero-Rust safe)"
        dns_backend = "aiodns + DoH" if ("aiodns" in opt_present and not info.is_windows) else "pure-asyncio DoH"
        checks.append(
            DoctorCheck(
                category="runtime",
                name="Python Dependencies",
                status="PASS",
                detail=f"aiosqlite + rich OK | JSON={json_backend} | DNS={dns_backend}",
                metrics={"missing_required": [], "optional_present": opt_present},
            )
        )

    return checks


def _check_os_guardrails(info: PlatformInfo, cfg: AppConfig, at: AutoTuner) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    if info.is_android:
        # 1. File descriptor limit
        fd_soft, fd_hard = info.nofile_soft, info.nofile_hard
        if fd_soft >= 1024:
            fd_st, fd_hint = "PASS", ""
        elif fd_soft >= 512:
            fd_st, fd_hint = "WARN", "Low FD limit; AutoTuner/profile clamped socket concurrency safely."
        else:
            fd_st, fd_hint = "FAIL", "RLIMIT_NOFILE < 512 is too low; check Termux ulimit -n."
        checks.append(
            DoctorCheck(
                category="os_guard",
                name="Android 16 File Descriptors",
                status=fd_st,
                detail=f"RLIMIT_NOFILE soft={fd_soft}, hard={fd_hard}",
                hint=fd_hint,
                metrics={"nofile_soft": fd_soft, "nofile_hard": fd_hard},
            )
        )

        # 2. Shared FUSE storage (/sdcard) check
        cwd_shared = is_android_shared_storage(Path.cwd())
        out_shared = is_android_shared_storage(cfg.output_dir)
        if cwd_shared or out_shared:
            checks.append(
                DoctorCheck(
                    category="os_guard",
                    name="Android Storage (FUSE / noexec)",
                    status="WARN",
                    detail="Running on /sdcard shared FUSE storage (SQLite auto-TRUNCATE & binary staging active).",
                    hint="For 3x faster SQLite WAL and native exec, move project to Termux home: ~/xray_proxy_engine",
                    metrics={"cwd_shared": cwd_shared, "output_shared": out_shared},
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    category="os_guard",
                    name="Android Storage (Internal Exec)",
                    status="PASS",
                    detail=f"Internal Termux storage OK ({Path.cwd()}) — full SQLite WAL & native exec supported.",
                    metrics={"cwd_shared": False, "output_shared": False},
                )
            )

        # 3. Phantom Process Killer headroom + Wake-lock + Go TMPDIR
        max_core_procs = at.max_xray_instances + at.max_singbox_instances
        phantom_ok = max_core_procs <= 14
        wake_bin = shutil.which("termux-wake-lock")
        go_env = build_go_runtime_env(cfg)
        go_tmp = go_env.get("TMPDIR", "")
        tmp_ok = bool(go_tmp and Path(go_tmp).is_dir()) or Path("/tmp").is_dir()
        checks.append(
            DoctorCheck(
                category="os_guard",
                name="Android 16 Phantom Process & Go Env",
                status="PASS" if (phantom_ok and tmp_ok) else "WARN",
                detail=(
                    f"Max cores={max_core_procs}/32 Phantom cap | "
                    f"Go TMPDIR={'OK (' + go_tmp + ')' if go_tmp else ('/tmp' if tmp_ok else 'unset')} | "
                    f"termux-wake-lock={'found' if wake_bin else 'not found'}"
                ),
                hint=(
                    "Run `termux-wake-lock` before long scans so Android 16 Doze does not suspend Termux."
                    if wake_bin
                    else "Install termux-api / use Termux notification wake-lock for unattended long scans."
                ),
                metrics={
                    "max_core_procs": max_core_procs,
                    "go_tmpdir": go_tmp,
                    "has_wake_lock": bool(wake_bin),
                },
            )
        )
    elif info.is_windows:
        # 1. Windows Job Object + Console UTF-8 + ProcessPool cap
        jg = get_windows_job_guard()
        job_active = (jg._job_handle is not None) if os.name == "nt" else True
        stdout_enc = (getattr(sys.stdout, "encoding", "") or "").lower()
        utf8_ok = "utf" in stdout_enc
        checks.append(
            DoctorCheck(
                category="os_guard",
                name="Windows 11 Job Object Guard",
                status="PASS" if job_active else "WARN",
                detail=(
                    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE active (0 orphan xray.exe on exit)."
                    if job_active
                    else "Windows Job Object handle unavailable (nested job policy?)."
                ),
                hint="" if job_active else "Child processes will still be terminated on graceful shutdown.",
                metrics={"job_object_active": job_active},
            )
        )
        checks.append(
            DoctorCheck(
                category="os_guard",
                name="Windows 11 Console UTF-8 & Workers",
                status="PASS" if (utf8_ok and cfg.parse_workers <= 60) else "WARN",
                detail=(
                    f"stdout={stdout_enc or 'unknown'} | parse_workers={cfg.parse_workers}/60 | "
                    f"Defender safe_os_replace=ON | Proactor WinError-10054 filter=ON"
                ),
                hint="" if utf8_ok else "Run in Windows Terminal or set PYTHONUTF8=1 for clean emoji/Persian output.",
                metrics={"stdout_encoding": stdout_enc, "parse_workers": cfg.parse_workers},
            )
        )
    else:
        checks.append(
            DoctorCheck(
                category="os_guard",
                name="POSIX Guardrails",
                status="PASS",
                detail=f"RLIMIT_NOFILE={info.nofile_soft}/{info.nofile_hard} | SIGTERM/SIGHUP cleanup=ON",
                metrics={"nofile_soft": info.nofile_soft, "nofile_hard": info.nofile_hard},
            )
        )
    return checks


def _check_binaries(info: PlatformInfo, cfg: AppConfig, *, run_smoke: bool = True) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    xray_ver, sb_ver = detect_core_versions(cfg)
    go_env = build_go_runtime_env(cfg)

    # Xray-core (Required)
    if not cfg.xray_bin.is_file():
        hint = (
            "Install via Termux (`pkg install xray`) or place ARM64 `xray` inside bin/."
            if info.is_android
            else ("Place `xray.exe` (v26.11.9+) inside bin/." if info.is_windows else "Install `xray` in PATH or bin/.")
        )
        checks.append(
            DoctorCheck(
                category="binaries",
                name="Xray-core Binary",
                status="FAIL",
                detail=f"Not found at {cfg.xray_bin}",
                hint=hint,
                metrics={"path": str(cfg.xray_bin), "found": False},
            )
        )
    else:
        exec_ok = True if info.is_windows else os.access(cfg.xray_bin, os.X_OK)
        ver_warn = check_xray_version_warning(xray_ver)
        smoke_ok, smoke_msg = (True, "skipped")
        if run_smoke and exec_ok:
            smoke_ok, smoke_msg = _probe_binary_smoke(cfg.xray_bin, "xray", go_env, cfg)

        if not exec_ok:
            st = "FAIL"
            hint = f"Run `chmod +x {cfg.xray_bin}` or move project off noexec /sdcard storage."
        elif not smoke_ok:
            st = "FAIL"
            hint = (
                "Ensure binary matches device ABI (Android ARM64 / 16KB page aligned) or install via `pkg install xray`."
                if info.is_android
                else "Verify Windows Defender did not block xray.exe and binary is valid x64."
            )
        elif ver_warn:
            st = "WARN"
            hint = ver_warn
        else:
            st = "PASS"
            hint = ""

        checks.append(
            DoctorCheck(
                category="binaries",
                name="Xray-core Binary",
                status=st,
                detail=f"{cfg.xray_bin} | {xray_ver} | exec={'OK' if exec_ok else 'NO'} | test={smoke_msg}",
                hint=hint,
                metrics={
                    "path": str(cfg.xray_bin),
                    "found": True,
                    "version": xray_ver,
                    "executable": exec_ok,
                    "smoke_ok": smoke_ok,
                },
            )
        )

    # sing-box (Optional Dual-Core)
    if not cfg.enable_dual_core:
        checks.append(
            DoctorCheck(
                category="binaries",
                name="sing-box Binary (Optional)",
                status="PASS",
                detail="Dual-core disabled by configuration (--no-dual-core).",
                metrics={"enabled": False},
            )
        )
    elif not cfg.singbox_bin.is_file():
        hint = (
            "Optional: `pkg install sing-box` (enables TUIC/AnyTLS/Naive & fast allowInsecure fallback)."
            if info.is_android
            else "Optional: place `sing-box.exe` (1.14+) in bin/ for TUIC/AnyTLS/Naive support."
        )
        checks.append(
            DoctorCheck(
                category="binaries",
                name="sing-box Binary (Optional)",
                status="WARN",
                detail=f"Not found at {cfg.singbox_bin} (Xray + SHA-256 cert pinning fallback will be used).",
                hint=hint,
                metrics={"path": str(cfg.singbox_bin), "found": False},
            )
        )
    else:
        exec_ok = True if info.is_windows else os.access(cfg.singbox_bin, os.X_OK)
        smoke_ok, smoke_msg = (True, "skipped")
        if run_smoke and exec_ok:
            smoke_ok, smoke_msg = _probe_binary_smoke(cfg.singbox_bin, "singbox", go_env, cfg)
        st = "PASS" if (exec_ok and smoke_ok) else "WARN"
        hint = "" if st == "PASS" else f"sing-box check failed ({smoke_msg}); scan can still run via Xray fallback."
        checks.append(
            DoctorCheck(
                category="binaries",
                name="sing-box Binary (Optional)",
                status=st,
                detail=f"{cfg.singbox_bin} | {sb_ver} | exec={'OK' if exec_ok else 'NO'} | check={smoke_msg}",
                hint=hint,
                metrics={
                    "path": str(cfg.singbox_bin),
                    "found": True,
                    "version": sb_ver,
                    "executable": exec_ok,
                    "smoke_ok": smoke_ok,
                },
            )
        )

    return checks


async def _check_storage_and_ports(info: PlatformInfo, cfg: AppConfig) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    probe_id = f"{os.getpid()}_{uuid.uuid4().hex[:8]}"

    # 1. Atomic write + fsync + safe_os_replace + mmap probe
    probe_file = cfg.output_dir / f".doctor_io_{probe_id}.tmpcheck"
    mmap_ok = False
    try:
        cfg.ensure_dirs()
        payload = b'{"doctor":"ok","utf8":"\xd8\xb3\xd9\x84\xd8\xa7\xd9\x85"}\n'
        atomic_write_bytes(probe_file, payload, fsync=True)
        read_back = probe_file.read_bytes()
        if read_back != payload:
            raise RuntimeError("Atomic read-back payload mismatch")
        with probe_file.open("rb") as fh:
            try:
                mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                try:
                    if mm[:] != payload:
                        raise OSError("mmap read mismatch")
                    mmap_ok = True
                finally:
                    mm.close()
            except (OSError, ValueError):
                mmap_ok = False
        checks.append(
            DoctorCheck(
                category="storage",
                name="Output Dir Atomic I/O & mmap",
                status="PASS",
                detail=(
                    f"{cfg.output_dir} writable (atomic_write + fsync + safe_os_replace OK | "
                    f"mmap={'OK' if mmap_ok else 'fallback seek/read'})"
                ),
                metrics={"output_dir": str(cfg.output_dir), "writable": True, "mmap_ok": mmap_ok},
            )
        )
    except Exception as exc:
        checks.append(
            DoctorCheck(
                category="storage",
                name="Output Dir Atomic I/O & mmap",
                status="FAIL",
                detail=f"Cannot write to {cfg.output_dir}: {exc}",
                hint="Check folder write permissions or pass `-o <writable_dir>`.",
                metrics={"output_dir": str(cfg.output_dir), "writable": False},
            )
        )
    finally:
        for leftover in (probe_file, probe_file.with_suffix(probe_file.suffix + ".tmp")):
            try:
                leftover.unlink(missing_ok=True)
            except OSError:
                pass

    # 2. SQLite WAL / TRUNCATE probe
    probe_db = cfg.output_dir / f".doctor_sqlite_{probe_id}.db"
    try:
        use_truncate = info.is_android and is_android_shared_storage(probe_db)
        conn = sqlite3.connect(str(probe_db), timeout=10.0)
        try:
            desired_mode = "TRUNCATE" if use_truncate else "WAL"
            try:
                jm = conn.execute(f"PRAGMA journal_mode = {desired_mode};").fetchone()[0]
            except sqlite3.OperationalError:
                jm = conn.execute("PRAGMA journal_mode = TRUNCATE;").fetchone()[0]
            conn.execute("CREATE TABLE t_doc (id INTEGER PRIMARY KEY, val TEXT)")
            conn.execute("INSERT INTO t_doc (val) VALUES ('ok')")
            conn.commit()
            row = conn.execute("SELECT val FROM t_doc").fetchone()
            if row is None or row[0] != "ok":
                raise RuntimeError("SQLite read-back verification failed")
        finally:
            conn.close()
        checks.append(
            DoctorCheck(
                category="storage",
                name="SQLite Storage & Journal Mode",
                status="PASS",
                detail=f"SQLite {sqlite3.sqlite_version} OK | journal_mode={str(jm).upper()}",
                metrics={"sqlite_version": sqlite3.sqlite_version, "journal_mode": str(jm).lower()},
            )
        )
    except Exception as exc:
        checks.append(
            DoctorCheck(
                category="storage",
                name="SQLite Storage & Journal Mode",
                status="FAIL",
                detail=f"SQLite probe failed in {cfg.output_dir}: {exc}",
                hint="Move output directory to local internal storage (not read-only or broken FUSE).",
            )
        )
    finally:
        for suf in ("", "-wal", "-shm", "-journal"):
            try:
                Path(str(probe_db) + suf).unlink(missing_ok=True)
            except OSError:
                pass

    # 3. Local PortPool loopback bind probe
    try:
        pool = PortPool(cfg.core_port_range_start, cfg.core_port_range_end, cooldown_sec=0.0)
        async with pool.lease() as lease:
            bound_port = lease.port
        checks.append(
            DoctorCheck(
                category="storage",
                name="Local Loopback PortPool",
                status="PASS",
                detail=f"127.0.0.1:{bound_port} acquired & released cleanly (range {cfg.core_port_range_start}-{cfg.core_port_range_end})",
                metrics={"sample_port": bound_port},
            )
        )
    except Exception as exc:
        checks.append(
            DoctorCheck(
                category="storage",
                name="Local Loopback PortPool",
                status="FAIL",
                detail=f"Could not bind local loopback port: {exc}",
                hint="Check Windows firewall/Hyper-V excluded port ranges or occupied local ports.",
            )
        )

    return checks


def _check_inputs_and_keys(cfg: AppConfig) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []

    found_sources: list[str] = []
    if cfg.read_proxy_input_file and cfg.input_file.is_file():
        found_sources.append(f"{cfg.input_file} ({cfg.input_file.stat().st_size:,}B)")
    if cfg.sub_file is not None and cfg.sub_file.is_file():
        found_sources.append(f"sub:{cfg.sub_file} ({cfg.sub_file.stat().st_size:,}B)")
    elif Path("sub.txt").is_file() and cfg.sub_file is None:
        found_sources.append(f"sub.txt ({Path('sub.txt').stat().st_size:,}B)")
    if cfg.clean_cf_ips_file.is_file():
        found_sources.append(f"cf:{cfg.clean_cf_ips_file}")

    if found_sources:
        checks.append(
            DoctorCheck(
                category="inputs",
                name="Input Proxy / Sub Files",
                status="PASS",
                detail=", ".join(found_sources),
                metrics={"sources": found_sources},
            )
        )
    else:
        checks.append(
            DoctorCheck(
                category="inputs",
                name="Input Proxy / Sub Files",
                status="WARN",
                detail=f"No input file found yet ({cfg.input_file} / sub.txt).",
                hint="Create `proxies.txt` or `sub.txt` (or pass `-i <file>` / `--sub <file>`) before running scan.",
                metrics={"sources": []},
            )
        )

    # API keys check (NEVER emit raw key values — only provider names and counts!)
    configured_providers: list[str] = []
    if cfg.ip2location_api_key:
        configured_providers.append("IP2Location")
    elif cfg.ip_quality_keyless:
        configured_providers.append("IP2Location(keyless)")
    if cfg.proxycheck_api_key:
        configured_providers.append("proxycheck")
    if cfg.ipapi_is_api_key:
        configured_providers.append("ipapi.is")
    if cfg.abuseipdb_api_key:
        configured_providers.append("AbuseIPDB")
    kyc_providers: list[str] = []
    if getattr(cfg, "ipqs_api_key", ""):
        kyc_providers.append("IPQS(1k/mo)")
    if getattr(cfg, "scamalytics_api_key", ""):
        kyc_providers.append("Scamalytics(5k/mo)")
    if getattr(cfg, "enable_shodan_internetdb", True):
        kyc_providers.append("Shodan-IDB(free)")
    kyc_suffix = f" | KYC: {', '.join(kyc_providers)}" if kyc_providers else ""

    if not cfg.enable_ip_quality_check:
        checks.append(
            DoctorCheck(
                category="inputs",
                name="IP Cleanliness Providers",
                status="PASS",
                detail="Disabled (--no-ip-quality).",
                metrics={"enabled": False, "providers": []},
            )
        )
    elif configured_providers:
        checks.append(
            DoctorCheck(
                category="inputs",
                name="IP Cleanliness Providers",
                status="PASS",
                detail=f"{len(configured_providers)}/4 configured: {', '.join(configured_providers)} (min_score={cfg.ip_quality_min_clean_score}){kyc_suffix}",
                metrics={"enabled": True, "providers": configured_providers, "kyc_providers": kyc_providers},
            )
        )
    else:
        checks.append(
            DoctorCheck(
                category="inputs",
                name="IP Cleanliness Providers",
                status="WARN",
                detail=f"0/4 real-time IP keys configured (scoring skipped){kyc_suffix}.",
                hint="Optional: add keys in `.env` (copy `.env.example`) or pass `--ip-check-keyless`.",
                metrics={"enabled": True, "providers": [], "kyc_providers": kyc_providers},
            )
        )

    return checks


async def _check_tls_and_autotuner(
    info: PlatformInfo,
    cfg: AppConfig,
    *,
    sampler_fn: Any = None,
) -> tuple[list[DoctorCheck], AutoTuner]:
    checks: list[DoctorCheck] = []

    # 1. TLS / Root CA store
    try:
        ctx = get_shared_ssl_context()
        ca_count = int(ctx.cert_store_stats().get("x509_ca", 0))
        checks.append(
            DoctorCheck(
                category="autotuner",
                name="TLS Root CA Store",
                status="PASS" if ca_count > 0 else "WARN",
                detail=f"Loaded {ca_count} root CA certificates (HTTPS / DoH / API verified).",
                hint=(
                    ""
                    if ca_count > 0
                    else (
                        "Run `pkg install ca-certificates` in Termux or `pip install certifi`."
                        if info.is_android
                        else "Check OS root certificate store or install `certifi`."
                    )
                ),
                metrics={"x509_ca_count": ca_count},
            )
        )
    except Exception as exc:
        checks.append(
            DoctorCheck(
                category="autotuner",
                name="TLS Root CA Store",
                status="FAIL",
                detail=f"SSL context initialization failed: {exc}",
                hint="Verify OpenSSL / ca-certificates installation.",
            )
        )

    # 2. AutoTuner Live Sensor Dry-Run (2 ticks with 120ms gap for real delta CPU)
    sampler: SystemMetricsSampler | None = None
    if sampler_fn is None:
        sampler = SystemMetricsSampler()
        # First tick primes delta counters; sleep 120ms so second tick returns real CPU/RAM/NIC
        sampler.sample()
        await asyncio.sleep(0.12)
        eff_sampler_fn = sampler.sample
    else:
        eff_sampler_fn = sampler_fn

    at = AutoTuner(cfg, enabled=True, interval_sec=cfg.auto_tune_interval_sec, sampler_fn=eff_sampler_fn)
    ev = await at.step_once(loop_lag_ms=5.0)
    snap = ev.snapshot

    if not snap.sample_ok or at.sensor_failures > 0:
        checks.append(
            DoctorCheck(
                category="autotuner",
                name="AutoTuner Live Sensors",
                status="WARN",
                detail=f"Sensor unavailable (failures={at.sensor_failures}); AutoTuner will hold fixed parameters safely.",
                hint="Verify /proc/meminfo & /proc/self/stat (Android) or Win32 kernel32 (Windows).",
                metrics={"sample_ok": False, "sensor_failures": at.sensor_failures},
            )
        )
    else:
        cpu_src = str(getattr(snap, "cpu_source", "os"))
        net_valid = bool(getattr(snap, "net_valid", True))
        ram_valid = bool(getattr(snap, "ram_valid", True))
        if net_valid:
            nic_desc = f"NIC=OK({snap.net_link_mbps:.0f}Mbps)"
        elif info.is_android:
            nic_desc = "NIC=SELinux-Bypass(Android-Safe)"
        else:
            nic_desc = "NIC=N/A"
        ram_desc = f"RAM={snap.ram_pct:.1f}%({snap.ram_avail_mb:.0f}/{snap.ram_total_mb:.0f}MB" + ("" if ram_valid else ",sysconf-est") + ")"
        st = "PASS" if (net_valid or info.is_android) else "WARN"
        hint = (
            ""
            if st == "PASS"
            else "NIC telemetry unavailable on desktop; install `psutil` or check iphlpapi permissions."
        )
        checks.append(
            DoctorCheck(
                category="autotuner",
                name="AutoTuner Live Sensors",
                status=st,
                detail=(
                    f"CPU={snap.cpu_pct:.1f}%({cpu_src}) | {ram_desc} | {nic_desc} | "
                    f"dry-run action={ev.action} ({ev.reason})"
                ),
                hint=hint,
                metrics={
                    "sample_ok": True,
                    "cpu_pct": snap.cpu_pct,
                    "cpu_source": cpu_src,
                    "ram_pct": snap.ram_pct,
                    "ram_avail_mb": snap.ram_avail_mb,
                    "ram_total_mb": snap.ram_total_mb,
                    "ram_valid": ram_valid,
                    "net_valid": net_valid,
                    "action": ev.action,
                    "selinux_proc_stat_denied": bool(getattr(sampler, "_proc_stat_denied", False)) if sampler else False,
                    "selinux_proc_net_denied": bool(getattr(sampler, "_proc_net_denied", False)) if sampler else False,
                },
            )
        )

    return checks, at


async def _check_live_network(cfg: AppConfig, upstream: UpstreamProxy | None) -> list[DoctorCheck]:
    from utils.isp_tuner import _check_single_doh

    checks: list[DoctorCheck] = []
    ssl_ctx = get_shared_ssl_context()
    doh_up = upstream if (upstream is not None and cfg.dns_use_upstream) else None
    doh_tasks = [asyncio.create_task(_check_single_doh(u, doh_up, ssl_ctx, timeout=4.0)) for u in cfg.doh_endpoints]
    host_ip_task = asyncio.create_task(detect_host_public_ips(timeout=3.5, upstream=upstream))
    doh_res = await asyncio.gather(*doh_tasks, return_exceptions=True)
    ok_doh: list[tuple[float, str]] = []
    for item in doh_res:
        if isinstance(item, tuple) and len(item) == 2 and item[1] is not None:
            ok_doh.append((float(item[1]), str(item[0])))
    ok_doh.sort(key=lambda x: x[0])

    if ok_doh:
        best_ms, best_url = ok_doh[0]
        checks.append(
            DoctorCheck(
                category="network",
                name="Live DoH Reachability",
                status="PASS",
                detail=f"{len(ok_doh)}/{len(cfg.doh_endpoints)} DoH reachable | fastest={best_url} ({best_ms:.0f}ms)",
                metrics={"reachable": len(ok_doh), "total": len(cfg.doh_endpoints), "fastest_ms": best_ms},
            )
        )
    else:
        checks.append(
            DoctorCheck(
                category="network",
                name="Live DoH Reachability",
                status="WARN",
                detail=f"0/{len(cfg.doh_endpoints)} DoH endpoints responded directly.",
                hint="Pass `--upstream socks5://127.0.0.1:10808` if direct DoH is blocked on your ISP.",
                metrics={"reachable": 0, "total": len(cfg.doh_endpoints)},
            )
        )

    try:
        host_ips = await host_ip_task
    except Exception:
        host_ips = frozenset()
    checks.append(
        DoctorCheck(
            category="network",
            name="Anti-Leak Host Public IP",
            status="PASS" if host_ips else "WARN",
            detail=(
                f"Detected {len(host_ips)} host public IP(s) for leak guard."
                if host_ips
                else "Could not detect host public IP (anti-leak guard inactive unless internet/upstream is reachable)."
            ),
            metrics={"detected_count": len(host_ips)},
        )
    )
    return checks


async def run_doctor(
    *,
    platform_override: str = "auto",
    xray_path: Path | None = None,
    singbox_path: Path | None = None,
    output_dir: Path = Path("output"),
    input_file: Path | None = None,
    sub_file: Path | None = None,
    upstream_url: str = "",
    check_network: bool = False,
    run_binary_smoke: bool = True,
    sampler_fn: Any = None,
    config_override: AppConfig | None = None,
    platform_info_override: PlatformInfo | None = None,
) -> DoctorReport:
    """اجرای کامل تشخیص سلامت محیط روی Windows 11، Android 16 بدون روت و Linux/macOS."""
    load_dotenv_file()
    if platform_info_override is not None:
        info = platform_info_override
    else:
        info = detect_platform(platform_override)
        if info.is_posix:
            soft_fd, hard_fd = tune_posix_fd_limit(8192)
            if soft_fd != info.nofile_soft:
                info = detect_platform(
                    platform_override,
                    total_ram_mb_override=info.total_ram_mb,
                    cpu_cores_override=info.cpu_cores,
                    nofile_override=(soft_fd, hard_fd),
                )

    if config_override is not None:
        cfg = config_override
    else:
        cfg = AppConfig()
        cfg.output_dir = output_dir
        if input_file is not None:
            cfg.input_file = input_file
            cfg.read_proxy_input_file = True
        if sub_file is not None:
            cfg.sub_file = sub_file
            if input_file is None:
                cfg.input_file = sub_file
                cfg.read_proxy_input_file = False
        apply_android_profile(cfg, info)
        resolved_xr = resolve_core_binary("xray", xray_path, platform_info=info)
        resolved_sb = resolve_core_binary("sing-box", singbox_path, platform_info=info)
        cfg.xray_bin = prepare_executable_binary(resolved_xr, platform_info=info)
        cfg.singbox_bin = prepare_executable_binary(resolved_sb, platform_info=info)
        for env_k, cfg_attr in (
            ("IP2LOCATION_API_KEY", "ip2location_api_key"),
            ("PROXYCHECK_API_KEY", "proxycheck_api_key"),
            ("IPAPI_IS_API_KEY", "ipapi_is_api_key"),
            ("ABUSEIPDB_API_KEY", "abuseipdb_api_key"),
            ("IPQS_API_KEY", "ipqs_api_key"),
            ("SCAMALYTICS_USERNAME", "scamalytics_username"),
            ("SCAMALYTICS_API_KEY", "scamalytics_api_key"),
        ):
            ev_v = os.environ.get(env_k, "").strip()
            if ev_v and not getattr(cfg, cfg_attr):
                setattr(cfg, cfg_attr, ev_v)

    upstream = parse_upstream_url(upstream_url) if upstream_url else None

    report = DoctorReport(
        engine_version=ENGINE_VERSION,
        checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        platform_os=info.os_family,
        platform_label=info.display_label,
        is_android=info.is_android,
        is_windows=info.is_windows,
    )

    report.checks.extend(_check_runtime_and_deps(info, cfg))
    # بهینه‌سازی v78: اجرای موازی گروه‌های مستقل تشخیص سلامت محیط (AutoTuner || باینری‌ها || ذخیره/پورت || شبکه زنده)
    coros: list[Any] = [
        _check_tls_and_autotuner(info, cfg, sampler_fn=sampler_fn),
        asyncio.to_thread(_check_binaries, info, cfg, run_smoke=run_binary_smoke),
        _check_storage_and_ports(info, cfg),
    ]
    if check_network:
        coros.append(_check_live_network(cfg, upstream))
    par_out = await asyncio.gather(*coros)
    tls_at_checks, at = par_out[0]
    bin_checks = par_out[1]
    storage_checks = par_out[2]
    net_checks = par_out[3] if check_network else []

    report.checks.extend(_check_os_guardrails(info, cfg, at))
    report.checks.extend(bin_checks)
    report.checks.extend(storage_checks)
    report.checks.extend(_check_inputs_and_keys(cfg))
    report.checks.extend(tls_at_checks)
    if net_checks:
        report.checks.extend(net_checks)

    return report


def render_doctor_report(report: DoctorReport, *, as_json: bool = False) -> None:
    """نمایش خوانا و رنگی گزارش Doctor در ترمینال (Rich Table با Fallback متنی) یا خروجی JSON."""
    if as_json:
        print(orjson.dumps(report.to_dict(), option=orjson.OPT_INDENT_2).decode("utf-8"))
        return

    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table

        console = Console()
        verdict = (
            "[bold green]READY TO SCAN[/]"
            if report.fail_count == 0 and report.warn_count == 0
            else (
                "[bold yellow]READY WITH WARNINGS[/]"
                if report.fail_count == 0
                else "[bold red]ACTION REQUIRED (BLOCKING FAILURES)[/]"
            )
        )
        console.print(
            Panel(
                f"[bold cyan]Platform:[/] {report.platform_label}\n"
                f"[bold cyan]Verdict :[/] {verdict}  "
                f"([green]PASS={report.pass_count}[/] | [yellow]WARN={report.warn_count}[/] | [red]FAIL={report.fail_count}[/])",
                title=f"[bold white]Xray Proxy Engine {report.engine_version} — Environment Doctor",
                border_style="green" if report.fail_count == 0 else "red",
            )
        )

        tbl = Table(show_lines=False)
        tbl.add_column("Status", justify="center", no_wrap=True)
        tbl.add_column("Check", style="cyan", no_wrap=True)
        tbl.add_column("Details", style="white")
        for c in report.checks:
            badge = {
                "PASS": "[bold green]PASS[/]",
                "WARN": "[bold yellow]WARN[/]",
                "FAIL": "[bold red]FAIL[/]",
            }.get(c.status, c.status)
            detail_txt = c.detail if not c.hint else f"{c.detail}\n[dim]↳ {c.hint}[/]"
            tbl.add_row(badge, c.name, detail_txt)
        console.print(tbl)
    except Exception:
        print(f"=== Xray Proxy Engine {report.engine_version} Doctor ({report.platform_label}) ===")
        for c in report.checks:
            print(f"[{c.status:4s}] {c.name}: {c.detail}")
            if c.hint:
                print(f"       -> {c.hint}")
        print(f"Summary: PASS={report.pass_count} WARN={report.warn_count} FAIL={report.fail_count}")
