from __future__ import annotations

import os
import platform
import shutil
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from utils.io_helpers import get_logger, safe_os_replace

if TYPE_CHECKING:
    from config import AppConfig

_LOG = get_logger("platform_env")

# مسیرهای حافظه اشتراکی اندروید که معمولاً با پرچم noexec مانت می‌شوند
_ANDROID_NOEXEC_PREFIXES: tuple[str, ...] = (
    "/sdcard/",
    "/storage/emulated/",
    "/storage/self/",
    "/mnt/sdcard/",
)


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    """مشخصات خودکار سیستم‌عامل، معماری سخت‌افزار و منابع در دسترس (Windows / Android / Linux / macOS)."""

    os_family: str              # "android" | "windows" | "linux" | "macos"
    is_android: bool
    is_termux: bool
    is_windows: bool
    is_posix: bool
    arch: str                   # "arm64" | "arm" | "x86_64" | "x86" | ...
    android_api_level: int | None
    cpu_cores: int
    total_ram_mb: float
    nofile_soft: int
    nofile_hard: int

    @property
    def display_label(self) -> str:
        if self.is_android:
            env_tag = "Termux" if self.is_termux else "Android"
            api_s = f" API-{self.android_api_level}" if self.android_api_level else ""
            return (
                f"Android/{env_tag}{api_s} ({self.arch}, {self.cpu_cores}C, "
                f"{self.total_ram_mb:.0f}MB RAM, FD={self.nofile_soft})"
            )
        if self.is_windows:
            return f"Windows ({self.arch}, {self.cpu_cores}T, {self.total_ram_mb:.0f}MB RAM)"
        if self.os_family == "macos":
            return f"macOS ({self.arch}, {self.cpu_cores}C, {self.total_ram_mb:.0f}MB RAM)"
        return f"Linux ({self.arch}, {self.cpu_cores}C, {self.total_ram_mb:.0f}MB RAM, FD={self.nofile_soft})"


def _normalize_arch(raw: str | None = None) -> str:
    m = (raw or platform.machine() or "").strip().lower()
    if m in {"aarch64", "arm64", "arm64-v8a", "armv8l"}:
        return "arm64"
    if m.startswith("arm"):
        return "arm"
    if m in {"amd64", "x86_64", "x64"}:
        return "x86_64"
    if m in {"i386", "i686", "x86"}:
        return "x86"
    return m or "unknown"


def _read_total_ram_mb() -> float:
    """خواندن سریع کل رم سیستم‌عامل روی Android/Linux/Windows بدون وابستگی خارجی."""
    if os.name == "nt":
        try:
            import ctypes

            class _MEMSTAT(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_uint32),
                    ("dwMemoryLoad", ctypes.c_uint32),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            st = _MEMSTAT()
            st.dwLength = ctypes.sizeof(_MEMSTAT)
            k32 = ctypes.WinDLL('kernel32')  # type: ignore[attr-defined]
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.c_void_p]
            k32.GlobalMemoryStatusEx.restype = ctypes.c_int
            if k32.GlobalMemoryStatusEx(ctypes.byref(st)):
                return round(st.ullTotalPhys / (1024.0 * 1024.0), 1)
        except Exception:
            pass
        return 8192.0

    # Android & Linux: /proc/meminfo حتی بدون روت روی اندروید ۱۵ قابل خواندن است
    try:
        for ln in Path("/proc/meminfo").read_text(encoding="ascii", errors="ignore").splitlines():
            if ln.startswith("MemTotal:"):
                kb = int(ln.split()[1])
                if kb > 0:
                    return round(kb / 1024.0, 1)
    except Exception:
        pass

    # POSIX / Android 16 (16KB-page-safe) & macOS fallback via sysconf
    try:
        sc_pages = os.sysconf("SC_PHYS_PAGES")
        sc_size = os.sysconf("SC_PAGE_SIZE")
        if sc_pages > 0 and sc_size > 0:
            return round((sc_pages * sc_size) / (1024.0 * 1024.0), 1)
    except Exception:
        pass
    return 4096.0


def _read_nofile_limits() -> tuple[int, int]:
    if os.name == "nt":
        return 8192, 8192
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        return int(soft), int(hard)
    except Exception:
        return 1024, 4096


def tune_posix_fd_limit(target: int = 8192) -> tuple[int, int]:
    """افزایش ایمن سقف نرم File Descriptorها روی اندروید/لینوکس جهت جلوگیری از خطای EMFILE."""
    if os.name == "nt":
        return 8192, 8192
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        cap = target if hard == resource.RLIM_INFINITY else min(hard, target)
        # گام‌بندی نزولی جهت سازگاری با کرنل‌های سخت‌گیر OEM اندروید ۱۶ در صورت رد مقدار اولیه
        for cand in (cap, min(cap, 4096), min(cap, 2048)):
            if cand <= soft:
                break
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (cand, hard))
                soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                break
            except (ValueError, OSError):
                continue
        return int(soft), int(hard)
    except Exception as exc:
        _LOG.warning("Could not raise RLIMIT_NOFILE: %s", exc)
        return _read_nofile_limits()


def _detect_android_signals(
    *,
    env: dict[str, str] | None = None,
    sys_platform: str | None = None,
    api_level_fn: object | None = None,
    probe_fs: bool = True,
) -> tuple[bool, bool, int | None]:
    """
    تشخیص دقیق اندروید و محیط Termux با چندین سیگنال مستقل:
    خروجی: (is_android, is_termux, android_api_level)
    """
    e = os.environ if env is None else env
    plat = (sys.platform if sys_platform is None else sys_platform).lower()

    api_level: int | None = None
    fn = getattr(sys, "getandroidapilevel", None) if api_level_fn is None else api_level_fn
    if callable(fn):
        try:
            api_level = int(fn())
        except Exception:
            api_level = None

    prefix_s = str(e.get("PREFIX") or "")
    is_termux = bool(
        e.get("TERMUX_VERSION")
        or e.get("TERMUX_APK_RELEASE")
        or "com.termux" in prefix_s
    )
    has_android_env = bool(
        is_termux
        or e.get("ANDROID_ROOT")
        or e.get("ANDROID_DATA")
        or e.get("ANDROID_STORAGE")
    )
    is_android = bool(
        plat == "android"
        or api_level is not None
        or has_android_env
    )

    if not is_android and probe_fs and plat.startswith("linux"):
        try:
            if Path("/system/build.prop").exists() or Path("/data/data/com.termux").exists():
                is_android = True
                if Path("/data/data/com.termux").exists():
                    is_termux = True
        except OSError:
            pass

    return is_android, is_termux, api_level


def detect_platform(
    override: str = "auto",
    *,
    env: dict[str, str] | None = None,
    sys_platform: str | None = None,
    total_ram_mb_override: float | None = None,
    cpu_cores_override: int | None = None,
    nofile_override: tuple[int, int] | None = None,
) -> PlatformInfo:
    """شناسایی خودکار سیستم‌عامل و مشخصات سخت‌افزاری (با امکان override در CLI یا تست)."""
    ov = (override or "auto").strip().lower()
    is_android, is_termux, api_level = _detect_android_signals(
        env=env,
        sys_platform=sys_platform,
        probe_fs=(env is None and sys_platform is None),
    )

    plat = (sys.platform if sys_platform is None else sys_platform).lower()
    if ov == "android":
        os_family = "android"
        is_android = True
        is_windows = False
        is_posix = True
    elif ov == "windows":
        os_family = "windows"
        is_android = False
        is_termux = False
        is_windows = True
        is_posix = False
    elif ov == "linux":
        os_family = "linux"
        is_android = False
        is_termux = False
        is_windows = False
        is_posix = True
    else:
        if is_android:
            os_family = "android"
            is_windows = False
            is_posix = True
        elif plat.startswith("win") or (sys_platform is None and os.name == "nt"):
            os_family = "windows"
            is_windows = True
            is_posix = False
        elif plat == "darwin":
            os_family = "macos"
            is_windows = False
            is_posix = True
        else:
            os_family = "linux"
            is_windows = False
            is_posix = True

    _cpu_fn = getattr(os, "process_cpu_count", os.cpu_count)
    cores = max(1, int(cpu_cores_override if cpu_cores_override is not None else (_cpu_fn() or os.cpu_count() or 4)))
    total_ram = float(total_ram_mb_override if total_ram_mb_override is not None else _read_total_ram_mb())
    nf_soft, nf_hard = nofile_override if nofile_override is not None else _read_nofile_limits()

    return PlatformInfo(
        os_family=os_family,
        is_android=is_android,
        is_termux=is_termux,
        is_windows=is_windows,
        is_posix=is_posix,
        arch=_normalize_arch(),
        android_api_level=api_level,
        cpu_cores=cores,
        total_ram_mb=total_ram,
        nofile_soft=nf_soft,
        nofile_hard=nf_hard,
    )


def default_core_binary_name(core_name: str, *, is_windows: bool) -> str:
    return f"{core_name}.exe" if is_windows else core_name


def resolve_core_binary(
    core_name: str,
    explicit_path: Path | None,
    *,
    platform_info: PlatformInfo,
    project_root: Path | None = None,
) -> Path:
    """
    کشف خودکار مسیر باینری xray یا sing-box روی Windows، Android (Termux) و Linux/macOS:
    1. مسیر صریح داده‌شده توسط کاربر (--xray / --singbox)
    2. پوشه محلی bin/ (شامل نام استاندارد، نسخه .exe روی ویندوز و پسوند معماری اندروید مانند xray-android-arm64)
    3. مسیر Termux ($PREFIX/bin/xray یا $PREFIX/bin/sing-box) و PATH سیستم‌عامل (shutil.which)
    """
    if explicit_path is not None:
        return explicit_path

    base_dir = project_root or Path.cwd()
    bin_dirs: list[Path] = [base_dir / "bin"]
    if project_root is None:
        script_bin = Path(__file__).resolve().parent.parent / "bin"
        try:
            if script_bin.resolve() != bin_dirs[0].resolve():
                bin_dirs.append(script_bin)
        except OSError:
            pass
    bin_dir = bin_dirs[0]

    candidates: list[Path] = []
    for bdir in bin_dirs:
        if platform_info.is_windows:
            candidates.extend([bdir / f"{core_name}.exe", bdir / core_name])
        else:
            candidates.append(bdir / core_name)
            if platform_info.is_android:
                candidates.extend(
                    [
                        bdir / f"{core_name}-android-{platform_info.arch}",
                        bdir / f"{core_name}-{platform_info.arch}",
                    ]
                )
                if platform_info.arch == "arm64":
                    candidates.append(bdir / f"{core_name}-android-arm64-v8a")
            else:
                candidates.append(bdir / f"{core_name}-{platform_info.arch}")
    if not platform_info.is_windows and platform_info.is_android:
        prefix = os.environ.get("PREFIX", "").strip()
        if prefix:
            candidates.append(Path(prefix) / "bin" / core_name)

    for cand in candidates:
        if cand.is_file():
            return cand

    which_hit = shutil.which(core_name)
    if which_hit:
        return Path(which_hit)

    return bin_dir / default_core_binary_name(core_name, is_windows=platform_info.is_windows)


def is_android_shared_storage(path: Path) -> bool:
    """تشخیص مسیرهای حافظه اشتراکی FUSE اندروید (/sdcard، /storage/emulated/0 و غیره)."""
    try:
        resolved = str(path.resolve())
    except OSError:
        resolved = str(path)
    return any(resolved.startswith(pref) for pref in _ANDROID_NOEXEC_PREFIXES)


def _is_on_android_noexec_storage(path: Path) -> bool:
    return is_android_shared_storage(path)


def prepare_executable_binary(
    bin_path: Path,
    *,
    platform_info: PlatformInfo,
    stage_dir: Path | None = None,
) -> Path:
    """
    آماده‌سازی اجرایی باینری روی اندروید و POSIX:
    - تنظیم خودکار مجوز اجرا (chmod +x) اگر بیت اجرا نداشته باشد.
    - اگر فایل روی حافظه اشتراکی noexec اندروید (/sdcard یا /storage/emulated/0) قرار داشته باشد
      و امکان اجرای مستقیم نباشد، به‌طور خودکار در پوشه اجرایی خصوصی ($TMPDIR یا $HOME/.cache)
      کپی و chmod 755 می‌شود تا بدون خطای Permission Denied اجرا شود.
    """
    if platform_info.is_windows or not bin_path.is_file():
        return bin_path

    if not os.access(bin_path, os.X_OK):
        try:
            cur_mode = bin_path.stat().st_mode
            os.chmod(bin_path, cur_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            pass

    needs_stage = platform_info.is_android and (
        _is_on_android_noexec_storage(bin_path) or not os.access(bin_path, os.X_OK)
    )
    if not needs_stage:
        return bin_path

    if stage_dir is None:
        stage_candidates: list[Path] = []
        tmpdir = os.environ.get("TMPDIR", "").strip()
        if tmpdir and not _is_on_android_noexec_storage(Path(tmpdir)):
            stage_candidates.append(Path(tmpdir) / "xray_proxy_engine_bin")
        prefix = os.environ.get("PREFIX", "").strip()
        if prefix and not _is_on_android_noexec_storage(Path(prefix)):
            stage_candidates.append(Path(prefix) / "tmp" / "xray_proxy_engine_bin")
        stage_candidates.append(Path.home() / ".cache" / "xray_proxy_engine" / "bin")
        stage_dir = stage_candidates[0]
        for cand_dir in stage_candidates:
            try:
                cand_dir.mkdir(parents=True, exist_ok=True)
                if os.access(cand_dir, os.W_OK | os.X_OK):
                    stage_dir = cand_dir
                    break
            except OSError:
                continue

    try:
        stage_dir.mkdir(parents=True, exist_ok=True)
        dst = stage_dir / bin_path.name
        src_st = bin_path.stat()
        need_copy = True
        if dst.is_file():
            dst_st = dst.stat()
            if dst_st.st_size == src_st.st_size and int(dst_st.st_mtime) == int(src_st.st_mtime):
                need_copy = False
        if need_copy:
            tmp_dst = dst.with_name(f"{dst.name}.tmp.{os.getpid()}")
            try:
                # استفاده از copyfile به‌جای copy2 تا copystat روی فایل‌سیستم FUSE اندروید ۱۵ خطای PermissionError ندهد
                shutil.copyfile(bin_path, tmp_dst)
                os.chmod(tmp_dst, 0o755)
                try:
                    os.utime(tmp_dst, (src_st.st_atime, src_st.st_mtime))
                except OSError:
                    pass
                safe_os_replace(tmp_dst, dst)
            except BaseException:
                try:
                    tmp_dst.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        elif not os.access(dst, os.X_OK):
            os.chmod(dst, 0o755)
        return dst
    except OSError as exc:
        _LOG.warning("Could not stage binary %s from noexec storage: %s", bin_path, exc)
        return bin_path


def apply_android_profile(
    cfg: AppConfig,
    info: PlatformInfo,
    *,
    explicit_cli_keys: set[str] | frozenset[str] = frozenset(),
) -> None:
    """
    اعمال خودکار پروفایل بهینه موبایل هنگام تشخیص سیستم‌عامل اندروید:
    - جلوگیری از کرش ProcessPoolExecutor (/dev/shm) و جلوگیری از کشته شدن توسط LMKD اندروید.
    - تنظیم هوشمند تعداد هسته‌های Xray/sing-box، هم‌زمانی TCP/پروب و حافظه Go بر اساس RAM و RLIMIT_NOFILE.
    - احترام کامل به هر پارامتری که کاربر صریحاً از خط فرمان تعیین کرده باشد.
    """
    cfg.platform_name = info.os_family
    cfg.is_android = info.is_android
    if not info.is_android:
        # بهینه‌سازی خودکار ویندوز ۱۱ / لینوکس: سقف ایمن ProcessPoolExecutor (زیر ۶۱ در ویندوز و متناسب با تعداد هسته)
        safe_workers = max(2, min(14, info.cpu_cores - 2 if info.cpu_cores >= 6 else info.cpu_cores, 60))
        cfg.parse_workers = safe_workers
        if info.is_windows and info.total_ram_mb <= 8500.0:
            if "xray_instances" not in explicit_cli_keys:
                cfg.xray_instances = min(cfg.xray_instances, 14)
            if "singbox_instances" not in explicit_cli_keys:
                cfg.singbox_instances = min(cfg.singbox_instances, 2)
        return

    # غیرفعال‌سازی ProcessPoolExecutor روی اندروید (رفع PermissionError روی /dev/shm و صرفه‌جویی RAM)
    cfg.parse_workers = 1
    cfg.parse_mp_min_lines = 10_000_000

    high_ram = info.total_ram_mb >= 7500.0
    low_ram = info.total_ram_mb <= 4200.0

    # محاسبه سقف ایمن سوکت بر اساس RLIMIT_NOFILE
    fd_budget = max(32, (info.nofile_soft - 160) // 2)

    if "xray_instances" not in explicit_cli_keys:
        cfg.xray_instances = 4 if low_ram else (8 if high_ram else 6)
    if "singbox_instances" not in explicit_cli_keys:
        cfg.singbox_instances = 1 if not high_ram else 2
    if "batch_size" not in explicit_cli_keys:
        cfg.batch_size_per_core = 8
        cfg.upstream_batch_size = 8
        cfg.stream_min_batch_size = min(cfg.stream_min_batch_size, 8)
    if "tcp_concurrency" not in explicit_cli_keys:
        base_tcp = 48 if low_ram else (80 if high_ram else 60)
        cfg.tcp_precheck_concurrency = max(24, min(base_tcp, fd_budget))
    cfg.tcp_rescue_concurrency = max(20, min(int(cfg.tcp_precheck_concurrency * 0.8), fd_budget))

    base_init_c = 48 if low_ram else (80 if high_ram else 64)
    base_max_c = 96 if low_ram else (160 if high_ram else 128)
    cfg.aimd_initial_concurrency = max(20, min(base_init_c, fd_budget))
    cfg.aimd_min_concurrency = max(16, min(24, cfg.aimd_initial_concurrency))
    cfg.aimd_max_concurrency = max(cfg.aimd_initial_concurrency, min(base_max_c, fd_budget))

    if "upstream_concurrency" not in explicit_cli_keys:
        cfg.upstream_concurrency = max(20, min(40 if not high_ram else 56, fd_budget))
    cfg.upstream_xray_instances = min(cfg.upstream_xray_instances, max(2, cfg.xray_instances))
    cfg.upstream_singbox_instances = 1

    cfg.rescue_initial_concurrency = max(16, min(40, fd_budget))
    cfg.rescue_min_concurrency = 16
    cfg.rescue_max_concurrency = max(32, min(80, fd_budget))
    cfg.anti_dpi_cut_concurrency = max(12, min(24 if not high_ram else 32, fd_budget))
    cfg.warm_ping_concurrency = 8
    cfg.doh_workers_per_endpoint = 10
    cfg.poison_validate_max_concurrency = 2
    cfg.ip_quality_concurrency = 2

    # مهار مصرف حافظه Go (xray / sing-box) و SQLite برای جلوگیری از LMKD اندروید
    cfg.go_mem_limit = "40MiB" if low_ram else ("64MiB" if high_ram else "48MiB")
    cfg.go_gc_percent = "40"
    cfg.sqlite_cache_size_kb = 16_000
    cfg.sqlite_mmap_size_bytes = 33_554_432
    cfg.scanner_cache_max_entries = 25_000
    cfg.core_startup_timeout_sec = max(cfg.core_startup_timeout_sec, 14.0)


@dataclass(frozen=True, slots=True)
class RecommendedDefaults:
    """
    پروفایل پیشنهادی و کالیبره‌شده پیش‌فرض بر اساس سیستم‌عامل، CPU، RAM، سقف FD، نوع حافظه و سنجش واقعی شبکه:
    حتی اگر کاربر AutoTuner را خاموش کند، این مقادیر نقطه شروع بهینه و بدون باگ برای هر فلگ خواهند بود.
    """

    profile_name: str
    platform_label: str
    is_android: bool
    is_windows: bool
    network_tier: str            # "high_speed" | "standard" | "mobile_or_limited"
    values: dict[str, object]
    reasons: dict[str, str]
    link_speed_mbps: float | None = None
    doh_latency_ms: float | None = None
    reachable_doh_count: int | None = None
    network_probed: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "profile_name": self.profile_name,
            "platform_label": self.platform_label,
            "is_android": self.is_android,
            "is_windows": self.is_windows,
            "network_tier": self.network_tier,
            "link_speed_mbps": self.link_speed_mbps,
            "doh_latency_ms": self.doh_latency_ms,
            "reachable_doh_count": self.reachable_doh_count,
            "network_probed": self.network_probed,
            "values": dict(self.values),
            "reasons": dict(self.reasons),
        }




def compute_obfs_lab_auto_instances(
    info: PlatformInfo | None = None,
    *,
    profile: str = "balanced",
) -> tuple[int, int, int, str]:
    """
    محاسبه هوشمند تعداد هسته‌های جداگانه هم‌زمان برای آزمایشگاه جایگشت مخفی‌سازی (v99):
    خروجی: `(initial_instances, min_instances, max_instances, reason_fa)`
    - در حالت خودکار (AutoTuner ON)، بر اساس سیستم‌عامل (Win11 / Android 16)، تعداد هسته CPU،
      حافظه RAM و پروفایل AutoTuner (`balanced` | `turbo` | `overdrive`) تعیین می‌شود.
    """
    plat = info or detect_platform("auto")
    prof = (profile or "balanced").strip().lower()
    if prof not in {"balanced", "turbo", "overdrive"}:
        prof = "balanced"

    ram_gb = plat.total_ram_mb / 1024.0
    cores = max(1, int(plat.cpu_cores or 2))

    if plat.is_android:
        # سقف امن اندروید ۱۶ بدون روت (حفظ حاشیه Phantom Process و RAM)
        base_n = 2 if ram_gb >= 5.0 else 1
        max_n = 4 if (ram_gb >= 7.0 and cores >= 6) else (3 if ram_gb >= 5.0 else 2)
        if prof == "overdrive":
            init_n = max_n
        elif prof == "turbo":
            init_n = min(max_n, base_n + 1)
        else:
            init_n = base_n
        reason = f"اندروید ({cores}C/{ram_gb:.0f}GB · {prof}): {init_n} هسته جداگانه (سقف {max_n})"
        return init_n, 1, max_n, reason

    # دسکتاپ / ویندوز ۱۱ / لینوکس: هر حالت یک هسته مستقل Xray/sing-box با تست سرعت واقعی دارد
    # سقف منطقی برای جلوگیری از رقابت شدید پهنای باند روی یک خط اینترنت در بنچمارک سرعت
    if cores >= 12 and ram_gb >= 14.0:
        cap_bal, cap_tur, cap_ov = 4, 6, 8
    elif cores >= 8 and ram_gb >= 8.0:
        cap_bal, cap_tur, cap_ov = 3, 5, 6
    elif cores >= 4 and ram_gb >= 6.0:
        cap_bal, cap_tur, cap_ov = 2, 3, 4
    else:
        cap_bal, cap_tur, cap_ov = 1, 2, 3

    if prof == "overdrive":
        init_n, max_n = cap_ov, min(12, cap_ov + 2)
    elif prof == "turbo":
        init_n, max_n = cap_tur, cap_ov
    else:
        init_n, max_n = cap_bal, cap_tur

    reason = f"دسکتاپ ({cores}T/{ram_gb:.0f}GB · {prof}): {init_n} هسته جداگانه (بازه 1..{max_n})"
    return init_n, 1, max_n, reason


def compute_recommended_defaults(
    info: PlatformInfo | None = None,
    *,
    link_speed_mbps: float | None = None,
    doh_latency_ms: float | None = None,
    storage_is_fuse: bool | None = None,
) -> RecommendedDefaults:
    """
    تحلیل هوشمند سخت‌افزار، سیستم‌عامل (Windows 11 / Android 16 بدون روت) و شبکه جهت محاسبه
    بهینه‌ترین مقادیر پیش‌فرض تمامی تنظیمات اسکنر (قابل استفاده به‌ویژه هنگام خاموش بودن AutoTuner).
    """
    from config import AppConfig

    plat = info or detect_platform("auto")
    probe_cfg = AppConfig()
    apply_android_profile(probe_cfg, plat)

    fuse_mode = is_android_shared_storage(Path.cwd()) if storage_is_fuse is None else bool(storage_is_fuse)
    # برآورد رده شبکه بر اساس سرعت لینک (ویندوز) یا تأخیر DoH
    if plat.is_android:
        net_tier = "mobile_or_limited"
    elif (link_speed_mbps is not None and link_speed_mbps >= 500.0) and (doh_latency_ms is None or doh_latency_ms <= 220.0):
        net_tier = "high_speed"
    elif doh_latency_ms is not None and doh_latency_ms >= 600.0:
        net_tier = "mobile_or_limited"
    else:
        net_tier = "standard"

    xray_n = probe_cfg.xray_instances
    sb_n = probe_cfg.singbox_instances
    batch_sz = probe_cfg.batch_size_per_core
    tcp_c = probe_cfg.tcp_precheck_concurrency
    up_c = probe_cfg.upstream_concurrency
    sub_c = 6 if plat.is_android else (10 if net_tier == "high_speed" else 8)
    ip_c = 2 if plat.is_android else 3
    at_interval = 2.5 if plat.is_android else 2.0
    obfs_n, _, obfs_max_n, obfs_reason = compute_obfs_lab_auto_instances(plat, profile="balanced")

    # تعدیل ظریف بر اساس رده شبکه برای حالت AutoTuner OFF
    if not plat.is_android and net_tier == "mobile_or_limited":
        tcp_c = min(tcp_c, 100)
        up_c = min(up_c, 50)
    elif not plat.is_android and net_tier == "high_speed" and plat.total_ram_mb >= 14000.0 and plat.cpu_cores >= 12:
        xray_n = min(24, max(xray_n, 20))
        tcp_c = min(180, max(tcp_c, 150))

    if plat.is_android:
        prof_name = f"Android 16 Unrooted ({int(round(plat.total_ram_mb / 1024.0))}GB RAM / {plat.cpu_cores}C)"
    elif plat.is_windows:
        prof_name = f"Windows 11 x64 ({int(round(plat.total_ram_mb / 1024.0))}GB RAM / {plat.cpu_cores}T)"
    else:
        prof_name = f"{plat.os_family.title()} ({int(round(plat.total_ram_mb / 1024.0))}GB RAM / {plat.cpu_cores}C)"

    values: dict[str, object] = {
        "platform": "android" if plat.is_android else ("windows" if plat.is_windows else "auto"),
        "enable_auto_tune": True,
        "auto_tune_interval": at_interval,
        "xray_instances": xray_n,
        "obfs_lab_instances": obfs_n,
        "obfs_lab_max_instances": obfs_max_n,
        "singbox_instances": sb_n,
        "batch_size": batch_sz,
        "tcp_concurrency": tcp_c,
        "upstream_concurrency": up_c,
        "sub_concurrency": sub_c,
        "sub_timeout": 18.0 if plat.is_android else 15.0,
        "dns_mode": "doh",
        "enable_dns_cache": True,
        "enable_streaming": True,
        "enable_parallel_dns": True,
        "enable_tcp_precheck": True,
        "enable_dual_core": True,
        "enable_preflight": True,
        "enable_clean_cf": True,
        "enable_finalmask": True,
        "enable_anti_dpi_cut": True,
        "enable_warm_ping": True,
        "enable_subnet_quarantine": True,
        "enable_shuffle": True,
        "enable_smart_order": True,
        "resume_mode": "all",
        "resume_ttl": 24.0,
        "retain_runs": 20,
        "speedtest_top": 0,
        "enable_ip_quality": True,
        "min_clean_score": 70,
        "ip_cache_days": 0,
        "ip_api_delay": 0.35,
        "ip_concurrency": ip_c,
        "strict_anti_leak": False,
        "require_verified_ip": False,
        "parse_workers": probe_cfg.parse_workers,
        "go_mem_limit": probe_cfg.go_mem_limit,
    }
    reasons: dict[str, str] = {
        "obfs_lab_instances": obfs_reason,
        "xray_instances": (
            f"سقف ایمن زیر محدودیت ۳۲ پروسه Phantom Process Killer اندروید ۱۶ ({plat.total_ram_mb:.0f}MB RAM)"
            if plat.is_android
            else f"کالیبره‌شده برای {plat.cpu_cores} رشته پردازنده و {plat.total_ram_mb:.0f}MB رم ویندوز ۱۱"
        ),
        "singbox_instances": (
            "تناسب با بودجه رم موبایل و سقف پروسه‌های هم‌زمان اندروید ۱۶"
            if plat.is_android
            else "تعادل بهینه بین هسته‌های Xray و sing-box روی ویندوز ۱۱"
        ),
        "batch_size": (
            "دسته ۸تایی برای کاهش فشار رم هر هسته Go و واکنش سریع‌تر روی موبایل"
            if plat.is_android
            else "دسته ۱۰تایی بهینه برای موازنه‌ی سرعت راه‌اندازی و ایزوله‌سازی خطا"
        ),
        "tcp_concurrency": (
            f"محدودشده بر اساس سقف File Descriptor اندروید (FD={plat.nofile_soft}) جهت جلوگیری از EMFILE"
            if plat.is_android
            else "هم‌زمانی ایمن برای جدول NAT روتر خانگی و سوکت‌های Proactor ویندوز ۱۱"
        ),
        "parse_workers": (
            "پارس تک‌پروسه‌ای روی اندروید ۱۶ جهت جلوگیری از کرش /dev/shm و LMKD"
            if plat.is_android
            else f"پارس موازی بهینه ({probe_cfg.parse_workers} ورکر زیر سقف ۶۰ ویندوز ۱۱)"
        ),
        "dns_mode": "DoH خالص ضد مسمومیت DNS ایران و سازگار با ProactorEventLoop ویندوز ۱۱ و ترموکس",
        "storage": (
            "هشدار: روی /sdcard (FUSE) هستید؛ SQLite خودکار به TRUNCATE می‌رود (برای سرعت بیشتر در ~/ اجرا کنید)"
            if (plat.is_android and fuse_mode)
            else "حافظه داخلی سریع — SQLite WAL و mmap کامل فعال است"
        ),
    }
    net_parts: list[str] = []
    if link_speed_mbps is not None:
        net_parts.append(f"لینک={link_speed_mbps:.0f}Mbps")
    if doh_latency_ms is not None:
        net_parts.append(f"تأخیر DoH={doh_latency_ms:.0f}ms")
    reasons["network"] = (
        f"سنجش زنده شبکه ({' | '.join(net_parts)}) -> رده {net_tier}"
        if net_parts
        else f"پروفایل پایه شبکه ({net_tier}) — با دکمه «سنجش زنده شبکه» کالیبره دقیق‌تر می‌شود"
    )
    return RecommendedDefaults(
        profile_name=prof_name,
        platform_label=plat.display_label,
        is_android=plat.is_android,
        is_windows=plat.is_windows,
        network_tier=net_tier,
        values=values,
        reasons=reasons,
        link_speed_mbps=link_speed_mbps,
        doh_latency_ms=doh_latency_ms,
        network_probed=bool(net_parts),
    )


async def probe_network_and_compute_defaults(
    info: PlatformInfo | None = None,
    *,
    upstream: object | None = None,
    probe_doh: bool = True,
    timeout_sec: float = 2.5,
) -> RecommendedDefaults:
    """
    سنجش واقعی شبکه (سرعت اسمی کارت شبکه + تأخیر زنده DoH) و محاسبه پروفایل پیش‌فرض بهینه:
    - روی اندروید ۱۶ بدون روت (SELinux): خطای NIC بدون کرش نادیده گرفته می‌شود و تأخیر DoH سنجیده می‌شود.
    - روی ویندوز ۱۱: سرعت لینک از iphlpapi + تأخیر واقعی DoH هر دو در محاسبه رده شبکه اثر می‌گذارند.
    """
    import asyncio
    from config import AppConfig
    from utils.system_metrics import SystemMetricsSampler
    from utils.isp_tuner import _check_single_doh
    from utils.net_socket import get_shared_ssl_context

    plat = info or detect_platform("auto")
    link_mbps: float | None = None
    try:
        sampler = SystemMetricsSampler()
        snap = sampler.sample()
        if snap is not None and snap.net_valid and snap.net_link_mbps > 0:
            link_mbps = float(snap.net_link_mbps)
    except Exception:
        link_mbps = None

    best_doh_ms: float | None = None
    reachable_cnt: int | None = None
    if probe_doh:
        cfg_tmp = AppConfig()
        ssl_ctx = get_shared_ssl_context()
        tasks = [
            asyncio.create_task(_check_single_doh(u, upstream, ssl_ctx, timeout=timeout_sec))  # type: ignore[arg-type]
            for u in cfg_tmp.doh_endpoints[:4]
        ]
        res = await asyncio.gather(*tasks, return_exceptions=True)
        latencies = [
            float(item[1])
            for item in res
            if isinstance(item, tuple) and len(item) == 2 and item[1] is not None
        ]
        reachable_cnt = len(latencies)
        if latencies:
            best_doh_ms = round(min(latencies), 1)

    base = compute_recommended_defaults(
        plat,
        link_speed_mbps=link_mbps,
        doh_latency_ms=best_doh_ms,
    )
    reasons = dict(base.reasons)
    if reachable_cnt is not None:
        if reachable_cnt == 0:
            reasons["network"] = (
                "هشدار: DoH مستقیم پاسخ نداد (احتمالاً محدودیت ISP) — تنظیم پراکسی بالادستی 10808 توصیه می‌شود"
            )
        else:
            net_bits = []
            if link_mbps is not None:
                net_bits.append(f"لینک={link_mbps:.0f}Mbps")
            if best_doh_ms is not None:
                net_bits.append(f"DoH={best_doh_ms:.0f}ms ({reachable_cnt} سرور فعال)")
            reasons["network"] = f"سنجش زنده شبکه ({' | '.join(net_bits)}) -> رده {base.network_tier}"

    return RecommendedDefaults(
        profile_name=base.profile_name,
        platform_label=base.platform_label,
        is_android=base.is_android,
        is_windows=base.is_windows,
        network_tier=base.network_tier,
        values=dict(base.values),
        reasons=reasons,
        link_speed_mbps=link_mbps,
        doh_latency_ms=best_doh_ms,
        reachable_doh_count=reachable_cnt,
        network_probed=True,
    )
