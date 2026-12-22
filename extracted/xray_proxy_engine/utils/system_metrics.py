"""Native OS hardware telemetry sampler (Windows 11 Win32, Linux & unrooted Android 16).

Extracted from utils/auto_tuner.py so HardwareMonitor, PlatformEnv, ObfsBenchmarkManager,
and AutoTuner all share one clean, dependency-free telemetry primitive.
"""
from __future__ import annotations

import ctypes
import os
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any


# =====================================================================
# ساختارهای Win32 ctypes در سطح ماژول (یک‌بار تعریف به‌جای بازسازی در هر تیک)
# =====================================================================
class _WIN_FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _WIN_MEMORYSTATUSEX(ctypes.Structure):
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


class _WIN_GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WIN_MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("InterfaceGuid", _WIN_GUID),
        ("Alias", ctypes.c_wchar * 257),
        ("Description", ctypes.c_wchar * 257),
        ("PhysicalAddressLength", ctypes.c_uint32),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TunnelType", ctypes.c_uint32),
        ("MediaType", ctypes.c_uint32),
        ("PhysicalMediumType", ctypes.c_uint32),
        ("AccessType", ctypes.c_uint32),
        ("DirectionType", ctypes.c_uint32),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_uint32),
        ("AdminStatus", ctypes.c_uint32),
        ("MediaConnectState", ctypes.c_uint32),
        ("NetworkGuid", _WIN_GUID),
        ("ConnectionType", ctypes.c_uint32),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


class _WIN_MIB_IFROW(ctypes.Structure):
    _fields_ = [
        ("wszName", ctypes.c_wchar * 256),
        ("dwIndex", ctypes.c_uint32),
        ("dwType", ctypes.c_uint32),
        ("dwMtu", ctypes.c_uint32),
        ("dwSpeed", ctypes.c_uint32),
        ("dwPhysAddrLen", ctypes.c_uint32),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAdminStatus", ctypes.c_uint32),
        ("dwOperStatus", ctypes.c_uint32),
        ("dwLastChange", ctypes.c_uint32),
        ("dwInOctets", ctypes.c_uint32),
        ("dwInUcastPkts", ctypes.c_uint32),
        ("dwInNUcastPkts", ctypes.c_uint32),
        ("dwInDiscards", ctypes.c_uint32),
        ("dwInErrors", ctypes.c_uint32),
        ("dwInUnknownProtos", ctypes.c_uint32),
        ("dwOutOctets", ctypes.c_uint32),
        ("dwOutUcastPkts", ctypes.c_uint32),
        ("dwOutNUcastPkts", ctypes.c_uint32),
        ("dwOutDiscards", ctypes.c_uint32),
        ("dwOutErrors", ctypes.c_uint32),
        ("dwOutQLen", ctypes.c_uint32),
        ("dwDescrLen", ctypes.c_uint32),
        ("bDescr", ctypes.c_ubyte * 256),
    ]


@dataclass(slots=True)
class SystemSnapshot:
    cpu_pct: float = 0.0
    ram_pct: float = 0.0
    ram_avail_mb: float = 4096.0
    ram_total_mb: float = 16384.0
    net_kbps: float = 0.0           # سرعت لحظه‌ای ترافیک کل (RX + TX) بر حسب KB/s
    net_link_mbps: float = 100.0    # سرعت اسمی کارت شبکه فعال بر حسب Mbps
    net_util_pct: float = 0.0       # درصد اشغال ظرفیت کارت شبکه
    cpu_cores: int = 4
    sample_ok: bool = True          # False هنگام خطای سنسور (برای جلوگیری از scale-up کورکورانه)
    net_valid: bool = True          # False هنگام خطای خوانش NIC (مانع scale-up کورکورانه شبکه)
    ram_valid: bool = True          # False هنگام مسدود بودن /proc/meminfo در رام‌های سخت‌گیر اندروید ۱۶
    cpu_source: str = "os"          # منبع خوانش CPU: psutil | win32 | proc_stat | loadavg | proc_pid_stat | rusage


class SystemMetricsSampler:
    """
    نمونه‌بردار بومی و بدون وابستگی خارجی از منابع لایو سیستم‌عامل و کارت شبکه:
    - ویندوز ۱۱ (۶۴بیتی): Win32 GetSystemTimes + GlobalMemoryStatusEx + iphlpapi GetIfTable2 / GetIfTable
    - لینوکس: /proc/stat + /proc/meminfo + /proc/net/dev + /sys/class/net/*/speed
    - در صورت خطای سنسور، None برمی‌گرداند (نه مقادیر ساختگی سالم) تا AutoTuner هرگز کورکورانه scale-up نکند.
    """

    def __init__(self, *, active_pids_fn: Callable[[], Iterable[int]] | None = None) -> None:
        self._cpu_cores = max(1, os.cpu_count() or 4)
        self._prev_cpu: tuple[int, int] | None = None
        self._prev_rusage: tuple[float, float] | None = None
        self._prev_self_cpu: float | None = None
        self._prev_child_cpu: dict[int, float] = {}
        self._prev_pid_ts: float = 0.0
        self._prev_net_rx_tx: tuple[int, int] | None = None
        self._prev_net_ts: float = 0.0
        self._last_link_mbps: float = 100.0
        self._last_cpu_source: str = "os"
        self._last_ram_valid: bool = True
        # کش چسبان خطاهای PermissionError ناشی از SELinux اندروید ۱۶ (حذف تکرار syscall و لاگ avc: denied)
        self._psutil_cpu_denied: bool = False
        self._psutil_net_denied: bool = False
        self._proc_stat_denied: bool = False
        self._loadavg_denied: bool = False
        self._proc_net_denied: bool = False
        self._proc_meminfo_denied: bool = False
        try:
            self._clk_tck: float = float(os.sysconf("SC_CLK_TCK")) if os.name != "nt" else 100.0
            if self._clk_tck <= 0:
                self._clk_tck = 100.0
        except Exception:
            self._clk_tck = 100.0
        try:
            self._page_size: int = int(os.sysconf("SC_PAGE_SIZE")) if os.name != "nt" else 4096
            if self._page_size <= 0:
                self._page_size = 4096
        except Exception:
            self._page_size = 4096
        if active_pids_fn is not None:
            self._active_pids_fn = active_pids_fn
        else:
            from utils.win_job import get_windows_job_guard
            self._active_pids_fn = get_windows_job_guard().get_active_posix_pids
        self._win_kernel32: Any = None
        self._win_iphlpapi: Any = None
        if os.name == "nt":
            self._init_win32_apis()
        self._psutil: Any = None
        try:
            import psutil  # type: ignore[import-not-found]
            self._psutil = psutil
            try:
                self._psutil.cpu_percent(interval=None)
            except Exception:
                pass
        except ImportError:
            self._psutil = None
        # مقداردهی اولیه شمارنده‌های دلتایی CPU و شبکه جهت آماده بودن اولین نمونه واقعی
        try:
            self._read_cpu_pct()
        except Exception:
            pass

    def _init_win32_apis(self) -> None:
        """مقداردهی یک‌باره DLLهای ویندوز ۱۱ (۶۴بیتی) با argtypes/restype صریح (رفع ریسک بریدگی پوینتر ۶۴بیتی)."""
        try:
            k32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
            k32.GetSystemTimes.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            k32.GetSystemTimes.restype = ctypes.c_int
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.c_void_p]
            k32.GlobalMemoryStatusEx.restype = ctypes.c_int
            self._win_kernel32 = k32
        except Exception:
            self._win_kernel32 = None
        try:
            iph = ctypes.WinDLL("iphlpapi")  # type: ignore[attr-defined]
            iph.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
            iph.GetIfTable2.restype = ctypes.c_uint32
            iph.FreeMibTable.argtypes = [ctypes.c_void_p]
            iph.FreeMibTable.restype = None
            iph.GetIfTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int]
            iph.GetIfTable.restype = ctypes.c_uint32
            self._win_iphlpapi = iph
        except Exception:
            self._win_iphlpapi = None

    def _read_proc_pid_cpu_sec(self, pid_or_self: int | str) -> float | None:
        """خواندن زمان CPU زنده یک پروسه هم-UID از /proc/<pid>/stat (کاملاً مجاز در اندروید ۱۶ بدون روت)."""
        try:
            raw = Path(f"/proc/{pid_or_self}/stat").read_text(encoding="ascii", errors="ignore")
            rparen = raw.rfind(")")
            if rparen == -1:
                return None
            fields = raw[rparen + 2 :].split()
            if len(fields) < 13:
                return None
            utime = int(fields[11])
            stime = int(fields[12])
            return (utime + stime) / self._clk_tck
        except Exception:
            return None

    def _read_live_own_and_children_cpu_pct(self) -> float | None:
        """
        محاسبه دقیق درصد CPU زنده پروسه پایتون + تمامی فرزندان فعال xray/sing-box روی اندروید ۱۶ بدون روت:
        - بدون نقطه کور هنگام اجرای دسته‌ها و بدون جهش کاذب RUSAGE_CHILDREN هنگام پایان دسته‌ها.
        """
        self_cpu = self._read_proc_pid_cpu_sec("self")
        if self_cpu is None:
            return None
        now_m = time.monotonic()
        cur_children: dict[int, float] = {}
        try:
            pids = tuple(self._active_pids_fn())
        except Exception:
            pids = ()
        for pid in pids:
            c_sec = self._read_proc_pid_cpu_sec(pid)
            if c_sec is not None:
                cur_children[int(pid)] = c_sec

        if self._prev_self_cpu is None or self._prev_pid_ts <= 0.0:
            self._prev_self_cpu = self_cpu
            self._prev_child_cpu = cur_children
            self._prev_pid_ts = now_m
            self._last_cpu_source = "proc_pid_stat"
            return 0.0

        dt = now_m - self._prev_pid_ts
        if dt < 0.08:
            self._last_cpu_source = "proc_pid_stat"
            return 0.0

        d_cpu = max(0.0, self_cpu - self._prev_self_cpu)
        for pid, c_sec in cur_children.items():
            prev_c = self._prev_child_cpu.get(pid)
            if prev_c is None:
                # فرزند تازه ساخته‌شده در همین پنجره: سقف دلتا محدود به dt * هسته‌ها برای ایمنی
                d_cpu += min(c_sec, dt * max(1, self._cpu_cores))
            else:
                d_cpu += max(0.0, c_sec - prev_c)

        self._prev_self_cpu = self_cpu
        self._prev_child_cpu = cur_children
        self._prev_pid_ts = now_m
        self._last_cpu_source = "proc_pid_stat"
        pct = ((d_cpu / dt) / max(1, self._cpu_cores)) * 100.0
        return round(max(0.0, min(100.0, pct)), 1)

    def _read_cpu_pct(self) -> float | None:
        if self._psutil is not None and not self._psutil_cpu_denied:
            try:
                val = max(0.0, min(100.0, float(self._psutil.cpu_percent(interval=None))))
                self._last_cpu_source = "psutil"
                return val
            except PermissionError:
                self._psutil_cpu_denied = True
            except Exception:
                pass

        if os.name == "nt":
            try:
                idle, kernel, user = _WIN_FILETIME(), _WIN_FILETIME(), _WIN_FILETIME()
                k32 = self._win_kernel32 or ctypes.windll.kernel32  # type: ignore[attr-defined]
                if k32.GetSystemTimes(
                    ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
                ):
                    idle_t = (idle.dwHighDateTime << 32) | idle.dwLowDateTime
                    total_t = ((kernel.dwHighDateTime << 32) | kernel.dwLowDateTime) + (
                        (user.dwHighDateTime << 32) | user.dwLowDateTime
                    )
                    if self._prev_cpu is not None:
                        d_idle = max(0, idle_t - self._prev_cpu[0])
                        d_total = max(0, total_t - self._prev_cpu[1])
                        self._prev_cpu = (idle_t, total_t)
                        self._last_cpu_source = "win32"
                        if d_total > 0:
                            return round(max(0.0, min(100.0, (1.0 - d_idle / d_total) * 100.0)), 1)
                        return 0.0
                    self._prev_cpu = (idle_t, total_t)
                    return None
            except Exception:
                return None
            return None

        # Linux /proc/stat (در اندروید ۸ تا ۱۶ بدون روت توسط SELinux مسدود است -> کش چسبان)
        if not self._proc_stat_denied:
            try:
                first_line = Path("/proc/stat").read_text(encoding="ascii", errors="ignore").splitlines()[0]
                parts = [int(x) for x in first_line.split()[1:9] if x.isdigit()]
                if len(parts) >= 4:
                    idle_t = parts[3] + (parts[4] if len(parts) > 4 else 0)
                    total_t = sum(parts)
                    if self._prev_cpu is not None:
                        d_idle = max(0, idle_t - self._prev_cpu[0])
                        d_total = max(0, total_t - self._prev_cpu[1])
                        self._prev_cpu = (idle_t, total_t)
                        self._last_cpu_source = "proc_stat"
                        if d_total > 0:
                            return round(max(0.0, min(100.0, (1.0 - d_idle / d_total) * 100.0)), 1)
                        return 0.0
                    self._prev_cpu = (idle_t, total_t)
                    return None
            except PermissionError:
                self._proc_stat_denied = True
            except Exception:
                pass

        # Fallback بومی اندروید بدون روت ۱: بار سیستم از os.getloadavg() (اگر توسط SELinux مسدود نباشد)
        if not self._loadavg_denied:
            try:
                load1, _, _ = os.getloadavg()
                self._last_cpu_source = "loadavg"
                return round(max(0.0, min(100.0, (load1 / max(1, self._cpu_cores)) * 100.0)), 1)
            except (PermissionError, OSError):
                self._loadavg_denied = True
            except Exception:
                pass

        # Fallback بومی اندروید ۱۶ بدون روت ۲: خوانش زنده /proc/self/stat + /proc/<child_pid>/stat (دقیق و بدون جهش کاذب)
        live_own_pct = self._read_live_own_and_children_cpu_pct()
        if live_own_pct is not None:
            return live_own_pct

        # Fallback نهایی ۳: صرفاً RUSAGE_SELF (بدون جهش تاریخی RUSAGE_CHILDREN هنگام اتمام دسته)
        try:
            import resource

            ru_self = resource.getrusage(resource.RUSAGE_SELF)
            cpu_sec = ru_self.ru_utime + ru_self.ru_stime
            now_m = time.monotonic()
            if self._prev_rusage is not None:
                prev_cpu, prev_m = self._prev_rusage
                dt = now_m - prev_m
                self._prev_rusage = (cpu_sec, now_m)
                self._last_cpu_source = "rusage"
                if dt >= 0.1:
                    pct = ((max(0.0, cpu_sec - prev_cpu) / dt) / max(1, self._cpu_cores)) * 100.0
                    return round(max(0.0, min(100.0, pct)), 1)
                return 0.0
            self._prev_rusage = (cpu_sec, now_m)
            self._last_cpu_source = "rusage"
            return 0.0
        except Exception:
            return None

    def _read_ram(self) -> tuple[float, float, float] | None:
        """خروجی: (ram_pct, avail_mb, total_mb) یا None در صورت خطای سنسور."""
        if self._psutil is not None:
            try:
                vm = self._psutil.virtual_memory()
                return (
                    round(float(vm.percent), 1),
                    round(float(vm.available) / (1024.0 * 1024.0), 1),
                    round(float(vm.total) / (1024.0 * 1024.0), 1),
                )
            except Exception:
                pass

        if os.name == "nt":
            try:
                st = _WIN_MEMORYSTATUSEX()
                st.dwLength = ctypes.sizeof(_WIN_MEMORYSTATUSEX)
                k32 = self._win_kernel32 or ctypes.windll.kernel32  # type: ignore[attr-defined]
                if k32.GlobalMemoryStatusEx(ctypes.byref(st)):
                    total_mb = st.ullTotalPhys / (1024.0 * 1024.0)
                    avail_mb = st.ullAvailPhys / (1024.0 * 1024.0)
                    return round(float(st.dwMemoryLoad), 1), round(avail_mb, 1), round(total_mb, 1)
            except Exception:
                return None
            return None

        # Linux & Android 16 /proc/meminfo (پشتیبانی کامل از نبود MemAvailable یا محدودیت SELinux + صفحات ۱۶KB)
        if not self._proc_meminfo_denied:
            try:
                total_kb = 0
                avail_kb = 0
                avail_seen = False
                free_kb = 0
                buffers_kb = 0
                cached_kb = 0
                reclaim_kb = 0
                for ln in Path("/proc/meminfo").read_text(encoding="ascii", errors="ignore").splitlines():
                    if ln.startswith("MemTotal:"):
                        total_kb = int(ln.split()[1])
                    elif ln.startswith("MemAvailable:"):
                        avail_kb = int(ln.split()[1])
                        avail_seen = True
                    elif ln.startswith("MemFree:"):
                        free_kb = int(ln.split()[1])
                    elif ln.startswith("Buffers:"):
                        buffers_kb = int(ln.split()[1])
                    elif ln.startswith("Cached:"):
                        cached_kb = int(ln.split()[1])
                    elif ln.startswith("SReclaimable:"):
                        reclaim_kb = int(ln.split()[1])
                if total_kb > 0:
                    if not avail_seen:
                        avail_kb = min(total_kb, free_kb + buffers_kb + cached_kb + reclaim_kb)
                    self._last_ram_valid = True
                    pct = max(0.0, min(100.0, (1.0 - avail_kb / total_kb) * 100.0))
                    return round(pct, 1), round(avail_kb / 1024.0, 1), round(total_kb / 1024.0, 1)
            except PermissionError:
                self._proc_meminfo_denied = True
            except Exception:
                pass

        # Fallback اندروید ۱۶ در صورت مسدود شدن /proc/meminfo: کل رم با SC_PHYS_PAGES * SC_PAGE_SIZE (سازگار با ۱۶KB) + RSS خود/فرزندان
        try:
            sc_pages = os.sysconf("SC_PHYS_PAGES")
            if sc_pages > 0 and self._page_size > 0:
                total_mb = (sc_pages * self._page_size) / (1024.0 * 1024.0)
                rss_bytes = 0
                pids_to_read: list[int | str] = ["self"]
                try:
                    pids_to_read.extend(self._active_pids_fn())
                except Exception:
                    pass
                for p_id in pids_to_read:
                    try:
                        parts_m = Path(f"/proc/{p_id}/statm").read_text(encoding="ascii", errors="ignore").split()
                        if len(parts_m) >= 2:
                            rss_bytes += int(parts_m[1]) * self._page_size
                    except Exception:
                        continue
                used_mb = rss_bytes / (1024.0 * 1024.0)
                # برآورد محافظه‌کارانه رم آزاد در نبود /proc/meminfo (فرض ۵۵٪ مصرف پایه سیستم‌عامل اندروید)
                est_used_mb = max(used_mb, total_mb * 0.55)
                est_avail_mb = max(256.0, total_mb - est_used_mb)
                est_pct = max(0.0, min(95.0, (1.0 - est_avail_mb / total_mb) * 100.0))
                self._last_ram_valid = False
                return round(est_pct, 1), round(est_avail_mb, 1), round(total_mb, 1)
        except Exception:
            return None
        return None

    @staticmethod
    def _is_virtual_or_tunnel_iface(name: str) -> bool:
        low = (name or "").strip().lower()
        if not low or low == "lo" or "loopback" in low:
            return True
        virtual_prefixes = (
            "docker", "veth", "br-", "virbr", "tun", "tap", "wg",
            "tailscale", "utun", "dummy", "sit", "ip6tnl", "vethernet",
        )
        if low.startswith(virtual_prefixes):
            return True
        virtual_substrings = ("vmware", "virtualbox", "wintun", "wireguard", "tailscale", "hyper-v", "npcap")
        return any(sub in low for sub in virtual_substrings)

    def _read_net_rx_tx_and_link_mbps(self) -> tuple[int, int, float] | None:
        """
        خواندن تفکیکی RX و TX (جهت محاسبه صحیح full-duplex بدون دوبرابرشماری) و حذف رابط‌های مجازی/تونل:
        خروجی: (rx_bytes, tx_bytes, active_link_speed_mbps) یا None در صورت خطا.
        """
        if self._psutil is not None and not self._psutil_net_denied:
            try:
                per_nic = self._psutil.net_io_counters(pernic=True)
                stats = self._psutil.net_if_stats()
                phys_rx = phys_tx = 0
                phys_spd = 0.0
                all_rx = all_tx = 0
                all_spd = 0.0
                for name, io in per_nic.items():
                    low = name.lower()
                    if low == "lo" or "loopback" in low:
                        continue
                    st = stats.get(name)
                    if st is not None and not st.isup:
                        continue
                    rx_i, tx_i = int(io.bytes_recv), int(io.bytes_sent)
                    spd_i = float(st.speed) if (st is not None and st.speed and st.speed > 0) else 0.0
                    all_rx += rx_i
                    all_tx += tx_i
                    if spd_i > all_spd:
                        all_spd = spd_i
                    if not self._is_virtual_or_tunnel_iface(name):
                        phys_rx += rx_i
                        phys_tx += tx_i
                        if spd_i > phys_spd:
                            phys_spd = spd_i
                if phys_rx > 0 or phys_tx > 0:
                    return phys_rx, phys_tx, (phys_spd if phys_spd > 0 else self._last_link_mbps)
                return all_rx, all_tx, (all_spd if all_spd > 0 else self._last_link_mbps)
            except PermissionError:
                self._psutil_net_denied = True
            except Exception:
                pass

        if os.name == "nt":
            try:
                iphlpapi = self._win_iphlpapi or ctypes.WinDLL("iphlpapi")  # type: ignore[attr-defined]
                tbl_ptr = ctypes.c_void_p(0)
                if iphlpapi.GetIfTable2(ctypes.byref(tbl_ptr)) == 0 and tbl_ptr.value:
                    try:
                        num_entries = ctypes.c_uint32.from_address(tbl_ptr.value).value
                        row_size = ctypes.sizeof(_WIN_MIB_IF_ROW2)
                        base_addr = tbl_ptr.value + 8
                        phys_rx = phys_tx = 0
                        phys_bps = 0
                        all_rx = all_tx = 0
                        all_bps = 0
                        for idx in range(num_entries):
                            row = _WIN_MIB_IF_ROW2.from_address(base_addr + idx * row_size)
                            # Type 24 = loopback, 131 = tunnel
                            if row.Type == 24 or row.OperStatus != 1:
                                continue
                            if row.PhysicalAddressLength == 0 and row.InOctets == 0 and row.OutOctets == 0:
                                continue
                            rx_i, tx_i = int(row.InOctets), int(row.OutOctets)
                            spd_bps = max(int(row.TransmitLinkSpeed), int(row.ReceiveLinkSpeed))
                            valid_bps = spd_bps if (0 < spd_bps < 0xFFFFFFFFFFFFFFFF) else 0
                            all_rx += rx_i
                            all_tx += tx_i
                            if valid_bps > all_bps:
                                all_bps = valid_bps
                            is_virt = (
                                row.Type == 131
                                or row.PhysicalAddressLength == 0
                                or self._is_virtual_or_tunnel_iface(row.Alias)
                                or self._is_virtual_or_tunnel_iface(row.Description)
                            )
                            if not is_virt:
                                phys_rx += rx_i
                                phys_tx += tx_i
                                if valid_bps > phys_bps:
                                    phys_bps = valid_bps
                        if phys_rx > 0 or phys_tx > 0:
                            link_mbps = round(phys_bps / 1_000_000.0, 1) if phys_bps > 0 else self._last_link_mbps
                            return phys_rx, phys_tx, max(10.0, link_mbps)
                        link_mbps = round(all_bps / 1_000_000.0, 1) if all_bps > 0 else self._last_link_mbps
                        return all_rx, all_tx, max(10.0, link_mbps)
                    finally:
                        iphlpapi.FreeMibTable(tbl_ptr)
            except Exception:
                pass
            try:
                iphlpapi = self._win_iphlpapi or ctypes.WinDLL("iphlpapi")  # type: ignore[attr-defined]
                buf_size = ctypes.c_uint32(0)
                iphlpapi.GetIfTable(None, ctypes.byref(buf_size), False)
                if buf_size.value > 0:
                    alloc_sz = buf_size.value + 4096
                    buf_size.value = alloc_sz
                    buf = (ctypes.c_ubyte * alloc_sz)()
                    if iphlpapi.GetIfTable(ctypes.byref(buf), ctypes.byref(buf_size), False) == 0:
                        num_entries = ctypes.c_uint32.from_buffer(buf, 0).value
                        row_size = ctypes.sizeof(_WIN_MIB_IFROW)
                        rx_t = tx_t = 0
                        max_bps = 0
                        for idx in range(num_entries):
                            off = 4 + idx * row_size
                            if off + row_size > buf_size.value:
                                break
                            row = _WIN_MIB_IFROW.from_buffer(buf, off)
                            if row.dwType in {24, 131} or row.dwOperStatus < 4:
                                continue
                            rx_t += int(row.dwInOctets)
                            tx_t += int(row.dwOutOctets)
                            if row.dwSpeed > max_bps and row.dwSpeed < 0xFFFFFFFF:
                                max_bps = int(row.dwSpeed)
                        link_mbps = round(max_bps / 1_000_000.0, 1) if max_bps > 0 else self._last_link_mbps
                        return rx_t, tx_t, max(10.0, link_mbps)
            except Exception:
                return None
            return None

        # Linux & Android /proc/net/dev + /sys/class/net/*/speed (در اندروید ۱۶ بدون روت مسدود است -> کش چسبان)
        if self._proc_net_denied:
            return None
        try:
            phys_rx = phys_tx = 0
            phys_mbps = 0.0
            all_rx = all_tx = 0
            all_mbps = 0.0
            for ln in Path("/proc/net/dev").read_text(encoding="ascii", errors="ignore").splitlines()[2:]:
                if ":" not in ln:
                    continue
                iface, rest = ln.split(":", 1)
                iface = iface.strip()
                if not iface or iface == "lo":
                    continue
                cols = rest.split()
                if len(cols) >= 9:
                    rx_b = int(cols[0])
                    tx_b = int(cols[8])
                    s_mbps = 0.0
                    spd_p = Path(f"/sys/class/net/{iface}/speed")
                    if spd_p.exists():
                        try:
                            s_val = int(spd_p.read_text(encoding="ascii").strip())
                            if 0 < s_val <= 100000:
                                s_mbps = float(s_val)
                        except Exception:
                            pass
                    all_rx += rx_b
                    all_tx += tx_b
                    if s_mbps > all_mbps:
                        all_mbps = s_mbps
                    if not self._is_virtual_or_tunnel_iface(iface):
                        phys_rx += rx_b
                        phys_tx += tx_b
                        if s_mbps > phys_mbps:
                            phys_mbps = s_mbps
            if phys_rx > 0 or phys_tx > 0:
                return phys_rx, phys_tx, (phys_mbps if phys_mbps > 0 else self._last_link_mbps)
            return all_rx, all_tx, (all_mbps if all_mbps > 0 else self._last_link_mbps)
        except PermissionError:
            self._proc_net_denied = True
            return None
        except Exception:
            return None

    def sample(self) -> SystemSnapshot | None:
        cpu_pct = self._read_cpu_pct()
        ram_info = self._read_ram()
        if cpu_pct is None or ram_info is None:
            return None
        ram_pct, ram_avail_mb, ram_total_mb = ram_info

        now = time.monotonic()
        net_info = self._read_net_rx_tx_and_link_mbps()
        rx_kbps = 0.0
        tx_kbps = 0.0
        if net_info is not None:
            rx_b, tx_b, link_mbps = net_info
            if link_mbps > 0:
                self._last_link_mbps = link_mbps
            if self._prev_net_rx_tx is not None and self._prev_net_ts > 0.0:
                dt = now - self._prev_net_ts
                if dt >= 0.1:
                    prev_rx, prev_tx = self._prev_net_rx_tx
                    d_rx = max(0, rx_b - prev_rx)
                    d_tx = max(0, tx_b - prev_tx)
                    rx_kbps = (d_rx / 1024.0) / dt
                    tx_kbps = (d_tx / 1024.0) / dt
            self._prev_net_rx_tx = (rx_b, tx_b)
            self._prev_net_ts = now

        net_kbps = round(rx_kbps + tx_kbps, 1)
        # روی لینک full-duplex هر جهت (RX یا TX) به‌طور مستقل تا ظرفیت اسمی لینک کار می‌کند -> max(rx, tx)
        max_dir_kbps = max(1250.0, self._last_link_mbps * 125.0)
        peak_dir_kbps = max(rx_kbps, tx_kbps)
        net_util_pct = round(min(100.0, (peak_dir_kbps / max_dir_kbps) * 100.0), 1)

        return SystemSnapshot(
            cpu_pct=cpu_pct,
            ram_pct=ram_pct,
            ram_avail_mb=ram_avail_mb,
            ram_total_mb=ram_total_mb,
            net_kbps=net_kbps,
            net_link_mbps=self._last_link_mbps,
            net_util_pct=net_util_pct,
            cpu_cores=self._cpu_cores,
            sample_ok=True,
            net_valid=(net_info is not None),
            ram_valid=self._last_ram_valid,
            cpu_source=self._last_cpu_source,
        )
