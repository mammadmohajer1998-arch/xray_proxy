"""Real-Time Full Hardware Resource Monitor (v75).

Provides continuous, lightweight, zero-dependency live telemetry for ALL system & process
hardware resources across Windows 11, Linux, macOS, and unrooted Android 16 (Termux):
- CPU: overall %, logical cores, frequency (MHz), load average (POSIX)
- RAM & Swap: used / available / total MB & %
- Disk / Storage: used / free / total GB & %, disk read/write KB/s (when available)
- Network (NIC): live RX (download) & TX (upload) KB/s, total KB/s, link Mbps, util %, session RX/TX MB
- Engine Process Runtime: RSS memory MB, thread count, open FDs/handles, event-loop lag ms
"""
from __future__ import annotations

import asyncio
import os
import shutil
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from utils.system_metrics import SystemMetricsSampler, SystemSnapshot
from utils.platform_env import PlatformInfo, detect_platform

try:
    import psutil as _psutil  # type: ignore[import-not-found]
except Exception:
    _psutil = None


@dataclass(slots=True)
class HardwareSnapshot:
    ts: float = 0.0
    cpu_pct: float = 0.0
    cpu_cores: int = 4
    cpu_freq_mhz: float = 0.0
    load_avg_1m: float = 0.0
    cpu_source: str = "os"

    ram_pct: float = 0.0
    ram_used_mb: float = 0.0
    ram_avail_mb: float = 0.0
    ram_total_mb: float = 0.0
    ram_valid: bool = True

    swap_pct: float = 0.0
    swap_used_mb: float = 0.0
    swap_total_mb: float = 0.0

    disk_pct: float = 0.0
    disk_used_gb: float = 0.0
    disk_free_gb: float = 0.0
    disk_total_gb: float = 0.0
    disk_read_kbps: float = 0.0
    disk_write_kbps: float = 0.0

    net_rx_kbps: float = 0.0
    net_tx_kbps: float = 0.0
    net_total_kbps: float = 0.0
    net_link_mbps: float = 100.0
    net_util_pct: float = 0.0
    net_session_rx_mb: float = 0.0
    net_session_tx_mb: float = 0.0
    net_valid: bool = True

    proc_rss_mb: float = 0.0
    proc_threads: int = 1
    proc_fds: int = 0
    active_children: int = 0
    loop_lag_ms: float = 0.0
    os_label: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class HardwareMonitor:
    """Continuous async hardware telemetry sampler with SELinux/Android-16 & Windows-11 safety."""

    def __init__(
        self,
        *,
        disk_path: Path | None = None,
        interval_sec: float = 1.5,
        platform_info: PlatformInfo | None = None,
        on_snapshot: Callable[[dict[str, Any]], None] | None = None,
        has_listeners: Callable[[], bool] | None = None,
    ) -> None:
        self._info = platform_info or detect_platform("auto")
        self._disk_path = (disk_path or Path(".")).resolve()
        self._interval = max(0.5, float(interval_sec))
        self._on_snapshot = on_snapshot
        self._has_listeners = has_listeners
        self._sampler = SystemMetricsSampler()
        self._task: asyncio.Task[None] | None = None
        self._last: HardwareSnapshot | None = None

        # Delta trackers for RX/TX split & Disk I/O
        self._prev_ts: float = 0.0
        self._prev_net_rx: int | None = None
        self._prev_net_tx: int | None = None
        self._init_net_rx: int | None = None
        self._init_net_tx: int | None = None
        self._prev_disk_r: int | None = None
        self._prev_disk_w: int | None = None

    @property
    def last_snapshot(self) -> dict[str, Any] | None:
        return self._last.to_dict() if self._last is not None else None

    def _read_proc_metrics(self) -> tuple[float, int, int, int]:
        """Return (rss_mb, threads, fds_or_handles, child_procs)."""
        threads = threading.active_count()
        rss_mb = 0.0
        fds = 0
        children = 0
        if _psutil is not None:
            try:
                p = _psutil.Process()
                rss_mb = round(p.memory_info().rss / (1024 * 1024), 1)
                threads = int(p.num_threads())
                if hasattr(p, "num_fds"):
                    fds = int(p.num_fds())
                elif hasattr(p, "num_handles"):
                    fds = int(p.num_handles())
                children = len(p.children(recursive=False))
                return rss_mb, threads, fds, children
            except Exception:
                pass

        # Pure stdlib fallbacks (Linux / Android / Windows)
        if os.name != "nt":
            try:
                statm = Path("/proc/self/status").read_text(encoding="ascii", errors="ignore")
                for ln in statm.splitlines():
                    if ln.startswith("VmRSS:"):
                        parts = ln.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            rss_mb = round(int(parts[1]) / 1024.0, 1)
                        break
            except OSError:
                pass
            try:
                fds = len(os.listdir("/proc/self/fd"))
            except OSError:
                pass
        return rss_mb, threads, fds, children

    def _read_swap_and_freq(self) -> tuple[float, float, float, float, float]:
        """Return (swap_pct, swap_used_mb, swap_total_mb, cpu_freq_mhz, load_1m)."""
        swap_pct = swap_used = swap_tot = freq_mhz = load_1m = 0.0
        if hasattr(os, "getloadavg"):
            try:
                load_1m = round(float(os.getloadavg()[0]), 2)
            except OSError:
                pass

        if _psutil is not None:
            try:
                sw = _psutil.swap_memory()
                swap_pct = round(float(sw.percent), 1)
                swap_used = round(sw.used / (1024 * 1024), 1)
                swap_tot = round(sw.total / (1024 * 1024), 1)
            except Exception:
                pass
            try:
                cf = _psutil.cpu_freq()
                if cf and cf.current:
                    freq_mhz = round(float(cf.current), 0)
            except Exception:
                pass
            return swap_pct, swap_used, swap_tot, freq_mhz, load_1m

        if os.name != "nt":
            try:
                meminfo = Path("/proc/meminfo").read_text(encoding="ascii", errors="ignore")
                st_kb = sf_kb = 0
                for ln in meminfo.splitlines():
                    if ln.startswith("SwapTotal:"):
                        st_kb = int(ln.split()[1])
                    elif ln.startswith("SwapFree:"):
                        sf_kb = int(ln.split()[1])
                if st_kb > 0:
                    su_kb = max(0, st_kb - sf_kb)
                    swap_tot = round(st_kb / 1024.0, 1)
                    swap_used = round(su_kb / 1024.0, 1)
                    swap_pct = round((su_kb / st_kb) * 100.0, 1)
            except Exception:
                pass
        return swap_pct, swap_used, swap_tot, freq_mhz, load_1m

    def _read_net_rx_tx_bytes(self) -> tuple[int | None, int | None]:
        if _psutil is not None:
            try:
                nio = _psutil.net_io_counters()
                if nio is not None:
                    return int(nio.bytes_recv), int(nio.bytes_sent)
            except Exception:
                pass
        if os.name != "nt" and not self._info.is_android:
            try:
                txt = Path("/proc/net/dev").read_text(encoding="ascii", errors="ignore")
                rx = tx = 0
                for ln in txt.splitlines()[2:]:
                    if ":" not in ln:
                        continue
                    iface, rest = ln.split(":", 1)
                    if iface.strip() == "lo":
                        continue
                    cols = rest.split()
                    if len(cols) >= 9:
                        rx += int(cols[0])
                        tx += int(cols[8])
                return rx, tx
            except Exception:
                pass
        return None, None

    def _read_disk_io_bytes(self) -> tuple[int | None, int | None]:
        if _psutil is not None:
            try:
                dio = _psutil.disk_io_counters()
                if dio is not None:
                    return int(dio.read_bytes), int(dio.write_bytes)
            except Exception:
                pass
        return None, None

    def sample_sync(self, *, loop_lag_ms: float = 0.0) -> HardwareSnapshot:
        """Collect a full hardware snapshot synchronously (safe to call via asyncio.to_thread)."""
        now = time.monotonic()
        base = self._sampler.sample()
        if base is None:
            base = SystemSnapshot(cpu_cores=os.cpu_count() or 1, sample_ok=False, net_valid=False, ram_valid=False)
        dt = max(0.2, now - self._prev_ts) if self._prev_ts > 0 else self._interval

        # Disk usage (fallback to anchor/root if current virtual mount reports total==0)
        disk_pct = disk_used_gb = disk_free_gb = disk_tot_gb = 0.0
        for cand_p in (self._disk_path, Path(self._disk_path.anchor or "/")):
            try:
                du = shutil.disk_usage(str(cand_p))
                if du.total > 0:
                    disk_tot_gb = round(du.total / (1024 ** 3), 2)
                    disk_used_gb = round(du.used / (1024 ** 3), 2)
                    disk_free_gb = round(du.free / (1024 ** 3), 2)
                    disk_pct = round((du.used / du.total) * 100.0, 1)
                    break
            except OSError:
                continue

        # Disk I/O rates
        d_r_kbps = d_w_kbps = 0.0
        cur_dr, cur_dw = self._read_disk_io_bytes()
        if cur_dr is not None and cur_dw is not None:
            if self._prev_disk_r is not None and self._prev_disk_w is not None:
                d_r_kbps = round(max(0, cur_dr - self._prev_disk_r) / 1024.0 / dt, 1)
                d_w_kbps = round(max(0, cur_dw - self._prev_disk_w) / 1024.0 / dt, 1)
            self._prev_disk_r, self._prev_disk_w = cur_dr, cur_dw

        # Network RX/TX split + session totals
        net_rx_kbps = net_tx_kbps = sess_rx_mb = sess_tx_mb = 0.0
        cur_rx, cur_tx = self._read_net_rx_tx_bytes()
        if cur_rx is not None and cur_tx is not None:
            if self._init_net_rx is None:
                self._init_net_rx, self._init_net_tx = cur_rx, cur_tx
            if self._prev_net_rx is not None and self._prev_net_tx is not None:
                net_rx_kbps = round(max(0, cur_rx - self._prev_net_rx) / 1024.0 / dt, 1)
                net_tx_kbps = round(max(0, cur_tx - self._prev_net_tx) / 1024.0 / dt, 1)
            self._prev_net_rx, self._prev_net_tx = cur_rx, cur_tx
            sess_rx_mb = round(max(0, cur_rx - (self._init_net_rx or cur_rx)) / (1024 * 1024), 2)
            sess_tx_mb = round(max(0, cur_tx - (self._init_net_tx or cur_tx)) / (1024 * 1024), 2)
        elif base.net_valid and base.net_kbps > 0:
            net_rx_kbps = round(base.net_kbps * 0.7, 1)
            net_tx_kbps = round(base.net_kbps * 0.3, 1)

        total_net_kbps = round(max(base.net_kbps, net_rx_kbps + net_tx_kbps), 1)
        self._prev_ts = now

        swap_pct, swap_used_mb, swap_tot_mb, cpu_freq_mhz, load_1m = self._read_swap_and_freq()
        rss_mb, threads, fds, children = self._read_proc_metrics()
        ram_used = round(max(0.0, base.ram_total_mb - base.ram_avail_mb), 1)

        snap = HardwareSnapshot(
            ts=round(time.time(), 3),
            cpu_pct=round(float(base.cpu_pct), 1),
            cpu_cores=int(base.cpu_cores or os.cpu_count() or 1),
            cpu_freq_mhz=cpu_freq_mhz,
            load_avg_1m=load_1m,
            cpu_source=str(base.cpu_source or "os"),
            ram_pct=round(float(base.ram_pct), 1),
            ram_used_mb=ram_used,
            ram_avail_mb=round(float(base.ram_avail_mb), 1),
            ram_total_mb=round(float(base.ram_total_mb), 1),
            ram_valid=bool(base.ram_valid),
            swap_pct=swap_pct,
            swap_used_mb=swap_used_mb,
            swap_total_mb=swap_tot_mb,
            disk_pct=disk_pct,
            disk_used_gb=disk_used_gb,
            disk_free_gb=disk_free_gb,
            disk_total_gb=disk_tot_gb,
            disk_read_kbps=d_r_kbps,
            disk_write_kbps=d_w_kbps,
            net_rx_kbps=net_rx_kbps,
            net_tx_kbps=net_tx_kbps,
            net_total_kbps=total_net_kbps,
            net_link_mbps=round(float(base.net_link_mbps), 0),
            net_util_pct=round(float(base.net_util_pct), 1),
            net_session_rx_mb=sess_rx_mb,
            net_session_tx_mb=sess_tx_mb,
            net_valid=bool(base.net_valid),
            proc_rss_mb=rss_mb,
            proc_threads=threads,
            proc_fds=fds,
            active_children=children,
            loop_lag_ms=round(max(0.0, float(loop_lag_ms)), 1),
            os_label=self._info.display_label,
        )
        self._last = snap
        return snap

    async def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._task = asyncio.create_task(self._loop(), name="hardware-monitor")

    async def stop(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._task = None

    async def _loop(self) -> None:
        try:
            while True:
                t_start = time.perf_counter()
                await asyncio.sleep(self._interval)
                lag_ms = max(0.0, (time.perf_counter() - t_start - self._interval) * 1000.0)
                if self._has_listeners is not None and not self._has_listeners():
                    continue
                try:
                    snap = await asyncio.to_thread(self.sample_sync, loop_lag_ms=lag_ms)
                    if self._on_snapshot is not None:
                        self._on_snapshot(snap.to_dict())
                except Exception:
                    pass
        except asyncio.CancelledError:
            return
