from __future__ import annotations

import atexit
import ctypes
import signal
import threading
import logging
import os
import subprocess
import time
from pathlib import Path

# اولویت پایین‌تر برای پروسه‌های Go (xray/sing-box) تا Event Loop پایتون در ویندوز گرسنه CPU نشود (O-3)
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def build_subprocess_creationflags(below_normal: bool = True) -> int:
    if os.name != "nt":
        return 0
    flags = CREATE_NO_WINDOW
    if below_normal:
        flags |= BELOW_NORMAL_PRIORITY_CLASS
    return flags


class WindowsJobGuard:
    """
    محافظ Windows Job Object با پرچم JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (رفع O-4):
    - هر پروسه xray.exe یا sing-box.exe که به این Job متصل شود، هنگام بستن ناگهانی ترمینال
      یا کرش پایتون به‌طور خودکار توسط هسته ویندوز کشته می‌شود تا پروسه‌ی یتیم باقی نماند.
    - روی لینوکس/مک به‌صورت امن بدون اثر (no-op) عمل می‌کند.
    """

    def __init__(self) -> None:
        self._job_handle: int | None = None
        self._kernel32 = None
        self._assign_failures: int = 0
        self._posix_pids: set[int] = set()
        self._posix_lock = threading.Lock()
        if os.name == "nt":
            self._init_job()
        else:
            atexit.register(self.cleanup_posix_children)

    def _init_job(self) -> None:
        try:
            from ctypes import wintypes

            # رفع BUG-C3: تعریف صریح argtypes/restype با HANDLE ۶۴بیتی برای جلوگیری از بریده شدن هندل روی Windows 11 64-bit
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
            kernel32.CreateJobObjectW.restype = wintypes.HANDLE
            kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
            kernel32.SetInformationJobObject.restype = wintypes.BOOL
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            self._kernel32 = kernel32

            job = kernel32.CreateJobObjectW(None, None)
            if not job:
                return

            class _IO_COUNTERS(ctypes.Structure):
                _fields_ = [(n, ctypes.c_ulonglong) for n in (
                    "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
                )]

            class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", ctypes.c_uint32),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", ctypes.c_uint32),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", ctypes.c_uint32),
                    ("SchedulingClass", ctypes.c_uint32),
                ]

            class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", _IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
            info.BasicLimitInformation.LimitFlags = 0x2000
            # JobObjectExtendedLimitInformation = 9
            ok = kernel32.SetInformationJobObject(
                job,
                9,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if ok:
                self._job_handle = int(job)
            else:
                kernel32.CloseHandle(job)
        except Exception:
            self._job_handle = None

    @property
    def assign_failures(self) -> int:
        return self._assign_failures

    def assign_pid(self, pid: int | None) -> bool:
        """اتصال پروسه به Windows Job Object با بررسی صریح نتیجه و ثبت شکست‌ها (رفع M-10)."""
        if not pid:
            return False
        if os.name != "nt":
            with self._posix_lock:
                self._posix_pids.add(int(pid))
            return True
        if self._job_handle is None or self._kernel32 is None:
            self._assign_failures += 1
            logging.getLogger(__name__).warning("Windows Job Object unavailable; child pid=%s is not Job-protected", pid)
            return False
        try:
            kernel32 = self._kernel32
            # PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
            h_proc = kernel32.OpenProcess(0x0101, False, int(pid))
            if not h_proc:
                self._assign_failures += 1
                logging.getLogger(__name__).warning("OpenProcess failed for pid=%s; child is not Job-protected", pid)
                return False
            try:
                ok = bool(kernel32.AssignProcessToJobObject(self._job_handle, h_proc))
                if not ok:
                    self._assign_failures += 1
                    logging.getLogger(__name__).warning("AssignProcessToJobObject failed for pid=%s; child is not Job-protected", pid)
                return ok
            finally:
                kernel32.CloseHandle(h_proc)
        except Exception:
            self._assign_failures += 1
            logging.getLogger(__name__).warning("Unexpected error assigning pid=%s to Windows Job Object", pid, exc_info=True)
            return False

    def unassign_pid(self, pid: int | None) -> None:
        """حذف PID خاتمه‌یافته از فهرست پروسه‌های فعال POSIX/Android."""
        if os.name != "nt" and pid:
            with self._posix_lock:
                self._posix_pids.discard(int(pid))

    def get_active_posix_pids(self) -> tuple[int, ...]:
        """اسنپ‌شات ایمن از PID فرزندان فعال (xray/sing-box) برای پایش CPU بدون روت روی اندروید ۱۶."""
        if os.name == "nt":
            return ()
        with self._posix_lock:
            return tuple(self._posix_pids)

    def cleanup_posix_children(self) -> None:
        """پاک‌سازی قطعی پروسه‌های فرزند xray/sing-box (SIGTERM -> SIGKILL) روی اندروید ۱۶ و لینوکس."""
        if os.name == "nt":
            return
        with self._posix_lock:
            pids = list(self._posix_pids)
            self._posix_pids.clear()
        if not pids:
            return
        still_alive: list[int] = []
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
                still_alive.append(pid)
            except OSError:
                pass
        if still_alive:
            deadline = time.monotonic() + 0.15
            while still_alive and time.monotonic() < deadline:
                next_alive: list[int] = []
                for pid in still_alive:
                    try:
                        wpid, _ = os.waitpid(pid, os.WNOHANG)
                        if wpid == 0:
                            next_alive.append(pid)
                    except ChildProcessError:
                        try:
                            os.kill(pid, 0)
                            next_alive.append(pid)
                        except OSError:
                            pass
                    except OSError:
                        pass
                still_alive = next_alive
                if still_alive:
                    time.sleep(0.03)
            sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
            for pid in still_alive:
                try:
                    os.kill(pid, sigkill)
                except OSError:
                    pass

    def close(self) -> None:
        if os.name != "nt":
            self.cleanup_posix_children()
            return
        if self._job_handle is not None:
            try:
                if self._kernel32 is not None:
                    self._kernel32.CloseHandle(self._job_handle)
            except Exception:
                pass
            self._job_handle = None


_GLOBAL_JOB_GUARD: WindowsJobGuard | None = None


def get_windows_job_guard() -> WindowsJobGuard:
    global _GLOBAL_JOB_GUARD
    if _GLOBAL_JOB_GUARD is None:
        _GLOBAL_JOB_GUARD = WindowsJobGuard()
    return _GLOBAL_JOB_GUARD


def cleanup_stale_runtime_dir(
    runtime_dir: Path,
    max_age_sec: float = 1800.0,
    own_pid_dir: Path | None = None,
) -> int:
    """
    پاک‌سازی امن فایل‌های موقت .json باقی‌مانده از sing-box (رفع O-4، D-8 و M-11):
    - اگر own_pid_dir (پوشه اختصاصی اجرای جاری) داده شود، فایل‌های همان اجرا بدون تماس با پوشه‌های دیگر پاک می‌شوند.
    - برای سایر فایل‌ها و پوشه‌های pid_* در runtime_dir فقط موارد قدیمی‌تر از max_age_sec (پیش‌فرض ۳۰ دقیقه) حذف می‌شوند.
    """
    removed = 0
    if own_pid_dir is not None and own_pid_dir.exists():
        for p in own_pid_dir.glob("*.json"):
            try:
                p.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass
        try:
            own_pid_dir.rmdir()
        except OSError:
            pass

    if not runtime_dir.exists():
        return removed
    now = time.time()
    gate_age = float(max_age_sec)
    for p in runtime_dir.glob("*.json"):
        try:
            if gate_age > 0.0 and (now - p.stat().st_mtime) < gate_age:
                continue
            p.unlink(missing_ok=True)
            removed += 1
        except OSError:
            pass
    for sub in (*runtime_dir.glob("pid_*"), *runtime_dir.glob("run_*")):
        if not sub.is_dir():
            continue
        if own_pid_dir is not None and sub.resolve() == own_pid_dir.resolve():
            continue
        sub_removed_all = True
        for p in sub.glob("*.json"):
            try:
                if gate_age > 0.0 and (now - p.stat().st_mtime) < gate_age:
                    sub_removed_all = False
                    continue
                p.unlink(missing_ok=True)
                removed += 1
            except OSError:
                sub_removed_all = False
        if sub_removed_all:
            try:
                if gate_age <= 0.0 or (now - sub.stat().st_mtime) >= gate_age:
                    sub.rmdir()
            except OSError:
                pass
    return removed
