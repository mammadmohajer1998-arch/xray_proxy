from __future__ import annotations

import asyncio
import os
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from config import AppConfig
from models.schemas import CoreEngine, ProxyRecord
from utils.net_socket import fast_close_transport
from utils.upstream import UpstreamProxy


class CoreStartupTimeoutError(RuntimeError):
    """تایم‌اوت بالا آمدن هسته (ناشی از بار CPU یا پورت) — نباید باعث اجرای Poison Isolator شود."""


class CoreConfigError(RuntimeError):
    """خروج پروسه هسته با کد غیرصفر (خطای واقعی کانفیگ) — مجاز به اجرای Poison Isolator."""


class _Http407ReadinessProtocol(asyncio.Protocol):
    """
    پروتکل سبک برای تایید آمادگی واقعی Inbound احراز هویت‌شده خود برنامه (رفع #6):
    یک درخواست بدون احراز هویت می‌فرستد و پاسخ HTTP 407 را تایید می‌کند تا به پروسه غریبه وصل نشود.
    """

    __slots__ = ("_fut", "_transport", "_buf", "_expect_407")

    _PROBE_REQ = (
        b"HEAD http://127.0.0.1/ HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Connection: close\r\n\r\n"
    )

    def __init__(self, fut: asyncio.Future[bool], expect_407: bool = True) -> None:
        self._fut = fut
        self._expect_407 = expect_407
        self._transport: asyncio.BaseTransport | None = None
        self._buf = bytearray()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport
        if not self._expect_407:
            if not self._fut.done():
                self._fut.set_result(True)
            fast_close_transport(transport, linger_zero=True)
            return
        if not isinstance(transport, asyncio.WriteTransport):
            raise TypeError(f"Expected asyncio.WriteTransport, got {type(transport).__name__}")
        transport.write(self._PROBE_REQ)

    def data_received(self, data: bytes) -> None:
        if self._fut.done():
            return
        self._buf.extend(data)
        nl = self._buf.find(b"\r\n")
        if nl != -1:
            first_line = bytes(self._buf[:nl]).decode("ascii", errors="ignore")
            parts = first_line.split(" ", 2)
            ok = len(parts) >= 2 and parts[0].startswith("HTTP/1.") and parts[1] == "407"
            self._fut.set_result(ok)
            fast_close_transport(self._transport, linger_zero=True)

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._fut.done():
            if self._buf:
                first_line = bytes(self._buf.split(b"\r\n", 1)[0]).decode("ascii", errors="ignore")
                parts = first_line.split(" ", 2)
                ok = len(parts) >= 2 and parts[0].startswith("HTTP/1.") and parts[1] == "407"
                self._fut.set_result(ok)
            else:
                self._fut.set_result(False)


@dataclass(slots=True)
class CoreInstanceHandle:
    engine: CoreEngine
    port: int
    auth_password: str
    process: asyncio.subprocess.Process
    temp_config_path: Path | None = None
    stderr_task: asyncio.Task[None] | None = None
    socks_port: int | None = None


def build_go_runtime_env(config: AppConfig) -> dict[str, str]:
    env = os.environ.copy()
    env["GOGC"] = config.go_gc_percent
    env["GOMEMLIMIT"] = config.go_mem_limit
    env["GOMAXPROCS"] = config.go_max_procs
    if config.is_android:
        prefix = env.get("PREFIX", "").strip()
        if "XRAY_LOCATION_ASSET" not in env and prefix:
            for rel_asset in ("share/xray", "etc/xray"):
                asset_dir = Path(prefix) / rel_asset
                if asset_dir.is_dir():
                    env["XRAY_LOCATION_ASSET"] = str(asset_dir)
                    break
        # روی اندروید مسیر /tmp وجود ندارد؛ تضمین تنظیم TMPDIR برای باینری‌های Go (xray/sing-box)
        if not env.get("TMPDIR", "").strip() and prefix:
            t_tmp = Path(prefix) / "tmp"
            if t_tmp.is_dir():
                env["TMPDIR"] = str(t_tmp)
    return env


async def wait_local_port_ready(
    port: int,
    process: asyncio.subprocess.Process,
    timeout: float,
    *,
    expect_http_407: bool = True,
) -> bool:
    """
    تایید آمادگی پورت محلی هسته (رفع #6):
    - اتصال TCP + ارسال درخواست بدون احراز هویت و تایید دریافت 407 از HTTP Inbound خود برنامه
    - بررسی مجدد زنده بودن پروسه (process.returncode is None) پس از دریافت پاسخ
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    # بهینه‌سازی v77: پولینگ نمایی سریع (4ms -> 7ms -> 12ms -> 18ms -> 25ms) برای کشف ۳ برابر سریع‌تر آمادگی هسته
    poll_delays = (0.004, 0.007, 0.012, 0.018, 0.025)
    attempt = 0
    while loop.time() < deadline:
        if process.returncode is not None:
            return False
        transport = None
        delay = poll_delays[attempt if attempt < len(poll_delays) else -1]
        attempt += 1
        rem_conn = deadline - loop.time()
        if rem_conn <= 0:
            break
        try:
            fut: asyncio.Future[bool] = loop.create_future()
            transport, _ = await asyncio.wait_for(
                loop.create_connection(
                    lambda: _Http407ReadinessProtocol(fut, expect_407=expect_http_407),
                    "127.0.0.1",
                    port,
                ),
                timeout=min(0.30, rem_conn),
            )
            rem_read = max(0.05, deadline - loop.time())
            ok = await asyncio.wait_for(fut, timeout=min(0.40, rem_read))
            if ok and process.returncode is None:
                return True
            rem_sleep = deadline - loop.time()
            if rem_sleep > 0:
                await asyncio.sleep(min(delay, rem_sleep))
        except (OSError, asyncio.TimeoutError):
            rem_sleep = deadline - loop.time()
            if rem_sleep > 0:
                await asyncio.sleep(min(delay, rem_sleep))
        finally:
            if transport is not None:
                fast_close_transport(transport, linger_zero=True)
    return False


def start_stderr_drainer(
    stream: asyncio.StreamReader | None,
    max_tail_bytes: int = 4096,
) -> tuple[asyncio.Task[None] | None, deque[bytes]]:
    """
    تخلیه مداوم و محدود پایپ stderr پروسه‌های Go (رفع L-11):
    - از پر شدن بافر ۴KB پایپ ویندوز و Deadlock شدن xray.exe / sing-box.exe جلوگیری می‌کند.
    - هم‌زمان آخرین max_tail_bytes بایت را برای گزارش خطای راه‌اندازی نگه می‌دارد.
    """
    tail: deque[bytes] = deque()
    if stream is None:
        return None, tail

    async def _drain() -> None:
        tail_size = 0
        try:
            while True:
                chunk = await stream.read(2048)
                if not chunk:
                    return
                tail.append(chunk)
                tail_size += len(chunk)
                while tail_size > max_tail_bytes and tail:
                    removed = tail.popleft()
                    tail_size -= len(removed)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    return asyncio.create_task(_drain()), tail


async def stop_stderr_drainer(task: asyncio.Task[None] | None) -> None:
    """توقف ایمن drainer بدون بلعیدن CancelledError تسک صدا‌کننده یا KeyboardInterrupt."""
    if task is None:
        return
    if not task.done():
        task.cancel()
    # gather(..., return_exceptions=True) فقط استثنا/لغو خودِ task را جذب می‌کند
    # و CancelledError تسک صدا‌کننده را (در Python 3.10 و 3.11+) دقیقاً به بالا منتقل می‌نماید.
    await asyncio.gather(task, return_exceptions=True)


async def terminate_process_cleanly(process: asyncio.subprocess.Process) -> None:
    if process is None or process.returncode is not None:
        return
    try:
        process.terminate()
        await asyncio.wait_for(process.wait(), timeout=2.0)
    except asyncio.TimeoutError:
        try:
            process.kill()
            await asyncio.wait_for(process.wait(), timeout=2.0)
        except Exception:
            pass
    except asyncio.CancelledError:
        # رفع L-08: در صورت لغو Shutdown با CancelledError، پروسه فوراً kill می‌شود تا یتیم نماند
        try:
            if process.returncode is None:
                process.kill()
        except Exception:
            pass
        raise
    except Exception:
        pass


def _read_binary_version(bin_path: Path, args: list[str]) -> str:
    if not bin_path.exists():
        return "not_found"
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            [str(bin_path), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=creationflags,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        first_line = out.splitlines()[0].strip() if out else "unknown"
        return first_line[:120]
    except Exception as exc:
        return f"error: {exc}"


def detect_core_versions(config: AppConfig) -> tuple[str, str]:
    xray_ver = _read_binary_version(config.xray_bin, ["version"])
    singbox_ver = _read_binary_version(config.singbox_bin, ["version"])
    return xray_ver, singbox_ver



async def run_core_validation_cmd(
    cmd: list[str],
    *,
    env: dict[str, str],
    creationflags: int,
    job_guard: Any,
    timeout_label: str,
    exit_prefix: str,
    stdin_bytes: bytes | None = None,
    timeout_sec: float = 10.0,
    terminate_fn: Callable[[asyncio.subprocess.Process], Awaitable[None]] = terminate_process_cleanly,
) -> tuple[bool, str]:
    """اجرای یکپارچه دستور اعتبارسنجی کانفیگ هسته (xray -test / sing-box check) با مدیریت ایمن تایم‌اوت و Cancel."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=(asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        creationflags=creationflags,
    )
    job_guard.assign_pid(proc.pid)
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=stdin_bytes) if stdin_bytes is not None else proc.communicate(),
            timeout=timeout_sec,
        )
        if proc.returncode == 0:
            return True, ""
        err_text = (stderr or stdout or b"").decode("utf-8", errors="replace").strip()
        return False, err_text[-400:] if err_text else f"{exit_prefix}_{proc.returncode}"
    except asyncio.TimeoutError:
        await terminate_fn(proc)
        # تایم‌اوت اعتبارسنجی هرگز نباید به‌عنوان کانفیگ مسموم (POISON_CONFIG) علامت بخورد
        raise CoreStartupTimeoutError(timeout_label)
    except BaseException:
        await terminate_fn(proc)
        raise
    finally:
        job_guard.unassign_pid(proc.pid)


async def launch_core_process(
    cmd: list[str],
    *,
    engine: CoreEngine,
    port: int,
    auth_password: str,
    env: dict[str, str],
    creationflags: int,
    job_guard: Any,
    startup_timeout_sec: float,
    timeout_label: str,
    bin_label: str,
    stdin_bytes: bytes | None = None,
    temp_config_path: Path | None = None,
    socks_port: int | None = None,
    expect_http_407: bool = True,
    on_cleanup_temp: Callable[[Path | None], None] | None = None,
    wait_ready_fn: Callable[..., Awaitable[bool]] = wait_local_port_ready,
    terminate_fn: Callable[[asyncio.subprocess.Process], Awaitable[None]] = terminate_process_cleanly,
    start_drainer_fn: Callable[..., tuple[asyncio.Task[None] | None, Any]] = start_stderr_drainer,
    stop_drainer_fn: Callable[[asyncio.Task[None] | None], Awaitable[None]] = stop_stderr_drainer,
) -> CoreInstanceHandle:
    """
    راه‌اندازی یکپارچه و ایمن پروسه هسته (Xray / sing-box) با تخلیه ضد-Deadlock پایپ stderr،
    تزریق ایمن stdin بدون assert (سازگار با python -O)، تفکیک CoreConfigError از CoreStartupTimeoutError
    و پاک‌سازی تضمینی در خروج یا CancelledError.
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=(asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            creationflags=creationflags,
        )
    except BaseException:
        if on_cleanup_temp is not None:
            on_cleanup_temp(temp_config_path)
        raise

    stderr_task, stderr_tail = start_drainer_fn(proc.stderr)
    try:
        job_guard.assign_pid(proc.pid)
        if stdin_bytes is not None:
            if proc.stdin is None:
                raise CoreConfigError(f"{bin_label} stdin pipe unavailable")
            try:
                proc.stdin.write(stdin_bytes)
                await proc.stdin.drain()
                proc.stdin.close()
            except Exception as exc:
                # در صورت خروج زودهنگام هسته حین نوشتن stdin (مثلاً BrokenPipeError روی کانفیگ خراب)، stderr واقعی را بخوان
                if stderr_task is not None:
                    try:
                        await asyncio.wait_for(asyncio.shield(stderr_task), timeout=0.35)
                    except Exception:
                        pass
                stderr_hint = b"".join(stderr_tail).decode("utf-8", errors="replace").strip()[-400:] if stderr_tail else ""
                err_detail = stderr_hint or f"Failed feeding stdin to {bin_label}: {exc}"
                raise CoreConfigError(err_detail) from exc

        ready = await wait_ready_fn(
            port, proc, timeout=startup_timeout_sec, expect_http_407=expect_http_407
        )
        if not ready:
            exited = proc.returncode is not None
            err_msg = timeout_label
            if exited and stderr_task is not None:
                try:
                    await asyncio.wait_for(asyncio.shield(stderr_task), timeout=0.5)
                except Exception:
                    pass
            if exited and stderr_tail:
                decoded = b"".join(stderr_tail).decode("utf-8", errors="replace").strip()
                if decoded:
                    err_msg = decoded[-400:]
            if exited:
                raise CoreConfigError(err_msg)
            raise CoreStartupTimeoutError(err_msg)

        return CoreInstanceHandle(
            engine=engine,
            port=port,
            auth_password=auth_password,
            process=proc,
            temp_config_path=temp_config_path,
            stderr_task=stderr_task,
            socks_port=socks_port,
        )
    except BaseException:
        try:
            await terminate_fn(proc)
        finally:
            job_guard.unassign_pid(proc.pid)
            try:
                await stop_drainer_fn(stderr_task)
            finally:
                if on_cleanup_temp is not None:
                    on_cleanup_temp(temp_config_path)
        raise


async def stop_core_process(
    handle: CoreInstanceHandle,
    *,
    job_guard: Any,
    on_cleanup_temp: Callable[[Path | None], None] | None = None,
    terminate_fn: Callable[[asyncio.subprocess.Process], Awaitable[None]] = terminate_process_cleanly,
    stop_drainer_fn: Callable[[asyncio.Task[None] | None], Awaitable[None]] = stop_stderr_drainer,
) -> None:
    """خاتمه یکپارچه پروسه هسته، حذف تضمینی PID از JobGuard حتی در CancelledError، بستن drainer و پاک‌سازی فایل موقت."""
    try:
        await terminate_fn(handle.process)
    finally:
        if handle.process is not None:
            job_guard.unassign_pid(handle.process.pid)
        try:
            await stop_drainer_fn(handle.stderr_task)
        finally:
            if on_cleanup_temp is not None:
                on_cleanup_temp(handle.temp_config_path)


class CoreRunnerBase(ABC):
    engine: CoreEngine

    @abstractmethod
    def is_available(self) -> bool:
        ...

    @abstractmethod
    async def validate_config_bytes(self, config_bytes: bytes) -> tuple[bool, str]:
        ...

    @abstractmethod
    async def start_batch(
        self,
        items: list[tuple[ProxyRecord, dict]],
        port: int,
        auth_password: str,
        has_udp: bool,
        upstream: UpstreamProxy | None = None,
        doh_servers: tuple[str, ...] = (),
    ) -> CoreInstanceHandle:
        ...

    @abstractmethod
    async def stop_instance(self, handle: CoreInstanceHandle) -> None:
        ...
