from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase, build_go_runtime_env, terminate_process_cleanly, wait_local_port_ready
from models.schemas import CoreEngine, ProxyRecord
from utils import json_compat as orjson
from utils.async_helpers import gather_or_cancel
from utils.h2_lite import XrayGrpcH2Client
from utils.io_helpers import get_logger
from utils.net_socket import fast_close_writer
from utils.port_pool import CorePortLease, PortPool
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

_LOG = get_logger("cores.resident_pool")


@dataclass(slots=True)
class ResidentWorkerSlot:
    """یک هسته مقیم آماده سرویس‌دهی (Xray API یا sing-box Clash API) جهت حذف سربار Spawn/Kill."""

    engine: CoreEngine
    slot_id: int
    proxy_port: int
    api_port: int
    auth_password: str
    handle: CoreInstanceHandle | None = None
    proxy_lease: CorePortLease | None = None
    api_lease: CorePortLease | None = None
    in_use: bool = False
    slot_capacity: int = 32
    grpc_client: XrayGrpcH2Client | None = None


class ResidentCorePool:
    """
    معماری کامل استخر هسته‌های مقیم (v50 — متصل به HealthScanner):
    1) `sing-box` Clash API Pre-Triage: راه‌اندازی یک نمونه مقیم با `experimental.clash_api` برای
       پیش‌تست سریع `/proxies/{tag}/delay` روی دسته‌های بزرگ (تا ۶۴ نود هم‌زمان بدون Spawn تکراری).
    2) `Xray-core` Hot-Swap API (`xray api ado/rmo`): نگه داشتن پروسه‌های زنده Xray با Dokodemo API
       و تزریق/حذف پویا (Hot-Swap) Outboundها روی اسلات‌های از پیش ساخته‌شده؛ در صورت نبود/خطای دستور API
       در باینری محلی، به‌طور خودکار `False` برمی‌گرداند تا `HealthScanner` با ایمنی کامل به حالت Batch استاندارد برگردد.
    """

    def __init__(
        self,
        config: AppConfig,
        port_pool: PortPool,
        xray_runner: CoreRunnerBase | None,
        singbox_runner: CoreRunnerBase | None,
    ) -> None:
        self._config = config
        self._port_pool = port_pool
        self._xray_runner = xray_runner
        self._singbox_runner = singbox_runner
        self._lock = asyncio.Lock()
        self._started = False
        self._xray_api_ready = False
        self._xray_api_failed_once = False
        self._sb_clash_ready = False
        self._slots: list[ResidentWorkerSlot] = []
        self._slot_queue: asyncio.Queue[ResidentWorkerSlot] = asyncio.Queue()
        self._hotswap_batches_served = 0
        self._clash_prechecked_count = 0
        self._grpc_native_calls = 0
        self._prewarmed_slots = 0

    @property
    def active(self) -> bool:
        return self._started and (self._xray_api_ready or self._sb_clash_ready)

    @property
    def hotswap_batches_served(self) -> int:
        return self._hotswap_batches_served

    @property
    def clash_prechecked_count(self) -> int:
        return self._clash_prechecked_count

    def build_xray_resident_config(
        self,
        *,
        proxy_port: int,
        api_port: int,
        auth_password: str,
        slot_count: int = 16,
    ) -> bytes:
        """تولید کانفیگ هسته مقیم Xray با Dokodemo API Inbound و اکانت‌های اسلات آماده."""
        accounts = [{"user": f"slot_{i}", "pass": auth_password} for i in range(max(1, slot_count))]
        rules: list[dict[str, object]] = [
            {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
        ]
        for i in range(max(1, slot_count)):
            rules.append({"type": "field", "user": [f"slot_{i}"], "outboundTag": f"slot_{i}"})
        rules.append({"type": "field", "inboundTag": ["http-in"], "outboundTag": "__block__"})
        cfg: dict[str, Any] = {
            "log": {"loglevel": "none"},
            "api": {
                "tag": "api",
                "services": ["HandlerService", "RoutingService"],
            },
            "inbounds": [
                {
                    "tag": "api-in",
                    "listen": "127.0.0.1",
                    "port": api_port,
                    "protocol": "dokodemo-door",
                    "settings": {"address": "127.0.0.1"},
                },
                {
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": proxy_port,
                    "protocol": "http",
                    "settings": {"accounts": accounts, "allowTransparent": False},
                },
            ],
            "outbounds": [
                {"tag": "__block__", "protocol": "blackhole", "settings": {}},
                {"tag": "direct", "protocol": "freedom", "settings": {}},
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": rules,
            },
        }
        return orjson.dumps(cfg)

    def build_singbox_clash_api_config(
        self,
        items: list[tuple[ProxyRecord, dict]],
        *,
        proxy_port: int,
        api_port: int,
        auth_password: str,
    ) -> bytes:
        """تولید کانفیگ sing-box 1.13–1.14+ با Clash API محلی برای تست فوق‌سریع `/proxies/{tag}/delay`."""
        users = [{"username": rec.outbound_tag, "password": auth_password} for rec, _ in items]
        rules: list[dict[str, object]] = [
            {"auth_user": [rec.outbound_tag], "action": "route", "outbound": rec.outbound_tag}
            for rec, _ in items
        ]
        rules.append({"action": "reject"})
        obs = [dict(ob) for _, ob in items]
        cfg: dict[str, Any] = {
            "log": {"disabled": True, "level": "panic"},
            "experimental": {
                "clash_api": {
                    "external_controller": f"127.0.0.1:{api_port}",
                    "secret": auth_password,
                }
            },
            "inbounds": [
                {
                    "type": "http",
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "listen_port": proxy_port,
                    "users": users,
                }
            ],
            "outbounds": obs,
            "route": {"rules": rules},
        }
        return orjson.dumps(cfg)

    async def probe_singbox_clash_delay(
        self,
        *,
        api_port: int,
        secret: str,
        outbound_tag: str,
        test_url: str = "http://cp.cloudflare.com/generate_204",
        timeout_ms: int = 4000,
    ) -> float | None:
        """درخواست مستقیم به Clash API محلی sing-box (`/proxies/{tag}/delay`) جهت سنجش فوق‌سریع تأخیر."""
        from urllib.parse import quote

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", api_port),
                timeout=1.5,
            )
            path = f"/proxies/{quote(outbound_tag, safe='')}/delay?timeout={int(timeout_ms)}&url={quote(test_url, safe='')}"
            auth_hdr = f"Authorization: Bearer {secret}\r\n" if secret else ""
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\n"
                f"{auth_hdr}"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await writer.drain()
            deadline = asyncio.get_running_loop().time() + (timeout_ms / 1000.0) + 1.5
            buf = bytearray()
            while len(buf) < 8192:
                rem = deadline - asyncio.get_running_loop().time()
                if rem <= 0:
                    break
                chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
                if not chunk:
                    break
                buf.extend(chunk)
                sep_i = buf.find(b"\r\n\r\n")
                if sep_i != -1:
                    hdr_b = bytes(buf[:sep_i])
                    body_len = len(buf) - (sep_i + 4)
                    # اگر Content-Length مشخص بود، تا دریافت کامل بدنه ادامه بده
                    cl_val = -1
                    for hln in hdr_b.split(b"\r\n")[1:]:
                        if hln.lower().startswith(b"content-length:"):
                            try:
                                cl_val = int(hln.split(b":", 1)[1].strip())
                            except ValueError:
                                cl_val = -1
                            break
                    if cl_val >= 0 and body_len >= cl_val:
                        break
                    if cl_val < 0 and body_len > 0 and b"}" in buf[sep_i + 4 :]:
                        break
            hdr, sep_m, body = bytes(buf).partition(b"\r\n\r\n")
            status_parts = hdr.split(b"\r\n", 1)[0].split(b" ", 2) if sep_m else []
            if not sep_m or len(status_parts) < 2 or status_parts[1] != b"200" or not body.strip():
                return None
            data = orjson.loads(body)
            if isinstance(data, dict) and isinstance(data.get("delay"), (int, float)) and data["delay"] > 0:
                return float(data["delay"])
            return None
        except Exception:
            return None
        finally:
            fast_close_writer(writer, linger_zero=True)

    async def _run_xray_api_cmd(self, api_port: int, subcmd: str, payload: bytes | None = None, *, extra_args: tuple[str, ...] = ()) -> bool:
        """اجرای دستور `xray api ado` یا `xray api rmo` روی پورت API محلی هسته مقیم."""
        if not self._config.xray_bin.is_file():
            return False
        proc: asyncio.subprocess.Process | None = None
        job_guard = get_windows_job_guard()
        try:
            cmd = [str(self._config.xray_bin), "api", subcmd, f"--server=127.0.0.1:{api_port}", *extra_args]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE if payload is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                env=build_go_runtime_env(self._config),
                creationflags=build_subprocess_creationflags(self._config.below_normal_core_priority),
            )
            job_guard.assign_pid(proc.pid)
            if payload is not None:
                await asyncio.wait_for(proc.communicate(payload), timeout=4.0)
            else:
                await asyncio.wait_for(proc.wait(), timeout=4.0)
            return proc.returncode == 0
        except asyncio.CancelledError:
            if proc is not None and proc.returncode is None:
                await terminate_process_cleanly(proc)
            raise
        except Exception:
            if proc is not None and proc.returncode is None:
                await terminate_process_cleanly(proc)
            return False
        finally:
            if proc is not None:
                job_guard.unassign_pid(proc.pid)

    async def _ensure_xray_slot_process(self, slot: ResidentWorkerSlot) -> bool:
        """بالا آوردن یک‌باره پروسه Xray مقیم برای یک اسلات (تنها در اولین استفاده)."""
        if slot.handle is not None and slot.handle.process is not None and slot.handle.process.returncode is None:
            return True
        if not self._config.xray_bin.is_file():
            return False
        cap_n = max(32, int(self._config.batch_size_per_core), int(slot.slot_capacity))
        slot.slot_capacity = cap_n
        cfg_bytes = self.build_xray_resident_config(
            proxy_port=slot.proxy_port,
            api_port=slot.api_port,
            auth_password=slot.auth_password,
            slot_count=cap_n,
        )
        proc: asyncio.subprocess.Process | None = None
        job_guard = get_windows_job_guard()
        try:
            proc = await asyncio.create_subprocess_exec(
                str(self._config.xray_bin),
                "run",
                "-c",
                "stdin:",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                env=build_go_runtime_env(self._config),
                creationflags=build_subprocess_creationflags(self._config.below_normal_core_priority),
            )
            job_guard.assign_pid(proc.pid)
            if proc.stdin is None:
                try:
                    await terminate_process_cleanly(proc)
                finally:
                    job_guard.unassign_pid(proc.pid)
                return False
            proc.stdin.write(cfg_bytes)
            await proc.stdin.drain()
            proc.stdin.close()
            p_ok = await wait_local_port_ready(
                slot.proxy_port, proc, timeout=min(6.0, self._config.core_startup_timeout_sec), expect_http_407=True
            )
            # پورت API دکودمو-دور یک سرویس gRPC است نه پراکسی HTTP؛ بنابراین expect_http_407 باید False باشد
            a_ok = p_ok and await wait_local_port_ready(
                slot.api_port, proc, timeout=3.0, expect_http_407=False
            )
            if not (p_ok and a_ok):
                try:
                    await terminate_process_cleanly(proc)
                finally:
                    job_guard.unassign_pid(proc.pid)
                return False
            slot.handle = CoreInstanceHandle(
                engine=CoreEngine.XRAY,
                port=slot.proxy_port,
                auth_password=slot.auth_password,
                process=proc,
            )
            return True
        except BaseException as exc:
            if proc is not None:
                try:
                    await terminate_process_cleanly(proc)
                finally:
                    job_guard.unassign_pid(proc.pid)
            if isinstance(exc, asyncio.CancelledError):
                raise
            return False

    async def try_xray_hotswap_batch(
        self,
        items: list[tuple[ProxyRecord, dict]],
        probe_fn: Callable[[int, str, dict[str, str]], Awaitable[None]],
    ) -> bool:
        """
        تزریق پویای دسته Outbound روی یک هسته مقیم Xray از طریق `xray api ado/rmo`، اجرای `probe_fn` و حذف تمیز Outboundها.
        در صورت عدم پشتیبانی باینری یا خطای API، `False` برمی‌گرداند تا `HealthScanner` به حالت Batch استاندارد بیفتد.
        """
        if not self._xray_api_ready or self._xray_api_failed_once or not items or not self._slots:
            return False

        slot = await self._slot_queue.get()
        slot.in_use = True
        added_tags: list[str] = []
        ado_succeeded = False
        try:
            if not self._started or slot not in self._slots:
                return False
            if not await self._ensure_xray_slot_process(slot):
                self._xray_api_failed_once = True
                return False
            if len(items) > slot.slot_capacity:
                return False

            slot_user_by_hash: dict[str, str] = {}
            swapped_obs: list[dict] = []
            for idx, (rec, ob) in enumerate(items):
                s_tag = f"slot_{idx}"
                ob_copy = dict(ob)
                ob_copy["tag"] = s_tag
                swapped_obs.append(ob_copy)
                slot_user_by_hash[rec.canonical_hash] = s_tag
                added_tags.append(s_tag)

            add_payload = orjson.dumps({"outbounds": swapped_obs})
            if not await self._run_xray_api_cmd(slot.api_port, "ado", add_payload):
                self._xray_api_failed_once = True
                return False
            ado_succeeded = True

            await probe_fn(slot.proxy_port, slot.auth_password, slot_user_by_hash)
            self._hotswap_batches_served += 1
            return True
        finally:
            slot.in_use = False
            if ado_succeeded and added_tags and slot.handle is not None:
                removed_ok = False
                try:
                    if bool(getattr(self._config, "enable_grpc_native_hotswap", True)):
                        if slot.grpc_client is None:
                            slot.grpc_client = XrayGrpcH2Client("127.0.0.1", slot.api_port)
                        removed_ok = await slot.grpc_client.remove_outbounds(added_tags, timeout=2.5)
                        if removed_ok:
                            self._grpc_native_calls += 1
                    if not removed_ok:
                        removed_ok = await self._run_xray_api_cmd(slot.api_port, "rmo", None, extra_args=tuple(added_tags))
                except asyncio.CancelledError:
                    # روی لغو اضطراری، اسلات را بازیافت کن تا آلوده نماند و CancelledError را حفظ کن
                    proc_c = slot.handle.process if slot.handle is not None else None
                    slot.handle = None
                    if proc_c is not None:
                        try:
                            if proc_c.returncode is None:
                                proc_c.kill()
                        except Exception:
                            pass
                        get_windows_job_guard().unassign_pid(proc_c.pid)
                    raise
                except Exception:
                    removed_ok = False
                if not removed_ok and slot.handle is not None:
                    # اگر حذف Outboundهای تزریق‌شده شکست خورد، اسلات را بازیافت کن تا دسته بعدی آلوده نشود
                    proc_d = slot.handle.process
                    slot.handle = None
                    if slot.grpc_client is not None:
                        try:
                            await slot.grpc_client.close()
                        except Exception:
                            pass
                        slot.grpc_client = None
                    if proc_d is not None:
                        try:
                            await terminate_process_cleanly(proc_d)
                        finally:
                            get_windows_job_guard().unassign_pid(proc_d.pid)
            if self._started and slot in self._slots:
                await self._slot_queue.put(slot)

    async def run_singbox_clash_precheck(
        self,
        items: list[tuple[ProxyRecord, dict]],
        *,
        timeout_ms: int = 3500,
    ) -> dict[str, float] | None:
        """
        پیش‌تست فوق‌سریع دسته‌ای sing-box (تا ۶۴ پراکسی در ۱ پروسه مقیم با Clash API `/proxies/{tag}/delay`):
        خروجی: دیکشنری `{canonical_hash: delay_ms}` برای پراکسی‌های پاسخ‌گو، یا `None` در صورت نبود باینری.
        """
        if not self._sb_clash_ready or not items or not self._config.singbox_bin.is_file():
            return None
        from cores.singbox_runner import SingBoxRunner

        if not isinstance(self._singbox_runner, SingBoxRunner):
            return None

        async with self._port_pool.lease() as p_lease, self._port_pool.lease() as a_lease:
            pw = secrets.token_hex(6)
            cfg_bytes = self.build_singbox_clash_api_config(
                items, proxy_port=p_lease.port, api_port=a_lease.port, auth_password=pw
            )
            tmp_path = self._singbox_runner._write_temp_config(cfg_bytes, f"clash_{a_lease.port}")
            proc: asyncio.subprocess.Process | None = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    str(self._config.singbox_bin),
                    "run",
                    "-c",
                    str(tmp_path),
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    env=build_go_runtime_env(self._config),
                    creationflags=build_subprocess_creationflags(self._config.below_normal_core_priority),
                )
                get_windows_job_guard().assign_pid(proc.pid)
                # پورت Clash API پاسخ 407 پراکسی برنمی‌گرداند؛ بررسی TCP آماده کافی و صحیح است
                if not await wait_local_port_ready(
                    a_lease.port,
                    proc,
                    timeout=min(6.0, self._config.core_startup_timeout_sec),
                    expect_http_407=False,
                ):
                    return None

                sem = asyncio.Semaphore(min(24, len(items)))
                alive_delays: dict[str, float] = {}

                async def _one(rec: ProxyRecord) -> None:
                    async with sem:
                        d = await self.probe_singbox_clash_delay(
                            api_port=a_lease.port,
                            secret=pw,
                            outbound_tag=rec.outbound_tag,
                            timeout_ms=timeout_ms,
                        )
                        if d is not None:
                            alive_delays[rec.canonical_hash] = d

                await gather_or_cancel([asyncio.create_task(_one(r)) for r, _ in items])
                self._clash_prechecked_count += len(items)
                self._hotswap_batches_served += 1
                return alive_delays
            except Exception:
                return None
            finally:
                if proc is not None:
                    try:
                        await terminate_process_cleanly(proc)
                    finally:
                        get_windows_job_guard().unassign_pid(proc.pid)
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    async def prewarm_all_slots(self) -> int:
        """پیش‌گرمایش موازی تمام اسلات‌های مقیم Xray پیش از شروع دسته‌ها جهت کاهش سربار ویندوز دیفندر (v86)."""
        if not self._slots:
            return 0
        results = await asyncio.gather(
            *(self._ensure_xray_slot_process(s) for s in self._slots),
            return_exceptions=True,
        )
        ready_n = sum(1 for r in results if r is True)
        self._prewarmed_slots = ready_n
        return ready_n

    def stats(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "xray_slots": len(self._slots),
            "prewarmed_slots": self._prewarmed_slots,
            "hotswap_batches_served": self._hotswap_batches_served,
            "grpc_native_calls": self._grpc_native_calls,
            "clash_prechecked_count": self._clash_prechecked_count,
        }

    async def start(self, *, pool_size: int = 2, prewarm: bool | None = None) -> bool:
        """راه‌اندازی استخر هسته‌های مقیم با بررسی توان واقعی باینری‌ها."""
        async with self._lock:
            if self._started:
                return self.active
            self._started = True
            xr_ok = self._xray_runner is not None and self._xray_runner.is_available()
            sb_ok = self._singbox_runner is not None and self._singbox_runner.is_available()
            self._sb_clash_ready = bool(sb_ok)
            if xr_ok:
                target_n = max(1, min(4 if self._config.is_android else 8, int(pool_size)))
                for i in range(target_n):
                    p_lease: CorePortLease | None = None
                    a_lease: CorePortLease | None = None
                    try:
                        p_lease = CorePortLease(self._port_pool, await self._port_pool.acquire())
                        a_lease = CorePortLease(self._port_pool, await self._port_pool.acquire())
                        pw = secrets.token_hex(6)
                        slot = ResidentWorkerSlot(
                            engine=CoreEngine.XRAY,
                            slot_id=i,
                            proxy_port=p_lease.port,
                            api_port=a_lease.port,
                            auth_password=pw,
                            proxy_lease=p_lease,
                            api_lease=a_lease,
                            slot_capacity=max(32, int(self._config.batch_size_per_core)),
                        )
                        self._slots.append(slot)
                        self._slot_queue.put_nowait(slot)
                    except Exception as exc:
                        if a_lease is not None:
                            await a_lease.release()
                        if p_lease is not None:
                            await p_lease.release()
                        _LOG.warning("ResidentCorePool slot %d allocation skipped: %s", i, exc)
                        break
                self._xray_api_ready = bool(self._slots)
                do_prewarm = bool(getattr(self._config, "enable_resident_prewarm", True)) if prewarm is None else bool(prewarm)
                if do_prewarm and self._slots and self._config.xray_bin.is_file():
                    await self.prewarm_all_slots()
            return self.active

    async def stop(self) -> None:
        """آزادسازی کامل تمام پروسه‌ها و پورت‌های اجاره‌شده استخر مقیم (صفر پروسه یتیم)."""
        async with self._lock:
            for slot in self._slots:
                if slot.grpc_client is not None:
                    try:
                        await slot.grpc_client.close()
                    except Exception:
                        pass
                    slot.grpc_client = None
                if slot.handle is not None:
                    proc_s = slot.handle.process
                    slot.handle = None
                    if proc_s is not None:
                        try:
                            await terminate_process_cleanly(proc_s)
                        except Exception:
                            pass
                        finally:
                            get_windows_job_guard().unassign_pid(proc_s.pid)
                for lease in (slot.proxy_lease, slot.api_lease):
                    if lease is not None:
                        try:
                            await lease.release()
                        except Exception:
                            pass
            self._slots.clear()
            while not self._slot_queue.empty():
                try:
                    self._slot_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
            self._started = False
            self._xray_api_ready = False
            self._sb_clash_ready = False
