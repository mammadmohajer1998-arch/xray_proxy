"""Async Dual-Core HealthScanner Orchestrator (Batch, Resident HotSwap & Streaming PriorityQueue).

Core routing/isolation/reaper live in scanner/health_core_mixin.py; probe outcome recording
and in-batch post-check live in scanner/health_outcomes_mixin.py; post-scan audit lives in
scanner/post_scan_auditor.py; primitives live in scanner/scanner_primitives.py.
"""
from __future__ import annotations

import asyncio
import itertools
import math
import secrets
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from config import AppConfig
from cores.base_runner import CoreConfigError, CoreRunnerBase, CoreStartupTimeoutError
from cores.singbox_runner import SingBoxRunner
from cores.xray_runner import XrayRunner
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
    TriageClass,
    build_failure_record,
)
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_core_mixin import HealthScannerCoreMixin
from scanner.health_outcomes_mixin import HealthScannerOutcomesMixin
from scanner.ip_prober import IpProber, ProbeOutcome, _make_basic_auth_header
from scanner.post_scan_auditor import PostScanAuditorMixin
from scanner.saturation_oracle import ClientSaturationOracle, collapse_cdn_clones, compute_cdn_backend_fingerprint
from scanner.scanner_primitives import (
    BatchScanOutput,
    LiveIspFastTracker,
    SpeedCheckResult,
    _BoundedLruSet,
    _MmapJsonReader,
)
from scanner.scheduler import _extract_ip_and_subnet, interleave_anti_hammering
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.async_helpers import cancel_and_drain, gather_or_cancel
from utils.port_pool import CorePortLease, PortPool, PortPoolExhausted
from utils.upstream import UPSTREAM_OUTBOUND_TAG, UpstreamProxy


class HealthScanner(HealthScannerCoreMixin, HealthScannerOutcomesMixin, PostScanAuditorMixin):
    """
    موتور اسکن ناهمگام نسخه v6:
    - ثبت مسیر دقیق در دیتابیس با مقادیر خوانای 'Iran' و 'Proxy'
    - ثبت علت کامل و متادیتای فنی هر پراکسی ناموفق در جدول scan_failures
    - حفظ علت خطای مستقیم روی ایران (iran_failure_reason) در حالت دووضعیتی
    - خواندن بدون سربار با mmap + ویرایش درجا + Streaming PriorityQueue + Per-Task Hard Cap
    """

    def __init__(
        self,
        config: AppConfig,
        db: SQLiteManager,
        live_exporter: LiveExporter,
        port_pool: PortPool,
        xray_runner: XrayRunner,
        singbox_runner: SingBoxRunner,
        host_ips: frozenset[str] = frozenset(),
        auto_tuner: Any = None,
        on_healthy_callback: Callable[[HealthyProxyRecord, Path | None], None] | None = None,
        ip_analyzer: Any = None,
        stop_check: Callable[[], tuple[bool, str]] | None = None,
        resident_pool: Any = None,
    ) -> None:
        self._config = config
        self._db = db
        self._live = live_exporter
        self._port_pool = port_pool
        self._xray_runner = xray_runner
        self._singbox_runner = singbox_runner
        # کش یک‌باره وضعیت در دسترس بودن هسته‌ها (حذف 2x stat به ازای هر رکورد و تضمین همگرایی با Workerهای Streaming)
        self._xray_available: bool = bool(xray_runner.is_available())
        self._singbox_available: bool = bool(singbox_runner.is_available())
        self._prober = IpProber(config, host_ips=host_ips)
        self._leak_guard_off = bool(config.reject_host_ip and not host_ips)
        self._doh_servers: tuple[str, ...] = config.doh_endpoints
        self._auto_tuner = auto_tuner
        self._on_healthy_callback = on_healthy_callback
        self._ip_analyzer = ip_analyzer
        self._stop_check = stop_check
        self._resident_pool = resident_pool
        # رفع C-2 و O-6: کلید کش مسمومیت مقید به کانتکست + سقف حافظه (کف ۱۰۰) برای کش‌های درون‌حافظه
        self._cache_max_entries: int = max(100, int(getattr(config, "scanner_cache_max_entries", 100_000)))
        self._poison_cache: dict[CoreEngine, _BoundedLruSet] = {
            CoreEngine.XRAY: _BoundedLruSet(self._cache_max_entries),
            CoreEngine.SINGBOX: _BoundedLruSet(self._cache_max_entries),
        }
        self._runtime_outbounds: OrderedDict[str, dict] = OrderedDict()
        # سمافورهای مشترک برای پس‌آزمون درون‌دسته (حفظ دقت Warm Ping و رعایت upstream_concurrency | رفع BUG-H4)
        self._in_batch_warm_sem = asyncio.Semaphore(max(4, config.warm_ping_concurrency))
        self._in_batch_dpi_sem = asyncio.Semaphore(max(10, config.anti_dpi_cut_concurrency))
        up_dpi_cap = max(2, int(getattr(config, "upstream_dpi_concurrency", 10)))
        self._in_batch_up_warm_sem = asyncio.Semaphore(max(4, min(10, config.warm_ping_concurrency, config.upstream_concurrency)))
        self._in_batch_up_dpi_sem = asyncio.Semaphore(max(2, min(up_dpi_cap, config.anti_dpi_cut_concurrency, config.upstream_concurrency)))
        # بهینه‌سازی v77: استخر ناهمگام بستن هسته‌ها و آزادسازی پورت (Async Core Reaper) با سقف ایمن برای ویندوز ۱۱ و اندروید ۱۶
        self._bg_reap_tasks: set[asyncio.Task[None]] = set()
        self._bg_reap_max: int = 2 if config.is_android else max(4, min(16, int(config.xray_instances)))
        self._bg_reap_dispatched: int = 0
        self._warm_stagger_seq: int = 0
        self._saturation_oracle = ClientSaturationOracle()
        self._saturation_requeued_hashes: set[str] = set()
        self._cdn_collapsed_count: int = 0
        self._raw_spliced_batches: int = 0
        self._keepalive_warm_hits: int = 0
        self._canary_task: asyncio.Task[None] | None = None

    async def _handle_port_pool_exhausted(
        self,
        *,
        items: list[tuple[ProxyRecord, dict]],
        pool_exc: RuntimeError,
        runner: CoreRunnerBase,
        rescue_pass: int,
        upstream: UpstreamProxy | None,
        scan_route: str,
        defer_failure_db_writes: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """مدیریت ایمن اشباع PortPool بدون متوقف کردن اسکن."""
        if rescue_pass == 0:
            output.rescue_timeout_queue.extend(rec for rec, _ in items)
            await report_progress(len(items), 0, len(items))
            return
        p_fails = [
            build_failure_record(
                rec,
                failure_stage=(
                    FailureStage.UPSTREAM_FAILED.value
                    if upstream is not None
                    else FailureStage.CORE_ERROR.value
                ),
                triage_reason="port_pool_exhausted",
                attempts=rescue_pass + 1,
                last_error=str(pool_exc),
                scan_route=scan_route,
                core_engine_override=runner.engine.value,
            )
            for rec, _ in items
        ]
        output.hard_failures.extend(p_fails)
        output.failed_source_proxies.extend(rec for rec, _ in items)
        if not defer_failure_db_writes:
            await self._db.add_failures_bulk(p_fails)
        await report_progress(len(items), 0, 0)

    async def _await_probes_with_watchdog(
        self,
        *,
        probe_tasks: list[asyncio.Task],
        task_state: dict[str, str],
        task_started_at: dict[str, float],
        get_last_progress_ts: Callable[[], float],
        stall_limit: float,
        hard_cap: float,
    ) -> bool:
        """انتظار برای اتمام پروب‌های یک دسته همراه با Stall Watchdog مبتنی بر پیشرفت واقعی."""
        pending_set: set[asyncio.Task] = set(probe_tasks)
        first_task_exc: BaseException | None = None
        while pending_set:
            done_now, pending_set = await asyncio.wait(pending_set, timeout=1.0)
            for dt in done_now:
                if not dt.cancelled():
                    exc = dt.exception()
                    if exc is not None and first_task_exc is None:
                        first_task_exc = exc
            if first_task_exc is not None:
                raise first_task_exc
            if not pending_set:
                return False
            now = time.monotonic()
            if (now - get_last_progress_ts()) >= stall_limit:
                has_stuck_started = any(
                    task_state.get(h) == "started" and (now - ts) >= (hard_cap + 4.0)
                    for h, ts in task_started_at.items()
                )
                if has_stuck_started:
                    return True
        return False

    async def _handle_batch_stall(
        self,
        *,
        probe_tasks: list[asyncio.Task],
        valid_items: list[tuple[ProxyRecord, dict]],
        completed_hashes: set[str],
        task_state: dict[str, str],
        runner: CoreRunnerBase,
        rescue_pass: int,
        upstream: UpstreamProxy | None,
        scan_route: str,
        stall_limit: float,
        defer_failure_db_writes: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """قطع پروب‌های معلق پس از فعال شدن Watchdog و تفکیک موارد waiting (بازاجرا) از stuck_started."""
        output.stuck_batches_rescued += 1
        for t in probe_tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*probe_tasks, return_exceptions=True)

        waiting_recs = [
            rec for rec, _ in valid_items
            if rec.canonical_hash not in completed_hashes and task_state.get(rec.canonical_hash) == "waiting"
        ]
        stuck_started_recs = [
            rec for rec, _ in valid_items
            if rec.canonical_hash not in completed_hashes and task_state.get(rec.canonical_hash) == "started"
        ]
        if waiting_recs:
            output.unstarted_requeue.extend(waiting_recs)
        if not stuck_started_recs:
            return
        if rescue_pass == 0:
            output.rescue_timeout_queue.extend(stuck_started_recs)
            await report_progress(len(stuck_started_recs), 0, len(stuck_started_recs))
            return
        wd_fails: list[ScanFailureRecord] = []
        for rec in stuck_started_recs:
            if scan_route == ScanRoute.IRAN.value:
                rec.iran_failure_reason = f"batch_watchdog_stall_{stall_limit:.1f}s"
            wd_fails.append(
                build_failure_record(
                    rec,
                    failure_stage=(
                        FailureStage.UPSTREAM_FAILED.value
                        if upstream is not None
                        else FailureStage.RESCUE_TIMEOUT.value
                    ),
                    triage_reason="batch_watchdog_timeout",
                    attempts=rescue_pass + 1,
                    last_error=f"stuck_transport_watchdog_{stall_limit:.1f}s",
                    scan_route=scan_route,
                    core_engine_override=runner.engine.value,
                )
            )
            output.failed_source_proxies.append(rec)
        output.hard_failures.extend(wd_fails)
        if not defer_failure_db_writes:
            await self._db.add_failures_bulk(wd_fails)
        await report_progress(len(stuck_started_recs), 0, 0)

    async def _handle_batch_exception(
        self,
        *,
        batch_exc: BaseException,
        valid_items: list[tuple[ProxyRecord, dict]],
        completed_hashes: set[str],
        runner: CoreRunnerBase,
        rescue_pass: int,
        upstream: UpstreamProxy | None,
        scan_route: str,
        defer_failure_db_writes: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """ثبت یا هدایت رکوردهای ناتمام یک دسته هنگام خطای راه‌اندازی/اجرای هسته."""
        unfinished = [rec for rec, _ in valid_items if rec.canonical_hash not in completed_hashes]
        if not unfinished:
            return
        if rescue_pass == 0:
            output.rescue_timeout_queue.extend(unfinished)
            await report_progress(len(unfinished), 0, len(unfinished))
            return
        fails: list[ScanFailureRecord] = []
        for rec in unfinished:
            if scan_route == ScanRoute.IRAN.value:
                rec.iran_failure_reason = f"core_error: {batch_exc}"
            fails.append(
                build_failure_record(
                    rec,
                    failure_stage=(
                        FailureStage.UPSTREAM_FAILED.value
                        if upstream is not None
                        else FailureStage.CORE_ERROR.value
                    ),
                    triage_reason="core_start_failed",
                    attempts=rescue_pass + 1,
                    last_error=str(batch_exc),
                    scan_route=scan_route,
                    core_engine_override=runner.engine.value,
                )
            )
            output.failed_source_proxies.append(rec)
        output.hard_failures.extend(fails)
        if not defer_failure_db_writes:
            await self._db.add_failures_bulk(fails)
        await report_progress(len(unfinished), 0, 0)

    async def _try_execute_resident_hotswap(
        self,
        *,
        runner: CoreRunnerBase,
        items: list[tuple[ProxyRecord, dict]],
        raw_splice_items: list[tuple[ProxyRecord, bytes]] | None,
        prepared_ob_by_hash: dict[str, dict],
        pinned_certs: dict[str, str] | None,
        timeout_sec: float,
        limiter: AdaptiveConcurrencyLimiter,
        rescue_pass: int,
        use_rescue_targets: bool,
        scan_route: str,
        defer_failure_db_writes: bool,
        run_in_batch_post_check: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> bool:
        """
        تلاش برای اجرای دسته روی استخر مقیم ResidentCorePool (Xray Hot-Swap API) بدون Spawn پروسه:
        - در صورت وجود raw_splice_items (مسیر خام)، دیکشنری واقعی Outboundها پیش از ارسال به xray api ado دیکد می‌شود.
        - اگر باینری پشتیبانی نکند یا خطایی رخ دهد، False برمی‌گرداند تا دسته ایمن به مسیر Batch استاندارد برود.
        """
        hs_items = items
        if raw_splice_items is not None:
            decoded_items: list[tuple[ProxyRecord, dict]] = []
            for rec, raw_b in raw_splice_items:
                try:
                    ob_d = orjson.loads(raw_b)
                    decoded_items.append((rec, ob_d))
                    prepared_ob_by_hash[rec.canonical_hash] = ob_d
                except Exception:
                    return False
            hs_items = decoded_items

        is_chained_hs = scan_route == ScanRoute.IRAN_CLEAN_CF.value
        probe_budget_hs = self._prober.compute_probe_budget(
            timeout_sec, use_rescue_targets=use_rescue_targets, is_chained=is_chained_hs
        )
        hard_cap_hs = probe_budget_hs + 2.5
        hs_db_fails: list[ScanFailureRecord] = []
        hs_alive: list[ProxyRecord] = []
        hs_state: dict[str, str] = {rec.canonical_hash: "waiting" for rec, _ in hs_items}
        hs_done: set[str] = set()
        hs_warm_up: list[tuple[float, str]] = []
        hs_dpi_up: list[tuple[float | None, int | None, str, str]] = []
        hs_post_tasks: list[asyncio.Task[None]] = []
        hs_post_started: set[str] = set()
        hs_do_warm = run_in_batch_post_check and self._config.enable_warm_ping
        hs_do_dpi = run_in_batch_post_check and self._config.enable_anti_dpi_cut_check
        hs_do_post = bool(hs_do_warm or hs_do_dpi)

        async def _probe_on_resident(r_port: int, r_pw: str, slot_map: dict[str, str]) -> None:
            class _ResHandleProxy:
                __slots__ = ("port", "auth_password")
                def __init__(self, p: int, pw: str) -> None:
                    self.port = p
                    self.auth_password = pw

            res_handle = _ResHandleProxy(r_port, r_pw)

            async def _hs_post_one(rec_a: ProxyRecord) -> None:
                s_user = slot_map[rec_a.canonical_hash]
                auth_h = _make_basic_auth_header(s_user, r_pw)
                try:
                    await self._probe_single_post_check(
                        rec=rec_a,
                        handle=res_handle,
                        auth_header=auth_h,
                        do_warm=hs_do_warm,
                        do_dpi=hs_do_dpi,
                        warm_sem=self._in_batch_warm_sem,
                        dpi_sem=self._in_batch_dpi_sem,
                        res=output.post_check_result,
                        warm_updates=hs_warm_up,
                        dpi_updates=hs_dpi_up,
                        username_override=s_user,
                    )
                    output.post_checked_hashes.add(rec_a.canonical_hash)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    output.post_check_result.indeterminate_hashes.add(rec_a.canonical_hash)

            async def _one_hs(rec: ProxyRecord) -> None:
                s_user = slot_map[rec.canonical_hash]
                auth_h = _make_basic_auth_header(s_user, r_pw)
                async with limiter.slot():
                    hs_state[rec.canonical_hash] = "started"
                    try:
                        outcome = await asyncio.wait_for(
                            self._prober.probe_proxy(
                                port=r_port,
                                username=s_user,
                                password=r_pw,
                                record=rec,
                                timeout_sec=timeout_sec,
                                during_congestion=limiter.in_congestion,
                                use_rescue_targets=use_rescue_targets,
                                is_chained=is_chained_hs,
                                total_budget_sec=probe_budget_hs,
                                auth_header=auth_h,
                            ),
                            timeout=hard_cap_hs,
                        )
                    except asyncio.TimeoutError:
                        outcome = ProbeOutcome(triage=TriageClass.AMBIGUOUS_TIMEOUT, error_message="hard_cap_timeout")
                    except asyncio.CancelledError:
                        raise
                    except Exception as p_exc:
                        outcome = ProbeOutcome(
                            triage=TriageClass.AMBIGUOUS_TIMEOUT,
                            error_message=f"probe_unexpected_{type(p_exc).__name__}",
                        )
                await self._handle_probe_outcome(
                    rec=rec,
                    outcome=outcome,
                    runner=runner,
                    limiter=limiter,
                    rescue_pass=rescue_pass,
                    upstream=None,
                    scan_route=scan_route,
                    defer_failure_db_writes=defer_failure_db_writes,
                    pinned_certs=pinned_certs,
                    finalmask_tcp=None,
                    finalmask_udp=None,
                    prepared_ob_by_hash=prepared_ob_by_hash,
                    output=output,
                    batch_alive_recs=hs_alive,
                    batch_db_failures=hs_db_fails,
                    task_state=hs_state,
                    completed_hashes=hs_done,
                    report_progress=report_progress,
                )
                if hs_do_post and outcome.triage == TriageClass.ALIVE and rec.canonical_hash not in hs_post_started:
                    hs_post_started.add(rec.canonical_hash)
                    hs_post_tasks.append(asyncio.create_task(_hs_post_one(rec)))
                hs_state[rec.canonical_hash] = "done"
                hs_done.add(rec.canonical_hash)

            try:
                await gather_or_cancel([asyncio.create_task(_one_hs(rec)) for rec, _ in hs_items])
            finally:
                await self._await_and_flush_in_batch_post_checks(
                    post_tasks=hs_post_tasks,
                    alive_recs=hs_alive,
                    warm_updates=hs_warm_up,
                    dpi_updates=hs_dpi_up,
                    output=output,
                )

        try:
            served_by_hotswap = await self._resident_pool.try_xray_hotswap_batch(hs_items, _probe_on_resident)
        except asyncio.CancelledError:
            raise
        except Exception:
            served_by_hotswap = False

        if served_by_hotswap and hs_db_fails:
            try:
                await self._db.add_failures_bulk(hs_db_fails)
            except Exception:
                output.db_write_errors += 1
        return bool(served_by_hotswap)

    async def _execute_single_batch(
        self,
        *,
        runner: CoreRunnerBase,
        batch: list[ProxyRecord],
        reader: _MmapJsonReader,
        override_outbounds: dict[str, dict],
        pinned_certs: dict[str, str] | None,
        timeout_sec: float,
        limiter: AdaptiveConcurrencyLimiter,
        rescue_pass: int,
        use_rescue_targets: bool,
        upstream: UpstreamProxy | None,
        scan_route: str,
        defer_failure_db_writes: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
        address_overrides: dict[str, tuple[str, int | None]] | None = None,
        finalmask_tcp: dict | None = None,
        finalmask_udp: dict | None = None,
        utls_fp_override: str | None = None,
        utls_fp_overrides: dict[str, str] | None = None,
        alpn_overrides: dict[str, str] | None = None,
        run_in_batch_post_check: bool = False,
        async_reap: bool = False,
        handshake_timeout_sec_override: int | None = None,
    ) -> None:
        batch_ctx_key = (
            f"rt={scan_route}"
            f"|udp={int(any(r.transport_layer == TransportLayer.UDP for r in batch))}"
            f"|dns={int(any(not r.resolved_ip for r in batch))}"
            f"|up={int(upstream is not None)}"
            f"|fm={int(finalmask_tcp is not None or finalmask_udp is not None)}"
            f"|addr={int(bool(address_overrides))}"
            f"|pin={int(bool(pinned_certs))}"
            f"|fp={utls_fp_override or ('map' if utls_fp_overrides else '-')}"
            f"|alpn={'map' if alpn_overrides else '-'}"
        )
        clean_batch = await self._filter_cached_poisons(
            runner=runner,
            batch=batch,
            batch_ctx_key=batch_ctx_key,
            scan_route=scan_route,
            defer_failure_db_writes=defer_failure_db_writes,
            output=output,
            report_progress=report_progress,
        )
        if not clean_batch:
            return

        use_raw_splice = self._can_raw_splice_batch(
            runner=runner,
            batch=clean_batch,
            override_outbounds=override_outbounds,
            pinned_certs=pinned_certs,
            upstream=upstream,
            address_overrides=address_overrides,
            finalmask_tcp=finalmask_tcp,
            finalmask_udp=finalmask_udp,
            utls_fp_override=utls_fp_override,
            utls_fp_overrides=utls_fp_overrides,
            alpn_overrides=alpn_overrides,
        )
        raw_splice_items: list[tuple[ProxyRecord, bytes]] | None = None
        if use_raw_splice:
            raw_splice_items = [(r, reader.read_outbound_bytes(r)) for r in clean_batch]
            items = [(r, {}) for r, _ in raw_splice_items]
            build_failures = []
            prepared_ob_by_hash: dict[str, dict] = {}
        else:
            items, build_failures = self._build_items_from_mmap(
                reader,
                clean_batch,
                override_outbounds,
                pinned_certs,
                upstream=upstream,
                address_overrides=address_overrides,
                finalmask_tcp=finalmask_tcp,
                finalmask_udp=finalmask_udp,
                utls_fp_override=utls_fp_override,
                utls_fp_overrides=utls_fp_overrides,
                alpn_overrides=alpn_overrides,
                scan_route=scan_route,
            )
            if build_failures:
                output.hard_failures.extend(build_failures)
                if not defer_failure_db_writes:
                    try:
                        await self._db.add_failures_bulk(build_failures)
                    except Exception:
                        output.db_write_errors += 1
                await report_progress(len(build_failures), 0, 0)
            if not items:
                return
            prepared_ob_by_hash = {rec.canonical_hash: ob for rec, ob in items}

        if self._is_resident_hotswap_eligible(
            runner=runner,
            batch_len=len(items),
            upstream=upstream,
            finalmask_tcp=finalmask_tcp,
            finalmask_udp=finalmask_udp,
        ):
            if await self._try_execute_resident_hotswap(
                runner=runner,
                items=items,
                raw_splice_items=raw_splice_items,
                prepared_ob_by_hash=prepared_ob_by_hash,
                pinned_certs=pinned_certs,
                timeout_sec=timeout_sec,
                limiter=limiter,
                rescue_pass=rescue_pass,
                use_rescue_targets=use_rescue_targets,
                scan_route=scan_route,
                defer_failure_db_writes=defer_failure_db_writes,
                run_in_batch_post_check=run_in_batch_post_check,
                output=output,
                report_progress=report_progress,
            ):
                return

        try:
            lease_cm = self._port_pool.lease()
            port_lease = await lease_cm.__aenter__()
        except PortPoolExhausted as pool_exc:
            await self._handle_port_pool_exhausted(
                items=items,
                pool_exc=pool_exc,
                runner=runner,
                rescue_pass=rescue_pass,
                upstream=upstream,
                scan_route=scan_route,
                defer_failure_db_writes=defer_failure_db_writes,
                output=output,
                report_progress=report_progress,
            )
            return

        auth_pass = secrets.token_hex(6)
        valid_items = items
        handle = None
        is_chained = upstream is not None or scan_route == ScanRoute.IRAN_CLEAN_CF.value
        probe_budget = self._prober.compute_probe_budget(
            timeout_sec, use_rescue_targets=use_rescue_targets, is_chained=is_chained
        )
        hard_cap = probe_budget + 2.5
        completed_hashes: set[str] = set()
        probe_tasks: list[asyncio.Task] = []
        post_tasks: list[asyncio.Task] = []
        batch_db_failures: list[ScanFailureRecord] = []

        dyn_hs_sec = self._compute_xray_handshake_sec(
            timeout_sec=timeout_sec,
            rescue_pass=rescue_pass,
            upstream=upstream,
            finalmask_tcp=finalmask_tcp,
            finalmask_udp=finalmask_udp,
            handshake_timeout_sec_override=handshake_timeout_sec_override,
        )
        try:
            if raw_splice_items is not None and isinstance(runner, XrayRunner):
                has_udp_raw = any(r.transport_layer == TransportLayer.UDP for r, _ in raw_splice_items)
                try:
                    handle = await runner.start_batch_raw(
                        raw_splice_items,
                        port_lease.port,
                        auth_pass,
                        has_udp_raw,
                        upstream=upstream,
                        doh_servers=self._doh_servers,
                        handshake_timeout_sec=dyn_hs_sec,
                    )
                    self._raw_spliced_batches += 1
                    valid_items = items
                except (CoreConfigError, CoreStartupTimeoutError):
                    # در صورت خطای کانفیگ/تایم‌اوت روی مسیر خام، Parse کامل انجام و به مسیر ایزوله‌سازی استاندارد می‌رویم
                    raw_splice_items = None
                    items, _ = self._build_items_from_mmap(
                        reader, clean_batch, override_outbounds, pinned_certs,
                        upstream=upstream, address_overrides=address_overrides,
                        finalmask_tcp=finalmask_tcp, finalmask_udp=finalmask_udp,
                        utls_fp_override=utls_fp_override, utls_fp_overrides=utls_fp_overrides,
                        alpn_overrides=alpn_overrides,
                        scan_route=scan_route,
                    )
                    prepared_ob_by_hash.update({rec.canonical_hash: ob for rec, ob in items})
                    handle, valid_items = await self._start_batch_with_isolation(
                        runner=runner,
                        items=items,
                        port_lease=port_lease,
                        auth_pass=auth_pass,
                        upstream=upstream,
                        defer_failure_db_writes=defer_failure_db_writes,
                        batch_ctx_key=batch_ctx_key,
                        output=output,
                        report_progress=report_progress,
                        handshake_timeout_sec=dyn_hs_sec,
                        scan_route=scan_route,
                    )
            else:
                handle, valid_items = await self._start_batch_with_isolation(
                    runner=runner,
                    items=items,
                    port_lease=port_lease,
                    auth_pass=auth_pass,
                    upstream=upstream,
                    defer_failure_db_writes=defer_failure_db_writes,
                    batch_ctx_key=batch_ctx_key,
                    output=output,
                    report_progress=report_progress,
                    handshake_timeout_sec=dyn_hs_sec,
                    scan_route=scan_route,
                )
            if handle is None or not valid_items:
                return

            task_state: dict[str, str] = {rec.canonical_hash: "waiting" for rec, _ in valid_items}
            batch_alive_recs: list[ProxyRecord] = []
            batch_auth_headers: dict[str, str] = {
                rec.canonical_hash: _make_basic_auth_header(rec.outbound_tag, handle.auth_password)
                for rec, _ in valid_items
            }
            task_started_at: dict[str, float] = {}
            batch_window_start_ts = time.monotonic()
            last_progress_ts = batch_window_start_ts
            raw_bytes_by_hash: dict[str, bytes] = (
                {rec.canonical_hash: rb for rec, rb in raw_splice_items} if raw_splice_items is not None else {}
            )
            batch_timeout_recs: list[ProxyRecord] = []

            # v70 Zero-Wait Pipelining: شروع فوری Warm Ping + 64KB Anti-DPI-Cut به محض زنده شدن هر نود (هم‌زمان با تایم‌اوت نودهای کند/مرده دسته!)
            do_early_post = bool(
                run_in_batch_post_check
                and handle is not None
                and (self._config.enable_warm_ping or self._config.enable_anti_dpi_cut_check)
            )
            early_warm_up: list[tuple[float, str]] = []
            early_dpi_up: list[tuple[float | None, int | None, str, str]] = []
            early_post_started: set[str] = set()
            w_sem_ib = self._in_batch_up_warm_sem if upstream is not None else self._in_batch_warm_sem
            d_sem_ib = self._in_batch_up_dpi_sem if upstream is not None else self._in_batch_dpi_sem

            ka_warm_done: set[str] = set()
            prober_is_native = type(self._prober).probe_proxy is getattr(self._prober.probe_proxy, "__func__", None)
            use_ka_warm_in_probe = (
                bool(getattr(self._config, "enable_keepalive_warm_ping", True))
                and do_early_post
                and self._config.enable_warm_ping
                and rescue_pass == 0
                and not use_rescue_targets
                and prober_is_native
            )

            async def _early_post_one(rec_a: ProxyRecord) -> None:
                need_warm_here = self._config.enable_warm_ping and (rec_a.canonical_hash not in ka_warm_done)
                if need_warm_here or self._config.enable_anti_dpi_cut_check:
                    await self._probe_single_post_check(
                        rec=rec_a,
                        handle=handle,
                        auth_header=batch_auth_headers.get(rec_a.canonical_hash),
                        do_warm=need_warm_here,
                        do_dpi=self._config.enable_anti_dpi_cut_check,
                        warm_sem=w_sem_ib,
                        dpi_sem=d_sem_ib,
                        res=output.post_check_result,
                        warm_updates=early_warm_up,
                        dpi_updates=early_dpi_up,
                    )
                output.post_checked_hashes.add(rec_a.canonical_hash)

            async def _probe_one(rec: ProxyRecord) -> None:
                nonlocal last_progress_ts
                async with limiter.slot():
                    task_state[rec.canonical_hash] = "started"
                    task_started_at[rec.canonical_hash] = time.monotonic()
                    try:
                        outcome = None
                        if use_ka_warm_in_probe and not self._prober._is_cf_node_for_probe(rec):
                            outcome = await asyncio.wait_for(
                                self._prober.probe_trace_and_warm_ping_keepalive(
                                    port=handle.port,
                                    username=rec.outbound_tag,
                                    password=handle.auth_password,
                                    record=rec,
                                    timeout_sec=min(timeout_sec, probe_budget),
                                    warm_samples=min(2, max(1, int(self._config.warm_ping_samples))),
                                    auth_header=batch_auth_headers.get(rec.canonical_hash),
                                ),
                                timeout=hard_cap,
                            )
                            if outcome is not None and outcome.triage == TriageClass.ALIVE and outcome.warm_ping_ms is not None:
                                ka_warm_done.add(rec.canonical_hash)
                                self._keepalive_warm_hits += 1
                                early_warm_up.append((outcome.warm_ping_ms, rec.canonical_hash))
                        if outcome is None:
                            outcome = await asyncio.wait_for(
                                self._prober.probe_proxy(
                                    port=handle.port,
                                    username=rec.outbound_tag,
                                    password=handle.auth_password,
                                    record=rec,
                                    timeout_sec=timeout_sec,
                                    during_congestion=limiter.in_congestion,
                                    use_rescue_targets=use_rescue_targets,
                                    is_chained=is_chained,
                                    total_budget_sec=probe_budget,
                                    auth_header=batch_auth_headers.get(rec.canonical_hash),
                                ),
                                timeout=hard_cap,
                            )
                    except asyncio.TimeoutError:
                        outcome = ProbeOutcome(triage=TriageClass.AMBIGUOUS_TIMEOUT, error_message="hard_cap_timeout")
                    except asyncio.CancelledError:
                        raise
                    except Exception as probe_exc:
                        outcome = ProbeOutcome(
                            triage=TriageClass.AMBIGUOUS_TIMEOUT,
                            error_message=f"probe_unexpected_{type(probe_exc).__name__}",
                        )

                if outcome.triage == TriageClass.ALIVE and raw_bytes_by_hash and rec.canonical_hash not in prepared_ob_by_hash:
                    rb_alive = raw_bytes_by_hash.get(rec.canonical_hash)
                    if rb_alive is not None:
                        try:
                            prepared_ob_by_hash[rec.canonical_hash] = orjson.loads(rb_alive)
                        except Exception:
                            pass
                elif outcome.triage in {TriageClass.AMBIGUOUS_TIMEOUT, TriageClass.LOCAL_CONGESTION}:
                    batch_timeout_recs.append(rec)
                await self._handle_probe_outcome(
                    rec=rec,
                    outcome=outcome,
                    runner=runner,
                    limiter=limiter,
                    rescue_pass=rescue_pass,
                    upstream=upstream,
                    scan_route=scan_route,
                    defer_failure_db_writes=defer_failure_db_writes,
                    pinned_certs=pinned_certs,
                    finalmask_tcp=finalmask_tcp,
                    finalmask_udp=finalmask_udp,
                    prepared_ob_by_hash=prepared_ob_by_hash,
                    output=output,
                    batch_alive_recs=batch_alive_recs,
                    batch_db_failures=batch_db_failures,
                    task_state=task_state,
                    completed_hashes=completed_hashes,
                    report_progress=report_progress,
                )
                if do_early_post and outcome.triage == TriageClass.ALIVE and rec.canonical_hash not in early_post_started:
                    early_post_started.add(rec.canonical_hash)
                    post_tasks.append(asyncio.create_task(_early_post_one(rec)))
                task_state[rec.canonical_hash] = "done"
                completed_hashes.add(rec.canonical_hash)
                last_progress_ts = time.monotonic()

            stall_limit = max(self._config.batch_watchdog_min_sec, hard_cap + 6.0)
            probe_tasks = [asyncio.create_task(_probe_one(rec)) for rec, _ in valid_items]
            stalled_triggered = await self._await_probes_with_watchdog(
                probe_tasks=probe_tasks,
                task_state=task_state,
                task_started_at=task_started_at,
                get_last_progress_ts=lambda: last_progress_ts,
                stall_limit=stall_limit,
                hard_cap=hard_cap,
            )

            if (
                not stalled_triggered
                and batch_timeout_recs
                and rescue_pass > 0
                and bool(getattr(self._config, "enable_saturation_oracle", True))
                and self._saturation_oracle.was_saturated_during(batch_window_start_ts, time.monotonic())
            ):
                sat_rescue: list[ProxyRecord] = []
                for tr_rec in batch_timeout_recs:
                    if tr_rec.canonical_hash not in self._saturation_requeued_hashes:
                        self._saturation_requeued_hashes.add(tr_rec.canonical_hash)
                        sat_rescue.append(tr_rec)
                if sat_rescue:
                    sat_hashes = {r.canonical_hash for r in sat_rescue}
                    output.unstarted_requeue.extend(sat_rescue)
                    output.failed_source_proxies = [r for r in output.failed_source_proxies if r.canonical_hash not in sat_hashes]
                    output.hard_failures = [f for f in output.hard_failures if f.canonical_hash not in sat_hashes]
                    batch_db_failures[:] = [f for f in batch_db_failures if f.canonical_hash not in sat_hashes]

            if stalled_triggered:
                await self._handle_batch_stall(
                    probe_tasks=probe_tasks,
                    valid_items=valid_items,
                    completed_hashes=completed_hashes,
                    task_state=task_state,
                    runner=runner,
                    rescue_pass=rescue_pass,
                    upstream=upstream,
                    scan_route=scan_route,
                    stall_limit=stall_limit,
                    defer_failure_db_writes=defer_failure_db_writes,
                    output=output,
                    report_progress=report_progress,
                )
            elif run_in_batch_post_check and batch_alive_recs and handle is not None:
                # تکمیل تسک‌های پس‌آزمون زودهنگام (Early-Overlapped) + هر نود سالمی که هنوز استارت نخورده
                remaining_for_post = [r for r in batch_alive_recs if r.canonical_hash not in early_post_started]
                for rem_r in remaining_for_post:
                    early_post_started.add(rem_r.canonical_hash)
                    post_tasks.append(asyncio.create_task(_early_post_one(rem_r)))
                if post_tasks or early_warm_up or early_dpi_up:
                    await self._await_and_flush_in_batch_post_checks(
                        post_tasks=post_tasks,
                        alive_recs=batch_alive_recs,
                        warm_updates=early_warm_up,
                        dpi_updates=early_dpi_up,
                        output=output,
                    )

        except BaseException as batch_exc:
            await cancel_and_drain(probe_tasks)
            if isinstance(batch_exc, asyncio.CancelledError):
                raise
            await self._handle_batch_exception(
                batch_exc=batch_exc,
                valid_items=valid_items,
                completed_hashes=completed_hashes,
                runner=runner,
                rescue_pass=rescue_pass,
                upstream=upstream,
                scan_route=scan_route,
                defer_failure_db_writes=defer_failure_db_writes,
                output=output,
                report_progress=report_progress,
            )
        finally:
            try:
                await cancel_and_drain((*probe_tasks, *post_tasks))
            finally:
                if batch_db_failures:
                    try:
                        await self._db.add_failures_bulk(batch_db_failures)
                    except Exception:
                        output.db_write_errors += 1
                reap_task = self._schedule_core_reap(
                    runner, handle, lease_cm, allow_async=(async_reap and handle is not None)
                )
                if reap_task is None:
                    try:
                        if handle is not None:
                            await runner.stop_instance(handle)
                    finally:
                        await lease_cm.__aexit__(None, None, None)

    def _order_records_for_scan(self, recs: list[ProxyRecord]) -> list[ProxyRecord]:
        """مرتب‌سازی و درهم‌آمیزی ضدحمله (/24 + IP) با حفظ ترتیب Tier 0 در حالت --smart-order."""
        if not recs:
            return recs
        if self._config.enable_anti_hammer_shuffle:
            if self._config.enable_smart_order:
                return (
                    interleave_anti_hammering([r for r in recs if r.history_tier == 0], preserve_order=True)
                    + interleave_anti_hammering([r for r in recs if r.history_tier == 1])
                    + interleave_anti_hammering([r for r in recs if r.history_tier >= 2])
                )
            return interleave_anti_hammering(recs)
        recs.sort(key=lambda r: (r.history_tier, r.tcp_ms is None, r.tcp_ms if r.tcp_ms is not None else 99999.0))
        return recs

    async def _drain_stream_batch(
        self,
        q: asyncio.PriorityQueue[tuple[int, int, int, int, int, ProxyRecord | None]],
        fill_lock: asyncio.Lock,
        batch_size: int,
    ) -> tuple[list[ProxyRecord], bool]:
        """جمع‌آوری یک دسته کامل از PriorityQueue با حفظ Backpressure و کمینه زمان انتظار."""
        async with fill_lock:
            _, _, _, _, _, first = await q.get()
            if first is None:
                q.task_done()
                return [], True

            batch = [first]
            done_signal = False
            min_batch = min(batch_size, max(1, self._config.stream_min_batch_size))
            half_batch = max(2, min_batch // 2)
            t_start_fill = time.perf_counter()
            max_wait = self._config.stream_fill_max_wait_sec
            fast_wait = 0.08
            mid_wait = min(max_wait, 0.22)

            while len(batch) < batch_size:
                try:
                    _, _, _, _, _, nxt = q.get_nowait()
                except asyncio.QueueEmpty:
                    if len(batch) >= min_batch:
                        budget_wait = fast_wait
                    elif len(batch) >= half_batch:
                        budget_wait = mid_wait
                    else:
                        budget_wait = max_wait
                    rem = (t_start_fill + budget_wait) - time.perf_counter()
                    if rem <= 0:
                        break
                    try:
                        _, _, _, _, _, nxt = await asyncio.wait_for(q.get(), timeout=rem)
                    except asyncio.TimeoutError:
                        break
                if nxt is None:
                    q.task_done()
                    done_signal = True
                    break
                batch.append(nxt)
            return batch, done_signal

    async def scan_records(
        self,
        records: list[ProxyRecord],
        *,
        timeout_sec: float,
        limiter: AdaptiveConcurrencyLimiter,
        rescue_pass: int = 0,
        use_rescue_targets: bool = False,
        pre_built_outbounds: dict[str, dict] | None = None,
        pinned_certs: dict[str, str] | None = None,
        upstream: UpstreamProxy | None = None,
        scan_route: str | None = None,
        batch_size_override: int | None = None,
        xray_instances_override: int | None = None,
        singbox_instances_override: int | None = None,
        defer_failure_db_writes: bool = False,
        address_overrides: dict[str, tuple[str, int | None]] | None = None,
        finalmask_tcp: dict | None = None,
        finalmask_udp: dict | None = None,
        utls_fp_override: str | None = None,
        utls_fp_overrides: dict[str, str] | None = None,
        alpn_overrides: dict[str, str] | None = None,
        run_in_batch_post_check: bool = False,
        progress_callback: Callable[[int, int, int, int, int], None] | None = None,
        handshake_timeout_sec_override: int | None = None,
        extra_stop_check: Callable[[], bool] | None = None,
    ) -> BatchScanOutput:
        """اجرای اسکن دسته‌ای (با مسیر دقیق 'Iran' یا 'Proxy' و ثبت کامل علت خطاها)."""
        output = BatchScanOutput()
        if not records:
            return output

        eff_route = (
            (ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value)
            if scan_route is None
            else scan_route
        )
        eff_input_records = records
        if (
            rescue_pass == 0
            and upstream is None
            and bool(getattr(self._config, "enable_cdn_origin_collapse", True))
            and len(records) >= 2
        ):
            eff_input_records, collapsed_n = collapse_cdn_clones(records)
            self._cdn_collapsed_count += collapsed_n

        xray_recs, singbox_recs, override_outbounds, unavail_fails = self._split_by_available_cores(
            eff_input_records, pre_built_outbounds, scan_route=eff_route
        )
        if unavail_fails:
            output.hard_failures.extend(unavail_fails)
            if not defer_failure_db_writes:
                await self._db.add_failures_bulk(unavail_fails)

        total_to_scan = len(xray_recs) + len(singbox_recs)
        if total_to_scan == 0:
            return output

        xray_recs = self._order_records_for_scan(xray_recs)
        singbox_recs = self._order_records_for_scan(singbox_recs)

        done_count = 0
        healthy_count = 0
        rescue_count = 0
        stats_lock = asyncio.Lock()

        async def _report_progress(inc_done: int, inc_healthy: int, inc_rescue: int) -> None:
            nonlocal done_count, healthy_count, rescue_count
            async with stats_lock:
                done_count += inc_done
                healthy_count += inc_healthy
                rescue_count += inc_rescue
                if progress_callback is not None:
                    progress_callback(
                        done_count,
                        total_to_scan,
                        healthy_count,
                        rescue_count,
                        limiter.current_limit,
                    )

        use_auto_gates = (
            self._auto_tuner is not None
            and getattr(self._auto_tuner, "enabled", False)
            and upstream is None
            and batch_size_override is None
            and xray_instances_override is None
            and singbox_instances_override is None
        )
        batch_size = max(
            1,
            batch_size_override
            or (self._auto_tuner.current_batch_size if use_auto_gates else self._config.batch_size_per_core),
        )
        xray_inst = max(
            1,
            xray_instances_override
            or (getattr(self._auto_tuner, "max_xray_instances", self._config.xray_instances) if use_auto_gates else self._config.xray_instances),
        )
        sb_inst = max(
            1,
            singbox_instances_override
            or (getattr(self._auto_tuner, "max_singbox_instances", self._config.singbox_instances) if use_auto_gates else self._config.singbox_instances),
        )

        if self._auto_tuner is not None:
            self._auto_tuner.register_limiter(
                limiter,
                max_cap=(self._config.upstream_concurrency if upstream is not None else limiter.max_limit),
            )

        try:
            with _MmapJsonReader(self._config.single_json_path) as reader:
                async def _run_engine_pool(
                    runner: CoreRunnerBase,
                    engine_records: list[ProxyRecord],
                    max_instances: int,
                ) -> None:
                    if not engine_records:
                        return
                    cursor = 0
                    total_eng = len(engine_records)
                    eng_gate = (
                        (self._auto_tuner.xray_gate if runner.engine == CoreEngine.XRAY else self._auto_tuner.singbox_gate)
                        if use_auto_gates
                        else None
                    )
                    worker_count = min(
                        max(1, max_instances),
                        max(1, (total_eng + max(1, batch_size) - 1) // max(1, batch_size) + (2 if use_auto_gates else 0)),
                    )

                    # بهینه‌سازی v79 (Adaptive Macro-Batching): در Pass 1 وقتی کانفیگ مسمومی دیده نشده،
                    # اندازه دسته به ۳۰-۳۲ (ویندوز) یا ۲۰ (اندروید) ارتقا می‌یابد تا تعداد Spawn هسته ۳x کمتر شود.
                    macro_eligible = (
                        rescue_pass == 0
                        and upstream is None
                        and batch_size_override is None
                        and finalmask_tcp is None
                        and finalmask_udp is None
                        and total_eng >= 40
                        and bool(getattr(self._config, "enable_macro_batching", True))
                    )
                    macro_bs = (
                        int(getattr(self._config, "macro_batch_size_android", 20))
                        if self._config.is_android
                        else int(getattr(self._config, "macro_batch_size_desktop", 32))
                    )
                    # بهینه‌سازی v79 (Live ISP Fast-Track): فقط در لایه ۱ ایران وقتی لایه‌های احیا (L2/L3) در پیش هستند
                    isp_ft: LiveIspFastTracker | None = (
                        LiveIspFastTracker()
                        if (
                            rescue_pass == 0
                            and upstream is None
                            and defer_failure_db_writes
                            and bool(getattr(self._config, "enable_isp_fast_track", True))
                        )
                        else None
                    )

                    async def _run_next_slice(slice_size: int) -> bool:
                        nonlocal cursor
                        if cursor >= total_eng:
                            return False
                        if (self._stop_check is not None and self._stop_check()[0]) or (
                            extra_stop_check is not None and extra_stop_check()
                        ):
                            if cursor < total_eng:
                                output.unstarted_records.extend(engine_records[cursor:])
                                cursor = total_eng
                            return False
                        eff_slice = max(1, slice_size)
                        if macro_eligible and output.poison_count == 0:
                            eff_slice = max(eff_slice, macro_bs)
                        batch: list[ProxyRecord] = []
                        while cursor < total_eng and len(batch) < eff_slice:
                            cand = engine_records[cursor]
                            cursor += 1
                            if isp_ft is not None:
                                ft_reason = isp_ft.should_fast_track(cand)
                                if ft_reason is not None:
                                    cand.iran_failure_reason = ft_reason
                                    output.failed_source_proxies.append(cand)
                                    _report_progress(1, 0, 0)
                                    continue
                            batch.append(cand)
                        if not batch:
                            return cursor < total_eng
                        before_h = len(output.healthy_source_proxies)
                        before_f = len(output.failed_source_proxies)
                        await self._execute_single_batch(
                            runner=runner,
                            batch=batch,
                            reader=reader,
                            override_outbounds=override_outbounds,
                            pinned_certs=pinned_certs,
                            timeout_sec=timeout_sec,
                            limiter=limiter,
                            rescue_pass=rescue_pass,
                            use_rescue_targets=use_rescue_targets,
                            upstream=upstream,
                            scan_route=eff_route,
                            defer_failure_db_writes=defer_failure_db_writes,
                            output=output,
                            report_progress=_report_progress,
                            address_overrides=address_overrides,
                            finalmask_tcp=finalmask_tcp,
                            finalmask_udp=finalmask_udp,
                            utls_fp_override=utls_fp_override,
                            utls_fp_overrides=utls_fp_overrides,
                            alpn_overrides=alpn_overrides,
                            run_in_batch_post_check=run_in_batch_post_check,
                            async_reap=True,
                            handshake_timeout_sec_override=handshake_timeout_sec_override,
                        )
                        if isp_ft is not None:
                            for rec_ok in output.healthy_source_proxies[before_h:]:
                                isp_ft.record_outcome(rec_ok, alive=True)
                            for rec_fl in output.failed_source_proxies[before_f:]:
                                isp_ft.record_outcome(rec_fl, alive=False)
                        return True

                    async def _worker() -> None:
                        while True:
                            if cursor >= total_eng:
                                return
                            # رفع BUG-03: اخذ اسلات eng_gate پیش از برش دسته تا تغییر پویای batch_size فوری اثر کند
                            if eng_gate is not None:
                                async with eng_gate.slot():
                                    if not await _run_next_slice(self._auto_tuner.current_batch_size):
                                        return
                            else:
                                if not await _run_next_slice(batch_size):
                                    return

                    w_tasks = [asyncio.create_task(_worker()) for _ in range(worker_count)]
                    await gather_or_cancel(w_tasks)

                # فاز ۳ (اتصال واقعی ResidentCorePool): پیش‌تست برق‌آسای دسته‌های بزرگ sing-box با Clash API
                if (
                    self._resident_pool is not None
                    and getattr(self._resident_pool, "active", False)
                    and singbox_recs
                    and len(singbox_recs) >= 16
                    and upstream is None
                    and not pinned_certs
                    and not address_overrides
                    and rescue_pass == 0
                ):
                    pre_items, _ = self._build_items_from_mmap(
                        reader, singbox_recs[:64], override_outbounds, None, upstream=None, scan_route=eff_route
                    )
                    if pre_items:
                        alive_map = await self._resident_pool.run_singbox_clash_precheck(
                            pre_items, timeout_ms=int(max(1500, timeout_sec * 1000))
                        )
                        if alive_map is not None:
                            # اولویت‌بندی نودهای پاسخ‌گو در Clash API در ابتدای صف اسکن
                            singbox_recs.sort(key=lambda r: (0 if r.canonical_hash in alive_map else 1, alive_map.get(r.canonical_hash, 99999.0)))

                async with limiter.monitor():
                    await asyncio.gather(
                        _run_engine_pool(self._xray_runner, xray_recs, xray_inst),
                        _run_engine_pool(self._singbox_runner, singbox_recs, sb_inst),
                    )

                # رفع H-1: تخلیه کامل output.unstarted_requeue تا ۳ دور و ثبت صریح باقی‌مانده‌ها (صفر گم‌شدن خاموش)
                for _rq_round in range(3):
                    if not output.unstarted_requeue:
                        break
                    requeue_batch = list(output.unstarted_requeue)
                    output.unstarted_requeue.clear()
                    rq_x, rq_s, rq_ov, rq_unavail = self._split_by_available_cores(
                        requeue_batch, override_outbounds, scan_route=eff_route
                    )
                    override_outbounds.update(rq_ov)
                    if rq_unavail:
                        output.hard_failures.extend(rq_unavail)
                        if not defer_failure_db_writes:
                            await self._db.add_failures_bulk(rq_unavail)
                    async with limiter.monitor():
                        await asyncio.gather(
                            _run_engine_pool(self._xray_runner, rq_x, max(1, xray_inst // 2)),
                            _run_engine_pool(self._singbox_runner, rq_s, max(1, sb_inst // 2)),
                        )

                if output.unstarted_requeue:
                    leftover = list(output.unstarted_requeue)
                    output.unstarted_requeue.clear()
                    if rescue_pass == 0:
                        output.rescue_timeout_queue.extend(leftover)
                    else:
                        untested_fails = [
                            build_failure_record(
                                r,
                                failure_stage=(
                                    FailureStage.UPSTREAM_FAILED.value
                                    if upstream is not None
                                    else FailureStage.RESCUE_TIMEOUT.value
                                ),
                                triage_reason="untested_after_stall",
                                attempts=0,
                                last_error="untested_after_3_stall_requeues",
                                scan_route=eff_route,
                            )
                            for r in leftover
                        ]
                        output.hard_failures.extend(untested_fails)
                        output.failed_source_proxies.extend(leftover)
                        if not defer_failure_db_writes:
                            await self._db.add_failures_bulk(untested_fails)

        finally:
            try:
                await self._drain_bg_reaps()
            finally:
                if self._auto_tuner is not None:
                    self._auto_tuner.unregister_limiter(limiter)

        await self._db.flush_all()
        return output

    async def _drain_streaming_requeue(
        self,
        *,
        reader: _MmapJsonReader,
        override_outbounds: dict[str, dict],
        pending_unavail: list[ScanFailureRecord],
        timeout_sec: float,
        limiter: AdaptiveConcurrencyLimiter,
        upstream: UpstreamProxy | None,
        eff_route: str,
        defer_failure_db_writes: bool,
        run_in_batch_post_check: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """تخلیه کامل output.unstarted_requeue در حالت Streaming (تا ۳ دور با سمافور محدود و مسیر دقیق eff_route)."""
        for _rq_round in range(3):
            if not output.unstarted_requeue:
                break
            rq_batch = list(output.unstarted_requeue)
            output.unstarted_requeue.clear()
            rq_x, rq_s, rq_ov, rq_unavail = self._split_by_available_cores(
                rq_batch, override_outbounds, scan_route=eff_route
            )
            override_outbounds.update(rq_ov)
            if rq_unavail:
                pending_unavail.extend(rq_unavail)
            bsize = max(1, self._config.batch_size_per_core)
            rq_x_sem = asyncio.Semaphore(max(1, self._config.xray_instances // 2))
            rq_s_sem = asyncio.Semaphore(max(1, self._config.singbox_instances // 2))

            async def _run_bounded_rq(
                sem_eng: asyncio.Semaphore,
                eng_runner: CoreRunnerBase,
                sub_batch: list[ProxyRecord],
            ) -> None:
                async with sem_eng:
                    await self._execute_single_batch(
                        runner=eng_runner,
                        batch=sub_batch,
                        reader=reader,
                        override_outbounds=override_outbounds,
                        pinned_certs=None,
                        timeout_sec=timeout_sec,
                        limiter=limiter,
                        rescue_pass=0,
                        use_rescue_targets=False,
                        upstream=upstream,
                        scan_route=eff_route,
                        defer_failure_db_writes=defer_failure_db_writes,
                        output=output,
                        report_progress=report_progress,
                        run_in_batch_post_check=run_in_batch_post_check,
                    )

            rq_tasks = [
                asyncio.create_task(_run_bounded_rq(rq_x_sem, self._xray_runner, rq_x[start : start + bsize]))
                for start in range(0, len(rq_x), bsize)
            ] + [
                asyncio.create_task(_run_bounded_rq(rq_s_sem, self._singbox_runner, rq_s[start : start + bsize]))
                for start in range(0, len(rq_s), bsize)
            ]
            if rq_tasks:
                await asyncio.gather(*rq_tasks, return_exceptions=True)

        if output.unstarted_requeue:
            output.rescue_timeout_queue.extend(output.unstarted_requeue)
            output.unstarted_requeue.clear()

    async def run_streaming_scan(
        self,
        *,
        timeout_sec: float,
        limiter: AdaptiveConcurrencyLimiter,
        producer_coro_factory: Callable[[Callable[[list[ProxyRecord]], Awaitable[None]]], asyncio.Future | object],
        upstream: UpstreamProxy | None = None,
        scan_route: str = ScanRoute.IRAN.value,
        batch_size_override: int | None = None,
        xray_instances_override: int | None = None,
        singbox_instances_override: int | None = None,
        defer_failure_db_writes: bool = False,
        run_in_batch_post_check: bool = False,
        progress_callback: Callable[[int, int, int, int, int], None] | None = None,
        handshake_timeout_sec_override: int | None = None,
    ) -> tuple[object, BatchScanOutput]:
        """حالت Streaming Pipeline با PriorityQueue محدود و Backpressure واقعی (رفع H-07)."""
        eff_route = scan_route or (ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value)
        output = BatchScanOutput()
        override_outbounds: dict[str, dict] = {}

        # رفع H-07: ظرفیت محدود صف‌ها جهت مهار مصرف RAM و ایجاد Backpressure بین TCP و هسته‌ها
        xray_max = (
            self._config.streaming_queue_maxsize
            if self._config.streaming_queue_maxsize > 0
            else max(256, self._config.batch_size_per_core * max(1, self._config.xray_instances) * 4)
        )
        sb_max = (
            self._config.streaming_queue_maxsize
            if self._config.streaming_queue_maxsize > 0
            else max(128, self._config.batch_size_per_core * max(1, self._config.singbox_instances) * 4)
        )
        xray_q: asyncio.PriorityQueue[tuple[int, int, int, int, int, ProxyRecord | None]] = asyncio.PriorityQueue(maxsize=xray_max)
        sb_q: asyncio.PriorityQueue[tuple[int, int, int, int, int, ProxyRecord | None]] = asyncio.PriorityQueue(maxsize=sb_max)
        seq_gen = itertools.count()
        ip_slot_counter: dict[str, int] = {}
        subnet_slot_counter: dict[str, int] = {}

        enqueued_total = 0
        done_count = 0
        healthy_count = 0
        rescue_count = 0
        stats_lock = asyncio.Lock()
        pending_unavail: list[ScanFailureRecord] = []
        stream_cdn_collapse = upstream is None and bool(getattr(self._config, "enable_cdn_origin_collapse", True))
        seen_cdn_fps: set[str] = set()
        stream_isp_ft: LiveIspFastTracker | None = (
            LiveIspFastTracker()
            if (
                upstream is None
                and defer_failure_db_writes
                and bool(getattr(self._config, "enable_isp_fast_track", True))
            )
            else None
        )
        stream_macro_eligible = (
            upstream is None
            and batch_size_override is None
            and self._config.batch_size_per_core >= 4
            and bool(getattr(self._config, "enable_macro_batching", True))
        )
        stream_macro_bs = (
            int(getattr(self._config, "macro_batch_size_android", 20))
            if self._config.is_android
            else int(getattr(self._config, "macro_batch_size_desktop", 32))
        )

        async def _report_progress(inc_done: int, inc_healthy: int, inc_rescue: int) -> None:
            nonlocal done_count, healthy_count, rescue_count
            async with stats_lock:
                done_count += inc_done
                healthy_count += inc_healthy
                rescue_count += inc_rescue
                if progress_callback is not None:
                    progress_callback(
                        done_count,
                        max(done_count, enqueued_total),
                        healthy_count,
                        rescue_count,
                        limiter.current_limit,
                    )

        async def _on_records_ready(recs: list[ProxyRecord]) -> None:
            nonlocal enqueued_total
            if self._stop_check is not None and self._stop_check()[0]:
                return
            for rec in recs:
                if self._stop_check is not None and self._stop_check()[0]:
                    return
                eng, routed, fail = self._route_single_record(rec, override_outbounds, eff_route)
                if fail is not None:
                    pending_unavail.append(fail)
                    continue
                if routed is None:
                    continue
                if stream_cdn_collapse:
                    cdn_fp = compute_cdn_backend_fingerprint(routed)
                    if cdn_fp is not None:
                        if cdn_fp in seen_cdn_fps:
                            self._cdn_collapsed_count += 1
                            continue
                        seen_cdn_fps.add(cdn_fp)
                enqueued_total += 1
                if routed.tcp_ms is not None and routed.tcp_ms <= 200.0:
                    lat_bucket = 0
                elif routed.tcp_ms is not None and routed.tcp_ms <= 800.0:
                    lat_bucket = 1
                else:
                    lat_bucket = 2
                if self._config.enable_anti_hammer_shuffle:
                    ip_key, subnet_key = _extract_ip_and_subnet(routed)
                    ip_slot = ip_slot_counter.get(ip_key, 0)
                    ip_slot_counter[ip_key] = ip_slot + 1
                    subnet_slot = subnet_slot_counter.get(subnet_key, 0)
                    subnet_slot_counter[subnet_key] = subnet_slot + 1
                    anti_hammer_rank = subnet_slot + (ip_slot * 2)
                else:
                    ip_slot = 0
                    anti_hammer_rank = 0
                tier = routed.history_tier if self._config.enable_smart_order else 1
                # اولویت ۳ سبد تأخیر مقدم بر ضدحمله؛ درون هر سبد هم ساب‌نت /24 و هم IP یکسان پخش می‌شوند
                item = (tier, lat_bucket, anti_hammer_rank, ip_slot, next(seq_gen), routed)
                if eng == CoreEngine.XRAY:
                    await xray_q.put(item)
                else:
                    await sb_q.put(item)

        with _MmapJsonReader(self._config.single_json_path) as reader:
            # رفع PERF-02: قفل کوتاه فقط در مرحله جمع‌آوری دسته تا Workerها همدیگر را به دسته‌های نیمه‌خالی خرد نکنند
            xray_fill_lock = asyncio.Lock()
            sb_fill_lock = asyncio.Lock()

            use_auto_stream = (
                self._auto_tuner is not None
                and getattr(self._auto_tuner, "enabled", False)
                and upstream is None
            )

            async def _stream_worker(
                runner: CoreRunnerBase,
                q: asyncio.PriorityQueue[tuple[int, int, int, int, int, ProxyRecord | None]],
                fill_lock: asyncio.Lock,
            ) -> None:
                eng_gate = (
                    (self._auto_tuner.xray_gate if runner.engine == CoreEngine.XRAY else self._auto_tuner.singbox_gate)
                    if use_auto_stream
                    else None
                )
                async def _drain_and_run_once() -> bool:
                    # رفع BUG-03: جمع‌آوری دسته درون eng_gate.slot() جهت حفظ Backpressure واقعی، اولویت صف و اعمال فوری batch_size
                    batch_size = (
                        max(1, batch_size_override)
                        if batch_size_override is not None
                        else (
                            max(1, self._auto_tuner.current_batch_size)
                            if use_auto_stream
                            else max(1, self._config.batch_size_per_core)
                        )
                    )
                    if stream_macro_eligible and output.poison_count == 0 and enqueued_total >= 40:
                        batch_size = max(batch_size, stream_macro_bs)
                    batch, done_signal = await self._drain_stream_batch(q, fill_lock, batch_size)
                    if not batch:
                        return True
                    if self._stop_check is not None and self._stop_check()[0]:
                        for _ in batch:
                            q.task_done()
                        return done_signal

                    exec_batch = batch
                    if stream_isp_ft is not None:
                        filtered_b: list[ProxyRecord] = []
                        ft_skipped = 0
                        for cand in batch:
                            ft_reason = stream_isp_ft.should_fast_track(cand)
                            if ft_reason is not None:
                                cand.iran_failure_reason = ft_reason
                                output.failed_source_proxies.append(cand)
                                ft_skipped += 1
                            else:
                                filtered_b.append(cand)
                        if ft_skipped:
                            await _report_progress(ft_skipped, 0, 0)
                        exec_batch = filtered_b

                    try:
                        if exec_batch:
                            before_h = len(output.healthy_source_proxies)
                            before_f = len(output.failed_source_proxies)
                            await self._execute_single_batch(
                                runner=runner,
                                batch=exec_batch,
                                reader=reader,
                                override_outbounds=override_outbounds,
                                pinned_certs=None,
                                timeout_sec=timeout_sec,
                                limiter=limiter,
                                rescue_pass=0,
                                use_rescue_targets=False,
                                upstream=upstream,
                                scan_route=eff_route,
                                defer_failure_db_writes=defer_failure_db_writes,
                                output=output,
                                report_progress=_report_progress,
                                run_in_batch_post_check=run_in_batch_post_check,
                                async_reap=True,
                                handshake_timeout_sec_override=handshake_timeout_sec_override,
                            )
                            if stream_isp_ft is not None:
                                for rec_ok in output.healthy_source_proxies[before_h:]:
                                    stream_isp_ft.record_outcome(rec_ok, alive=True)
                                for rec_fl in output.failed_source_proxies[before_f:]:
                                    stream_isp_ft.record_outcome(rec_fl, alive=False)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        # رفع M-6 و M-4: استثنای غیرمنتظره Worker را نمی‌کشد و فقط رکوردهای هنوز-سالم‌نشده به صف نجات می‌روند
                        already_ok = {h.canonical_hash for h in output.healthy_records}
                        output.rescue_timeout_queue.extend(r for r in batch if r.canonical_hash not in already_ok)
                    finally:
                        for _ in batch:
                            q.task_done()
                    return done_signal

                while True:
                    if eng_gate is not None:
                        async with eng_gate.slot():
                            if await _drain_and_run_once():
                                return
                    else:
                        if await _drain_and_run_once():
                            return

            stream_x_cnt = (
                max(1, xray_instances_override)
                if xray_instances_override is not None
                else (
                    getattr(self._auto_tuner, "max_xray_instances", self._config.xray_instances)
                    if use_auto_stream
                    else self._config.xray_instances
                )
            )
            stream_sb_cnt = (
                max(1, singbox_instances_override)
                if singbox_instances_override is not None
                else (
                    getattr(self._auto_tuner, "max_singbox_instances", self._config.singbox_instances)
                    if use_auto_stream
                    else self._config.singbox_instances
                )
            )
            xray_workers = (
                [asyncio.create_task(_stream_worker(self._xray_runner, xray_q, xray_fill_lock)) for _ in range(max(1, stream_x_cnt))]
                if self._xray_available
                else []
            )
            sb_workers = (
                [asyncio.create_task(_stream_worker(self._singbox_runner, sb_q, sb_fill_lock)) for _ in range(max(1, stream_sb_cnt))]
                if self._singbox_available
                else []
            )

            if self._auto_tuner is not None:
                self._auto_tuner.register_limiter(
                    limiter,
                    max_cap=(self._config.upstream_concurrency if upstream is not None else limiter.max_limit),
                )
            limiter.start_monitor()
            try:
                try:
                    producer_result = await producer_coro_factory(_on_records_ready)
                except BaseException:
                    # در صورت خطا یا لغو تولیدکننده، Workerها را فوراً Cancel و Drain کن تا هرگز روی q.put قفل نشود
                    for w in (*xray_workers, *sb_workers):
                        if not w.done():
                            w.cancel()
                    if xray_workers or sb_workers:
                        await asyncio.gather(*xray_workers, *sb_workers, return_exceptions=True)
                    raise

                for _ in xray_workers:
                    await xray_q.put((999, 9, 999999, 999999, next(seq_gen), None))
                for _ in sb_workers:
                    await sb_q.put((999, 9, 999999, 999999, next(seq_gen), None))

                if xray_workers or sb_workers:
                    await gather_or_cancel([*xray_workers, *sb_workers])

                await self._drain_streaming_requeue(
                    reader=reader,
                    override_outbounds=override_outbounds,
                    pending_unavail=pending_unavail,
                    timeout_sec=timeout_sec,
                    limiter=limiter,
                    upstream=upstream,
                    eff_route=eff_route,
                    defer_failure_db_writes=defer_failure_db_writes,
                    run_in_batch_post_check=run_in_batch_post_check,
                    output=output,
                    report_progress=_report_progress,
                )
            finally:
                try:
                    await self._drain_bg_reaps()
                finally:
                    await limiter.stop_monitor()
                    if self._auto_tuner is not None:
                        self._auto_tuner.unregister_limiter(limiter)

        if pending_unavail:
            output.hard_failures.extend(pending_unavail)
            if not defer_failure_db_writes:
                await self._db.add_failures_bulk(pending_unavail)

        await self._db.flush_all()
        return producer_result, output
