"""HealthScanner core-routing, mmap outbound loading, core isolation & background reaper mixin.

Extracted from scanner/health_scanner.py to keep batch/streaming orchestration modular.
"""
from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable
from typing import Any

from cores.base_runner import CoreConfigError, CoreRunnerBase, CoreStartupTimeoutError
from cores.batch_builder import prepare_outbound_for_runtime
from cores.poison_isolator import isolate_poisoned_outbounds
from cores.xray_runner import XrayRunner
from models.schemas import (
    CoreEngine,
    FailureStage,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
    build_failure_record,
)
from parsers.registry import parse_uri
from parsers.validators import DEPRECATED_XRAY_V26_TRANSPORTS
from scanner.scanner_primitives import BatchScanOutput, _BoundedLruSet, _MmapJsonReader
from utils import json_compat as orjson
from utils.async_helpers import cancel_and_drain
from utils.port_pool import CorePortLease
from utils.upstream import UPSTREAM_OUTBOUND_TAG, UpstreamProxy


class HealthScannerCoreMixin:
    """مسیریابی بین هسته‌ها، خواندن mmap، ایزوله‌سازی کانفیگ‌های مسموم و چرخه عمر Reaper/Canary."""

    def _schedule_core_reap(
        self,
        runner: CoreRunnerBase,
        handle: Any,
        lease_cm: Any,
        *,
        allow_async: bool = True,
    ) -> asyncio.Task[None] | None:
        """سپردن بستن پروسه Go و آزادسازی پورت به Reaper پس‌زمینه تا Worker بلافاصله دسته بعدی را آغاز کند."""
        if not allow_async or len(self._bg_reap_tasks) >= self._bg_reap_max:
            return None

        async def _reap() -> None:
            try:
                if handle is not None:
                    await runner.stop_instance(handle)
            except Exception:
                pass
            finally:
                try:
                    await asyncio.shield(lease_cm.__aexit__(None, None, None))
                except Exception:
                    pass

        task = asyncio.create_task(_reap())
        self._bg_reap_tasks.add(task)
        self._bg_reap_dispatched += 1
        task.add_done_callback(self._bg_reap_tasks.discard)
        return task

    async def _drain_bg_reaps(self) -> None:
        """تضمین بسته شدن کامل تمامی هسته‌های در حال خروج و آزادسازی تمام پورت‌ها پیش از پایان اسکن."""
        try:
            await self.stop_saturation_canary()
        finally:
            while self._bg_reap_tasks:
                pending = list(self._bg_reap_tasks)
                try:
                    await asyncio.gather(*pending, return_exceptions=True)
                except asyncio.CancelledError:
                    await cancel_and_drain(pending)
                    raise

    def set_doh_servers(self, doh_servers: tuple[str, ...]) -> None:
        if doh_servers:
            self._doh_servers = doh_servers

    def start_saturation_canary(
        self,
        probe_fn: Callable[[], Awaitable[float | None]],
        *,
        interval_sec: float = 3.0,
    ) -> None:
        """راه‌اندازی حلقه پس‌زمینه Canary برای تغذیه زنده ClientSaturationOracle روی خطوط ایران (v83)."""
        if not bool(getattr(self._config, "enable_saturation_oracle", True)):
            return
        if self._canary_task is not None and not self._canary_task.done():
            return

        async def _canary_loop() -> None:
            gap = max(0.05, float(interval_sec))
            while True:
                try:
                    rtt_ms = await probe_fn()
                    self.record_saturation_canary(rtt_ms)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.record_saturation_canary(None)
                await asyncio.sleep(gap)

        self._canary_task = asyncio.create_task(_canary_loop())

    async def stop_saturation_canary(self) -> None:
        task = self._canary_task
        self._canary_task = None
        if task is not None and not task.done():
            await cancel_and_drain([task])

    def _compute_xray_handshake_sec(
        self,
        *,
        timeout_sec: float,
        rescue_pass: int,
        upstream: UpstreamProxy | None,
        finalmask_tcp: dict | None,
        finalmask_udp: dict | None,
        handshake_timeout_sec_override: int | None = None,
    ) -> int:
        """محاسبه پویای مهلت handshake داخلی Xray (v83/v88): قفل دقیق با تایم‌اوت هر مُد سه‌مرحله‌ای یا لایه‌های احیا."""
        if handshake_timeout_sec_override is not None:
            return max(1, min(15, int(handshake_timeout_sec_override)))
        base_hs = max(2, int(self._config.xray_policy_handshake))
        if not bool(getattr(self._config, "enable_dynamic_xray_handshake", True)):
            return base_hs
        if upstream is not None or finalmask_tcp is not None or finalmask_udp is not None or rescue_pass > 0:
            return max(base_hs, min(15, int(math.ceil(timeout_sec))))
        return base_hs

    def record_saturation_canary(self, rtt_ms: float | None, *, now: float | None = None) -> bool:
        """ثبت نمونه Canary روی ClientSaturationOracle (True = اشباع لحظه‌ای روتر/NAT تشخیص داده شد)."""
        return self._saturation_oracle.record_canary_sample(rtt_ms, now=now)

    def _is_resident_hotswap_eligible(
        self,
        *,
        runner: CoreRunnerBase,
        batch_len: int,
        upstream: UpstreamProxy | None,
        finalmask_tcp: dict | None,
        finalmask_udp: dict | None,
    ) -> bool:
        """بررسی صلاحیت دسته برای اجرای بدون-Spawn روی استخر مقیم ResidentCorePool."""
        return (
            self._resident_pool is not None
            and bool(getattr(self._resident_pool, "active", False))
            and not bool(getattr(self._resident_pool, "_xray_api_failed_once", False))
            and runner.engine == CoreEngine.XRAY
            and upstream is None
            and finalmask_tcp is None
            and finalmask_udp is None
            and batch_len <= max(32, self._config.batch_size_per_core)
        )

    def _can_raw_splice_batch(
        self,
        *,
        runner: CoreRunnerBase,
        batch: list[ProxyRecord],
        override_outbounds: dict[str, dict],
        pinned_certs: dict[str, str] | None,
        upstream: UpstreamProxy | None,
        address_overrides: dict[str, tuple[str, int | None]] | None,
        finalmask_tcp: dict | None,
        finalmask_udp: dict | None,
        utls_fp_override: str | None,
        utls_fp_overrides: dict[str, str] | None,
        alpn_overrides: dict[str, str] | None = None,
    ) -> bool:
        """بررسی صلاحیت دسته برای مسیر Zero-Parse Raw-Byte Splicing (فقط XrayRunner واقعی بدون هیچ Mutation و بدون تداخل با ResidentCorePool)."""
        if (
            not bool(getattr(self._config, "enable_raw_byte_splicing", True))
            or self._is_resident_hotswap_eligible(
                runner=runner,
                batch_len=len(batch),
                upstream=upstream,
                finalmask_tcp=finalmask_tcp,
                finalmask_udp=finalmask_udp,
            )
            or type(runner) is not XrayRunner
            or upstream is not None
            or pinned_certs
            or address_overrides
            or finalmask_tcp is not None
            or finalmask_udp is not None
            or utls_fp_override
            or utls_fp_overrides
            or alpn_overrides
            or bool(getattr(self._config, "enable_utls_rotate", False))
        ):
            return False
        for rec in batch:
            if (
                rec.json_length <= 0
                or rec.canonical_hash in override_outbounds
                or rec.runtime_outbound is not None
                or rec.runtime_pinned_cert
                or rec.runtime_address_override is not None
                or rec.runtime_finalmask_tcp is not None
                or rec.runtime_finalmask_udp is not None
                or rec.runtime_utls_fp
                or (rec.resolved_ip and rec.resolved_ip != rec.server_host)
                or self._cache_get_outbound(rec.canonical_hash) is not None
            ):
                return False
        return True

    def _cache_get_outbound(self, canonical_hash: str) -> dict | None:
        """خواندن LRU از کش Outbound زمان اجرا (رفع O-6)."""
        ob = self._runtime_outbounds.get(canonical_hash)
        if ob is not None:
            self._runtime_outbounds.move_to_end(canonical_hash)
        return ob

    def _cache_put_outbound(self, canonical_hash: str, outbound: dict) -> None:
        """درج LRU با سقف self._cache_max_entries در کش Outbound (رفع O-6)."""
        if canonical_hash in self._runtime_outbounds:
            self._runtime_outbounds.move_to_end(canonical_hash)
        self._runtime_outbounds[canonical_hash] = outbound
        while len(self._runtime_outbounds) > self._cache_max_entries:
            self._runtime_outbounds.popitem(last=False)

    def _poison_bucket(self, engine: CoreEngine) -> _BoundedLruSet:
        """دسترسی بدون تخصیص اضافه به سطل LRU مسمومیت هر هسته."""
        bucket = self._poison_cache.get(engine)
        if bucket is None:
            bucket = _BoundedLruSet(self._cache_max_entries)
            self._poison_cache[engine] = bucket
        return bucket

    def _poison_cache_add(self, engine: CoreEngine, key: tuple[str, str]) -> None:
        """درج LRU در کش مسمومیت با سقف ثابت بدون پاک‌سازی کل مجموعه."""
        self._poison_bucket(engine).add(key)

    def _route_single_record(
        self,
        rec: ProxyRecord,
        override_outbounds: dict[str, dict],
        scan_route: str = ScanRoute.IRAN.value,
    ) -> tuple[CoreEngine | None, ProxyRecord | None, ScanFailureRecord | None]:
        xray_ok = self._xray_available
        sb_ok = self._singbox_available

        if rec.core_engine == CoreEngine.SINGBOX:
            if sb_ok:
                return CoreEngine.SINGBOX, rec, None
            # رفع D-2: ترنسپورت‌های حذف‌شده Xray v26 (quic و http/h2) نباید به Xray fallback شوند
            if (
                xray_ok
                and rec.protocol in {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks", "http", "https"}
                and rec.transport not in DEPRECATED_XRAY_V26_TRANSPORTS
            ):
                try:
                    new_rec, new_ob = parse_uri(
                        rec.raw_uri,
                        json_filename=rec.json_filename,
                        enable_dual_core=False,
                        force_core=CoreEngine.XRAY,
                    )
                    new_rec.copy_runtime_state_from(rec, include_overrides=True)
                    new_rec.runtime_outbound = new_ob
                    # رفع BUG-V31-05: نگهداری در کش LRU محدود به‌جای رشد نامحدود دیکشنری محلی override_outbounds
                    self._cache_put_outbound(new_rec.canonical_hash, new_ob)
                    return CoreEngine.XRAY, new_rec, None
                except Exception as exc:
                    return None, None, build_failure_record(
                        rec,
                        failure_stage=FailureStage.CORE_ERROR.value,
                        triage_reason="singbox_missing_fallback_failed",
                        attempts=0,
                        last_error=str(exc),
                        scan_route=scan_route,
                    )
            return None, None, build_failure_record(
                rec,
                failure_stage=FailureStage.CORE_ERROR.value,
                triage_reason="singbox_binary_not_found",
                attempts=0,
                last_error=f"Missing {self._config.singbox_bin} for protocol={rec.protocol} transport={rec.transport}",
                scan_route=scan_route,
            )

        if xray_ok:
            return CoreEngine.XRAY, rec, None
        return None, None, build_failure_record(
            rec,
            failure_stage=FailureStage.CORE_ERROR.value,
            triage_reason="xray_binary_not_found",
            attempts=0,
            last_error=f"Missing {self._config.xray_bin}",
            scan_route=scan_route,
        )

    def _split_by_available_cores(
        self,
        records: list[ProxyRecord],
        pre_built_outbounds: dict[str, dict] | None,
        scan_route: str = ScanRoute.IRAN.value,
    ) -> tuple[list[ProxyRecord], list[ProxyRecord], dict[str, dict], list[ScanFailureRecord]]:
        xray_recs: list[ProxyRecord] = []
        singbox_recs: list[ProxyRecord] = []
        override_outbounds: dict[str, dict] = dict(pre_built_outbounds) if pre_built_outbounds else {}
        unavailable_failures: list[ScanFailureRecord] = []

        for rec in records:
            eng, routed_rec, fail = self._route_single_record(rec, override_outbounds, scan_route)
            if fail is not None:
                unavailable_failures.append(fail)
            elif eng == CoreEngine.XRAY and routed_rec is not None:
                xray_recs.append(routed_rec)
            elif eng == CoreEngine.SINGBOX and routed_rec is not None:
                singbox_recs.append(routed_rec)

        return xray_recs, singbox_recs, override_outbounds, unavailable_failures

    def _build_items_from_mmap(
        self,
        reader: _MmapJsonReader,
        batch: list[ProxyRecord],
        override_outbounds: dict[str, dict],
        pinned_certs: dict[str, str] | None,
        upstream: UpstreamProxy | None = None,
        address_overrides: dict[str, tuple[str, int | None]] | None = None,
        finalmask_tcp: dict | None = None,
        finalmask_udp: dict | None = None,
        utls_fp_override: str | None = None,
        utls_fp_overrides: dict[str, str] | None = None,
        alpn_overrides: dict[str, str] | None = None,
        scan_route: str = ScanRoute.IRAN.value,
    ) -> tuple[list[tuple[ProxyRecord, dict]], list[ScanFailureRecord]]:
        """
        بازخوانی و آماده‌سازی ایمن Outbound برای هر رکورد (رفع کامل B1):
        - اولویت با override_outbounds، سپس کش سطح Scanner، سپس rec.runtime_outbound، و در نهایت mmap
        - بررسی rec.json_length > 0 پیش از خواندن mmap و جداسازی خطای هر رکورد داخل try/except
          تا خرابی یک رکورد هرگز باعث کرش دسته یا کل پایپ‌لاین نشود.
        """
        upstream_tag = UPSTREAM_OUTBOUND_TAG if upstream is not None else None
        items: list[tuple[ProxyRecord, dict]] = []
        build_failures: list[ScanFailureRecord] = []

        for rec in batch:
            try:
                pin = (pinned_certs.get(rec.canonical_hash) if pinned_certs else None) or (rec.runtime_pinned_cert or None)
                addr_ov = (address_overrides.get(rec.canonical_hash) if address_overrides else None) or rec.runtime_address_override
                fm_tcp = finalmask_tcp if finalmask_tcp is not None else rec.runtime_finalmask_tcp
                fm_udp = finalmask_udp if finalmask_udp is not None else rec.runtime_finalmask_udp
                utls_fp = (utls_fp_overrides.get(rec.canonical_hash) if utls_fp_overrides else None) or (utls_fp_override if utls_fp_override is not None else (rec.runtime_utls_fp or None))
                alpn_ov = alpn_overrides.get(rec.canonical_hash) if alpn_overrides else None

                base_ob = (
                    override_outbounds.get(rec.canonical_hash)
                    or self._cache_get_outbound(rec.canonical_hash)
                    or rec.runtime_outbound
                )
                mutate_inplace = False
                if base_ob is None:
                    if rec.json_length > 0:
                        base_ob = reader.read_outbound(rec)
                        mutate_inplace = True
                    else:
                        # Fallback ایمن: بازپارس در لحظه در صورت نبود اسلایس mmap
                        _, base_ob = parse_uri(
                            rec.raw_uri,
                            json_filename=rec.json_filename,
                            enable_dual_core=(rec.core_engine == CoreEngine.SINGBOX),
                            force_core=rec.core_engine,
                        )
                        rec.runtime_outbound = base_ob
                        self._cache_put_outbound(rec.canonical_hash, base_ob)

                prepared = prepare_outbound_for_runtime(
                    rec,
                    base_ob,
                    pinned_cert_sha256=pin,
                    upstream_tag=upstream_tag,
                    address_override=addr_ov,
                    finalmask_tcp=fm_tcp,
                    finalmask_udp=fm_udp,
                    utls_fp_override=utls_fp,
                    alpn_override=alpn_ov,
                    utls_rotate=bool(getattr(self._config, "enable_utls_rotate", False)),
                    tcp_nodelay=bool(getattr(self._config, "enable_xray_tcp_nodelay", True)),
                    inplace=mutate_inplace,
                )
                items.append((rec, prepared))
            except Exception as exc:
                build_failures.append(
                    build_failure_record(
                        rec,
                        failure_stage=FailureStage.CORE_ERROR.value,
                        triage_reason="outbound_build_error",
                        attempts=0,
                        last_error=f"{type(exc).__name__}: {exc}",
                        scan_route=scan_route,
                    )
                )

        return items, build_failures

    async def _start_batch_with_isolation(
        self,
        *,
        runner: CoreRunnerBase,
        items: list[tuple[ProxyRecord, dict]],
        port_lease: CorePortLease,
        auth_pass: str,
        upstream: UpstreamProxy | None,
        defer_failure_db_writes: bool,
        batch_ctx_key: str,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
        handshake_timeout_sec: int | None = None,
        scan_route: str | None = None,
    ) -> tuple[Any, list[tuple[ProxyRecord, dict]]]:
        """
        راه‌اندازی هسته برای یک دسته با اجاره امن پورت (CorePortLease)، تلاش مجدد روی پورت تازه
        و ایزوله‌سازی دودویی کانفیگ‌های مسموم. خروجی: (handle | None, valid_items)
        """
        valid_items = items
        has_udp = any(r.transport_layer == TransportLayer.UDP for r, _ in valid_items)
        hs_kw: dict[str, Any] = (
            {"handshake_timeout_sec": handshake_timeout_sec}
            if (handshake_timeout_sec is not None and type(runner) is XrayRunner)
            else {}
        )

        try:
            try:
                handle = await runner.start_batch(
                    valid_items,
                    port_lease.port,
                    auth_pass,
                    has_udp,
                    upstream=upstream,
                    doh_servers=self._doh_servers,
                    **hs_kw,
                )
                return handle, valid_items
            except CoreStartupTimeoutError:
                await port_lease.replace()
                handle = await runner.start_batch(
                    valid_items,
                    port_lease.port,
                    auth_pass,
                    has_udp,
                    upstream=upstream,
                    doh_servers=self._doh_servers,
                    **hs_kw,
                )
                return handle, valid_items
        except CoreConfigError:
            await port_lease.replace()
            try:
                handle = await runner.start_batch(
                    valid_items,
                    port_lease.port,
                    auth_pass,
                    has_udp,
                    upstream=upstream,
                    doh_servers=self._doh_servers,
                    **hs_kw,
                )
                return handle, valid_items
            except CoreConfigError:
                valid_items, poison_fails = await isolate_poisoned_outbounds(
                    runner,
                    items,
                    self._config,
                    upstream=upstream,
                    doh_servers=self._doh_servers,
                    scan_route=scan_route,
                )
                if poison_fails:
                    for pf in poison_fails:
                        if pf.failure_stage == FailureStage.POISON_CONFIG.value:
                            output.poison_count += 1
                            self._poison_cache_add(runner.engine, (pf.canonical_hash, batch_ctx_key))
                    output.hard_failures.extend(poison_fails)
                    to_db = (
                        poison_fails
                        if not defer_failure_db_writes
                        else [pf for pf in poison_fails if pf.failure_stage == FailureStage.POISON_CONFIG.value]
                    )
                    if to_db:
                        try:
                            await self._db.add_failures_bulk(to_db)
                        except Exception:
                            output.db_write_errors += 1
                    await report_progress(len(poison_fails), 0, 0)
                if not valid_items:
                    return None, []
                has_udp = any(r.transport_layer == TransportLayer.UDP for r, _ in valid_items)
                handle = await runner.start_batch(
                    valid_items,
                    port_lease.port,
                    auth_pass,
                    has_udp,
                    upstream=upstream,
                    doh_servers=self._doh_servers,
                    **hs_kw,
                )
                return handle, valid_items

    async def _filter_cached_poisons(
        self,
        *,
        runner: CoreRunnerBase,
        batch: list[ProxyRecord],
        batch_ctx_key: str,
        scan_route: str,
        defer_failure_db_writes: bool,
        output: BatchScanOutput,
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> list[ProxyRecord]:
        """حذف رکوردهایی که در همین کانتکست قبلاً در _poison_cache ثبت شده‌اند."""
        engine_poisons = self._poison_bucket(runner.engine)
        cached_poison_recs = [r for r in batch if (r.canonical_hash, batch_ctx_key) in engine_poisons]
        clean_batch = [r for r in batch if (r.canonical_hash, batch_ctx_key) not in engine_poisons]
        if cached_poison_recs:
            c_fails = [
                build_failure_record(
                    r,
                    failure_stage=FailureStage.POISON_CONFIG.value,
                    triage_reason=f"{runner.engine.value}_config_rejected_cached",
                    attempts=0,
                    last_error="poison_cache_hit",
                    scan_route=scan_route,
                    core_engine_override=runner.engine.value,
                )
                for r in cached_poison_recs
            ]
            output.hard_failures.extend(c_fails)
            if not defer_failure_db_writes:
                try:
                    await self._db.add_failures_bulk(c_fails)
                except Exception:
                    output.db_write_errors += 1
            await report_progress(len(c_fails), 0, 0)
        return clean_batch
