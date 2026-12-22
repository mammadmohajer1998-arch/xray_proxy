"""HealthScanner probe outcome recording & in-batch post-check (Warm Ping + 64KB DPI) mixin.

Extracted from scanner/health_scanner.py for modular readability and isolated testing.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from cores.base_runner import CoreRunnerBase
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TriageClass,
    build_failure_record,
)
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.ip_prober import ProbeOutcome, _make_basic_auth_header
from scanner.scanner_primitives import BatchScanOutput, SpeedCheckResult
from utils.async_helpers import cancel_and_drain
from utils.cdn_detector import annotate_cdn_on_healthy, format_cdn_tag
from utils.cf_cleaner import build_revived_uri, inject_pcs_to_uri
from utils.country_meta import apply_remark_to_uri, format_remark_with_country, get_country_full_name
from utils.ip_intelligence import apply_ip_report_to_healthy
from utils.upstream import UpstreamProxy


class HealthScannerOutcomesMixin:
    """ثبت نتایج پراکسی‌های سالم/ناموفق، هم‌گام‌سازی LiveExporter/SQLite و پس‌آزمون درون‌دسته."""

    def _build_healthy_record(
        self,
        *,
        rec: ProxyRecord,
        outcome: ProbeOutcome,
        runner: CoreRunnerBase,
        limiter: AdaptiveConcurrencyLimiter,
        rescue_pass: int,
        scan_route: str,
        pinned_certs: dict[str, str] | None,
        finalmask_tcp: dict | None,
        finalmask_udp: dict | None,
        prepared_ob_by_hash: dict[str, dict],
        output: BatchScanOutput,
    ) -> HealthyProxyRecord:
        """ساخت رکورد استاندارد HealthyProxyRecord با غنی‌سازی Remark، لینک احیاشده و Cert-Pin."""
        full_country = get_country_full_name(outcome.country_code)
        enriched_remark = format_remark_with_country(rec.remark, outcome.country_code)
        eff_scan_route = (
            ScanRoute.IRAN_CLEAN_CF.value
            if (
                scan_route == ScanRoute.IRAN.value
                and rec.runtime_address_override is not None
                and (rec.dpi_profile or '').startswith('clean_cf:')
            )
            else scan_route
        )

        is_finalmask_route = bool(finalmask_tcp or finalmask_udp) or scan_route in {
            ScanRoute.IRAN_FRAGMENT.value,
            ScanRoute.IRAN_NOISE.value,
        }
        if is_finalmask_route:
            fm_tag = "[Noise]" if scan_route == ScanRoute.IRAN_NOISE.value else "[Fragment]"
            if fm_tag not in enriched_remark:
                enriched_remark = f"{enriched_remark} {fm_tag}"[:256]
            prep_ob = prepared_ob_by_hash.get(rec.canonical_hash)
            if prep_ob is not None:
                output.finalmask_ready_by_hash[rec.canonical_hash] = prep_ob

        if rec.revived_uri:
            base_uri = rec.revived_uri
        elif rec.dns_was_poisoned and rec.resolved_ip and rec.resolved_ip != rec.server_host:
            base_uri = build_revived_uri(rec.raw_uri, rec.resolved_ip)
        else:
            base_uri = rec.raw_uri

        pin_sha = (pinned_certs.get(rec.canonical_hash) if pinned_certs else None) or rec.runtime_pinned_cert
        if pin_sha:
            base_uri = inject_pcs_to_uri(base_uri, pin_sha)

        h_rec = HealthyProxyRecord(
            canonical_hash=rec.canonical_hash,
            raw_uri=rec.raw_uri,
            protocol=rec.protocol,
            remark=enriched_remark,
            server_host=rec.server_host,
            resolved_ip=rec.resolved_ip,
            server_port=rec.server_port,
            transport=rec.transport,
            security=rec.security,
            allow_insecure=rec.allow_insecure,
            core_engine=runner.engine.value,
            json_filename=rec.json_filename,
            outbound_tag=rec.outbound_tag,
            exit_ipv4=outcome.exit_ipv4,
            country_code=outcome.country_code,
            colo=outcome.colo,
            tcp_ms=rec.tcp_ms,
            ping_ms=outcome.ping_ms,
            warm_ping_ms=outcome.warm_ping_ms,
            probe_source=outcome.probe_source,
            rescue_pass=rescue_pass,
            is_cloudflare=outcome.is_cloudflare,
            is_cdn=rec.is_cdn,
            cdn_type=rec.cdn_type,
            scan_route=eff_scan_route,
            transport_layer=rec.transport_layer.value,
            sni=rec.sni,
            host_header=rec.host_header,
            has_finalmask=rec.has_finalmask or bool(finalmask_tcp or finalmask_udp),
            iran_failure_reason=rec.iran_failure_reason if eff_scan_route != ScanRoute.IRAN.value else "",
            revived_uri="",
            dpi_profile=rec.dpi_profile,
            country_name=full_country,
            working_uri="",
            ping_type=outcome.ping_type,
            loop_lag_ms=round(limiter.last_loop_lag_ms, 2),
            leak_guard_off=self._leak_guard_off,
        )
        annotate_cdn_on_healthy(h_rec)
        if bool(getattr(self._config, 'tag_cdn_in_remark', True)):
            cdn_tag = format_cdn_tag(h_rec.is_cdn, h_rec.cdn_type)
            if cdn_tag not in enriched_remark and '[CDN:' not in enriched_remark and '[Direct]' not in enriched_remark:
                enriched_remark = f"{enriched_remark} {cdn_tag}"[:256]
        h_rec.remark = enriched_remark
        h_rec.revived_uri = apply_remark_to_uri(rec.revived_uri, enriched_remark) if rec.revived_uri else ""
        h_rec.working_uri = apply_remark_to_uri(base_uri, enriched_remark)
        return h_rec

    async def _record_alive_outcome(
        self,
        *,
        rec: ProxyRecord,
        outcome: ProbeOutcome,
        runner: CoreRunnerBase,
        limiter: AdaptiveConcurrencyLimiter,
        rescue_pass: int,
        scan_route: str,
        pinned_certs: dict[str, str] | None,
        finalmask_tcp: dict | None,
        finalmask_udp: dict | None,
        prepared_ob_by_hash: dict[str, dict],
        output: BatchScanOutput,
        batch_alive_recs: list[ProxyRecord],
        task_state: dict[str, str],
        completed_hashes: set[str],
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """ثبت پراکسی سالم در حافظه، SQLite، LiveExporter و اطلاع‌رسانی زنده."""
        await limiter.record_success(outcome.ping_ms, tcp_ms=rec.tcp_ms)
        healthy_rec = self._build_healthy_record(
            rec=rec,
            outcome=outcome,
            runner=runner,
            limiter=limiter,
            rescue_pass=rescue_pass,
            scan_route=scan_route,
            pinned_certs=pinned_certs,
            finalmask_tcp=finalmask_tcp,
            finalmask_udp=finalmask_udp,
            prepared_ob_by_hash=prepared_ob_by_hash,
            output=output,
        )
        # تحلیل هم‌زمان تمیزی آی‌پی به محض کشف پراکسی سالم (در صورت موجود بودن در کش، امتیاز فوری اعمال می‌شود)
        if self._ip_analyzer is not None:
            cached_rep = self._ip_analyzer.submit(
                healthy_rec.canonical_hash,
                healthy_rec.exit_ipv4,
                record=healthy_rec,
            )
            if cached_rep is not None:
                apply_ip_report_to_healthy(healthy_rec, cached_rep)
        output.healthy_records.append(healthy_rec)
        output.healthy_source_proxies.append(rec)
        batch_alive_recs.append(rec)
        task_state[rec.canonical_hash] = "done"
        completed_hashes.add(rec.canonical_hash)
        try:
            await self._db.add_healthy(healthy_rec)
        except Exception:
            output.db_write_errors += 1
        if self._auto_tuner is not None:
            self._auto_tuner.record_probe_outcome("ok", latency_ms=outcome.ping_ms)
        prep_ob_live = prepared_ob_by_hash.get(rec.canonical_hash)
        try:
            await self._live.write(healthy_rec, outbound=prep_ob_live)
        except Exception:
            output.live_write_errors += 1
        if self._on_healthy_callback is not None:
            try:
                self._on_healthy_callback(healthy_rec, self._live.predict_json_path(healthy_rec))
            except Exception:
                pass
        await report_progress(1, 1, 0)

    async def _record_probe_failure(
        self,
        *,
        rec: ProxyRecord,
        outcome: ProbeOutcome,
        runner: CoreRunnerBase,
        rescue_pass: int,
        upstream: UpstreamProxy | None,
        scan_route: str,
        defer_failure_db_writes: bool,
        failure_stage: str,
        triage_reason: str,
        iran_reason_prefix: str,
        include_in_failed_sources: bool,
        force_db_write: bool,
        output: BatchScanOutput,
        batch_db_failures: list[ScanFailureRecord],
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """ثبت یکنواخت شکست نهایی یک پروب در خروجی دسته و صف نوشتن DB."""
        if scan_route == ScanRoute.IRAN.value:
            rec.iran_failure_reason = f"{iran_reason_prefix}: {outcome.error_message}"
        fail_rec = build_failure_record(
            rec,
            failure_stage=failure_stage,
            triage_reason=triage_reason,
            attempts=rescue_pass + 1,
            last_error=outcome.error_message,
            scan_route=scan_route,
            core_engine_override=runner.engine.value,
        )
        output.hard_failures.append(fail_rec)
        if include_in_failed_sources:
            output.failed_source_proxies.append(rec)
        if not defer_failure_db_writes or force_db_write:
            batch_db_failures.append(fail_rec)
        await report_progress(1, 0, 0)

    async def _handle_probe_outcome(
        self,
        *,
        rec: ProxyRecord,
        outcome: ProbeOutcome,
        runner: CoreRunnerBase,
        limiter: AdaptiveConcurrencyLimiter,
        rescue_pass: int,
        upstream: UpstreamProxy | None,
        scan_route: str,
        defer_failure_db_writes: bool,
        pinned_certs: dict[str, str] | None,
        finalmask_tcp: dict | None,
        finalmask_udp: dict | None,
        prepared_ob_by_hash: dict[str, dict],
        output: BatchScanOutput,
        batch_alive_recs: list[ProxyRecord],
        batch_db_failures: list[ScanFailureRecord],
        task_state: dict[str, str],
        completed_hashes: set[str],
        report_progress: Callable[[int, int, int], asyncio.Future | object],
    ) -> None:
        """هدایت نتیجه پروب یک پراکسی به مسیر مناسب (ALIVE / CERT_FAIL / TIMEOUT / HARD_FAIL)."""
        if outcome.triage == TriageClass.ALIVE:
            await self._record_alive_outcome(
                rec=rec,
                outcome=outcome,
                runner=runner,
                limiter=limiter,
                rescue_pass=rescue_pass,
                scan_route=scan_route,
                pinned_certs=pinned_certs,
                finalmask_tcp=finalmask_tcp,
                finalmask_udp=finalmask_udp,
                prepared_ob_by_hash=prepared_ob_by_hash,
                output=output,
                batch_alive_recs=batch_alive_recs,
                task_state=task_state,
                completed_hashes=completed_hashes,
                report_progress=report_progress,
            )
            return

        if outcome.triage == TriageClass.CERT_FAIL:
            await limiter.record_hard_fail()
            if self._auto_tuner is not None:
                self._auto_tuner.record_probe_outcome("hard_fail")
            if rescue_pass == 0:
                output.rescue_cert_queue.append(rec)
                await report_progress(1, 0, 1)
                return
            await self._record_probe_failure(
                rec=rec,
                outcome=outcome,
                runner=runner,
                rescue_pass=rescue_pass,
                upstream=upstream,
                scan_route=scan_route,
                defer_failure_db_writes=defer_failure_db_writes,
                failure_stage=FailureStage.UPSTREAM_FAILED.value if upstream is not None else FailureStage.CERT_ERROR.value,
                triage_reason="cert_rescue_failed",
                iran_reason_prefix="cert_error",
                include_in_failed_sources=True,
                force_db_write=False,
                output=output,
                batch_db_failures=batch_db_failures,
                report_progress=report_progress,
            )
            return

        if outcome.triage in {
            TriageClass.AMBIGUOUS_TIMEOUT,
            TriageClass.LOCAL_CONGESTION,
            TriageClass.CF_BLOCKED,
        }:
            if outcome.triage == TriageClass.LOCAL_CONGESTION:
                await limiter.record_local_congestion()
                if bool(getattr(self._config, "enable_saturation_oracle", True)):
                    self._saturation_oracle.record_canary_sample(None)
                if self._auto_tuner is not None:
                    self._auto_tuner.record_probe_outcome("local_err")
            else:
                await limiter.record_timeout()
                if self._auto_tuner is not None:
                    self._auto_tuner.record_probe_outcome("timeout")
            if rescue_pass == 0:
                output.rescue_timeout_queue.append(rec)
                await report_progress(1, 0, 1)
                return
            await self._record_probe_failure(
                rec=rec,
                outcome=outcome,
                runner=runner,
                rescue_pass=rescue_pass,
                upstream=upstream,
                scan_route=scan_route,
                defer_failure_db_writes=defer_failure_db_writes,
                failure_stage=FailureStage.UPSTREAM_FAILED.value if upstream is not None else FailureStage.RESCUE_TIMEOUT.value,
                triage_reason=outcome.triage.value,
                iran_reason_prefix="rescue_timeout",
                include_in_failed_sources=True,
                force_db_write=False,
                output=output,
                batch_db_failures=batch_db_failures,
                report_progress=report_progress,
            )
            return

        await limiter.record_hard_fail()
        if self._auto_tuner is not None:
            self._auto_tuner.record_probe_outcome("hard_fail")
        is_leak = outcome.error_message == "host_ip_leak"
        hard_stage = (
            FailureStage.UPSTREAM_FAILED.value
            if upstream is not None
            else (FailureStage.TRIAGE_HARD.value if rescue_pass == 0 else FailureStage.RESCUE_TIMEOUT.value)
        )
        await self._record_probe_failure(
            rec=rec,
            outcome=outcome,
            runner=runner,
            rescue_pass=rescue_pass,
            upstream=upstream,
            scan_route=scan_route,
            defer_failure_db_writes=defer_failure_db_writes,
            failure_stage=hard_stage,
            triage_reason="host_ip_leak" if is_leak else "hard_protocol_or_auth_fail",
            iran_reason_prefix="direct_fail",
            include_in_failed_sources=not is_leak,
            force_db_write=is_leak,
            output=output,
            batch_db_failures=batch_db_failures,
            report_progress=report_progress,
        )

    async def _probe_single_post_check(
        self,
        *,
        rec: ProxyRecord,
        handle: Any,
        auth_header: str | None,
        do_warm: bool,
        do_dpi: bool,
        warm_sem: asyncio.Semaphore,
        dpi_sem: asyncio.Semaphore,
        res: SpeedCheckResult,
        warm_updates: list[tuple[float, str]],
        dpi_updates: list[tuple[float | None, int | None, str, str]],
        username_override: str | None = None,
    ) -> bool:
        """
        منطق واحد پس‌آزمون یک پراکسی (Warm Ping + تست ۶۴KB ضدقطع ۵حالته)
        مشترک بین حالت درون‌دسته (_run_in_batch_post_check) و مستقل (measure_post_checks).
        خروجی: True اگر تست ۶۴KB با موفقیت ('ok') گذرانده شد.
        """
        dpi_passed_ok = False
        eff_user = username_override or rec.outbound_tag
        dpi_ttfb_ms: float | None = None

        if do_dpi:
            async with dpi_sem:
                # بهینه‌سازی v79 (Fused TTFB): در صورت دسترس بودن probe_anti_dpi_cut_with_ttfb، TTFB برای ادغام در Warm Ping ذخیره می‌شود
                # نکته: اگر تست/ماک مستقیماً probe_anti_dpi_cut را جایگزین کرده باشد، همان مسیر استاندارد اجرا می‌شود
                dpi_fn = getattr(self._prober, "probe_anti_dpi_cut_with_ttfb", None)
                use_fused_dpi = (
                    callable(dpi_fn)
                    and type(self._prober).probe_anti_dpi_cut is getattr(self._prober.probe_anti_dpi_cut, "__func__", None)
                )
                if use_fused_dpi:
                    prefer_nc = bool(getattr(self._config, "enable_cf_worker_non_cf_probe", True)) and bool(rec.is_cloudflare)
                    dpi_st, spd, dpi_ttfb_ms = await dpi_fn(
                        port=handle.port,
                        username=eff_user,
                        password=handle.auth_password,
                        target_bytes=self._config.anti_dpi_cut_bytes,
                        timeout_sec=self._config.anti_dpi_cut_timeout_sec,
                        auth_header=auth_header,
                        prefer_non_cf=prefer_nc,
                    )
                else:
                    dpi_st, spd = await self._prober.probe_anti_dpi_cut(
                        port=handle.port,
                        username=eff_user,
                        password=handle.auth_password,
                        target_bytes=self._config.anti_dpi_cut_bytes,
                        timeout_sec=self._config.anti_dpi_cut_timeout_sec,
                        auth_header=auth_header,
                    )

        if do_warm:
            stagger_ms = max(0.0, float(getattr(self._config, "warm_ping_stagger_ms", 15.0)))
            if stagger_ms > 0.0:
                self._warm_stagger_seq = (self._warm_stagger_seq + 1) % 8
                if self._warm_stagger_seq > 0:
                    await asyncio.sleep(min(0.12, (self._warm_stagger_seq * stagger_ms) / 1000.0))
            eff_samples = int(self._config.warm_ping_samples)
            if dpi_ttfb_ms is not None and eff_samples >= 3:
                eff_samples -= 1  # صرفه‌جویی ۱ هندشیک با ادغام TTFB واقعی ۶۴KB
            async with warm_sem:
                w_ms = await self._prober.probe_warm_ping(
                    port=handle.port,
                    username=eff_user,
                    password=handle.auth_password,
                    timeout_sec=self._config.warm_ping_timeout_sec,
                    samples=eff_samples,
                    auth_header=auth_header,
                )
            if w_ms is not None and dpi_ttfb_ms is not None:
                # ترکیب مقاوم (میانه/میانگین وزن‌دار) بدون اثرپذیری از اسپایک تک‌نمونه
                w_ms = round((w_ms * 0.65) + (dpi_ttfb_ms * 0.35), 1)
            elif w_ms is None and dpi_ttfb_ms is not None:
                w_ms = dpi_ttfb_ms
            if w_ms is not None:
                warm_updates.append((w_ms, rec.canonical_hash))

        if do_dpi:
            if dpi_st == "ok":
                dpi_db_v = 1
                dpi_passed_ok = True
                res.passed_hashes.add(rec.canonical_hash)
            elif dpi_st == "dpi_cut":
                dpi_db_v = 0
                res.cut_hashes.add(rec.canonical_hash)
                self._live.remove_proxy_json(rec.canonical_hash)
            elif dpi_st == "unconfirmed_cut":
                dpi_db_v = None
                res.unconfirmed_cut_hashes.add(rec.canonical_hash)
            elif dpi_st == "slow":
                dpi_db_v = None
                res.slow_hashes.add(rec.canonical_hash)
            else:
                dpi_db_v = None
                res.indeterminate_hashes.add(rec.canonical_hash)
            eff_spd = spd if dpi_st in {"ok", "slow"} else None
            dpi_updates.append((eff_spd, dpi_db_v, dpi_st, rec.canonical_hash))
        return dpi_passed_ok

    async def _run_in_batch_post_check(
        self,
        *,
        handle: Any,
        batch_alive_recs: list[ProxyRecord],
        batch_auth_headers: dict[str, str],
        upstream: UpstreamProxy | None,
        output: BatchScanOutput,
        post_tasks_out: list[asyncio.Task],
    ) -> None:
        """اجرای Warm Ping و تست ۶۴KB ضدقطع روی پراکسی‌های سالم درون همان هسته زنده با Watchdog و ۱ کامیت DB."""
        do_w = self._config.enable_warm_ping
        do_d = self._config.enable_anti_dpi_cut_check
        if not (do_w or do_d):
            return

        warm_up: list[tuple[float, str]] = []
        dpi_up: list[tuple[float | None, int | None, str, str]] = []
        p_res = output.post_check_result
        w_sem = self._in_batch_up_warm_sem if upstream is not None else self._in_batch_warm_sem
        d_sem = self._in_batch_up_dpi_sem if upstream is not None else self._in_batch_dpi_sem

        async def _post_one_in_batch(rec_a: ProxyRecord) -> None:
            await self._probe_single_post_check(
                rec=rec_a,
                handle=handle,
                auth_header=batch_auth_headers.get(rec_a.canonical_hash),
                do_warm=do_w,
                do_dpi=do_d,
                warm_sem=w_sem,
                dpi_sem=d_sem,
                res=p_res,
                warm_updates=warm_up,
                dpi_updates=dpi_up,
            )
            output.post_checked_hashes.add(rec_a.canonical_hash)

        post_tasks = [asyncio.create_task(_post_one_in_batch(ra)) for ra in batch_alive_recs]
        post_tasks_out.extend(post_tasks)
        n_mirrors = max(1, len(getattr(self._prober, "_speed_targets", self._config.speed_check_urls)))
        post_cap = max(
            35.0,
            (self._config.warm_ping_timeout_sec + self._config.anti_dpi_cut_timeout_sec * n_mirrors) * 2.5,
        )
        try:
            await asyncio.wait_for(asyncio.gather(*post_tasks), timeout=post_cap)
        except asyncio.CancelledError:
            await cancel_and_drain(post_tasks)
            raise
        except Exception:
            p_res.batch_errors += 1
            await cancel_and_drain(post_tasks)
            for ra in batch_alive_recs:
                if ra.canonical_hash not in output.post_checked_hashes:
                    p_res.indeterminate_hashes.add(ra.canonical_hash)
        finally:
            if warm_up or dpi_up:
                try:
                    await self._db.update_post_check_bulk(warm_up, dpi_up)
                    p_res.warm_ping_updated += len(warm_up)
                except Exception:
                    # ثبت در صف بازتلاش جهت عدم از دست رفتن دائمی ستون‌های پس‌آزمون در SQLite
                    output.db_write_errors += 1
                    output.deferred_post_updates.append((list(warm_up), list(dpi_up)))

    async def _await_and_flush_in_batch_post_checks(
        self,
        *,
        post_tasks: list[asyncio.Task[None]],
        alive_recs: list[ProxyRecord],
        warm_updates: list[tuple[float, str]],
        dpi_updates: list[tuple[float | None, int | None, str, str]],
        output: BatchScanOutput,
    ) -> None:
        """انتظار ایمن برای تسک‌های پس‌آزمون درون‌دسته (با سقف post_cap) و ثبت اتمیک نتایج در SQLite."""
        try:
            if post_tasks:
                n_mirrors = max(1, len(getattr(self._prober, "_speed_targets", self._config.speed_check_urls)))
                post_cap = max(
                    35.0,
                    (self._config.warm_ping_timeout_sec + self._config.anti_dpi_cut_timeout_sec * n_mirrors) * 2.5,
                )
                try:
                    await asyncio.wait_for(asyncio.gather(*post_tasks), timeout=post_cap)
                except asyncio.CancelledError:
                    await cancel_and_drain(post_tasks)
                    raise
                except Exception:
                    output.post_check_result.batch_errors += 1
                    await cancel_and_drain(post_tasks)
                    for ra in alive_recs:
                        if ra.canonical_hash not in output.post_checked_hashes:
                            output.post_check_result.indeterminate_hashes.add(ra.canonical_hash)
        finally:
            await cancel_and_drain(post_tasks)
            if warm_updates or dpi_updates:
                try:
                    await self._db.update_post_check_bulk(warm_updates, dpi_updates)
                    output.post_check_result.warm_ping_updated += len(warm_updates)
                except Exception:
                    output.db_write_errors += 1
                    output.deferred_post_updates.append((list(warm_updates), list(dpi_updates)))
