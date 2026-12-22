"""Multi-Pass Failed-Proxy Retry Engine (v76).

Eliminates transient false negatives (temporary ISP jitter, NAT congestion, cold server wake-up,
single blocked DNS IP, or JA3/JA4 fingerprint reset) by running configurable progressive retry
waves over retryable failed proxies with:
- Smart retryability filtering (skips poison_config, host_ip_leak, HTTP 407 auth fail, parse errors)
- Inter-wave breathing cooldown to let router/NAT & ISP queues drain
- Progressive concurrency backoff & extended probe timeouts
- Automatic alternate DNS IP rotation (resolved_ips[1], resolved_ips[2], ...)
- Automatic uTLS fingerprint rotation (chrome -> firefox -> safari -> edge -> randomized)
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from config import AppConfig
from models.schemas import (
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
)
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, HealthScanner, SpeedCheckResult
from utils.utls_rotator import pick_utls_fingerprint
from utils.upstream import UpstreamProxy

# خطاهای قطعی و غیرقابل‌تکرار که بازاسکن روی آن‌ها هیچ شانسی ندارد
_PERMANENT_FAILURE_STAGES: frozenset[str] = frozenset(
    {
        FailureStage.PARSE.value,
        FailureStage.DNS.value,
        FailureStage.POISON_CONFIG.value,
    }
)

_PERMANENT_TRIAGE_REASONS: frozenset[str] = frozenset(
    {
        "host_ip_leak",
        "proxy_auth_failed",
        "http_407",
        "proxy_connect_407",
        "nxdomain",
    }
)


def is_failure_retryable(
    failure: ScanFailureRecord | None,
    record: ProxyRecord,
) -> bool:
    """
    تشخیص هوشمند اینکه آیا یک پراکسی شکست‌خورده ارزش بازاسکن در موج‌های بعدی را دارد یا نه:
    - خطاهای قطعی (poison_config، نشت IP میزبان، 407، خطای پارس، NXDOMAIN) -> False (هدر ندادن زمان)
    - خطاهای گذرا و مشکوک (تایم‌اوت، EOF، Reset، 502/503 لحظه‌ای هسته، شلوغی سوکت، تایم‌اوت نرم TCP) -> True
    """
    if failure is None:
        return True
    st = (failure.failure_stage or "").strip().lower()
    tr = (failure.triage_reason or "").strip().lower()
    err = (failure.last_error or "").strip().lower()

    if st in _PERMANENT_FAILURE_STAGES:
        return False
    if tr in _PERMANENT_TRIAGE_REASONS:
        return False
    if "host_ip_leak" in err or "proxy_auth_failed" in err or "http_407" in err:
        return False
    if st == FailureStage.TCP_PRECHECK.value:
        # اگر در TCP صرفاً با timeout یا congestion مواجه شده (نه connection_refused قطعی)، قابل تکرار است
        if "refused" in err or "refused" in tr:
            return False
        # اگر IP جایگزین DNS داریم، حتی برخی شکست‌های TCP هم با آی‌پی دوم قابل نجات هستند
        return True
    return True


@dataclass(frozen=True, slots=True)
class RetryWavePlan:
    wave_index: int              # 1-based (1, 2, 3, ...)
    total_waves: int
    cooldown_sec: float
    timeout_sec: float
    initial_concurrency: int
    min_concurrency: int
    max_concurrency: int
    rotate_dns_ip: bool
    rotate_utls: bool
    label: str


def build_retry_wave_plan(
    wave_index: int,
    total_waves: int,
    config: AppConfig,
    *,
    is_upstream: bool = False,
) -> RetryWavePlan:
    """ساخت برنامه تدریجی هر موج بازاسکن: مکث بیشتر، هم‌زمانی آرام‌تر، تایم‌اوت سخاوتمندانه‌تر و چرخش IP/uTLS."""
    w = max(1, int(wave_index))
    base_cd = max(0.0, float(getattr(config, "failed_retry_cooldown_sec", 2.0)))
    cooldown = round(base_cd * (1.0 + 0.45 * (w - 1)), 2) if base_cd > 0 else 0.0

    base_to = float(config.upstream_probe_timeout_sec if is_upstream else config.rescue_timeout_sec)
    timeout_mult = min(2.0, 1.0 + 0.25 * w)
    wave_timeout = round(min(22.0, max(4.0, base_to * timeout_mult)), 2)

    base_max_c = int(config.upstream_concurrency if is_upstream else config.rescue_max_concurrency)
    # کاهش تدریجی هم‌زمانی در موج‌های عمیق‌تر جهت جلوگیری از اشباع روتر و کاهش کاذب سرعت
    scale_factors = (0.65, 0.42, 0.30, 0.24, 0.20)
    factor = scale_factors[min(w - 1, len(scale_factors) - 1)]
    max_c = max(8, int(round(base_max_c * factor)))
    init_c = max(6, min(max_c, int(round(max_c * 0.85))))
    min_c = max(4, min(init_c, int(round(max_c * 0.45))))

    rot_ip = bool(getattr(config, "failed_retry_rotate_ip", True))
    rot_utls = bool(getattr(config, "failed_retry_rotate_utls", True)) and (w >= 2 or total_waves == 1)

    phase_name = "بازیابی سریع" if w == 1 else ("بازیابی عمیق + چرخش uTLS" if w == 2 else f"بازیابی نهایی موج {w}")
    return RetryWavePlan(
        wave_index=w,
        total_waves=max(1, int(total_waves)),
        cooldown_sec=cooldown,
        timeout_sec=wave_timeout,
        initial_concurrency=init_c,
        min_concurrency=min_c,
        max_concurrency=max_c,
        rotate_dns_ip=rot_ip,
        rotate_utls=rot_utls,
        label=f"موج {w}/{total_waves}: {phase_name}",
    )


@dataclass(slots=True)
class MultiPassRetrySummary:
    rescued_healthy: list[HealthyProxyRecord] = field(default_factory=list)
    rescued_sources: list[ProxyRecord] = field(default_factory=list)
    remaining_failed_sources: list[ProxyRecord] = field(default_factory=list)
    remaining_failures: list[ScanFailureRecord] = field(default_factory=list)
    post_check_result: SpeedCheckResult = field(default_factory=SpeedCheckResult)
    post_checked_hashes: set[str] = field(default_factory=set)
    db_write_errors: int = 0
    waves_executed: int = 0
    total_candidates_in: int = 0
    skipped_permanent_count: int = 0
    wave_stats: list[dict[str, Any]] = field(default_factory=list)

    def merge_wave_output(self, out: BatchScanOutput) -> int:
        self.rescued_healthy.extend(out.healthy_records)
        self.rescued_sources.extend(out.healthy_source_proxies)
        self.post_check_result.merge(out.post_check_result)
        self.post_checked_hashes.update(out.post_checked_hashes)
        self.db_write_errors += int(out.db_write_errors)
        return len(out.healthy_records)


class MultiPassRetryEngine:
    """
    موتور بازاسکن چندمرحله‌ای روی پراکسی‌های خراب (v76):
    پراکسی‌هایی که در دور اول به دلیل خطای موقت شبکه/روتر/DPI خراب شده‌اند را در N موج کنترل‌شده
    با مکث تنفس، تایم‌اوت تدریجی، چرخش آی‌پی‌های جایگزین DNS و چرخش اثرانگشت uTLS دوباره اسکن می‌کند.
    """

    def __init__(self, config: AppConfig, scanner: HealthScanner) -> None:
        self._config = config
        self._scanner = scanner

    @staticmethod
    def _order_retry_candidates(
        candidates: list[ProxyRecord],
        failures_by_hash: dict[str, ScanFailureRecord],
    ) -> list[ProxyRecord]:
        """
        اولویت‌بندی هوشمند بازاسکن (v79 Cold-Start Priority):
        - Tier 0: نودهای سرد (Cold-Start) با پینگ TCP عالی (<=200ms) که در TLS/Probe تایم‌اوت خورده‌اند (بالاترین شانس بازیابی)
        - Tier 1: سایر نودهایی که از TCP رد شده‌اند و داخل پروب خطا خورده‌اند
        - Tier 2: نودهای UDP یا بدون TCP
        - Tier 3: نودهای تایم‌اوت نرم TCP
        """
        def _rank(rec: ProxyRecord) -> tuple[int, float]:
            f = failures_by_hash.get(rec.canonical_hash)
            st = (f.failure_stage if f else "").lower()
            if st == FailureStage.TCP_PRECHECK.value:
                tier = 3
            elif rec.tcp_ms is not None and rec.tcp_ms <= 200.0:
                tier = 0
            elif rec.tcp_ms is not None:
                tier = 1
            else:
                tier = 2
            return (tier, rec.tcp_ms if rec.tcp_ms is not None else 99999.0)

        return sorted(candidates, key=_rank)

    async def run_waves(
        self,
        candidates: list[ProxyRecord],
        *,
        failures_by_hash: dict[str, ScanFailureRecord] | None = None,
        upstream: UpstreamProxy | None = None,
        scan_route: str = ScanRoute.IRAN.value,
        max_passes: int | None = None,
        defer_failure_db_writes: bool = False,
        run_in_batch_post_check: bool = False,
        should_stop_fn: Callable[[], bool] | None = None,
        wave_cb: Callable[[RetryWavePlan, int, int], None] | None = None,
        progress_cb: Callable[[RetryWavePlan, int, int, int], None] | None = None,
    ) -> MultiPassRetrySummary:
        """اجرای موج‌های متوالی بازاسکن روی پراکسی‌های شکست‌خورده قابل‌تکرار."""
        summary = MultiPassRetrySummary()
        eff_passes = max(
            0,
            min(5, int(self._config.failed_retry_passes if max_passes is None else max_passes)),
        )
        if eff_passes == 0 or not candidates:
            return summary

        f_map = failures_by_hash or {}
        dedup_pool: dict[str, ProxyRecord] = {}
        for rec in candidates:
            if rec.canonical_hash in dedup_pool:
                continue
            if is_failure_retryable(f_map.get(rec.canonical_hash), rec):
                dedup_pool[rec.canonical_hash] = rec
            else:
                summary.skipped_permanent_count += 1

        remaining = self._order_retry_candidates(list(dedup_pool.values()), f_map)
        summary.total_candidates_in = len(remaining)
        if not remaining:
            return summary

        is_up = upstream is not None
        latest_failures_by_hash: dict[str, ScanFailureRecord] = {}
        for h, f_rec in f_map.items():
            if h in dedup_pool:
                latest_failures_by_hash[h] = f_rec

        for w_idx in range(1, eff_passes + 1):
            if not remaining:
                break
            if should_stop_fn is not None and should_stop_fn():
                break

            plan = build_retry_wave_plan(w_idx, eff_passes, self._config, is_upstream=is_up)
            if plan.cooldown_sec > 0:
                await asyncio.sleep(plan.cooldown_sec)

            if should_stop_fn is not None and should_stop_fn():
                break

            if wave_cb is not None:
                wave_cb(plan, len(remaining), len(summary.rescued_healthy))

            # چرخش آی‌پی‌های جایگزین DNS و چرخش اثرانگشت uTLS در هر موج
            addr_overrides: dict[str, tuple[str, int | None]] = {}
            utls_overrides: dict[str, str] = {}
            for rec in remaining:
                if plan.rotate_dns_ip and len(rec.resolved_ips) > 1 and rec.runtime_address_override is None:
                    alt_ip = rec.resolved_ips[w_idx % len(rec.resolved_ips)]
                    if alt_ip and alt_ip != rec.resolved_ip:
                        addr_overrides[rec.canonical_hash] = (alt_ip, None)
                is_cold_start_tls = (
                    w_idx == 1
                    and bool(getattr(self._config, "failed_retry_rotate_utls", True))
                    and rec.tcp_ms is not None
                    and rec.tcp_ms <= 200.0
                    and rec.security in {"tls", "reality"}
                )
                if (plan.rotate_utls or is_cold_start_tls) and rec.security in {"tls", "reality"}:
                    fp = pick_utls_fingerprint(rec.canonical_hash, attempt=w_idx, exclude=rec.runtime_utls_fp)
                    utls_overrides[rec.canonical_hash] = fp

            limiter = AdaptiveConcurrencyLimiter(
                initial_limit=plan.initial_concurrency,
                min_limit=plan.min_concurrency,
                max_limit=plan.max_concurrency,
                additive_step=4,
                backoff_factor=0.65,
                window_size=32,
            )

            is_last_wave = w_idx == eff_passes
            defer_db_now = True if not is_last_wave else defer_failure_db_writes

            def _on_wave_prog(done: int, total: int, ok: int, _rq: int, _aimd: int, _plan: RetryWavePlan = plan) -> None:
                if progress_cb is not None:
                    progress_cb(_plan, done, total, ok)

            # بهینه‌سازی v77: تخصیص پویای تعداد هسته‌ها متناسب با ظرفیت موج و تعداد کاندیداها
            batch_sz_est = max(1, int(self._config.upstream_batch_size if is_up else self._config.batch_size_per_core))
            needed_inst = max(1, (len(remaining) + batch_sz_est - 1) // batch_sz_est)
            if is_up:
                x_inst = min(self._config.upstream_xray_instances, needed_inst)
                s_inst = min(self._config.upstream_singbox_instances, needed_inst)
            else:
                target_xr = max(2, int(round(plan.max_concurrency / max(3, batch_sz_est))))
                x_inst = max(1, min(self._config.xray_instances, needed_inst, target_xr))
                s_inst = max(1, min(self._config.singbox_instances, needed_inst))

            out = await self._scanner.scan_records(
                remaining,
                timeout_sec=plan.timeout_sec,
                limiter=limiter,
                rescue_pass=10 + w_idx,
                use_rescue_targets=True,
                upstream=upstream,
                scan_route=scan_route,
                batch_size_override=self._config.upstream_batch_size if is_up else None,
                xray_instances_override=x_inst,
                singbox_instances_override=s_inst,
                defer_failure_db_writes=defer_db_now,
                address_overrides=addr_overrides or None,
                utls_fp_overrides=utls_overrides or None,
                run_in_batch_post_check=run_in_batch_post_check,
                progress_callback=_on_wave_prog,
            )

            summary.waves_executed += 1
            rescued_this_wave = summary.merge_wave_output(out)
            alive_this_wave = {r.canonical_hash for r in out.healthy_records}

            # حفظ override موفق برای مرحله پس‌آزمون و خروجی
            for src_r in out.healthy_source_proxies:
                if src_r.canonical_hash in addr_overrides:
                    src_r.runtime_address_override = addr_overrides[src_r.canonical_hash]
                    src_r.resolved_ip = addr_overrides[src_r.canonical_hash][0]
                if src_r.canonical_hash in utls_overrides:
                    src_r.runtime_utls_fp = utls_overrides[src_r.canonical_hash]

            for f_new in out.hard_failures:
                if f_new.canonical_hash not in alive_this_wave:
                    latest_failures_by_hash[f_new.canonical_hash] = f_new
            for ah in alive_this_wave:
                latest_failures_by_hash.pop(ah, None)

            next_remaining: list[ProxyRecord] = []
            for rec in remaining:
                h = rec.canonical_hash
                if h in alive_this_wave:
                    continue
                if is_failure_retryable(latest_failures_by_hash.get(h), rec):
                    next_remaining.append(rec)

            # بهینه‌سازی v77 (هرس هوشمند موج صفر-بازده روی لیست‌های بزرگ >=50):
            pruned_zero_yield = 0
            if rescued_this_wave == 0 and w_idx < eff_passes and len(next_remaining) >= 50:
                next_plan = build_retry_wave_plan(w_idx + 1, eff_passes, self._config, is_upstream=is_up)
                focused: list[ProxyRecord] = []
                for rec_n in next_remaining:
                    has_new_ip = bool(
                        next_plan.rotate_dns_ip
                        and len(rec_n.resolved_ips) > 1
                        and rec_n.runtime_address_override is None
                    )
                    has_new_utls = bool(next_plan.rotate_utls and rec_n.security in {"tls", "reality"})
                    if has_new_ip or has_new_utls:
                        focused.append(rec_n)
                    else:
                        pruned_zero_yield += 1
                next_remaining = focused

            summary.wave_stats.append(
                {
                    "wave": w_idx,
                    "tested": len(remaining),
                    "rescued": rescued_this_wave,
                    "still_failed": len(next_remaining),
                    "pruned_zero_yield": pruned_zero_yield,
                    "timeout_sec": plan.timeout_sec,
                    "rotated_ips": len(addr_overrides),
                    "rotated_utls": len(utls_overrides),
                }
            )
            remaining = next_remaining

        rescued_hashes = {r.canonical_hash for r in summary.rescued_healthy}
        summary.remaining_failed_sources = [r for r in remaining if r.canonical_hash not in rescued_hashes]
        summary.remaining_failures = [
            f for h, f in latest_failures_by_hash.items() if h not in rescued_hashes
        ]
        return summary
