from __future__ import annotations

import asyncio
import math
import weakref

from config import AppConfig
from cores.base_runner import CoreRunnerBase, CoreStartupTimeoutError
from cores.batch_builder import build_singbox_batch_config, build_xray_batch_config
from models.schemas import (
    CoreEngine,
    FailureStage,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
    build_failure_record,
)
from utils.async_helpers import gather_or_cancel
from utils.upstream import UpstreamProxy

# سمافور سراسری به تفکیک Event Loop برای مهار جهش CPU هنگام ایزوله‌سازی هم‌زمان چند دسته (رفع P5)
_LOOP_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[int, asyncio.Semaphore]] = weakref.WeakKeyDictionary()


def _get_validate_semaphore(config: AppConfig) -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    limit = max(1, int(config.poison_validate_max_concurrency))
    by_lim = _LOOP_SEMAPHORES.get(loop)
    if by_lim is None:
        by_lim = {}
        _LOOP_SEMAPHORES[loop] = by_lim
    sem = by_lim.get(limit)
    if sem is None:
        sem = asyncio.Semaphore(limit)
        by_lim[limit] = sem
    return sem


def _build_validation_payload(
    runner: CoreRunnerBase,
    items: list[tuple[ProxyRecord, dict]],
    config: AppConfig,
    upstream: UpstreamProxy | None = None,
    doh_servers: tuple[str, ...] = (),
) -> bytes:
    # رفع H-6: هم‌ترازی کامل کانفیگ اعتبارسنجی با کانفیگ اجرایی (has_udp و doh_servers واقعی)
    has_udp = any(r.transport_layer == TransportLayer.UDP for r, _ in items)
    if runner.engine == CoreEngine.XRAY:
        return build_xray_batch_config(
            items, 20001, "chkpass", config, has_udp=has_udp, upstream=upstream, doh_servers=doh_servers
        )
    return build_singbox_batch_config(
        items, 20001, "chkpass", upstream=upstream, doh_servers=doh_servers
    )


async def isolate_poisoned_outbounds(
    runner: CoreRunnerBase,
    items: list[tuple[ProxyRecord, dict]],
    config: AppConfig,
    upstream: UpstreamProxy | None = None,
    doh_servers: tuple[str, ...] = (),
    *,
    scan_route: str | None = None,
) -> tuple[list[tuple[ProxyRecord, dict]], list[ScanFailureRecord]]:
    """
    جست‌وجوی دودویی موازی با سقف هم‌زمانی سراسری (رفع #12 و P5):
    - دو نیمه چپ و راست موازی بررسی می‌شوند، اما حداکثر poison_validate_max_concurrency (پیش‌فرض ۴)
      پروسه تست هم‌زمان در کل سیستم اجرا می‌شود تا باعث CoreStartupTimeoutError دسته‌های سالم نشود.
    """
    if not items:
        return [], []

    sem = _get_validate_semaphore(config)
    # رفع OPT-7: سقف بودجه برای جلوگیری از انفجار ~2n فراخوانی اعتبارسنجی در دسته‌های پر از کانفیگ خراب
    validate_budget = max(24, 4 * math.ceil(math.log2(max(2, len(items)))))
    validate_used = 0

    async def _bounded_validate(subset: list[tuple[ProxyRecord, dict]], *, count_budget: bool = True) -> tuple[bool, str]:
        nonlocal validate_used
        if count_budget:
            validate_used += 1
        payload = _build_validation_payload(runner, subset, config, upstream, doh_servers=doh_servers)
        async with sem:
            ok_v, err_v = await runner.validate_config_bytes(payload)
        # رفع C-3: اگر پیاده‌سازی سفارشی رشته تایم‌اوت برگرداند نیز نباید مسموم تلقی شود
        if not ok_v and err_v.startswith(("xray_test_timeout", "singbox_check_timeout")):
            raise CoreStartupTimeoutError(err_v)
        return ok_v, err_v

    ok, err = await _bounded_validate(items, count_budget=False)
    if ok:
        return items, []

    valid_items: list[tuple[ProxyRecord, dict]] = []
    poison_failures: list[ScanFailureRecord] = []
    route_val = scan_route or (ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value)

    async def _split_search(subset: list[tuple[ProxyRecord, dict]], last_err: str) -> None:
        n = len(subset)
        if n == 0:
            return
        if n == 1:
            rec = subset[0][0]
            poison_failures.append(
                build_failure_record(
                    rec,
                    failure_stage=FailureStage.POISON_CONFIG.value,
                    triage_reason=f"{runner.engine.value}_config_rejected",
                    attempts=1,
                    last_error=last_err,
                    scan_route=route_val,
                    core_engine_override=runner.engine.value,
                )
            )
            return

        if validate_used >= validate_budget:
            # رفع OPT-7: پس از اتمام بودجه جست‌وجوی دودویی، باقی‌مانده با CORE_ERROR ثبت می‌شود و وارد _poison_cache نمی‌شود
            for rec, _ in subset:
                poison_failures.append(
                    build_failure_record(
                        rec,
                        failure_stage=FailureStage.CORE_ERROR.value,
                        triage_reason="validate_budget_exceeded",
                        attempts=1,
                        last_error=last_err or "validate_budget_exceeded",
                        scan_route=route_val,
                        core_engine_override=runner.engine.value,
                    )
                )
            return

        mid = n // 2
        left = subset[:mid]
        right = subset[mid:]

        (left_ok, left_err), (right_ok, right_err) = await gather_or_cancel(
            [
                asyncio.create_task(_bounded_validate(left)),
                asyncio.create_task(_bounded_validate(right)),
            ]
        )

        if left_ok and right_ok:
            # گارد تداخل بین‌رکوردی (مثلاً outbound_tag تکراری): هر دو نیمه به‌تنهایی معتبرند اما ترکیبشان خطا داد
            seen_tags: set[str] = set()
            dedup_left_right: list[tuple[ProxyRecord, dict]] = []
            for rec, ob in subset:
                if rec.outbound_tag in seen_tags:
                    poison_failures.append(
                        build_failure_record(
                            rec,
                            failure_stage=FailureStage.CORE_ERROR.value,
                            triage_reason="duplicate_outbound_tag_conflict",
                            attempts=1,
                            last_error=last_err or "duplicate_outbound_tag_conflict",
                            scan_route=route_val,
                            core_engine_override=runner.engine.value,
                        )
                    )
                else:
                    seen_tags.add(rec.outbound_tag)
                    dedup_left_right.append((rec, ob))
            if len(dedup_left_right) < len(subset):
                valid_items.extend(dedup_left_right)
                return
            # یک بازتست سریع برای تشخیص خطای گذرا vs تداخل واقعی
            re_ok, re_err = await _bounded_validate(subset)
            if re_ok:
                valid_items.extend(subset)
            else:
                for rec, _ in subset:
                    poison_failures.append(
                        build_failure_record(
                            rec,
                            failure_stage=FailureStage.CORE_ERROR.value,
                            triage_reason="batch_inter_item_conflict",
                            attempts=1,
                            last_error=re_err or last_err or "batch_inter_item_conflict",
                            scan_route=route_val,
                            core_engine_override=runner.engine.value,
                        )
                    )
            return

        followups = []
        if left_ok:
            valid_items.extend(left)
        else:
            followups.append(_split_search(left, left_err))

        if right_ok:
            valid_items.extend(right)
        else:
            followups.append(_split_search(right, right_err))

        if followups:
            await gather_or_cancel([asyncio.create_task(coro) for coro in followups])

    await _split_search(items, err)
    return valid_items, poison_failures
