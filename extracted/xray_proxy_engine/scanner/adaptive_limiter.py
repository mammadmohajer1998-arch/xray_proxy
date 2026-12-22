from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


class AdaptiveConcurrencyLimiter:
    """
    کنترلر همزمانی تطبیقی نسخه v12 (رفع کامل #7 و P6):
    - پایش مستقل تاخیر Event Loop در یک Task زمان‌بندی‌شده پس‌زمینه (بدون وابستگی به نرخ موفقیت!)
    - پنجره تنظیم مبتنی بر تعداد **کل پروب‌های تمام‌شده** (موفق + شکست + تایم‌اوت) به‌جای فقط موفقیت‌ها،
      تا در لیست‌هایی با نرخ سالم ۵٪ هم واکنش سریع و دقیق باشد.
    - رصد جهش نسبت Timeout نسبت به خط پایه EWMA (اشباع محلی CPU/Go) + نسبت نرمال‌شده ping/tcp
      + خطاهای سوکت محلی ویندوز (10048/10055/10024).
    - انقضای زمانی خودکار پرچم in_congestion.
    """

    def __init__(
        self,
        initial_limit: int,
        min_limit: int,
        max_limit: int,
        additive_step: int = 15,
        backoff_factor: float = 0.75,
        window_size: int = 120,
        congestion_decay_sec: float = 5.0,
        upstream_hol_guard: bool = False,
    ) -> None:
        self._min_limit = max(1, min_limit)
        self._max_limit = max(self._min_limit, max_limit)
        self._limit = max(self._min_limit, min(self._max_limit, initial_limit))
        self._additive_step = max(1, additive_step)
        self._backoff_factor = min(0.95, max(0.3, backoff_factor))
        self._window_size = max(20, window_size)
        self._congestion_decay_sec = max(2.0, congestion_decay_sec)

        self._inflight = 0
        self._cond = asyncio.Condition()

        self._short_ratio_ewma: float | None = None
        self._long_ratio_ewma: float | None = None
        self._upstream_hol_guard = bool(upstream_hol_guard)
        self._up_rtt_short_ewma: float | None = None
        self._up_rtt_base_ewma: float | None = None
        self._up_rtt_samples: int = 0
        self.hol_backoff_events: int = 0

        # پنجره مبتنی بر کل پروب‌ها + خط پایه نسبت تایم‌اوت (رفع P6)
        self._probes_in_window = 0
        self._timeouts_in_window = 0
        self._baseline_timeout_ewma: float | None = None

        self._last_backoff_ts = 0.0
        self._congestion_until = 0.0
        self._last_loop_lag_ms = 0.0
        self._auto_tune_cap: int | None = None
        self._monitor_task: asyncio.Task | None = None

    @property
    def current_limit(self) -> int:
        return self._limit

    @property
    def min_limit(self) -> int:
        return self._min_limit

    @property
    def max_limit(self) -> int:
        return self._max_limit

    @property
    def inflight(self) -> int:
        return self._inflight

    @property
    def in_congestion(self) -> bool:
        return time.monotonic() < self._congestion_until

    @property
    def last_loop_lag_ms(self) -> float:
        return self._last_loop_lag_ms

    @asynccontextmanager
    async def monitor(self, interval_sec: float = 0.5) -> AsyncIterator[None]:
        """فعال‌سازی مانیتور مستقل Loop Lag در طول اجرای یک فاز اسکن (رفع P6)."""
        self.start_monitor(interval_sec=interval_sec)
        try:
            yield
        finally:
            await self.stop_monitor()

    def start_monitor(self, interval_sec: float = 0.5) -> None:
        if self._monitor_task is not None and not self._monitor_task.done():
            return

        async def _loop_lag_watchdog() -> None:
            while True:
                t0 = time.perf_counter()
                await asyncio.sleep(interval_sec)
                lag_ms = max(0.0, (time.perf_counter() - t0 - interval_sec) * 1000.0)
                self._last_loop_lag_ms = lag_ms
                if lag_ms >= 120.0:
                    async with self._cond:
                        self._trigger_backoff_locked(time.monotonic())

        self._monitor_task = asyncio.create_task(_loop_lag_watchdog())

    async def stop_monitor(self) -> None:
        if self._monitor_task is not None:
            if not self._monitor_task.done():
                self._monitor_task.cancel()
                try:
                    await self._monitor_task
                except asyncio.CancelledError:
                    pass
            self._monitor_task = None

    async def _release_slot_locked(self) -> None:
        async with self._cond:
            self._inflight = max(0, self._inflight - 1)
            self._cond.notify(1)

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        async with self._cond:
            try:
                while self._inflight >= self._limit:
                    await self._cond.wait()
            except BaseException:
                # رفع P-01: اگر تسک منتظر پس از notify(1) ولی پیش از اجرا Cancel شود، بیدارباش را به منتظر بعدی منتقل کن
                if self._inflight < self._limit:
                    self._cond.notify(1)
                raise
            self._inflight += 1
        try:
            yield
        finally:
            await asyncio.shield(self._release_slot_locked())

    async def record_success(self, rtt_ms: float, *, tcp_ms: float | None = None) -> None:
        now = time.monotonic()
        async with self._cond:
            if tcp_ms is not None and tcp_ms >= 15.0:
                ratio = max(1.0, min(rtt_ms / tcp_ms, 30.0))
                if self._short_ratio_ewma is None or self._long_ratio_ewma is None:
                    self._short_ratio_ewma = ratio
                    self._long_ratio_ewma = ratio
                else:
                    self._short_ratio_ewma = 0.20 * ratio + 0.80 * self._short_ratio_ewma
                    self._long_ratio_ewma = 0.05 * ratio + 0.95 * self._long_ratio_ewma

            if self._upstream_hol_guard and rtt_ms > 0:
                self._up_rtt_samples += 1
                if self._up_rtt_short_ewma is None or self._up_rtt_base_ewma is None:
                    self._up_rtt_short_ewma = rtt_ms
                    self._up_rtt_base_ewma = rtt_ms
                else:
                    self._up_rtt_short_ewma = 0.25 * rtt_ms + 0.75 * self._up_rtt_short_ewma
                    if rtt_ms < self._up_rtt_base_ewma:
                        self._up_rtt_base_ewma = 0.18 * rtt_ms + 0.82 * self._up_rtt_base_ewma
                    else:
                        self._up_rtt_base_ewma = 0.02 * rtt_ms + 0.98 * self._up_rtt_base_ewma
                if self._up_rtt_samples >= 8 and self._up_rtt_base_ewma >= 25.0 and self._up_rtt_short_ewma >= (self._up_rtt_base_ewma * 2.4):
                    self.hol_backoff_events += 1
                    self._trigger_backoff_locked(now)
            self._probes_in_window += 1
            self._maybe_adjust_locked(now)

    async def record_hard_fail(self) -> None:
        now = time.monotonic()
        async with self._cond:
            self._probes_in_window += 1
            self._maybe_adjust_locked(now)

    async def record_timeout(self) -> None:
        now = time.monotonic()
        async with self._cond:
            self._probes_in_window += 1
            self._timeouts_in_window += 1
            self._maybe_adjust_locked(now)

    async def record_local_congestion(self) -> None:
        """خطای سوکت محلی ویندوز (10048/10055/10024) -> کاهش فوری سقف همزمانی."""
        async with self._cond:
            self._trigger_backoff_locked(time.monotonic())

    async def apply_auto_tune_target(self, target_limit: int, *, action: str = "set") -> int:
        """
        هماهنگی یکپارچه کلان/خرد با AutoTuner (رفع BUG-08):
        - در کاهش/Rollback، سقف نرم _auto_tune_cap پایین می‌آید و _limit فوراً به آن محدود می‌شود.
        - در افزایش ('up')، سقف بالا می‌رود و در صورت نبود ازدحام محلی _limit نیز ارتقا می‌یابد.
        - در وضعیت پایدار ('hold') هیچ رونویسی روی Backoff لحظه‌ای AIMD انجام نمی‌شود.
        """
        clamped = max(self._min_limit, min(self._max_limit, int(target_limit)))
        async with self._cond:
            self._auto_tune_cap = clamped
            old = self._limit
            if action in {"down", "rollback"}:
                self._limit = min(self._limit, clamped)
            elif action == "up":
                if time.monotonic() >= self._congestion_until:
                    self._limit = max(self._limit, clamped)
            elif action != "hold":
                self._limit = clamped
            if self._limit > old:
                self._cond.notify_all()
            return self._limit

    def _trigger_backoff_locked(self, now: float) -> None:
        self._congestion_until = now + self._congestion_decay_sec
        if now - self._last_backoff_ts >= 1.5:
            self._limit = max(self._min_limit, int(self._limit * self._backoff_factor))
            self._last_backoff_ts = now

    def _maybe_adjust_locked(self, now: float) -> None:
        if self._probes_in_window < self._window_size:
            return

        cur_timeout_rate = self._timeouts_in_window / max(1, self._probes_in_window)
        self._probes_in_window = 0
        self._timeouts_in_window = 0

        # بررسی جهش ناگهانی نسبت تایم‌اوت نسبت به خط پایه لیست (نشانه اشباع محلی بدون تاثیر نرخ طبیعی خرابی لیست)
        timeout_spike = False
        if self._baseline_timeout_ewma is None:
            self._baseline_timeout_ewma = cur_timeout_rate
        else:
            if cur_timeout_rate >= 0.70 and (cur_timeout_rate - self._baseline_timeout_ewma) >= 0.22:
                timeout_spike = True
            self._baseline_timeout_ewma = 0.20 * cur_timeout_rate + 0.80 * self._baseline_timeout_ewma

        ratio_gradient = 1.0
        if self._short_ratio_ewma and self._long_ratio_ewma and self._short_ratio_ewma > 0:
            ratio_gradient = self._long_ratio_ewma / self._short_ratio_ewma

        hol_timeout_high = self._upstream_hol_guard and cur_timeout_rate >= 0.55
        if hol_timeout_high:
            self.hol_backoff_events += 1
        if timeout_spike or hol_timeout_high or ratio_gradient < 0.45 or self._last_loop_lag_ms >= 100.0:
            self._trigger_backoff_locked(now)
        elif now >= self._congestion_until and ratio_gradient >= 0.80 and self._last_loop_lag_ms < 60.0:
            old_limit = self._limit
            eff_max = min(self._max_limit, self._auto_tune_cap) if self._auto_tune_cap is not None else self._max_limit
            self._limit = min(eff_max, self._limit + self._additive_step)
            if self._limit > old_limit:
                self._cond.notify_all()
