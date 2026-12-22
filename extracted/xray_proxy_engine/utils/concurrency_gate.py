"""Unified cancellation-safe dynamic async concurrency gate.

Shared by AutoTuner (xray/singbox/tcp gates) and ObfsBenchmarkManager
so concurrency limits can scale up/down live without restarting worker pools.
"""
from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


class DynamicConcurrencyGate:
    """
    دروازه هم‌زمانی پویا (Adjustable Async Semaphore):
    - امکان کم و زیاد کردن لحظه‌ای سقف هم‌زمانی (تعداد هسته‌های xray/sing-box، سوکت‌های TCP یا
      اسلات‌های آزمایشگاه مخفی‌سازی) در میانه اجرا بدون نیاز به توقف یا راه‌اندازی مجدد Workerها.
    - ایمن در برابر CancelledError (انتقال بیدارباش به منتظر بعدی و آزادسازی تضمینی با asyncio.shield).
    """

    def __init__(self, initial_limit: int, min_limit: int = 1, max_limit: int = 512) -> None:
        self._min_limit = max(1, int(min_limit))
        self._max_limit = max(self._min_limit, int(max_limit))
        self._limit = max(self._min_limit, min(self._max_limit, int(initial_limit)))
        self._inflight = 0
        self._cond = asyncio.Condition()

    @property
    def current_limit(self) -> int:
        return self._limit

    @property
    def limit(self) -> int:
        """نام مستعار خوانا برای current_limit."""
        return self._limit

    @property
    def inflight(self) -> int:
        return self._inflight

    @property
    def active(self) -> int:
        """نام مستعار خوانا برای inflight."""
        return self._inflight

    async def set_limit(self, new_limit: int) -> int:
        clamped = max(self._min_limit, min(self._max_limit, int(new_limit)))
        async with self._cond:
            old = self._limit
            self._limit = clamped
            if clamped > old:
                self._cond.notify_all()
        return clamped

    async def acquire(self) -> None:
        async with self._cond:
            try:
                while self._inflight >= self._limit:
                    await self._cond.wait()
            except BaseException:
                if self._inflight < self._limit:
                    self._cond.notify(1)
                raise
            self._inflight += 1

    async def _release_locked(self) -> None:
        async with self._cond:
            self._inflight = max(0, self._inflight - 1)
            self._cond.notify(1)

    async def release(self) -> None:
        await asyncio.shield(self._release_locked())

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        await self.acquire()
        try:
            yield
        finally:
            await self.release()
