from __future__ import annotations

import asyncio
import heapq
import os
import socket
import threading
import time
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

# رجیستری سراسری درون‌پروسه برای هماهنگی چند نمونه PortPool هم‌زمان (مثلاً حین کالیبراسیون | رفع M-09)
_PROCESS_PORT_LOCK = threading.Lock()
_PROCESS_PORTS_IN_USE: set[int] = set()
_PROCESS_PORT_COOLDOWN: dict[int, float] = {}
# Min-Heap مرتب‌شده بر اساس زمان انقضا (exp_ts, port) برای جلوگیری از Head-of-Line Blocking بین استخرهای با cooldown متفاوت
_PROCESS_PORT_COOLDOWN_HEAP: list[tuple[float, int]] = []


class PortPoolExhausted(RuntimeError):
    """خطای اختصاصی نبود پورت محلی آزاد در بازه PortPool (سازگار با RuntimeError)."""


class PortPool:
    """
    تخصیص ایمن پورت محلی برای پروسه‌های تک‌پورت Xray و sing-box روی ویندوز و لینوکس (رفع #6 و M-09):
    - روی ویندوز هرگز از SO_REUSEADDR استفاده نمی‌شود؛ به‌جای آن از SO_EXCLUSIVEADDRUSE استفاده می‌شود.
    - رجیستری سراسری _PROCESS_PORT_LOCK + Min-Heap از تخصیص هم‌زمان یک پورت و قفل‌شدن cooldown کوتاه پشت cooldown بلند جلوگیری می‌کند.
    """

    def __init__(self, start: int = 21000, end: int = 29999, cooldown_sec: float = 35.0) -> None:
        s_port = int(start)
        e_port = int(end)
        if not (1024 <= s_port <= e_port <= 65535):
            raise ValueError(f"Invalid PortPool range: {s_port}-{e_port} (expected 1024 <= start <= end <= 65535)")
        self._start = s_port
        self._end = e_port
        self._cooldown_sec = max(0.0, float(cooldown_sec))
        self._next_port = s_port
        self._in_use: set[int] = set()
        self._cooldown: deque[tuple[float, int]] = deque()
        self._cooling_set: set[int] = set()
        self._lock = asyncio.Lock()

    @property
    def in_use_count(self) -> int:
        return len(self._in_use)

    @property
    def cooling_count(self) -> int:
        return len(self._cooling_set)

    @staticmethod
    def _is_port_free(port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if os.name == "nt":
                excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if excl is not None:
                    try:
                        s.setsockopt(socket.SOL_SOCKET, excl, 1)
                    except OSError:
                        pass
            try:
                s.bind(("127.0.0.1", port))
                return True
            except OSError:
                return False

    def _reclaim_expired(self) -> None:
        now = time.monotonic()
        while self._cooldown and (now - self._cooldown[0][0]) >= self._cooldown_sec:
            _, p = self._cooldown.popleft()
            self._cooling_set.discard(p)
        with _PROCESS_PORT_LOCK:
            # پاک‌سازی O(log N) سرشکن با Min-Heap (بدون Head-of-Line Blocking بین استخرهای با cooldown متفاوت)
            while _PROCESS_PORT_COOLDOWN_HEAP and _PROCESS_PORT_COOLDOWN_HEAP[0][0] <= now:
                exp_ts, p = heapq.heappop(_PROCESS_PORT_COOLDOWN_HEAP)
                if _PROCESS_PORT_COOLDOWN.get(p) == exp_ts:
                    _PROCESS_PORT_COOLDOWN.pop(p, None)

    async def acquire(self) -> int:
        async with self._lock:
            self._reclaim_expired()
            span = self._end - self._start + 1

            for _ in range(span):
                candidate = self._next_port
                self._next_port += 1
                if self._next_port > self._end:
                    self._next_port = self._start

                if candidate in self._in_use or candidate in self._cooling_set:
                    continue
                with _PROCESS_PORT_LOCK:
                    if candidate in _PROCESS_PORTS_IN_USE or candidate in _PROCESS_PORT_COOLDOWN:
                        continue
                    if not self._is_port_free(candidate):
                        continue
                    _PROCESS_PORTS_IN_USE.add(candidate)
                    self._in_use.add(candidate)
                    return candidate

            raise PortPoolExhausted(f"No free local TCP ports in range {self._start}-{self._end}")

    async def release(self, port: int) -> None:
        async with self._lock:
            self._in_use.discard(port)
            now = time.monotonic()
            with _PROCESS_PORT_LOCK:
                _PROCESS_PORTS_IN_USE.discard(port)
                if self._cooldown_sec > 0.0:
                    exp_ts = now + self._cooldown_sec
                    _PROCESS_PORT_COOLDOWN[port] = exp_ts
                    heapq.heappush(_PROCESS_PORT_COOLDOWN_HEAP, (exp_ts, port))
            if self._cooldown_sec > 0.0 and port not in self._cooling_set:
                self._cooling_set.add(port)
                self._cooldown.append((now, port))

    @asynccontextmanager
    async def lease(self) -> AsyncIterator[CorePortLease]:
        """اجاره ایمن پورت محلی با آزادسازی تضمینی در خروج عادی، خطا یا CancelledError."""
        try:
            port = await self.acquire()
        except PortPoolExhausted:
            raise
        except RuntimeError as exc:
            raise PortPoolExhausted(str(exc)) from exc
        lease_obj = CorePortLease(self, port)
        try:
            yield lease_obj
        finally:
            await lease_obj.release()

    @asynccontextmanager
    async def lease_pair(self) -> AsyncIterator[tuple[CorePortLease, CorePortLease]]:
        """اجاره اتمیک جفت پورت (مثلاً HTTP + SOCKS5 یا Proxy + API) با آزادسازی تضمینی در صورت شکست پورت دوم."""
        async with self.lease() as first:
            async with self.lease() as second:
                yield first, second


class CorePortLease:
    """
    نگهدارنده اجاره یک پورت محلی از PortPool با امکان تعویض ایمن پورت (`await lease.replace()`)
    بدون ریسک Double-Release یا نشت پورت.
    """

    __slots__ = ("_pool", "_port")

    def __init__(self, pool: PortPool, port: int) -> None:
        self._pool = pool
        self._port: int | None = port

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("Port lease has already been released")
        return self._port

    async def replace(self) -> int:
        """آزادسازی پورت فعلی و دریافت یک پورت تازه از استخر (ایمن در برابر خطا و لغو)."""
        old = self._port
        self._port = None
        if old is not None:
            await self._pool.release(old)
        self._port = await self._pool.acquire()
        return self._port

    async def release(self) -> None:
        old = self._port
        self._port = None
        if old is not None:
            await self._pool.release(old)
