from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any


async def cancel_and_drain(tasks: Sequence[asyncio.Task[Any]]) -> None:
    """لغو ایمن و تخلیه کامل تمام Taskهای ناتمام (بدون نشت Task یا هشدار pending)."""
    pending = [t for t in tasks if not t.done()]
    if not pending:
        return
    for t in pending:
        t.cancel()
    await asyncio.gather(*pending, return_exceptions=True)


async def gather_or_cancel(tasks: Sequence[asyncio.Task[Any]]) -> list[Any]:
    """
    اجرای هم‌زمان لیست Taskها با تضمین Cancel و Drain تمام Taskهای خواهر در صورت بروز هر خطا یا لغو.
    برخلاف asyncio.TaskGroup، نوع اصلی Exception را (بدون بسته‌بندی در ExceptionGroup) حفظ می‌کند.
    """
    if not tasks:
        return []
    try:
        return list(await asyncio.gather(*tasks))
    except BaseException:
        await cancel_and_drain(tasks)
        raise
