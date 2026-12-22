from __future__ import annotations

import ipaddress
import random
from collections import defaultdict, deque

from models.schemas import ProxyRecord


def _extract_ip_and_subnet(rec: ProxyRecord) -> tuple[str, str]:
    host_key = (rec.resolved_ip or rec.server_host or "").strip().lower()
    try:
        ip_obj = ipaddress.ip_address(host_key)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            parts = host_key.split(".")
            return host_key, f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except ValueError:
        pass
    return host_key, host_key


def _interleave_bucket(
    records: list[ProxyRecord],
    rng: random.Random,
    *,
    preserve_order: bool = False,
) -> list[ProxyRecord]:
    """
    درهم‌آمیزی نوبتی (Round-Robin) روی دو سطح /24 و IP:
    - وقتی preserve_order=True باشد (برای Tier 0 در --smart-order | رفع M-9)،
      ترتیب بهترین نرخ موفقیت و کمترین پینگ حفظ می‌شود و صرفاً IPهای تکراری پخش می‌شوند.
    """
    if len(records) <= 2:
        return list(records)

    by_ip: dict[str, deque[ProxyRecord]] = defaultdict(deque)
    ip_to_subnet: dict[str, str] = {}
    for rec in records:
        ip_key, subnet_key = _extract_ip_and_subnet(rec)
        by_ip[ip_key].append(rec)
        ip_to_subnet[ip_key] = subnet_key

    if not preserve_order:
        for q in by_ip.values():
            if len(q) > 1:
                tmp = list(q)
                rng.shuffle(tmp)
                q.clear()
                q.extend(tmp)

    by_subnet: dict[str, deque[str]] = defaultdict(deque)
    for ip_key, subnet_key in ip_to_subnet.items():
        by_subnet[subnet_key].append(ip_key)

    subnet_queues = list(by_subnet.values())
    if not preserve_order:
        rng.shuffle(subnet_queues)
        for sq in subnet_queues:
            if len(sq) > 1:
                tmp = list(sq)
                rng.shuffle(tmp)
                sq.clear()
                sq.extend(tmp)

    ordered_ip_keys: list[str] = []
    active_subnets = deque(subnet_queues)
    while active_subnets:
        sq = active_subnets.popleft()
        ordered_ip_keys.append(sq.popleft())
        if sq:
            active_subnets.append(sq)

    # استخراج نوبتی یک پراکسی از هر IP در هر دور
    result: list[ProxyRecord] = []
    active_ips = deque(ordered_ip_keys)
    while active_ips:
        ip_key = active_ips.popleft()
        q = by_ip[ip_key]
        result.append(q.popleft())
        if q:
            active_ips.append(ip_key)

    return result


def interleave_anti_hammering(
    records: list[ProxyRecord],
    *,
    seed: int | None = None,
    preserve_order: bool = False,
) -> list[ProxyRecord]:
    """
    تغییر ۱ (الهام از shuffle-test-order در subs-check):
    ۱) تقسیم پراکسی‌ها به ۳ سبد تاخیر (سریع <=200ms، متوسط <=800ms، کند/نامشخص)
    ۲) درهم‌آمیزی نوبتی بر اساس IP و ساب‌نت /24 داخل هر سبد
    نتیجه: حفظ مزیت دسته‌های سریع + حذف کامل حمله همزمان به یک سرور واحد.
    """
    if len(records) <= 2:
        return list(records)

    rng = random.Random(seed) if seed is not None else random.Random()

    fast: list[ProxyRecord] = []
    medium: list[ProxyRecord] = []
    slow: list[ProxyRecord] = []

    for rec in records:
        if rec.tcp_ms is not None and rec.tcp_ms <= 200.0:
            fast.append(rec)
        elif rec.tcp_ms is not None and rec.tcp_ms <= 800.0:
            medium.append(rec)
        else:
            slow.append(rec)

    return (
        _interleave_bucket(fast, rng, preserve_order=preserve_order)
        + _interleave_bucket(medium, rng, preserve_order=preserve_order)
        + _interleave_bucket(slow, rng, preserve_order=preserve_order)
    )


def apply_smart_history_order(
    records: list[ProxyRecord],
    history: dict[str, tuple[int, float, int, int, int] | tuple[int, float, int]],
    *,
    seed: int | None = None,
) -> tuple[list[ProxyRecord], tuple[int, int, int]]:
    """
    تغییر ۵ (اصلاح M-02): زمان‌بندی هوشمند مبتنی بر نسبت موفقیت و تازگی تاریخچه SQLite:
    - Tier 0 (سالم‌های مطمئن): ok_hits > 0 و (آخرین اجرا سالم بوده یا نرخ موفقیت >= 50%)
    - Tier 1 (جدید یا لب‌مرزی): پراکسی‌های جدید یا موارد با سابقه ترکیبی که هنوز شانس بالایی دارند
    - Tier 2 (ناموفق‌های مکرر/اخیر): پراکسی‌های صرفاً ناموفق یا دارای شکست‌های پیاپی اخیر (آخرین اجرا خراب و fail_hits > ok_hits)
    """
    rng = random.Random(seed) if seed is not None else random.Random()

    tier0_healthy: list[tuple[float, float, ProxyRecord]] = []
    tier1_new: list[ProxyRecord] = []
    tier2_failed: list[tuple[int, ProxyRecord]] = []

    for rec in records:
        info = history.get(rec.canonical_hash)
        if info is None:
            rec.history_tier = 1
            tier1_new.append(rec)
            continue

        if len(info) >= 5:
            ok_hits, best_ping, fail_hits, last_ok_run, last_fail_run = info[:5]
            has_recency = True
        else:
            ok_hits, best_ping, fail_hits = info[:3]
            last_ok_run, last_fail_run = 0, 0
            has_recency = False

        total = ok_hits + fail_hits
        success_rate = (ok_hits / total) if total > 0 else 0.0

        # برای ورودی ۳عضوی بدون اطلاعات تازگی، صرفاً از نرخ موفقیت استفاده می‌شود (بدون مقایسه مصنوعی 1 >= 1)
        is_recent_ok = has_recency and (last_ok_run >= last_fail_run)
        if ok_hits > 0 and (is_recent_ok or success_rate >= 0.5):
            rec.history_tier = 0
            # اولویت با نرخ موفقیت بالاتر و پینگ پایین‌تر
            tier0_healthy.append((-success_rate, best_ping, rec))
        elif ok_hits > 0 and fail_hits <= ok_hits + 1:
            # سابقه موفقیت داشته ولی اخیراً یک‌بار شکست خورده -> شانس متوسط (Tier 1)
            rec.history_tier = 1
            tier1_new.append(rec)
        else:
            rec.history_tier = 2
            tier2_failed.append((fail_hits - ok_hits, rec))

    tier0_healthy.sort(key=lambda x: (x[0], x[1]))
    t0_recs = _interleave_bucket([x[2] for x in tier0_healthy], rng, preserve_order=True)
    t1_recs = _interleave_bucket(tier1_new, rng)
    tier2_failed.sort(key=lambda x: x[0])
    t2_recs = _interleave_bucket([x[1] for x in tier2_failed], rng)

    ordered: list[ProxyRecord] = []
    i0 = 0
    i1 = 0
    n0 = len(t0_recs)
    n1 = len(t1_recs)
    while i0 < n0 or i1 < n1:
        for _ in range(2):
            if i0 < n0:
                ordered.append(t0_recs[i0])
                i0 += 1
        if i1 < n1:
            ordered.append(t1_recs[i1])
            i1 += 1

    ordered.extend(t2_recs)
    return ordered, (n0, n1, len(t2_recs))
