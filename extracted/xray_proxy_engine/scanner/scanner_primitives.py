"""Standalone data models, bounded LRU cache, mmap outbound reader & live ISP tracker.

Extracted from scanner/health_scanner.py for modularity and independent unit testing.
All symbols are re-exported in scanner/health_scanner.py for 100% backward compatibility.
"""
from __future__ import annotations

import mmap
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from models.schemas import HealthyProxyRecord, ProxyRecord, ScanFailureRecord, TransportLayer
from utils import json_compat as orjson


@dataclass(slots=True)
class SpeedCheckResult:
    passed_hashes: set[str] = field(default_factory=set)
    cut_hashes: set[str] = field(default_factory=set)
    unconfirmed_cut_hashes: set[str] = field(default_factory=set)
    slow_hashes: set[str] = field(default_factory=set)
    indeterminate_hashes: set[str] = field(default_factory=set)
    warm_ping_updated: int = 0
    batch_errors: int = 0

    def merge(self, other: SpeedCheckResult) -> None:
        self.passed_hashes.update(other.passed_hashes)
        self.cut_hashes.update(other.cut_hashes)
        self.unconfirmed_cut_hashes.update(other.unconfirmed_cut_hashes)
        self.slow_hashes.update(other.slow_hashes)
        self.indeterminate_hashes.update(other.indeterminate_hashes)
        self.warm_ping_updated += other.warm_ping_updated
        self.batch_errors += other.batch_errors


@dataclass(slots=True)
class BatchScanOutput:
    healthy_records: list[HealthyProxyRecord] = field(default_factory=list)
    healthy_source_proxies: list[ProxyRecord] = field(default_factory=list)
    rescue_timeout_queue: list[ProxyRecord] = field(default_factory=list)
    rescue_cert_queue: list[ProxyRecord] = field(default_factory=list)
    unstarted_requeue: list[ProxyRecord] = field(default_factory=list)
    failed_source_proxies: list[ProxyRecord] = field(default_factory=list)
    hard_failures: list[ScanFailureRecord] = field(default_factory=list)
    finalmask_ready_by_hash: dict[str, dict] = field(default_factory=dict)
    post_check_result: SpeedCheckResult = field(default_factory=SpeedCheckResult)
    post_checked_hashes: set[str] = field(default_factory=set)
    stuck_batches_rescued: int = 0
    poison_count: int = 0
    db_write_errors: int = 0
    unstarted_records: list[ProxyRecord] = field(default_factory=list)
    live_write_errors: int = 0
    deferred_post_updates: list[tuple[list[tuple[float, str]], list[tuple[float | None, int | None, str, str]]]] = field(default_factory=list)



class _BoundedLruSet:
    """مجموعه LRU با سقف حافظه ثابت و سازگار با رابط set (حذف قدیمی‌ترین آیتم به‌جای پاک‌سازی کل کش)."""

    __slots__ = ("_max_entries", "_data")

    def __init__(self, max_entries: int = 100_000) -> None:
        self._max_entries = max(1, int(max_entries))
        self._data: OrderedDict[tuple[str, str], None] = OrderedDict()

    def add(self, item: tuple[str, str]) -> None:
        if item in self._data:
            self._data.move_to_end(item)
            return
        self._data[item] = None
        while len(self._data) > self._max_entries:
            self._data.popitem(last=False)

    def __contains__(self, item: object) -> bool:
        if item in self._data:
            self._data.move_to_end(item)  # type: ignore[arg-type]
            return True
        return False

    def __len__(self) -> int:
        return len(self._data)

    def clear(self) -> None:
        self._data.clear()


class _MmapJsonReader:
    """نگاشت یک‌باره فایل all_proxies.json در حافظه با mmap برای خواندن O(1) بدون open/seek تکراری."""

    def __init__(self, json_path: Path) -> None:
        self._path = json_path
        self._fh: BinaryIO | None = None
        self._mm: mmap.mmap | None = None

    def __enter__(self) -> _MmapJsonReader:
        if self._path.exists() and self._path.stat().st_size > 0:
            self._fh = self._path.open("rb")
            try:
                self._mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
            except (OSError, ValueError):
                # Fallback امن برای فایل‌سیستم FUSE اندروید یا محدودیت فضای آدرس مجازی
                self._mm = None
                try:
                    self._fh.close()
                except Exception:
                    pass
                self._fh = None
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._mm is not None:
            try:
                self._mm.close()
            except Exception:
                pass
            self._mm = None
        if self._fh is not None:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None

    def read_outbound_bytes(self, rec: ProxyRecord) -> bytes:
        """خواندن بایت‌های خام JSON Outbound مستقیم از mmap بدون هیچ Parse/Serialize (v81)."""
        if self._mm is not None:
            return bytes(self._mm[rec.json_offset : rec.json_offset + rec.json_length])
        with self._path.open("rb") as fh:
            fh.seek(rec.json_offset)
            return fh.read(rec.json_length)

    def read_outbound(self, rec: ProxyRecord) -> dict:
        return orjson.loads(self.read_outbound_bytes(rec))



class LiveIspFastTracker:
    """
    ردیاب هوشمند یادگیری زنده از رفتار ISP در لایه ۱ (v79 Live ISP Fast-Track):
    ۱) اگر ۵۰ نود کلودفلری اول نرخ موفقیت ۰٪ داشتند، بقیه نودهای کلودفلری بدون اتلاف تایم‌اوت مستقیم به لایه ۲ (CleanCF) می‌روند.
    ۲) اگر روی یک (IP, Port) واحد ۳+ کانفیگ پشت‌سرهم خطای TLS/Timeout/Reset دادند (و ۰ سالم)، بقیه کانفیگ‌های همان IP:Port مستقیم به لایه نجات (L2/L3) می‌روند.
    صفر افت دقت: هیچ نودی حذف نمی‌شود؛ فقط به جای تایم‌اوت تکراری، مستقیم وارد صف احیای لایه ۲/۳ می‌شود.
    """

    def __init__(self, *, cf_min_samples: int = 50, ep_fail_threshold: int = 3, udp_min_samples: int = 30) -> None:
        self._cf_min_samples = max(10, int(cf_min_samples))
        self._ep_fail_threshold = max(2, int(ep_fail_threshold))
        self._udp_min_samples = max(10, int(udp_min_samples))
        self.cf_tested: int = 0
        self.cf_alive: int = 0
        self.cf_direct_blocked: bool = False
        self.cf_fast_tracked_count: int = 0
        self.udp_tested: int = 0
        self.udp_alive: int = 0
        self.udp_direct_blocked: bool = False
        self.udp_fast_tracked_count: int = 0
        self._ep_alive: dict[tuple[str, int], int] = {}
        self._ep_fails: dict[tuple[str, int], int] = {}
        self.ep_fast_tracked_count: int = 0

    @staticmethod
    def _effective_ep(rec: ProxyRecord) -> tuple[str, int]:
        ov = rec.runtime_address_override
        if ov is not None:
            return (ov[0] or "", int(ov[1] if ov[1] is not None else rec.server_port))
        return (rec.resolved_ip or rec.server_host or "", int(rec.server_port))

    def record_outcome(self, rec: ProxyRecord, *, alive: bool) -> None:
        ep = self._effective_ep(rec)
        # نودهایی که از قبل با Clean-CF Override شده‌اند نباید آمار CF مستقیم را آلوده کنند
        if rec.is_cloudflare and rec.runtime_address_override is None:
            self.cf_tested += 1
            if alive:
                self.cf_alive += 1
                self.cf_direct_blocked = False
            elif self.cf_tested >= self._cf_min_samples and self.cf_alive == 0:
                self.cf_direct_blocked = True
        if rec.transport_layer == TransportLayer.UDP:
            self.udp_tested += 1
            if alive:
                self.udp_alive += 1
                self.udp_direct_blocked = False
            elif self.udp_tested >= self._udp_min_samples and self.udp_alive == 0:
                self.udp_direct_blocked = True
        if ep[0]:
            if alive:
                self._ep_alive[ep] = self._ep_alive.get(ep, 0) + 1
            else:
                self._ep_fails[ep] = self._ep_fails.get(ep, 0) + 1

    def should_fast_track(self, rec: ProxyRecord) -> str | None:
        """در صورت نیاز به میان‌بر به لایه ۲/۳ علت را برمی‌گرداند؛ وگرنه None."""
        if rec.tls_peek_state in {"reset", "tls_alert"} and rec.security == "tls":
            self.ep_fast_tracked_count += 1
            return f"tls_peek_{rec.tls_peek_state}_fast_track_l3"
        if (
            self.cf_direct_blocked
            and rec.is_cloudflare
            and rec.security != "reality"
            and rec.runtime_address_override is None
        ):
            self.cf_fast_tracked_count += 1
            return "isp_fast_track_cf_blocked"
        if self.udp_direct_blocked and rec.transport_layer == TransportLayer.UDP:
            self.udp_fast_tracked_count += 1
            return "isp_fast_track_udp_blocked"
        ep = self._effective_ep(rec)
        if ep[0] and self._ep_alive.get(ep, 0) == 0 and self._ep_fails.get(ep, 0) >= self._ep_fail_threshold:
            self.ep_fast_tracked_count += 1
            return "isp_fast_track_shared_endpoint_blocked"
        return None

