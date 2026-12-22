"""SQLite Intelligence, DNS/Provider Caches, ISP Fragment Cache & Telemetry Mixin.

Extracted from storage/sqlite_manager.py for clean domain separation (0 production asserts).
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

import aiosqlite

from storage.sqlite_schema import _PROVIDER_TABLES
from utils import json_compat as orjson
from utils.io_helpers import utc_now_iso as _utc_now

if TYPE_CHECKING:
    from config import AppConfig


class SQLiteIntelligenceMixin:
    """مدیریت کش‌های DNS، کیفیت آی‌پی (۴+۳ سرویسه)، Fragment ISP، تله‌متری ساعتی و آی‌پی‌های لبه CDN."""

    if TYPE_CHECKING:
        _config: AppConfig
        _conn: aiosqlite.Connection | None
        _lock: asyncio.Lock
        _run_id: int
        _table_cols_cache: dict[str, tuple[str, ...]]

        def _require_conn(self) -> aiosqlite.Connection: ...
        async def _flush_healthy_locked(self) -> None: ...
        async def _safe_rollback_locked(self) -> None: ...

    async def load_dns_cache(self, ttl_hours: float = 6.0) -> dict[str, tuple[tuple[str, ...], bool, bool]]:
        """خواندن رکوردهای معتبر کش DNS با احترام به expires_at، چند-IP و پرچم was_poisoned (رفع M-01 و BUG-H7)."""
        self._require_conn()
        if ttl_hours <= 0:
            return {}
        now_iso = _utc_now()
        fallback_cutoff = (datetime.now(timezone.utc) - timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
        cache: dict[str, tuple[tuple[str, ...], bool, bool]] = {}
        async with self._lock:
            cur = await self._conn.execute(
                """
                SELECT domain, resolved_ip, COALESCE(resolved_ips_json, ''), is_cloudflare, COALESCE(was_poisoned, 0)
                FROM dns_cache
                WHERE (COALESCE(expires_at, '') != '' AND expires_at >= ?)
                   OR (COALESCE(expires_at, '') = '' AND updated_at >= ?)
                """,
                (now_iso, fallback_cutoff),
            )
            for domain, primary_ip, ips_json, is_cf, was_p in await cur.fetchall():
                if not domain:
                    continue
                ips: list[str] = []
                if ips_json:
                    try:
                        parsed = orjson.loads(ips_json)
                        if isinstance(parsed, list):
                            ips = [str(x) for x in parsed if x]
                    except Exception:
                        pass
                if not ips and primary_ip:
                    ips = [primary_ip]
                if ips:
                    cache[str(domain).strip().lower().rstrip(".")] = (tuple(ips), bool(is_cf), bool(was_p))
        return cache

    async def save_dns_cache_bulk(self, mapping: dict[str, tuple]) -> None:
        """ذخیره دسته‌ای IPهای معتبر، TTL واقعی و پرچم was_poisoned در جدول dns_cache (رفع M-01 و BUG-H7)."""
        if not mapping or self._conn is None:
            return
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.isoformat(timespec="seconds")
        rows = []
        for domain, val in mapping.items():
            # سازگاری با فرمت‌های ۲، ۳ و ۴ عضوی: (ips, is_cf[, ttl[, was_poisoned]])
            was_poisoned = False
            if len(val) >= 4:
                ips_raw, is_cf, ttl_sec, was_poisoned = val[0], val[1], val[2], bool(val[3])
            elif len(val) == 3:
                ips_raw, is_cf, ttl_sec = val
            else:
                ips_raw, is_cf = val[0], val[1]
                ttl_sec = 3600
            ips_tuple = (ips_raw,) if isinstance(ips_raw, str) else tuple(ips_raw)
            if not ips_tuple:
                continue
            if int(ttl_sec) <= 0:
                continue
            # رفع M-01: حفظ دقیق TTL کوتاه واقعی رکورد DNS بدون افزایش مصنوعی به ۶۰ یا ۳۰۰ ثانیه
            exp_str = (now_dt + timedelta(seconds=max(1, int(ttl_sec)))).isoformat(timespec="seconds")
            ips_json = orjson.dumps(list(ips_tuple)).decode("utf-8")
            dom_k = str(domain).strip().lower().rstrip(".")
            if dom_k:
                rows.append((dom_k, ips_tuple[0], ips_json, 1 if is_cf else 0, 1 if was_poisoned else 0, exp_str, now_str))
        if not rows:
            return
        async with self._lock:
            await self._conn.executemany(
                """
                INSERT INTO dns_cache (domain, resolved_ip, resolved_ips_json, is_cloudflare, was_poisoned, expires_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    resolved_ip = excluded.resolved_ip,
                    resolved_ips_json = excluded.resolved_ips_json,
                    is_cloudflare = excluded.is_cloudflare,
                    was_poisoned = excluded.was_poisoned,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at
                """,
                rows,
            )
            await self._conn.commit()

    async def _get_table_columns_locked(self, table_name: str) -> tuple[str, ...]:
        """کش لیست ستون‌های جدول (حذف اجرای تکراری PRAGMA table_info به ازای هر IP)."""
        cached = self._table_cols_cache.get(table_name)
        if cached is not None:
            return cached
        self._require_conn()
        c_info = await (await self._conn.execute(f"PRAGMA table_info({table_name})")).fetchall()
        cols = tuple(c[1] for c in c_info)
        self._table_cols_cache[table_name] = cols
        return cols

    async def load_ip_intelligence_cache(self, cache_days: int = 30) -> dict[str, dict]:
        """بارگذاری یکجای کش معتبر تحلیل تمیزی آی‌پی از جدول ip_intelligence (صفر هزینه API تکراری)."""
        if self._conn is None:
            return {}
        async with self._lock:
            if cache_days > 0:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=cache_days)).isoformat(timespec="seconds")
                cur = await self._conn.execute(
                    "SELECT * FROM ip_intelligence WHERE checked_at >= ?",
                    (cutoff,),
                )
            else:
                cur = await self._conn.execute("SELECT * FROM ip_intelligence")
            rows = await cur.fetchall()
            col_names = await self._get_table_columns_locked("ip_intelligence")
            out: dict[str, dict] = {}
            for r in rows:
                d = dict(zip(col_names, r))
                ip_k = str(d.get("ip") or "")
                if ip_k:
                    out[ip_k] = d
            return out

    async def save_ip_intelligence(self, row_dict: dict) -> None:
        """ذخیره یا به‌روزرسانی یک رکورد کامل تحلیل آی‌پی در جدول ip_intelligence (فیلترشده با ستون‌های معتبر جدول)."""
        if self._conn is None or not row_dict:
            return
        async with self._lock:
            allowed_cols = set(await self._get_table_columns_locked("ip_intelligence"))
            cols = [c for c in row_dict.keys() if c in allowed_cols]
            if not cols:
                return
            col_sql = ", ".join(cols)
            ph_sql = ", ".join("?" for _ in cols)
            vals = tuple(row_dict[c] for c in cols)
            await self._conn.execute(
                f"INSERT OR REPLACE INTO ip_intelligence ({col_sql}) VALUES ({ph_sql})",
                vals,
            )
            await self._conn.commit()

    async def load_provider_cache(self, provider: str, cache_days: int = 0) -> dict[str, dict]:
        """بارگذاری یکجای کش اختصاصی یک سرویس (ip2location | proxycheck | ipapi_is | abuseipdb) از جدول مجزای آن."""
        tbl = _PROVIDER_TABLES.get(provider)
        if self._conn is None or tbl is None:
            return {}
        async with self._lock:
            if cache_days > 0:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=cache_days)).isoformat(timespec="seconds")
                cur = await self._conn.execute(f"SELECT * FROM {tbl} WHERE checked_at >= ?", (cutoff,))
            else:
                cur = await self._conn.execute(f"SELECT * FROM {tbl}")
            rows = await cur.fetchall()
            col_names = await self._get_table_columns_locked(tbl)
            out: dict[str, dict] = {}
            for r in rows:
                d = dict(zip(col_names, r))
                ip_k = str(d.get("ip") or "")
                if ip_k:
                    out[ip_k] = d
            return out

    async def get_provider_record(self, provider: str, norm_ip: str, cache_days: int = 0) -> dict | None:
        """بررسی سریع وجود یک آی‌پی در جدول اختصاصی سرویس مشخص جهت تضمین عدم استعلام تکراری."""
        tbl = _PROVIDER_TABLES.get(provider)
        if self._conn is None or tbl is None or not norm_ip:
            return None
        async with self._lock:
            if cache_days > 0:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=cache_days)).isoformat(timespec="seconds")
                cur = await self._conn.execute(
                    f"SELECT * FROM {tbl} WHERE ip = ? AND checked_at >= ? LIMIT 1",
                    (norm_ip, cutoff),
                )
            else:
                cur = await self._conn.execute(f"SELECT * FROM {tbl} WHERE ip = ? LIMIT 1", (norm_ip,))
            row = await cur.fetchone()
            if row is None:
                return None
            col_names = await self._get_table_columns_locked(tbl)
            return dict(zip(col_names, row))

    async def save_provider_record(self, provider: str, row_dict: dict) -> None:
        """ذخیره یا به‌روزرسانی نتیجه خام و امتیازبندی‌شده یک سرویس در جدول اختصاصی همان سرویس (فیلترشده با ستون‌های معتبر)."""
        tbl = _PROVIDER_TABLES.get(provider)
        if self._conn is None or tbl is None or not row_dict:
            return
        async with self._lock:
            allowed_cols = set(await self._get_table_columns_locked(tbl))
            cols = [c for c in row_dict.keys() if c in allowed_cols]
            if not cols:
                return
            col_sql = ", ".join(cols)
            ph_sql = ", ".join("?" for _ in cols)
            vals = tuple(row_dict[c] for c in cols)
            await self._conn.execute(
                f"INSERT OR REPLACE INTO {tbl} ({col_sql}) VALUES ({ph_sql})",
                vals,
            )
            await self._conn.commit()

    async def update_healthy_ip_quality_for_ip(
        self,
        exit_ip: str,
        *,
        clean_score: int,
        clean_grade: str,
        fraud_score: int | None,
        is_clean_residential: bool,
        ip_isp: str,
        ip_usage_type: str,
        ip_risk_flags: str,
        ip_status_reason: str,
        ip_providers_checked: int = 0,
        ip_consensus_summary: str = "",
    ) -> None:
        """به‌روزرسانی لحظه‌ای امتیاز اجماعی تمیزی روی تمام رکوردهای سالم دارای exit_ipv4 یکسان در اجرای فعلی."""
        if self._conn is None or not exit_ip or self._run_id <= 0:
            return
        async with self._lock:
            await self._flush_healthy_locked()
            await self._conn.execute(
                """
                UPDATE healthy_proxies
                SET clean_score = ?, clean_grade = ?, fraud_score = ?, is_clean_residential = ?,
                    ip_isp = ?, ip_usage_type = ?, ip_risk_flags = ?, ip_status_reason = ?,
                    ip_providers_checked = ?, ip_consensus_summary = ?
                WHERE run_id = ? AND exit_ipv4 = ?
                """,
                (
                    clean_score,
                    clean_grade,
                    fraud_score,
                    1 if is_clean_residential else 0,
                    ip_isp[:256],
                    ip_usage_type[:32],
                    ip_risk_flags[:512],
                    ip_status_reason[:512],
                    int(ip_providers_checked),
                    ip_consensus_summary[:512],
                    self._run_id,
                    exit_ip,
                ),
            )
            await self._conn.commit()

    async def update_healthy_ip_quality_bulk(
        self,
        updates: list[tuple],
    ) -> None:
        """ثبت یکجای امتیاز اجماعی (۰..۱۰۰)، رده، Fraud Score، تعداد سرویس‌ها و خلاصه اجماع روی healthy_proxies."""
        if not updates or self._conn is None:
            return
        rows = []
        for item in updates:
            if len(item) >= 11:
                cs, cg, fs, icr, isp, ut, rf, sr, pc, csum, ch = item[:11]
            else:
                cs, cg, fs, icr, isp, ut, rf, sr, ch = item[:9]
                pc, csum = 0, ""
            rows.append((cs, cg, fs, icr, isp, ut, rf, sr, int(pc), str(csum)[:512], self._run_id, ch))
        async with self._lock:
            await self._flush_healthy_locked()
            await self._conn.executemany(
                """
                UPDATE healthy_proxies
                SET clean_score = ?, clean_grade = ?, fraud_score = ?, is_clean_residential = ?,
                    ip_isp = ?, ip_usage_type = ?, ip_risk_flags = ?, ip_status_reason = ?,
                    ip_providers_checked = ?, ip_consensus_summary = ?
                WHERE run_id = ? AND canonical_hash = ?
                """,
                rows,
            )
            await self._conn.commit()

    async def load_isp_fragment_cache(self, isp_key: str, *, ttl_hours: float = 24.0) -> dict[str, object] | None:
        """خواندن بهترین پروفایل کشف‌شده Fragment برای ISP جاری از کش ۲۴ ساعته SQLite."""
        if self._conn is None or not isp_key:
            return None
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=max(1.0, ttl_hours))).isoformat(timespec="seconds")
        async with self._lock:
            row = await (
                await self._conn.execute(
                    """
                    SELECT profile_name, packets, length, interval, utls_fp, median_ms, ok_count, updated_at
                    FROM isp_fragment_cache
                    WHERE isp_key = ? AND updated_at >= ?
                    LIMIT 1
                    """,
                    (isp_key, cutoff),
                )
            ).fetchone()
            if row is None:
                return None
            return {
                "profile_name": str(row[0]),
                "packets": str(row[1]),
                "length": str(row[2]),
                "interval": str(row[3]),
                "utls_fp": str(row[4] or "chrome"),
                "median_ms": None if row[5] is None else float(row[5]),
                "ok_count": int(row[6] or 0),
                "updated_at": str(row[7] or ""),
            }

    async def save_isp_fragment_cache(
        self,
        isp_key: str,
        *,
        profile_name: str,
        packets: str,
        length: str,
        interval: str,
        utls_fp: str = "chrome",
        median_ms: float | None = None,
        ok_count: int = 0,
    ) -> None:
        """ذخیره بهترین پروفایل Fragment کشف‌شده برای ISP جاری در SQLite."""
        if self._conn is None or not isp_key:
            return
        async with self._lock:
            await self._conn.execute(
                """
                INSERT OR REPLACE INTO isp_fragment_cache (
                    isp_key, profile_name, packets, length, interval, utls_fp, median_ms, ok_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (isp_key, profile_name, packets, length, interval, utls_fp, median_ms, int(ok_count), _utc_now()),
            )
            await self._conn.commit()

    async def upsert_hourly_telemetry_bulk(self, rows: list[dict[str, object]]) -> None:
        """ثبت تجمعی تلمتری ساعتی ۲۴×۷ فیلترینگ اپراتور برای رادار ساعتی (v87)."""
        if not rows or self._conn is None:
            return
        now = _utc_now()
        params = [
            (
                str(r.get("isp_key") or "default"),
                int(r.get("hour") or 0) % 24,
                str(r.get("combo_key") or ""),
                int(r.get("alive_count") or 0),
                int(r.get("dpi_cut_count") or 0),
                int(r.get("failed_count") or 0),
                r.get("median_ping_ms"),
                now,
            )
            for r in rows
            if r.get("combo_key")
        ]
        if not params:
            return
        async with self._lock:
            await self._conn.executemany(
                """
                INSERT INTO isp_hourly_telemetry
                    (isp_key, hour, combo_key, alive_count, dpi_cut_count, failed_count, median_ping_ms, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(isp_key, hour, combo_key) DO UPDATE SET
                    alive_count = isp_hourly_telemetry.alive_count + excluded.alive_count,
                    dpi_cut_count = isp_hourly_telemetry.dpi_cut_count + excluded.dpi_cut_count,
                    failed_count = isp_hourly_telemetry.failed_count + excluded.failed_count,
                    median_ping_ms = CASE
                        WHEN excluded.median_ping_ms IS NOT NULL AND isp_hourly_telemetry.median_ping_ms IS NOT NULL
                            THEN ROUND(isp_hourly_telemetry.median_ping_ms * 0.65 + excluded.median_ping_ms * 0.35, 1)
                        ELSE COALESCE(excluded.median_ping_ms, isp_hourly_telemetry.median_ping_ms)
                    END,
                    updated_at = excluded.updated_at
                """,
                params,
            )
            await self._conn.commit()

    async def load_hourly_telemetry(self, *, isp_key: str = "") -> list[dict[str, object]]:
        if self._conn is None:
            return []
        async with self._lock:
            if isp_key and isp_key != "all":
                cur = await self._conn.execute(
                    "SELECT isp_key, hour, combo_key, alive_count, dpi_cut_count, failed_count, median_ping_ms, updated_at "
                    "FROM isp_hourly_telemetry WHERE isp_key = ? ORDER BY hour ASC, alive_count DESC",
                    (isp_key,),
                )
            else:
                cur = await self._conn.execute(
                    "SELECT isp_key, hour, combo_key, alive_count, dpi_cut_count, failed_count, median_ping_ms, updated_at "
                    "FROM isp_hourly_telemetry ORDER BY hour ASC, alive_count DESC"
                )
            rows = await cur.fetchall()
            return [
                {
                    "isp_key": r[0], "hour": int(r[1]), "combo_key": r[2],
                    "alive_count": int(r[3] or 0), "dpi_cut_count": int(r[4] or 0),
                    "failed_count": int(r[5] or 0), "median_ping_ms": r[6], "updated_at": r[7],
                }
                for r in rows
            ]

    async def upsert_harvested_edges_bulk(self, rows: list[dict[str, object]]) -> int:
        """ذخیره خودتغذیه آی‌پی‌های لبه CDN تاییدشده در تست ۶۴KB (v87)."""
        if not rows or self._conn is None:
            return 0
        now = _utc_now()
        params = [
            (
                str(r.get("isp_key") or "default"),
                str(r.get("cdn_type") or "Cloudflare"),
                str(r.get("ip") or ""),
                int(r.get("port") or 443),
                float(r.get("latency_ms") or 100.0),
                int(r.get("verified_hits") or 1),
                str(r.get("last_verified") or now),
            )
            for r in rows
            if r.get("ip")
        ]
        if not params:
            return 0
        async with self._lock:
            await self._conn.executemany(
                """
                INSERT INTO isp_harvested_edges
                    (isp_key, cdn_type, ip, port, ewma_latency_ms, verified_hits, last_verified)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(isp_key, cdn_type, ip, port) DO UPDATE SET
                    ewma_latency_ms = ROUND(isp_harvested_edges.ewma_latency_ms * 0.6 + excluded.ewma_latency_ms * 0.4, 1),
                    verified_hits = isp_harvested_edges.verified_hits + excluded.verified_hits,
                    last_verified = excluded.last_verified
                """,
                params,
            )
            await self._conn.commit()
        return len(params)

    async def get_harvested_edges(self, *, isp_key: str = "", limit: int = 80) -> list[dict[str, object]]:
        if self._conn is None:
            return []
        async with self._lock:
            if isp_key and isp_key != "all":
                cur = await self._conn.execute(
                    "SELECT isp_key, cdn_type, ip, port, ewma_latency_ms, verified_hits, last_verified "
                    "FROM isp_harvested_edges WHERE isp_key = ? ORDER BY verified_hits DESC, ewma_latency_ms ASC LIMIT ?",
                    (isp_key, max(1, int(limit))),
                )
            else:
                cur = await self._conn.execute(
                    "SELECT isp_key, cdn_type, ip, port, ewma_latency_ms, verified_hits, last_verified "
                    "FROM isp_harvested_edges ORDER BY verified_hits DESC, ewma_latency_ms ASC LIMIT ?",
                    (max(1, int(limit)),),
                )
            return [
                {
                    "isp_key": r[0], "cdn_type": r[1], "ip": r[2], "port": int(r[3] or 443),
                    "latency_ms": float(r[4] or 0.0), "verified_hits": int(r[5] or 0), "last_verified": r[6],
                }
                for r in await cur.fetchall()
            ]
