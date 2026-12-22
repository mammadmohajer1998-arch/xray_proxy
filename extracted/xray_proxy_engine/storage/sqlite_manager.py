"""Async SQLite Manager (WAL/FUSE-safe) with Background Durability Writer & Mixin Architecture.

Schema declarations live in storage/sqlite_schema.py; DNS/IP intelligence caches live in
storage/sqlite_intelligence_mixin.py; resume/leaderboard/reliability live in
storage/sqlite_analytics_mixin.py. All public symbols are re-exported here.
"""
from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import aiosqlite

from config import AppConfig
from models.schemas import (
    HealthyProxyRecord,
    ParseErrorRecord,
    ScanFailureRecord,
    ScanRunStats,
)
from storage.sqlite_analytics_mixin import SQLiteAnalyticsMixin
from storage.sqlite_intelligence_mixin import SQLiteIntelligenceMixin
from storage.sqlite_schema import (
    OVERVIEW_VIEW_SQL,
    SCHEMA_SQL,
    _PROVIDER_TABLES,
    _chunk_ids,
)
from utils import json_compat as orjson
from utils.async_helpers import cancel_and_drain
from utils.io_helpers import get_logger, utc_now_iso as _utc_now
from utils.platform_env import is_android_shared_storage


class SQLiteManager(SQLiteIntelligenceMixin, SQLiteAnalyticsMixin):
    """مدیریت ناهمگام SQLite در حالت WAL با کش ماندگار DNS، ثبت علت خطاها و مسیرهای ۵ لایه‌ای."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._db_path: Path = config.db_path
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()
        self._table_cols_cache: dict[str, tuple[str, ...]] = {}
        self._run_id: int = 0

        self._healthy_buf: list[tuple] = []
        self._error_buf: list[tuple] = []
        self._failure_buf: list[tuple] = []
        self._batch_size = config.sqlite_batch_commit_size
        self._healthy_batch_size = max(10, min(config.sqlite_healthy_flush_size, config.sqlite_batch_commit_size))
        self._async_writer_enabled: bool = bool(getattr(config, "enable_sqlite_async_writer", True))
        self._writer_event: asyncio.Event | None = None
        self._writer_task: asyncio.Task[None] | None = None
        self._writer_closing: bool = False
        self.async_flushes_completed: int = 0
        self.async_write_errors: int = 0

    @property
    def run_id(self) -> int:
        return self._run_id

    def _require_conn(self) -> aiosqlite.Connection:
        """بررسی صریح باز بودن اتصال SQLite بدون اتکا به assert (ایمن در حالت python -O)."""
        if self._conn is None:
            raise RuntimeError("SQLiteManager connection is not initialized")
        return self._conn

    async def _ensure_columns(self, table: str, required: list[tuple[str, str]]) -> set[str]:
        self._require_conn()
        existing = {
            row[1]
            for row in await (await self._conn.execute(f"PRAGMA table_info({table})")).fetchall()
        }
        for col_name, col_def in required:
            if col_name not in existing:
                await self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def};")
                existing.add(col_name)
        return existing

    async def initialize(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self._db_path, timeout=30.0)

        use_fuse_safe = bool(self._config.is_android and is_android_shared_storage(self._db_path))
        if use_fuse_safe:
            get_logger("sqlite_manager").warning(
                "DB path %s is on Android shared FUSE storage; switching SQLite from WAL/mmap to TRUNCATE mode for stability. "
                "(For best speed on Android 15, move project into Termux internal storage '~/xray_proxy_engine'.)",
                self._db_path,
            )
            await self._conn.execute("PRAGMA journal_mode = TRUNCATE;")
            await self._conn.execute("PRAGMA synchronous = NORMAL;")
            await self._conn.execute(f"PRAGMA cache_size = -{self._config.sqlite_cache_size_kb};")
            await self._conn.execute("PRAGMA mmap_size = 0;")
        else:
            try:
                await self._conn.execute("PRAGMA journal_mode = WAL;")
                await self._conn.execute("PRAGMA synchronous = NORMAL;")
                await self._conn.execute(f"PRAGMA cache_size = -{self._config.sqlite_cache_size_kb};")
                await self._conn.execute(f"PRAGMA mmap_size = {self._config.sqlite_mmap_size_bytes};")
            except sqlite3.OperationalError as wal_exc:
                get_logger("sqlite_manager").warning("SQLite WAL/mmap failed (%s); falling back to TRUNCATE mode.", wal_exc)
                await self._conn.execute("PRAGMA journal_mode = TRUNCATE;")
                await self._conn.execute("PRAGMA synchronous = NORMAL;")
                await self._conn.execute(f"PRAGMA cache_size = -{self._config.sqlite_cache_size_kb};")
                await self._conn.execute("PRAGMA mmap_size = 0;")
        await self._conn.execute("PRAGMA temp_store = MEMORY;")
        await self._conn.execute("PRAGMA busy_timeout = 15000;")

        await self._conn.executescript(SCHEMA_SQL)

        await self._ensure_columns(
            "scan_runs",
            [
                ("dns_mode", "TEXT DEFAULT 'doh'"),
                ("upstream_url", "TEXT DEFAULT ''"),
                ("upstream_mode", "TEXT DEFAULT 'dual'"),
                ("resumed_skipped", "INTEGER DEFAULT 0"),
                ("dns_cache_hits", "INTEGER DEFAULT 0"),
                ("subnet_quarantined_count", "INTEGER DEFAULT 0"),
                ("iran_healthy_count", "INTEGER DEFAULT 0"),
                ("clean_cf_rescued_count", "INTEGER DEFAULT 0"),
                ("finalmask_rescued_count", "INTEGER DEFAULT 0"),
                ("proxy_healthy_count", "INTEGER DEFAULT 0"),
                ("failed_count", "INTEGER DEFAULT 0"),
            ],
        )

        hp_cols_before = {
            row[1]
            for row in await (await self._conn.execute("PRAGMA table_info(healthy_proxies)")).fetchall()
        }
        had_legacy_iran_direct = "iran_direct" in hp_cols_before and "scan_route" not in hp_cols_before
        await self._ensure_columns(
            "healthy_proxies",
            [
                ("working_uri", "TEXT DEFAULT ''"),
                ("revived_uri", "TEXT DEFAULT ''"),
                ("country_name", "TEXT DEFAULT ''"),
                ("ping_type", "TEXT DEFAULT 'unknown'"),
                ("transport_layer", "TEXT DEFAULT 'tcp'"),
                ("sni", "TEXT DEFAULT ''"),
                ("host_header", "TEXT DEFAULT ''"),
                ("has_finalmask", "INTEGER DEFAULT 0"),
                ("speed_kbps", "REAL"),
                ("dpi_cut_passed", "INTEGER"),
                ("dpi_status", "TEXT DEFAULT ''"),
                ("dpi_profile", "TEXT DEFAULT ''"),
                ("loop_lag_ms", "REAL"),
                ("leak_guard_off", "INTEGER DEFAULT 0"),
                ("is_cloudflare", "INTEGER DEFAULT 0"),
                ("is_cdn", "INTEGER DEFAULT 0"),
                ("cdn_type", "TEXT DEFAULT 'Direct'"),
                ("scan_route", "TEXT NOT NULL DEFAULT 'Iran'"),
                ("iran_failure_reason", "TEXT DEFAULT ''"),
                ("clean_score", "INTEGER"),
                ("clean_grade", "TEXT DEFAULT ''"),
                ("fraud_score", "INTEGER"),
                ("is_clean_residential", "INTEGER"),
                ("ip_isp", "TEXT DEFAULT ''"),
                ("ip_usage_type", "TEXT DEFAULT ''"),
                ("ip_risk_flags", "TEXT DEFAULT ''"),
                ("ip_status_reason", "TEXT DEFAULT ''"),
                ("ip_providers_checked", "INTEGER DEFAULT 0"),
                ("ip_consensus_summary", "TEXT DEFAULT ''"),
                ("real_speed_kbps", "REAL"),
                ("upload_ok", "INTEGER"),
                ("jitter_ms", "REAL"),
                ("stability_score", "INTEGER"),
                ("site_unlocks", "TEXT DEFAULT ''"),
                ("sub_source_url", "TEXT DEFAULT ''"),
                ("udp_ok", "INTEGER"),
                ("nat_type", "TEXT DEFAULT ''"),
                ("kyc_score", "INTEGER"),
                ("kyc_grade", "TEXT DEFAULT ''"),
                ("kyc_timezone", "TEXT DEFAULT ''"),
                ("kyc_flags", "TEXT DEFAULT ''"),
                ("kyc_summary", "TEXT DEFAULT ''"),
                ("entry_country", "TEXT DEFAULT ''"),
                ("is_relay", "INTEGER DEFAULT 0"),
                ("uptime_pct", "REAL"),
                ("alive_streak", "INTEGER DEFAULT 0"),
                ("ip_churn_count", "INTEGER DEFAULT 0"),
                ("security_status", "TEXT DEFAULT ''"),
            ],
        )
        if had_legacy_iran_direct:
            await self._conn.execute(
                "UPDATE healthy_proxies SET scan_route = CASE WHEN COALESCE(iran_direct, 1) = 1 THEN 'Iran' ELSE 'Proxy' END;"
            )

        await self._ensure_columns(
            "ip_intelligence",
            [
                ("providers_checked", "INTEGER DEFAULT 0"),
                ("providers_clean", "INTEGER DEFAULT 0"),
                ("providers_flagged", "INTEGER DEFAULT 0"),
                ("providers_used", "TEXT DEFAULT ''"),
                ("ip2location_score", "INTEGER"),
                ("proxycheck_score", "INTEGER"),
                ("ipapi_is_score", "INTEGER"),
                ("abuseipdb_score", "INTEGER"),
                ("consensus_summary", "TEXT DEFAULT ''"),
            ],
        )

        await self._ensure_columns(
            "sub_sources",
            [
                ("kyc_count", "INTEGER DEFAULT 0"),
                ("zero_yield_streak", "INTEGER DEFAULT 0"),
                ("quarantined_until", "TEXT DEFAULT ''"),
            ],
        )

        await self._ensure_columns(
            "parse_errors",
            [
                ("remark", "TEXT DEFAULT ''"),
                ("failure_cause", "TEXT DEFAULT ''"),
            ],
        )

        await self._ensure_columns(
            "scan_failures",
            [
                ("remark", "TEXT DEFAULT ''"),
                ("server_host", "TEXT DEFAULT ''"),
                ("resolved_ip", "TEXT DEFAULT ''"),
                ("server_port", "INTEGER DEFAULT 0"),
                ("transport", "TEXT DEFAULT ''"),
                ("transport_layer", "TEXT DEFAULT 'tcp'"),
                ("security", "TEXT DEFAULT ''"),
                ("sni", "TEXT DEFAULT ''"),
                ("host_header", "TEXT DEFAULT ''"),
                ("allow_insecure", "INTEGER DEFAULT 0"),
                ("has_finalmask", "INTEGER DEFAULT 0"),
                ("core_engine", "TEXT DEFAULT ''"),
                ("outbound_tag", "TEXT DEFAULT ''"),
                ("tcp_ms", "REAL"),
                ("is_cloudflare", "INTEGER DEFAULT 0"),
                ("scan_route", "TEXT NOT NULL DEFAULT 'Iran'"),
                ("failure_cause", "TEXT DEFAULT ''"),
                ("iran_failure_reason", "TEXT DEFAULT ''"),
            ],
        )

        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_healthy_run_route ON healthy_proxies(run_id, scan_route, ping_ms);"
        )
        await self._ensure_columns(
            "dns_cache",
            [
                ("resolved_ips_json", "TEXT DEFAULT ''"),
                ("was_poisoned", "INTEGER DEFAULT 0"),
                ("expires_at", "TEXT DEFAULT ''"),
            ],
        )
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_failures_run_route ON scan_failures(run_id, scan_route, failure_stage);"
        )
        # رفع M-02: ایندکس مستقل روی canonical_hash جهت سرعت بالای --smart-order و --resume روی دیتابیس بزرگ
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_healthy_hash_only ON healthy_proxies(canonical_hash, run_id);"
        )
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_failures_hash_only ON scan_failures(canonical_hash, run_id);"
        )
        # رفع M-10 و M-11: مهاجرت یک‌باره با PRAGMA user_version (جلوگیری از DELETE سنگین در هر اجرا) + پاکسازی کش DNS منقضی
        uv_row = await (await self._conn.execute("PRAGMA user_version;")).fetchone()
        user_ver = int(uv_row[0]) if uv_row and uv_row[0] is not None else 0
        if user_ver < 13:
            await self._conn.execute(
                """
                DELETE FROM healthy_proxies
                WHERE id NOT IN (
                    SELECT MAX(id) FROM healthy_proxies GROUP BY run_id, canonical_hash
                );
                """
            )
            await self._conn.execute(
                """
                DELETE FROM scan_failures
                WHERE id NOT IN (
                    SELECT MAX(id) FROM scan_failures GROUP BY run_id, canonical_hash
                );
                """
            )
            await self._conn.execute("DROP TABLE IF EXISTS proxy_catalog;")
            await self._conn.execute("PRAGMA user_version = 13;")

        # خودترمیمی دیتابیس در برابر ردیف‌های تکراری احتمالی (جلوگیری از شکست CREATE UNIQUE INDEX و قفل شدن کل UPSERTها)
        for tbl_name, idx_name in (
            ("healthy_proxies", "idx_healthy_run_hash_uniq"),
            ("scan_failures", "idx_failures_run_hash_uniq"),
        ):
            create_sql = f"CREATE UNIQUE INDEX IF NOT EXISTS {idx_name} ON {tbl_name}(run_id, canonical_hash);"
            try:
                await self._conn.execute(create_sql)
            except sqlite3.IntegrityError:
                await self._conn.execute(
                    f"""
                    DELETE FROM {tbl_name}
                    WHERE id NOT IN (
                        SELECT MAX(id) FROM {tbl_name} GROUP BY run_id, canonical_hash
                    );
                    """
                )
                await self._conn.execute(create_sql)
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_dns_cache_expires ON dns_cache(expires_at);"
        )
        # پاک‌سازی خودکار رکوردهای منقضی‌شده dns_cache (رفع M-11)
        await self._conn.execute(
            "DELETE FROM dns_cache WHERE COALESCE(expires_at, '') != '' AND expires_at < ?;",
            (_utc_now(),),
        )
        await self._conn.executescript(OVERVIEW_VIEW_SQL)
        await self._conn.commit()
        if self._async_writer_enabled:
            self._start_async_writer()

    def _start_async_writer(self) -> None:
        """راه‌اندازی Worker غیرمسدودکننده پس‌زمینه برای Commit دسته‌ای SQLite بدون مکث در Event Loop اسکن (v82)."""
        if self._writer_task is not None and not self._writer_task.done():
            return
        self._writer_closing = False
        self._writer_event = asyncio.Event()
        self._writer_task = asyncio.create_task(self._async_writer_loop())

    async def _async_writer_loop(self) -> None:
        ev = self._writer_event
        if ev is None:
            return
        try:
            while not self._writer_closing and self._conn is not None:
                timed_out = False
                try:
                    await asyncio.wait_for(ev.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    timed_out = True
                ev.clear()
                if self._writer_closing or self._conn is None:
                    break
                if not (self._healthy_buf or self._failure_buf or self._error_buf):
                    continue
                try:
                    async with self._lock:
                        flushed_any = False
                        if self._error_buf and (timed_out or len(self._error_buf) >= self._batch_size):
                            await self._flush_parse_errors_locked()
                            flushed_any = True
                        if self._healthy_buf and (timed_out or len(self._healthy_buf) >= self._healthy_batch_size):
                            await self._flush_healthy_locked()
                            flushed_any = True
                        if self._failure_buf and (timed_out or len(self._failure_buf) >= self._batch_size):
                            await self._flush_failures_locked()
                            flushed_any = True
                        if flushed_any:
                            self.async_flushes_completed += 1
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.async_write_errors += 1
        except asyncio.CancelledError:
            raise

    async def _stop_async_writer(self) -> None:
        self._writer_closing = True
        if self._writer_event is not None:
            self._writer_event.set()
        task = self._writer_task
        self._writer_task = None
        if task is None or task.done():
            return
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=2.0)
        except asyncio.TimeoutError:
            await cancel_and_drain([task])
        except asyncio.CancelledError:
            await cancel_and_drain([task])
            raise
        except Exception:
            pass

    async def attach_existing_run(self, run_id: int) -> bool:
        """اتصال مجدد به یک run_id ناتمام هنگام ادامه از Checkpoint (بدون ساخت اجرای تکراری)."""
        self._require_conn()
        if run_id <= 0:
            return False
        async with self._lock:
            row = await (
                await self._conn.execute(
                    "SELECT run_id, finished_at FROM scan_runs WHERE run_id = ?",
                    (int(run_id),),
                )
            ).fetchone()
            if row is None or row[1] is not None:
                return False
            self._run_id = int(row[0])
            return True

    async def load_scanned_hashes_for_run(self, run_id: int) -> tuple[set[str], set[str]]:
        """بازخوانی هش پراکسی‌های سالم و ناموفق ثبت‌شده برای یک run_id خاص (جهت ادامه میان‌مرحله‌ای)."""
        self._require_conn()
        healthy_h: set[str] = set()
        failed_h: set[str] = set()
        async with self._lock:
            await self._flush_healthy_locked()
            await self._flush_failures_locked()
            cur1 = await self._conn.execute(
                "SELECT DISTINCT canonical_hash FROM healthy_proxies WHERE run_id = ?",
                (int(run_id),),
            )
            for r in await cur1.fetchall():
                if r[0]:
                    healthy_h.add(str(r[0]))
            cur2 = await self._conn.execute(
                "SELECT DISTINCT canonical_hash FROM scan_failures WHERE run_id = ?",
                (int(run_id),),
            )
            for r in await cur2.fetchall():
                if r[0]:
                    failed_h.add(str(r[0]))
        return healthy_h, failed_h

    async def load_healthy_records_for_run(self, run_id: int) -> list[HealthyProxyRecord]:
        """بازخوانی کامل رکوردهای سالم ثبت‌شده در یک run_id برای یکپارچه‌سازی خروجی نهایی پس از Resume."""
        self._require_conn()
        out: list[HealthyProxyRecord] = []
        async with self._lock:
            await self._flush_healthy_locked()
            cur = await self._conn.execute(
                """
                SELECT
                    canonical_hash, raw_uri, working_uri, revived_uri, protocol, remark,
                    server_host, resolved_ip, server_port, transport, transport_layer,
                    security, sni, host_header, allow_insecure, has_finalmask,
                    core_engine, json_filename, outbound_tag, exit_ipv4,
                    country_code, country_name, colo, tcp_ms, ping_ms, ping_type, warm_ping_ms,
                    speed_kbps, dpi_cut_passed, dpi_status, dpi_profile, loop_lag_ms, leak_guard_off,
                    probe_source, rescue_pass, is_cloudflare, scan_route, iran_failure_reason,
                    clean_score, clean_grade, fraud_score, is_clean_residential,
                    ip_isp, ip_usage_type, ip_risk_flags, ip_status_reason,
                    ip_providers_checked, ip_consensus_summary,
                    real_speed_kbps, upload_ok, jitter_ms, stability_score, site_unlocks, sub_source_url, udp_ok, nat_type,
                    kyc_score, kyc_grade, kyc_timezone, kyc_flags, kyc_summary,
                    entry_country, is_relay, uptime_pct, alive_streak, ip_churn_count, security_status,
                    is_cdn, cdn_type
                FROM healthy_proxies
                WHERE run_id = ?
                ORDER BY id ASC
                """,
                (int(run_id),),
            )
            for r in await cur.fetchall():
                dpi_b = None if r[28] is None else bool(r[28])
                out.append(
                    HealthyProxyRecord(
                        canonical_hash=str(r[0] or ""),
                        raw_uri=str(r[1] or ""),
                        working_uri=str(r[2] or ""),
                        revived_uri=str(r[3] or ""),
                        protocol=str(r[4] or ""),
                        remark=str(r[5] or ""),
                        server_host=str(r[6] or ""),
                        resolved_ip=str(r[7] or ""),
                        server_port=int(r[8] or 0),
                        transport=str(r[9] or ""),
                        transport_layer=str(r[10] or "tcp"),
                        security=str(r[11] or ""),
                        sni=str(r[12] or ""),
                        host_header=str(r[13] or ""),
                        allow_insecure=bool(r[14]),
                        has_finalmask=bool(r[15]),
                        core_engine=str(r[16] or "xray"),
                        json_filename=str(r[17] or ""),
                        outbound_tag=str(r[18] or ""),
                        exit_ipv4=str(r[19] or ""),
                        country_code=str(r[20] or ""),
                        country_name=str(r[21] or ""),
                        colo=str(r[22] or ""),
                        tcp_ms=None if r[23] is None else float(r[23]),
                        ping_ms=float(r[24] or 0.0),
                        ping_type=str(r[25] or "unknown"),
                        warm_ping_ms=None if r[26] is None else float(r[26]),
                        speed_kbps=None if r[27] is None else float(r[27]),
                        dpi_cut_passed=dpi_b,
                        dpi_status=str(r[29] or ""),
                        dpi_profile=str(r[30] or ""),
                        loop_lag_ms=None if r[31] is None else float(r[31]),
                        leak_guard_off=bool(r[32]),
                        probe_source=str(r[33] or ""),
                        rescue_pass=int(r[34] or 0),
                        is_cloudflare=bool(r[35]),
                        scan_route=str(r[36] or "Iran"),
                        iran_failure_reason=str(r[37] or ""),
                        clean_score=None if r[38] is None else int(r[38]),
                        clean_grade=str(r[39] or ""),
                        fraud_score=None if r[40] is None else int(r[40]),
                        is_clean_residential=None if r[41] is None else bool(r[41]),
                        ip_isp=str(r[42] or ""),
                        ip_usage_type=str(r[43] or ""),
                        ip_risk_flags=str(r[44] or ""),
                        ip_status_reason=str(r[45] or ""),
                        ip_providers_checked=int(r[46] or 0),
                        ip_consensus_summary=str(r[47] or ""),
                        real_speed_kbps=None if r[48] is None else float(r[48]),
                        upload_ok=None if r[49] is None else bool(r[49]),
                        jitter_ms=None if r[50] is None else float(r[50]),
                        stability_score=None if r[51] is None else int(r[51]),
                        site_unlocks=str(r[52] or ""),
                        sub_source_url=str(r[53] or ""),
                        udp_ok=None if r[54] is None else bool(r[54]),
                        nat_type=str(r[55] or ""),
                        kyc_score=None if r[56] is None else int(r[56]),
                        kyc_grade=str(r[57] or ""),
                        kyc_timezone=str(r[58] or ""),
                        kyc_flags=str(r[59] or ""),
                        kyc_summary=str(r[60] or ""),
                        entry_country=str(r[61] or ""),
                        is_relay=bool(r[62]),
                        uptime_pct=None if r[63] is None else float(r[63]),
                        alive_streak=int(r[64] or 0),
                        ip_churn_count=int(r[65] or 0),
                        security_status=str(r[66] or ""),
                        is_cdn=bool(r[67]),
                        cdn_type=str(r[68] or ('Cloudflare' if r[35] else 'Direct')),
                    )
                )
        return out

    async def delete_failures_for_hashes(self, hashes: set[str] | list[str]) -> int:
        """حذف ردیف‌های شکست پیش‌ازموعد برای پراکسی‌هایی که پس از Resume در لایه‌های ۲/۳/۵ احیا شدند."""
        if not hashes or self._conn is None or self._run_id <= 0:
            return 0
        h_list = list(dict.fromkeys(h for h in hashes if h))
        if not h_list:
            return 0
        deleted = 0
        async with self._lock:
            await self._flush_failures_locked()
            try:
                for start in range(0, len(h_list), 500):
                    chunk = h_list[start : start + 500]
                    ph = ",".join("?" for _ in chunk)
                    cur = await self._conn.execute(
                        f"DELETE FROM scan_failures WHERE run_id = ? AND canonical_hash IN ({ph})",
                        [self._run_id, *chunk],
                    )
                    rc = getattr(cur, "rowcount", 0)
                    if isinstance(rc, int) and rc > 0:
                        deleted += rc
                await self._conn.commit()
            except BaseException:
                await self._safe_rollback_locked()
                raise
        return deleted

    async def start_run(
        self,
        input_file: str,
        json_output_file: str,
        xray_version: str,
        singbox_version: str,
        dns_mode: str = "doh",
        upstream_url: str = "",
        upstream_mode: str = "dual",
    ) -> int:
        self._require_conn()
        async with self._lock:
            cursor = await self._conn.execute(
                """
                INSERT INTO scan_runs (
                    started_at, xray_version, singbox_version,
                    input_file, json_output_file,
                    dns_mode, upstream_url, upstream_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    xray_version,
                    singbox_version,
                    input_file,
                    json_output_file,
                    dns_mode,
                    upstream_url,
                    upstream_mode,
                ),
            )
            await self._conn.commit()
            self._run_id = int(cursor.lastrowid or 0)
            return self._run_id

    async def update_run_stats(self, stats: ScanRunStats, finished: bool = False) -> None:
        self._require_conn()
        async with self._lock:
            total_healthy = (
                stats.iran_healthy_count
                + stats.clean_cf_rescued_count
                + stats.finalmask_rescued_count
                + stats.proxy_healthy_count
            )
            # رفع BUG-H6: محاسبه دقیق total_healthy صرفاً از مجموع ۴ مسیر بدون بازگشت اشتباه به healthy_pass1
            await self._conn.execute(
                """
                UPDATE scan_runs SET
                    finished_at = ?,
                    total_lines = ?,
                    unique_after_dedup = ?,
                    duplicate_count = ?,
                    parse_error_count = ?,
                    resumed_skipped = ?,
                    dns_cache_hits = ?,
                    dns_passed = ?,
                    udp_bypassed = ?,
                    subnet_quarantined_count = ?,
                    tcp_passed = ?,
                    healthy_count = ?,
                    iran_healthy_count = ?,
                    clean_cf_rescued_count = ?,
                    finalmask_rescued_count = ?,
                    proxy_healthy_count = ?,
                    rescued_count = ?,
                    failed_count = ?
                WHERE run_id = ?
                """,
                (
                    _utc_now() if finished else None,
                    stats.total_lines,
                    stats.unique_valid,
                    stats.duplicate_count,
                    stats.parse_error_count,
                    stats.resumed_skipped,
                    stats.dns_cache_hits,
                    stats.dns_passed,
                    stats.udp_bypassed,
                    stats.subnet_quarantined_count,
                    stats.tcp_passed,
                    total_healthy,
                    stats.iran_healthy_count,
                    stats.clean_cf_rescued_count,
                    stats.finalmask_rescued_count,
                    stats.proxy_healthy_count,
                    stats.rescued_count,
                    stats.final_failed_count,
                    self._run_id,
                ),
            )
            await self._conn.commit()

    async def add_parse_errors_bulk(self, errors: list[ParseErrorRecord]) -> None:
        if not errors:
            return
        now = _utc_now()
        rows = [
            (
                self._run_id,
                e.line_number,
                e.raw_uri[:8192],
                e.detected_protocol,
                e.remark[:256],
                e.error_category,
                e.failure_cause[:512],
                e.error_message[:512],
                now,
            )
            for e in errors
        ]
        async with self._lock:
            self._error_buf.extend(rows)
            if len(self._error_buf) >= self._batch_size:
                if self._writer_task is not None and not self._writer_task.done() and self._writer_event is not None:
                    self._writer_event.set()
                else:
                    await self._flush_parse_errors_locked()

    async def add_healthy(self, record: HealthyProxyRecord) -> None:
        dpi_val = None if record.dpi_cut_passed is None else (1 if record.dpi_cut_passed else 0)
        row = (
            self._run_id,
            record.canonical_hash,
            record.raw_uri,
            record.working_uri,
            record.revived_uri,
            record.protocol,
            record.remark,
            record.server_host,
            record.resolved_ip,
            record.server_port,
            record.transport,
            record.transport_layer,
            record.security,
            record.sni,
            record.host_header,
            1 if record.allow_insecure else 0,
            1 if record.has_finalmask else 0,
            record.core_engine,
            record.json_filename,
            record.outbound_tag,
            record.exit_ipv4,
            record.country_code,
            record.country_name,
            record.colo,
            record.tcp_ms,
            record.ping_ms,
            record.ping_type,
            record.warm_ping_ms,
            record.speed_kbps,
            dpi_val,
            record.dpi_status,
            record.dpi_profile,
            record.loop_lag_ms,
            1 if record.leak_guard_off else 0,
            record.probe_source,
            record.rescue_pass,
            1 if record.is_cloudflare else 0,
            record.scan_route,
            record.iran_failure_reason[:512],
            record.clean_score,
            record.clean_grade,
            record.fraud_score,
            None if record.is_clean_residential is None else (1 if record.is_clean_residential else 0),
            record.ip_isp[:256],
            record.ip_usage_type[:32],
            record.ip_risk_flags[:512],
            record.ip_status_reason[:512],
            int(record.ip_providers_checked or 0),
            record.ip_consensus_summary[:512],
            record.real_speed_kbps,
            None if record.upload_ok is None else (1 if record.upload_ok else 0),
            record.jitter_ms,
            record.stability_score,
            record.site_unlocks[:256],
            record.sub_source_url[:512],
            None if record.udp_ok is None else (1 if record.udp_ok else 0),
            record.nat_type[:32],
            record.kyc_score,
            record.kyc_grade[:32],
            record.kyc_timezone[:64],
            record.kyc_flags[:512],
            record.kyc_summary[:512],
            record.entry_country[:8],
            1 if record.is_relay else 0,
            record.uptime_pct,
            record.alive_streak,
            record.ip_churn_count,
            record.security_status[:32],
            1 if record.is_cdn else 0,
            (record.cdn_type or 'Direct')[:32],
            _utc_now(),
        )
        async with self._lock:
            self._healthy_buf.append(row)
            if len(self._healthy_buf) >= self._healthy_batch_size:
                if self._writer_task is not None and not self._writer_task.done() and self._writer_event is not None:
                    self._writer_event.set()
                else:
                    await self._flush_healthy_locked()

    async def update_post_check_bulk(
        self,
        warm_updates: list[tuple[float, str]],
        dpi_updates: list[tuple[float | None, int | None, str, str]],
    ) -> None:
        """ثبت یکپارچه Warm Ping و 64KB/Speed درون یک قفل و یک تراکنش واحد با Rollback ایمن."""
        if not warm_updates and not dpi_updates:
            return
        conn = self._require_conn()
        dpi_rows = [
            (spd, passed, status_s, self._run_id, h)
            for spd, passed, status_s, h in dpi_updates
        ]
        async with self._lock:
            await self._flush_healthy_locked()
            try:
                if warm_updates:
                    await conn.executemany(
                        """
                        UPDATE healthy_proxies
                        SET warm_ping_ms = ?
                        WHERE run_id = ? AND canonical_hash = ?
                        """,
                        [(ms, self._run_id, h) for ms, h in warm_updates],
                    )
                if dpi_rows:
                    await conn.executemany(
                        """
                        UPDATE healthy_proxies
                        SET speed_kbps = ?, dpi_cut_passed = ?, dpi_status = ?
                        WHERE run_id = ? AND canonical_hash = ?
                        """,
                        dpi_rows,
                    )
                await conn.commit()
            except BaseException:
                await self._safe_rollback_locked()
                raise

    async def prune_old_runs(self, retain_runs: int) -> int:
        """پاک‌سازی خودکار اجراهای قدیمی‌تر از N اجرای اخیر جهت جلوگیری از رشد بی‌رویه DB (رفع P7)."""
        if retain_runs <= 0 or self._conn is None:
            return 0
        async with self._lock:
            rows = await (
                await self._conn.execute(
                    "SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT -1 OFFSET ?",
                    (retain_runs,),
                )
            ).fetchall()
            old_ids = [int(r[0]) for r in rows if r[0] is not None]
            if not old_ids:
                return 0
            for id_chunk in _chunk_ids(old_ids):
                ph = ",".join("?" for _ in id_chunk)
                for tbl in ("healthy_proxies", "scan_failures", "parse_errors", "scan_runs"):
                    await self._conn.execute(f"DELETE FROM {tbl} WHERE run_id IN ({ph})", id_chunk)
            await self._conn.execute(
                "DELETE FROM dns_cache WHERE COALESCE(expires_at, '') != '' AND expires_at < ?;",
                (_utc_now(),),
            )
            await self._conn.commit()
            return len(old_ids)

    def _failure_to_row(self, r: ScanFailureRecord, now: str) -> tuple:
        return (
            self._run_id,
            r.canonical_hash,
            r.raw_uri[:8192],
            r.protocol,
            r.remark[:256],
            r.server_host,
            r.resolved_ip,
            r.server_port,
            r.transport,
            r.transport_layer,
            r.security,
            r.sni,
            r.host_header,
            1 if r.allow_insecure else 0,
            1 if r.has_finalmask else 0,
            r.core_engine,
            r.json_filename,
            r.outbound_tag,
            r.tcp_ms,
            1 if r.is_cloudflare else 0,
            r.scan_route,
            r.failure_stage,
            r.triage_reason,
            r.failure_cause[:512],
            r.last_error[:512],
            r.iran_failure_reason[:512],
            r.attempts,
            now,
        )

    async def add_failures_bulk(self, records: list[ScanFailureRecord]) -> None:
        if not records:
            return
        now = _utc_now()
        rows = [self._failure_to_row(r, now) for r in records]
        async with self._lock:
            self._failure_buf.extend(rows)
            if len(self._failure_buf) >= self._batch_size:
                if self._writer_task is not None and not self._writer_task.done() and self._writer_event is not None:
                    self._writer_event.set()
                else:
                    await self._flush_failures_locked()

    async def load_failure_summary_rows_for_run(self, run_id: int | None = None) -> list[dict[str, Any]]:
        """خواندن خلاصه فنی شکست‌های یک اجرا برای محاسبه کارنامه فیلترینگ ISP (v85)."""
        await self.flush_all()
        rid = int(run_id) if run_id else int(self._run_id or 0)
        if rid <= 0:
            return []
        async with self._lock:
            self._require_conn()
            cur = await self._conn.execute(
                """SELECT canonical_hash, failure_stage, protocol, transport, security, server_port, is_cloudflare
                   FROM scan_failures WHERE run_id = ?""",
                (rid,),
            )
            rows = await cur.fetchall()
            return [
                {
                    "canonical_hash": r[0] or "",
                    "failure_stage": r[1] or "",
                    "protocol": r[2] or "other",
                    "transport": r[3] or "tcp",
                    "security": r[4] or "none",
                    "server_port": int(r[5] or 0),
                    "is_cloudflare": bool(r[6]),
                }
                for r in rows
            ]

    async def _resolve_target_rescan_run_id_locked(
        self,
        *,
        run_id: int | None = None,
        exclude_run_id: int | None = None,
    ) -> int:
        """پیدا کردن آخرین run_id دارای داده واقعی در healthy_proxies یا scan_failures (با حذف run_id جاری در صورت نیاز)."""
        self._require_conn()
        if run_id is not None and int(run_id) > 0:
            return int(run_id)
        if exclude_run_id is not None and int(exclude_run_id) > 0:
            ex = int(exclude_run_id)
            row = await (
                await self._conn.execute(
                    """
                    SELECT MAX(rid) FROM (
                        SELECT DISTINCT run_id AS rid FROM healthy_proxies WHERE run_id != ?
                        UNION
                        SELECT DISTINCT run_id AS rid FROM scan_failures WHERE run_id != ?
                    )
                    """,
                    (ex, ex),
                )
            ).fetchone()
            if row and row[0]:
                return int(row[0])
            row2 = await (
                await self._conn.execute("SELECT MAX(run_id) FROM scan_runs WHERE run_id != ?", (ex,))
            ).fetchone()
            return int(row2[0]) if (row2 and row2[0]) else 0

        row = await (
            await self._conn.execute(
                """
                SELECT MAX(rid) FROM (
                    SELECT DISTINCT run_id AS rid FROM healthy_proxies
                    UNION
                    SELECT DISTINCT run_id AS rid FROM scan_failures
                )
                """
            )
        ).fetchone()
        if row and row[0]:
            return int(row[0])
        row2 = await (await self._conn.execute("SELECT MAX(run_id) FROM scan_runs")).fetchone()
        return int(row2[0]) if (row2 and row2[0]) else 0

    async def get_last_run_rescan_summary(
        self,
        *,
        run_id: int | None = None,
        exclude_run_id: int | None = None,
    ) -> dict[str, Any]:
        """خلاصه آماری آخرین تست (تعداد پراکسی‌های سالم، خراب، تفکیک مراحل خرابی و فهرست اجراهای اخیر) برای بازاسکن هدفمند."""
        await self.flush_all()
        async with self._lock:
            self._require_conn()
            target_rid = await self._resolve_target_rescan_run_id_locked(
                run_id=run_id, exclude_run_id=exclude_run_id
            )
            recent_runs: list[dict[str, Any]] = []
            cur_rec = await self._conn.execute(
                """
                SELECT r.run_id, r.started_at, r.finished_at, r.input_file,
                       (SELECT COUNT(DISTINCT canonical_hash) FROM healthy_proxies h WHERE h.run_id = r.run_id) AS h_cnt,
                       (SELECT COUNT(DISTINCT canonical_hash) FROM scan_failures f WHERE f.run_id = r.run_id) AS f_cnt
                FROM scan_runs r
                ORDER BY r.run_id DESC
                LIMIT 10
                """
            )
            for rr in await cur_rec.fetchall():
                if exclude_run_id is not None and int(rr[0]) == int(exclude_run_id):
                    continue
                recent_runs.append(
                    {
                        "run_id": int(rr[0]),
                        "started_at": rr[1] or "",
                        "finished_at": rr[2] or "",
                        "input_file": rr[3] or "",
                        "healthy_count": int(rr[4] or 0),
                        "failed_count": int(rr[5] or 0),
                    }
                )

            if target_rid <= 0:
                return {
                    "has_run": False,
                    "run_id": 0,
                    "started_at": "",
                    "finished_at": "",
                    "input_file": "",
                    "healthy_count": 0,
                    "failed_count": 0,
                    "retryable_failed_count": 0,
                    "both_count": 0,
                    "failure_stages": {},
                    "recent_runs": recent_runs,
                }

            meta_row = await (
                await self._conn.execute(
                    "SELECT started_at, finished_at, input_file FROM scan_runs WHERE run_id = ?",
                    (target_rid,),
                )
            ).fetchone()

            cur_h = await self._conn.execute(
                "SELECT DISTINCT canonical_hash FROM healthy_proxies WHERE run_id = ?",
                (target_rid,),
            )
            h_hashes = {r[0] for r in await cur_h.fetchall() if r[0]}

            cur_f = await self._conn.execute(
                "SELECT canonical_hash, failure_stage FROM scan_failures WHERE run_id = ?",
                (target_rid,),
            )
            f_stage_by_hash: dict[str, str] = {}
            for ch, stg in await cur_f.fetchall():
                if not ch or ch in h_hashes:
                    continue
                if ch not in f_stage_by_hash:
                    f_stage_by_hash[ch] = str(stg or "unknown")

            stage_counts: dict[str, int] = {}
            permanent_stages = {"parse", "dns", "poison_config"}
            retryable_cnt = 0
            for stg in f_stage_by_hash.values():
                stage_counts[stg] = stage_counts.get(stg, 0) + 1
                if stg not in permanent_stages:
                    retryable_cnt += 1

            return {
                "has_run": True,
                "run_id": target_rid,
                "started_at": (meta_row[0] or "") if meta_row else "",
                "finished_at": (meta_row[1] or "") if meta_row else "",
                "input_file": (meta_row[2] or "") if meta_row else "",
                "healthy_count": len(h_hashes),
                "failed_count": len(f_stage_by_hash),
                "retryable_failed_count": retryable_cnt,
                "both_count": len(h_hashes) + len(f_stage_by_hash),
                "failure_stages": dict(sorted(stage_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
                "recent_runs": recent_runs,
            }

    async def load_run_proxy_uris(
        self,
        scope: str = "both",
        *,
        run_id: int | None = None,
        exclude_run_id: int | None = None,
        failure_stages: list[str] | tuple[str, ...] | set[str] | None = None,
    ) -> dict[str, Any]:
        """
        بارگذاری URIهای یکتای پراکسی‌های آخرین تست (یا run_id مشخص) جهت بازاسکن کامل در پایپ‌لاین:
        - scope='healthy' : فقط پراکسی‌های سالم آن اجرا (اولویت working_uri -> revived_uri -> raw_uri)
        - scope='failed'  : فقط پراکسی‌های خراب آن اجرا (با امکان فیلتر مرحله خرابی مثل tcp_precheck/rescue_timeout)
        - scope='both'    : مجموع یکتای پراکسی‌های سالم + خراب آن اجرا (ابتدا سالم‌ها سپس خراب‌ها)
        """
        await self.flush_all()
        eff_scope = (scope or "both").strip().lower()
        if eff_scope not in {"healthy", "failed", "both"}:
            eff_scope = "both"
        stage_filter = {
            str(s).strip().lower()
            for s in (failure_stages or ())
            if str(s).strip()
        }

        async with self._lock:
            self._require_conn()
            target_rid = await self._resolve_target_rescan_run_id_locked(
                run_id=run_id, exclude_run_id=exclude_run_id
            )
            if target_rid <= 0:
                return {
                    "run_id": 0,
                    "scope": eff_scope,
                    "uris": [],
                    "healthy_count": 0,
                    "failed_count": 0,
                    "total_count": 0,
                    "failure_stages_filter": sorted(stage_filter),
                }

            seen_hashes: set[str] = set()
            seen_uris: set[str] = set()
            healthy_uris: list[str] = []
            failed_uris: list[str] = []

            if eff_scope in {"healthy", "both"}:
                cur_h = await self._conn.execute(
                    """
                    SELECT canonical_hash, raw_uri, working_uri, revived_uri
                    FROM healthy_proxies
                    WHERE run_id = ?
                    ORDER BY ping_ms ASC, id ASC
                    """,
                    (target_rid,),
                )
                for ch, raw_u, work_u, rev_u in await cur_h.fetchall():
                    uri = str(work_u or rev_u or raw_u or "").strip()
                    if not uri:
                        continue
                    if ch and ch in seen_hashes:
                        continue
                    if uri in seen_uris:
                        continue
                    if ch:
                        seen_hashes.add(ch)
                    seen_uris.add(uri)
                    healthy_uris.append(uri)

            if eff_scope in {"failed", "both"}:
                cur_f = await self._conn.execute(
                    """
                    SELECT canonical_hash, raw_uri, failure_stage
                    FROM scan_failures
                    WHERE run_id = ?
                    ORDER BY id ASC
                    """,
                    (target_rid,),
                )
                for ch, raw_u, f_stg in await cur_f.fetchall():
                    uri = str(raw_u or "").strip()
                    if not uri:
                        continue
                    stg_l = str(f_stg or "").strip().lower()
                    if stage_filter and stg_l not in stage_filter:
                        continue
                    if ch and ch in seen_hashes:
                        continue
                    if uri in seen_uris:
                        continue
                    if ch:
                        seen_hashes.add(ch)
                    seen_uris.add(uri)
                    failed_uris.append(uri)

            combined = [*healthy_uris, *failed_uris]
            return {
                "run_id": target_rid,
                "scope": eff_scope,
                "uris": combined,
                "healthy_count": len(healthy_uris),
                "failed_count": len(failed_uris),
                "total_count": len(combined),
                "failure_stages_filter": sorted(stage_filter),
            }

    async def count_failures_for_run(self) -> int:
        self._require_conn()
        async with self._lock:
            await self._flush_failures_locked()
            row = await (
                await self._conn.execute(
                    "SELECT COUNT(*) FROM scan_failures WHERE run_id = ?",
                    (self._run_id,),
                )
            ).fetchone()
            return int(row[0]) if row else 0

    async def flush_all(self) -> None:
        async with self._lock:
            await self._flush_parse_errors_locked()
            await self._flush_healthy_locked()
            await self._flush_failures_locked()

    async def _safe_rollback_locked(self) -> None:
        if self._conn is None:
            return
        rb = getattr(self._conn, "rollback", None)
        if callable(rb):
            try:
                await rb()
            except Exception:
                pass

    async def _flush_parse_errors_locked(self) -> None:
        if not self._error_buf or self._conn is None:
            return
        rows_to_write = list(self._error_buf)
        try:
            await self._conn.executemany(
                """
                INSERT INTO parse_errors (
                    run_id, line_number, raw_uri, detected_protocol,
                    remark, error_category, failure_cause, error_message, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_write,
            )
            await self._conn.commit()
        except BaseException:
            await self._safe_rollback_locked()
            raise
        del self._error_buf[: len(rows_to_write)]

    async def _flush_healthy_locked(self) -> None:
        if not self._healthy_buf or self._conn is None:
            return
        # رفع H-02: پاک‌سازی بافر صرفاً پس از commit موفق؛ در صورت خطا تراکنش rollback و بافر برای retry حفظ می‌شود
        rows_to_write = list(self._healthy_buf)
        try:
            await self._conn.executemany(
            """
            INSERT INTO healthy_proxies (
                run_id, canonical_hash, raw_uri, working_uri, revived_uri, protocol, remark,
                server_host, resolved_ip, server_port, transport, transport_layer,
                security, sni, host_header, allow_insecure, has_finalmask,
                core_engine, json_filename, outbound_tag, exit_ipv4,
                country_code, country_name, colo, tcp_ms, ping_ms, ping_type, warm_ping_ms,
                speed_kbps, dpi_cut_passed, dpi_status, dpi_profile, loop_lag_ms, leak_guard_off,
                probe_source, rescue_pass, is_cloudflare, scan_route,
                iran_failure_reason,
                clean_score, clean_grade, fraud_score, is_clean_residential,
                ip_isp, ip_usage_type, ip_risk_flags, ip_status_reason,
                ip_providers_checked, ip_consensus_summary,
                real_speed_kbps, upload_ok, jitter_ms, stability_score, site_unlocks, sub_source_url, udp_ok, nat_type,
                kyc_score, kyc_grade, kyc_timezone, kyc_flags, kyc_summary,
                entry_country, is_relay, uptime_pct, alive_streak, ip_churn_count, security_status,
                is_cdn, cdn_type,
                scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id, canonical_hash) DO UPDATE SET
                working_uri = excluded.working_uri,
                revived_uri = excluded.revived_uri,
                remark = excluded.remark,
                resolved_ip = excluded.resolved_ip,
                transport_layer = excluded.transport_layer,
                sni = excluded.sni,
                has_finalmask = excluded.has_finalmask,
                core_engine = excluded.core_engine,
                exit_ipv4 = excluded.exit_ipv4,
                country_code = excluded.country_code,
                country_name = excluded.country_name,
                colo = excluded.colo,
                ping_ms = excluded.ping_ms,
                ping_type = excluded.ping_type,
                loop_lag_ms = excluded.loop_lag_ms,
                leak_guard_off = excluded.leak_guard_off,
                rescue_pass = excluded.rescue_pass,
                is_cloudflare = excluded.is_cloudflare,
                scan_route = excluded.scan_route,
                dpi_profile = excluded.dpi_profile,
                iran_failure_reason = excluded.iran_failure_reason,
                clean_score = COALESCE(excluded.clean_score, healthy_proxies.clean_score),
                clean_grade = CASE WHEN excluded.clean_grade != '' THEN excluded.clean_grade ELSE healthy_proxies.clean_grade END,
                fraud_score = COALESCE(excluded.fraud_score, healthy_proxies.fraud_score),
                is_clean_residential = COALESCE(excluded.is_clean_residential, healthy_proxies.is_clean_residential),
                ip_isp = CASE WHEN excluded.ip_isp != '' THEN excluded.ip_isp ELSE healthy_proxies.ip_isp END,
                ip_usage_type = CASE WHEN excluded.ip_usage_type != '' THEN excluded.ip_usage_type ELSE healthy_proxies.ip_usage_type END,
                ip_risk_flags = CASE WHEN excluded.ip_risk_flags != '' THEN excluded.ip_risk_flags ELSE healthy_proxies.ip_risk_flags END,
                ip_status_reason = CASE WHEN excluded.ip_status_reason != '' THEN excluded.ip_status_reason ELSE healthy_proxies.ip_status_reason END,
                ip_providers_checked = CASE WHEN excluded.ip_providers_checked > 0 THEN excluded.ip_providers_checked ELSE healthy_proxies.ip_providers_checked END,
                ip_consensus_summary = CASE WHEN excluded.ip_consensus_summary != '' THEN excluded.ip_consensus_summary ELSE healthy_proxies.ip_consensus_summary END,
                real_speed_kbps = COALESCE(excluded.real_speed_kbps, healthy_proxies.real_speed_kbps),
                upload_ok = COALESCE(excluded.upload_ok, healthy_proxies.upload_ok),
                jitter_ms = COALESCE(excluded.jitter_ms, healthy_proxies.jitter_ms),
                stability_score = COALESCE(excluded.stability_score, healthy_proxies.stability_score),
                site_unlocks = CASE WHEN excluded.site_unlocks != '' THEN excluded.site_unlocks ELSE healthy_proxies.site_unlocks END,
                sub_source_url = CASE WHEN excluded.sub_source_url != '' THEN excluded.sub_source_url ELSE healthy_proxies.sub_source_url END,
                udp_ok = COALESCE(excluded.udp_ok, healthy_proxies.udp_ok),
                nat_type = CASE WHEN excluded.nat_type != '' THEN excluded.nat_type ELSE healthy_proxies.nat_type END,
                kyc_score = COALESCE(excluded.kyc_score, healthy_proxies.kyc_score),
                kyc_grade = CASE WHEN excluded.kyc_grade != '' THEN excluded.kyc_grade ELSE healthy_proxies.kyc_grade END,
                kyc_timezone = CASE WHEN excluded.kyc_timezone != '' THEN excluded.kyc_timezone ELSE healthy_proxies.kyc_timezone END,
                kyc_flags = CASE WHEN excluded.kyc_flags != '' THEN excluded.kyc_flags ELSE healthy_proxies.kyc_flags END,
                kyc_summary = CASE WHEN excluded.kyc_summary != '' THEN excluded.kyc_summary ELSE healthy_proxies.kyc_summary END,
                entry_country = CASE WHEN excluded.entry_country != '' THEN excluded.entry_country ELSE healthy_proxies.entry_country END,
                is_relay = CASE WHEN excluded.is_relay = 1 THEN 1 ELSE healthy_proxies.is_relay END,
                uptime_pct = COALESCE(excluded.uptime_pct, healthy_proxies.uptime_pct),
                alive_streak = CASE WHEN excluded.alive_streak > 0 THEN excluded.alive_streak ELSE healthy_proxies.alive_streak END,
                ip_churn_count = CASE WHEN excluded.ip_churn_count > 0 THEN excluded.ip_churn_count ELSE healthy_proxies.ip_churn_count END,
                security_status = CASE WHEN excluded.security_status != '' THEN excluded.security_status ELSE healthy_proxies.security_status END,
                is_cdn = CASE WHEN excluded.is_cdn = 1 THEN 1 ELSE healthy_proxies.is_cdn END,
                cdn_type = CASE WHEN excluded.cdn_type NOT IN ('', 'Direct') THEN excluded.cdn_type ELSE healthy_proxies.cdn_type END,
                dpi_cut_passed = CASE
                    WHEN excluded.scan_route != healthy_proxies.scan_route THEN excluded.dpi_cut_passed
                    ELSE COALESCE(excluded.dpi_cut_passed, healthy_proxies.dpi_cut_passed)
                END,
                dpi_status = CASE
                    WHEN excluded.scan_route != healthy_proxies.scan_route THEN excluded.dpi_status
                    WHEN excluded.dpi_status != '' THEN excluded.dpi_status
                    ELSE healthy_proxies.dpi_status
                END,
                scanned_at = excluded.scanned_at
            """,
                rows_to_write,
            )
            await self._conn.commit()
        except BaseException:
            await self._safe_rollback_locked()
            raise
        del self._healthy_buf[: len(rows_to_write)]

    async def _flush_failures_locked(self) -> None:
        if not self._failure_buf or self._conn is None:
            return
        # رفع H-02: پاک‌سازی بافر شکست‌ها صرفاً پس از commit موفق
        rows_to_write = list(self._failure_buf)
        try:
            await self._conn.executemany(
            """
            INSERT INTO scan_failures (
                run_id, canonical_hash, raw_uri, protocol, remark,
                server_host, resolved_ip, server_port, transport, transport_layer,
                security, sni, host_header, allow_insecure, has_finalmask,
                core_engine, json_filename, outbound_tag, tcp_ms, is_cloudflare,
                scan_route, failure_stage, triage_reason, failure_cause,
                last_error, iran_failure_reason, attempts, failed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id, canonical_hash) DO UPDATE SET
                failure_stage = excluded.failure_stage,
                triage_reason = excluded.triage_reason,
                failure_cause = excluded.failure_cause,
                last_error = excluded.last_error,
                attempts = excluded.attempts,
                scan_route = excluded.scan_route,
                failed_at = excluded.failed_at
            """,
                rows_to_write,
            )
            await self._conn.commit()
        except BaseException:
            await self._safe_rollback_locked()
            raise
        del self._failure_buf[: len(rows_to_write)]

    async def close(self) -> None:
        try:
            await self._stop_async_writer()
            if self._conn is None:
                return
            await self.flush_all()
        finally:
            async with self._lock:
                conn = self._conn
                self._conn = None
            if conn is not None:
                try:
                    await conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except Exception:
                    pass
                try:
                    await conn.close()
                except Exception:
                    pass
