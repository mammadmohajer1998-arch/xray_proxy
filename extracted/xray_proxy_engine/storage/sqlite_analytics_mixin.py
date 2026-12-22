"""SQLite Resume/History Queries, Post-Scan Updates, Subscription Leaderboard & Node Reliability Mixin.

Extracted from storage/sqlite_manager.py with transaction rollback safety and 0 production asserts.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

import aiosqlite

from models.schemas import HealthyProxyRecord
from storage.sqlite_schema import _chunk_ids
from utils.io_helpers import utc_now_iso as _utc_now

if TYPE_CHECKING:
    from config import AppConfig


class SQLiteAnalyticsMixin:
    """مدیریت Resume هوشمند، تاریخچه پایداری نودها، رتبه‌بندی ساب‌ها و به‌روزرسانی‌های پس‌ازاسکن."""

    if TYPE_CHECKING:
        _config: AppConfig
        _conn: aiosqlite.Connection | None
        _lock: asyncio.Lock
        _run_id: int

        def _require_conn(self) -> aiosqlite.Connection: ...
        async def _flush_healthy_locked(self) -> None: ...
        async def _safe_rollback_locked(self) -> None: ...

    async def get_historical_proxy_stats(
        self, recent_runs: int = 10
    ) -> dict[str, tuple[int, float, int, int, int]]:
        """
        خواندن تاریخچه عملکرد پراکسی‌ها از N اجرای اخیر جهت --smart-order (رفع M-02):
        خروجی: {canonical_hash: (healthy_hits, best_ping_ms, fail_hits, last_ok_run_id, last_fail_run_id)}
        """
        self._require_conn()
        stats_map: dict[str, list] = {}
        async with self._lock:
            min_run_id = 0
            if recent_runs > 0:
                r_rows = await (
                    await self._conn.execute(
                        "SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT ?",
                        (recent_runs,),
                    )
                ).fetchall()
                if r_rows:
                    min_run_id = int(r_rows[-1][0])

            cur1 = await self._conn.execute(
                """
                SELECT canonical_hash, COUNT(*), MIN(ping_ms), MAX(run_id)
                FROM healthy_proxies
                WHERE run_id >= ? AND COALESCE(dpi_cut_passed, 1) != 0
                GROUP BY canonical_hash
                """,
                (min_run_id,),
            )
            for h, cnt, min_ping, last_ok in await cur1.fetchall():
                if h:
                    stats_map[h] = [int(cnt), float(min_ping or 9999.0), 0, int(last_ok or 0), 0]

            cur2 = await self._conn.execute(
                """
                SELECT canonical_hash, COUNT(*), MAX(run_id)
                FROM scan_failures
                WHERE run_id >= ?
                GROUP BY canonical_hash
                """,
                (min_run_id,),
            )
            for h, cnt, last_fail in await cur2.fetchall():
                if not h:
                    continue
                if h in stats_map:
                    stats_map[h][2] = int(cnt)
                    stats_map[h][4] = int(last_fail or 0)
                else:
                    stats_map[h] = [0, 9999.0, int(cnt), 0, int(last_fail or 0)]

        return {h: (v[0], v[1], v[2], v[3], v[4]) for h, v in stats_map.items()}

    async def _resolve_resume_run_ids_locked(self, ttl_hours: float) -> list[int]:
        """انتخاب اجراهای مشمول --resume (رفع A7): اولویت با آخرین اجرای ناتمام، سپس اجراهای داخل بازه TTL."""
        self._require_conn()
        # رفع H-5: نادیده گرفتن اجراهای ناتمام خالی تا کرش/خروج زودهنگام هرگز --resume را قفل نکند
        unfinished = await (
            await self._conn.execute(
                """
                SELECT sr.run_id
                FROM scan_runs sr
                WHERE sr.finished_at IS NULL
                  AND (
                      EXISTS (SELECT 1 FROM healthy_proxies hp WHERE hp.run_id = sr.run_id)
                      OR EXISTS (SELECT 1 FROM scan_failures sf WHERE sf.run_id = sr.run_id)
                  )
                ORDER BY sr.run_id DESC
                LIMIT 1
                """
            )
        ).fetchone()
        if unfinished and unfinished[0] is not None:
            return [int(unfinished[0])]

        if ttl_hours > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
            rows = await (
                await self._conn.execute(
                    "SELECT run_id FROM scan_runs WHERE started_at >= ? ORDER BY run_id DESC",
                    (cutoff,),
                )
            ).fetchall()
            return [int(r[0]) for r in rows if r[0] is not None]

        rows = await (await self._conn.execute("SELECT run_id FROM scan_runs ORDER BY run_id DESC")).fetchall()
        return [int(r[0]) for r in rows if r[0] is not None]

    async def get_previously_scanned_hashes(
        self,
        mode: str = "all",
        ttl_hours: float = 24.0,
        require_post_check: bool = False,
    ) -> set[str]:
        """
        خواندن هش پراکسی‌های قبلی برای --resume با محدوده زمانی/اجرای ناتمام (رفع A7 و H-01):
        - در حالت healthy-only، پراکسی‌های dpi_cut، 204 ضعیف، slow/unconfirmed/indeterminate/unknown
          و (در صورت require_post_check=True) موارد بدون عبور تاییدشده ۶۴KB برای بازتست حفظ می‌شوند.
        """
        self._require_conn()
        seen: set[str] = set()
        async with self._lock:
            run_ids = await self._resolve_resume_run_ids_locked(ttl_hours)
            if not run_ids:
                return seen
            healthy_filter = ""
            if mode == "healthy-only":
                post_check_filter = (
                    "dpi_cut_passed = 1"
                    if require_post_check
                    else "(dpi_cut_passed IS NULL OR dpi_cut_passed = 1)"
                )
                healthy_filter = (
                    " AND COALESCE(exit_ipv4, '') != '204_ok_ip_blocked'"
                    " AND COALESCE(dpi_status, '') NOT IN ('dpi_cut', 'slow', 'unconfirmed_cut', 'indeterminate', 'unknown')"
                    f" AND {post_check_filter}"
                )
            for id_chunk in _chunk_ids(run_ids):
                ph = ",".join("?" for _ in id_chunk)
                cur1 = await self._conn.execute(
                    f"SELECT DISTINCT canonical_hash FROM healthy_proxies WHERE run_id IN ({ph}){healthy_filter}",
                    id_chunk,
                )
                for row in await cur1.fetchall():
                    if row[0]:
                        seen.add(row[0])
                if mode != "healthy-only":
                    cur2 = await self._conn.execute(
                        f"SELECT DISTINCT canonical_hash FROM scan_failures WHERE run_id IN ({ph})",
                        id_chunk,
                    )
                    for row in await cur2.fetchall():
                        if row[0]:
                            seen.add(row[0])
        return seen

    async def get_resumed_output_uris(
        self,
        ttl_hours: float = 24.0,
        require_post_check: bool = False,
    ) -> tuple[list[str], list[str], list[str]]:
        """
        بازسازی کامل هر سه خروجی (verified, unverified, dpi_cut) از رکوردهای معتبر SQLite برای --resume:
        جدیدترین ردیف به ازای هر canonical_hash مبنا قرار می‌گیرد.
        """
        self._require_conn()
        async with self._lock:
            run_ids = await self._resolve_resume_run_ids_locked(ttl_hours)
            if not run_ids:
                return [], [], []
            # run_ids به ترتیب نزولی (جدید به قدیم) است؛ پردازش دسته‌ای ترتیب جدیدترین ردیف به ازای هر hash را دقیق حفظ می‌کند
            latest: dict[str, tuple[str, str, int | None, str]] = {}
            for id_chunk in _chunk_ids(run_ids):
                ph = ",".join("?" for _ in id_chunk)
                cur = await self._conn.execute(
                    f"""
                    SELECT canonical_hash,
                           CASE WHEN COALESCE(working_uri, '') != '' THEN working_uri
                                WHEN COALESCE(revived_uri, '') != '' THEN revived_uri
                                ELSE raw_uri END,
                           COALESCE(exit_ipv4, ''),
                           dpi_cut_passed,
                           COALESCE(dpi_status, '')
                    FROM healthy_proxies
                    WHERE run_id IN ({ph})
                    ORDER BY run_id DESC, scanned_at DESC, id DESC
                    """,
                    id_chunk,
                )
                for row in await cur.fetchall():
                    ch = str(row[0] or "")
                    uri = str(row[1] or "")
                    if not ch or not uri or ch in latest:
                        continue
                    dpi_val = None if row[3] is None else int(row[3])
                    latest[ch] = (uri, str(row[2] or ""), dpi_val, str(row[4] or ""))

            verified: list[str] = []
            unverified: list[str] = []
            dpi_cut: list[str] = []
            seen_v: set[str] = set()
            seen_u: set[str] = set()
            seen_c: set[str] = set()

            for uri, exit_ip, dpi_val, dpi_status in latest.values():
                if dpi_val == 0 or dpi_status == "dpi_cut":
                    if uri not in seen_c:
                        dpi_cut.append(uri)
                        seen_c.add(uri)
                    continue
                if exit_ip == "204_ok_ip_blocked":
                    if uri not in seen_u:
                        unverified.append(uri)
                        seen_u.add(uri)
                    continue
                if require_post_check and dpi_val != 1:
                    if uri not in seen_u:
                        unverified.append(uri)
                        seen_u.add(uri)
                    continue
                if dpi_status in {"slow", "unconfirmed_cut", "indeterminate", "unknown"}:
                    if uri not in seen_u:
                        unverified.append(uri)
                        seen_u.add(uri)
                    continue
                if uri not in seen_v:
                    verified.append(uri)
                    seen_v.add(uri)
            return verified, unverified, dpi_cut

    async def update_benchmark_and_sites_bulk(
        self,
        rows: list[tuple],
    ) -> None:
        """ثبت یکپارچه نتایج بنچمارک ترتیبی، دسترسی سایت‌محور و وضعیت UDP/NAT (پشتیبانی از ۶ یا ۸ ستون)."""
        if not rows or self._conn is None:
            return
        params = []
        for item in rows:
            if len(item) >= 8:
                r_spd, up_ok, jit, stab, sites, udp_ok_i, nat_t, h = item[:8]
            else:
                r_spd, up_ok, jit, stab, sites, h = item[:6]
                udp_ok_i, nat_t = None, ""
            s_clean = str(sites or "")[:256]
            n_clean = str(nat_t or "")[:32]
            params.append((r_spd, up_ok, jit, stab, s_clean, s_clean, udp_ok_i, n_clean, n_clean, self._run_id, h))
        async with self._lock:
            await self._flush_healthy_locked()
            try:
                await self._conn.executemany(
                    """
                    UPDATE healthy_proxies
                    SET real_speed_kbps = COALESCE(?, real_speed_kbps),
                        upload_ok = COALESCE(?, upload_ok),
                        jitter_ms = COALESCE(?, jitter_ms),
                        stability_score = COALESCE(?, stability_score),
                        site_unlocks = CASE WHEN ? != '' THEN ? ELSE site_unlocks END,
                        udp_ok = COALESCE(?, udp_ok),
                        nat_type = CASE WHEN ? != '' THEN ? ELSE nat_type END
                    WHERE run_id = ? AND canonical_hash = ?
                    """,
                    params,
                )
                await self._conn.commit()
            except BaseException:
                await self._safe_rollback_locked()
                raise

    async def update_kyc_audit_bulk(
        self,
        rows: list[tuple[int, str, str, str, str, str]],
    ) -> None:
        """ثبت یکپارچه نتایج ممیزی رایگان بانکی/KYC روی جدول healthy_proxies."""
        if not rows or self._conn is None:
            return
        async with self._lock:
            await self._flush_healthy_locked()
            try:
                await self._conn.executemany(
                    """
                    UPDATE healthy_proxies
                    SET kyc_score = ?,
                        kyc_grade = ?,
                        kyc_timezone = ?,
                        kyc_flags = ?,
                        kyc_summary = ?
                    WHERE run_id = ? AND canonical_hash = ?
                    """,
                    [
                        (int(sc), str(gr)[:32], str(tz)[:64], str(fl)[:512], str(sm)[:512], self._run_id, ch)
                        for sc, gr, tz, fl, sm, ch in rows
                    ],
                )
                await self._conn.commit()
            except BaseException:
                await self._safe_rollback_locked()
                raise

    async def update_security_status_bulk(self, updates: list[tuple[str, str]]) -> None:
        """به‌روزرسانی وضعیت امنیتی (clean/warn/mitm/tampered/dns_leak) در healthy_proxies و node_reliability."""
        if not updates or self._conn is None:
            return
        async with self._lock:
            await self._flush_healthy_locked()
            try:
                if self._run_id > 0:
                    await self._conn.executemany(
                        "UPDATE healthy_proxies SET security_status = ? WHERE run_id = ? AND canonical_hash = ?",
                        [(st, self._run_id, ch) for st, ch in updates],
                    )
                await self._conn.executemany(
                    "UPDATE node_reliability SET security_status = ? WHERE canonical_hash = ?",
                    [(st, ch) for st, ch in updates],
                )
                await self._conn.commit()
            except BaseException:
                await self._safe_rollback_locked()
                raise

    async def upsert_sub_sources_bulk(self, entries: list[dict[str, object]], *, quarantine_streak_threshold: int = 3) -> None:
        """ثبت و به‌روزرسانی آمار کیفیت منابع ساب + نسبت‌دهی بازده واقعی (Yield %) و قرنطینه تصاعدی (v86)."""
        if not entries or self._conn is None:
            return
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat(timespec="seconds")
        streak_thr = max(1, int(quarantine_streak_threshold))
        async with self._lock:
            existing_streaks: dict[str, int] = {}
            cur_ex = await self._conn.execute("SELECT url, COALESCE(zero_yield_streak, 0) FROM sub_sources")
            for r_ex in await cur_ex.fetchall():
                existing_streaks[str(r_ex[0])] = int(r_ex[1] or 0)

            rows = []
            for e in entries:
                url = str(e.get("url") or "").strip()
                if not url:
                    continue
                ok_i = 1 if e.get("ok") else 0
                ext_n = int(e.get("extracted_count") or 0)
                uniq_n = int(e.get("unique_valid_count") or 0)
                hlth_n = int(e.get("healthy_count") or 0)
                cln_n = int(e.get("clean_count") or 0)
                kyc_n = int(e.get("kyc_count") or 0)
                denom = max(1, uniq_n if uniq_n > 0 else ext_n)
                rate = round((hlth_n / denom) * 100.0, 2) if (uniq_n > 0 or ext_n > 0) else 0.0
                prev_streak = existing_streaks.get(url, 0)
                # فقط وقتی این ساب واقعاً ارزیابی شده (نه قرنطینه‌شده) streak را به‌روزرسانی می‌کنیم
                status_s = str(e.get("status") or "")
                if status_s == "quarantined":
                    continue
                if hlth_n > 0:
                    new_streak = 0
                    q_until = ""
                elif not ok_i or bool(e.get("yield_evaluated", False)):
                    new_streak = prev_streak + 1
                    if new_streak >= streak_thr:
                        # Exponential Backoff: 12h -> 24h -> 48h -> 96h
                        hours = min(96, 12 * (2 ** min(3, new_streak - streak_thr)))
                        q_until = (now_dt + timedelta(hours=hours)).isoformat(timespec="seconds")
                    else:
                        q_until = ""
                else:
                    new_streak = prev_streak
                    q_until = ""
                avg_p = e.get("avg_ping_ms")
                rows.append(
                    (
                        url,
                        self._run_id,
                        1,
                        ok_i,
                        status_s,
                        ext_n,
                        uniq_n,
                        hlth_n,
                        cln_n,
                        kyc_n,
                        rate,
                        new_streak,
                        q_until,
                        None if avg_p is None else float(avg_p),
                        float(e.get("elapsed_ms") or 0.0),
                        now,
                    )
                )
            if not rows:
                return
            await self._conn.executemany(
                """
                INSERT INTO sub_sources (
                    url, last_run_id, total_runs, ok_runs, last_status,
                    extracted_count, unique_valid_count, healthy_count, clean_count,
                    kyc_count, health_rate_pct, zero_yield_streak, quarantined_until,
                    avg_ping_ms, elapsed_ms, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    last_run_id = excluded.last_run_id,
                    total_runs = sub_sources.total_runs + 1,
                    ok_runs = sub_sources.ok_runs + excluded.ok_runs,
                    last_status = excluded.last_status,
                    extracted_count = excluded.extracted_count,
                    unique_valid_count = excluded.unique_valid_count,
                    healthy_count = excluded.healthy_count,
                    clean_count = excluded.clean_count,
                    kyc_count = excluded.kyc_count,
                    health_rate_pct = excluded.health_rate_pct,
                    zero_yield_streak = excluded.zero_yield_streak,
                    quarantined_until = excluded.quarantined_until,
                    avg_ping_ms = excluded.avg_ping_ms,
                    elapsed_ms = excluded.elapsed_ms,
                    updated_at = excluded.updated_at
                """,
                rows,
            )
            await self._conn.commit()

    async def get_quarantined_sub_urls(self) -> set[str]:
        """برگرداندن مجموعه لینک‌های ساب که هنوز در پنجره قرنطینه تصاعدی هستند (v86)."""
        if self._conn is None:
            return set()
        now_iso = _utc_now()
        async with self._lock:
            cur = await self._conn.execute(
                "SELECT url FROM sub_sources WHERE quarantined_until IS NOT NULL AND quarantined_until > ?",
                (now_iso,),
            )
            return {str(r[0]).strip() for r in await cur.fetchall() if r[0]}

    async def get_sub_leaderboard(self, limit: int = 200) -> list[dict[str, object]]:
        """دریافت جدول رتبه‌بندی کیفیت لینک‌های ساب بر اساس آی‌پی تمیز، Bank-Ready، سالم و Yield %."""
        if self._conn is None:
            return []
        async with self._lock:
            cur = await self._conn.execute(
                """
                SELECT url, last_run_id, total_runs, ok_runs, last_status,
                       extracted_count, unique_valid_count, healthy_count, clean_count,
                       COALESCE(kyc_count, 0), health_rate_pct,
                       COALESCE(zero_yield_streak, 0), COALESCE(quarantined_until, ''),
                       avg_ping_ms, elapsed_ms, updated_at
                FROM sub_sources
                ORDER BY clean_count DESC, COALESCE(kyc_count, 0) DESC, healthy_count DESC, health_rate_pct DESC, ok_runs DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            )
            out: list[dict[str, object]] = []
            for r in await cur.fetchall():
                out.append(
                    {
                        "url": r[0],
                        "last_run_id": r[1],
                        "total_runs": r[2],
                        "ok_runs": r[3],
                        "last_status": r[4],
                        "extracted_count": r[5],
                        "unique_valid_count": r[6],
                        "healthy_count": r[7],
                        "clean_count": r[8],
                        "kyc_count": r[9],
                        "health_rate_pct": r[10],
                        "zero_yield_streak": r[11],
                        "quarantined_until": r[12],
                        "avg_ping_ms": r[13],
                        "elapsed_ms": r[14],
                        "updated_at": r[15],
                    }
                )
            return out

    async def record_node_reliability_bulk(
        self,
        observations: list[tuple[HealthyProxyRecord, bool]],
    ) -> dict[str, dict[str, object]]:
        """
        ثبت تاریخچه آپتایم، استریک زنده و تعداد تغییر IP (`ip_churn_count`) در جدول `node_reliability`
        و بازگرداندن نقشه به‌روزشده به ازای هر `canonical_hash`.
        """
        if not observations or self._conn is None:
            return {}
        now = _utc_now()
        updated_map: dict[str, dict[str, object]] = {}
        async with self._lock:
            for rec, is_alive in observations:
                ch = rec.canonical_hash
                if not ch:
                    continue
                cur = await self._conn.execute(
                    """
                    SELECT total_checks, alive_checks, alive_streak, last_exit_ip, ip_churn_count,
                           first_seen, last_alive, entry_country, is_relay, security_status
                    FROM node_reliability
                    WHERE canonical_hash = ?
                    """,
                    (ch,),
                )
                row = await cur.fetchone()
                cur_ip = (rec.exit_ipv4 or "").strip()
                if cur_ip == "204_ok_ip_blocked":
                    cur_ip = ""

                if row is None:
                    tot = 1
                    alv = 1 if is_alive else 0
                    stk = 1 if is_alive else 0
                    churn = 0
                    first_seen = now
                    last_alive = now if is_alive else ""
                    eff_ip = cur_ip
                    eff_en = rec.entry_country
                    eff_rel = 1 if rec.is_relay else 0
                    eff_sec = rec.security_status
                else:
                    tot = int(row[0] or 0) + 1
                    alv = int(row[1] or 0) + (1 if is_alive else 0)
                    stk = (int(row[2] or 0) + 1) if is_alive else 0
                    prev_ip = str(row[3] or "")
                    churn = int(row[4] or 0)
                    if is_alive and cur_ip and prev_ip and cur_ip != prev_ip:
                        churn += 1
                    eff_ip = cur_ip or prev_ip
                    first_seen = str(row[5] or now)
                    last_alive = now if is_alive else str(row[6] or "")
                    eff_en = rec.entry_country or str(row[7] or "")
                    eff_rel = 1 if (rec.is_relay or bool(row[8])) else 0
                    eff_sec = rec.security_status or str(row[9] or "")

                up_pct = round((alv / max(1, tot)) * 100.0, 1)
                await self._conn.execute(
                    """
                    INSERT INTO node_reliability (
                        canonical_hash, raw_uri, protocol, country_code, entry_country, is_relay,
                        first_seen, last_seen, last_alive, total_checks, alive_checks, alive_streak,
                        uptime_pct, last_exit_ip, ip_churn_count, last_ping_ms, clean_score, kyc_score, security_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(canonical_hash) DO UPDATE SET
                        raw_uri = CASE WHEN excluded.raw_uri != '' THEN excluded.raw_uri ELSE node_reliability.raw_uri END,
                        protocol = CASE WHEN excluded.protocol != '' THEN excluded.protocol ELSE node_reliability.protocol END,
                        country_code = CASE WHEN excluded.country_code != '' THEN excluded.country_code ELSE node_reliability.country_code END,
                        entry_country = excluded.entry_country,
                        is_relay = excluded.is_relay,
                        last_seen = excluded.last_seen,
                        last_alive = excluded.last_alive,
                        total_checks = excluded.total_checks,
                        alive_checks = excluded.alive_checks,
                        alive_streak = excluded.alive_streak,
                        uptime_pct = excluded.uptime_pct,
                        last_exit_ip = excluded.last_exit_ip,
                        ip_churn_count = excluded.ip_churn_count,
                        last_ping_ms = COALESCE(excluded.last_ping_ms, node_reliability.last_ping_ms),
                        clean_score = COALESCE(excluded.clean_score, node_reliability.clean_score),
                        kyc_score = COALESCE(excluded.kyc_score, node_reliability.kyc_score),
                        security_status = excluded.security_status
                    """,
                    (
                        ch,
                        rec.working_uri or rec.raw_uri,
                        rec.protocol,
                        rec.country_code,
                        eff_en,
                        eff_rel,
                        first_seen,
                        now,
                        last_alive,
                        tot,
                        alv,
                        stk,
                        up_pct,
                        eff_ip,
                        churn,
                        rec.ping_ms if is_alive else None,
                        rec.clean_score,
                        rec.kyc_score,
                        eff_sec,
                    ),
                )
                if self._run_id > 0:
                    await self._conn.execute(
                        """
                        UPDATE healthy_proxies
                        SET entry_country = ?, is_relay = ?, uptime_pct = ?, alive_streak = ?,
                            ip_churn_count = ?, security_status = CASE WHEN ? != '' THEN ? ELSE security_status END
                        WHERE run_id = ? AND canonical_hash = ?
                        """,
                        (eff_en, eff_rel, up_pct, stk, churn, eff_sec, eff_sec, self._run_id, ch),
                    )
                rec.entry_country = eff_en
                rec.is_relay = bool(eff_rel)
                rec.uptime_pct = up_pct
                rec.alive_streak = stk
                rec.ip_churn_count = churn
                rec.security_status = eff_sec
                updated_map[ch] = {
                    "canonical_hash": ch,
                    "total_checks": tot,
                    "alive_checks": alv,
                    "alive_streak": stk,
                    "uptime_pct": up_pct,
                    "ip_churn_count": churn,
                    "entry_country": eff_en,
                    "is_relay": bool(eff_rel),
                    "security_status": eff_sec,
                }
            await self._conn.commit()
        return updated_map

    async def get_reliability_leaderboard(
        self,
        *,
        limit: int = 100,
        min_checks: int = 1,
    ) -> list[dict[str, object]]:
        """دریافت جدول رتبه‌بندی پایدارترین نودها بر اساس Uptime، استریک زنده و صفر تغییر IP."""
        if self._conn is None:
            return []
        async with self._lock:
            cur = await self._conn.execute(
                """
                SELECT canonical_hash, raw_uri, protocol, country_code, entry_country, is_relay,
                       first_seen, last_seen, last_alive, total_checks, alive_checks, alive_streak,
                       uptime_pct, last_exit_ip, ip_churn_count, last_ping_ms, clean_score, kyc_score, security_status
                FROM node_reliability
                WHERE total_checks >= ?
                ORDER BY uptime_pct DESC, alive_streak DESC, ip_churn_count ASC, COALESCE(last_ping_ms, 9999) ASC
                LIMIT ?
                """,
                (max(1, int(min_checks)), max(1, int(limit))),
            )
            out: list[dict[str, object]] = []
            for r in await cur.fetchall():
                out.append(
                    {
                        "canonical_hash": r[0],
                        "uri": r[1] or "",
                        "protocol": r[2] or "",
                        "country_code": r[3] or "",
                        "entry_country": r[4] or "",
                        "is_relay": bool(r[5]),
                        "first_seen": r[6] or "",
                        "last_seen": r[7] or "",
                        "last_alive": r[8] or "",
                        "total_checks": int(r[9] or 0),
                        "alive_checks": int(r[10] or 0),
                        "alive_streak": int(r[11] or 0),
                        "uptime_pct": float(r[12] or 0.0),
                        "last_exit_ip": r[13] or "",
                        "ip_churn_count": int(r[14] or 0),
                        "last_ping_ms": r[15],
                        "clean_score": r[16],
                        "kyc_score": r[17],
                        "security_status": r[18] or "",
                    }
                )
            return out
