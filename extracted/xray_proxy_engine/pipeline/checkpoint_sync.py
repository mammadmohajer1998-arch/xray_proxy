from __future__ import annotations

from pipeline.context import ScanContext


def prepare_checkpoint_state(ctx: ScanContext, mark_stage: str | None = None) -> bool:
    """همگام‌سازی فیلدهای CheckpointState با آخرین وضعیت لحظه‌ای ScanContext."""
    if ctx.args.stage != "all" or ctx.cp_state is None or ctx.stats is None:
        return False
    if mark_stage is not None:
        ctx.cp_state.mark_stage_done(mark_stage)
    ctx.cp_state.apply_stats(ctx.stats)
    ctx.cp_state.cut_hashes = sorted(ctx.all_cut_hashes)
    ctx.cp_state.verified_hashes = sorted(ctx.all_verified_hashes)
    ctx.cp_state.slow_hashes = sorted(ctx.all_slow_hashes)
    ctx.cp_state.unconfirmed_cut_hashes = sorted(ctx.all_unconfirmed_cut_hashes)
    ctx.cp_state.indeterminate_hashes = sorted(ctx.all_indeterminate_hashes)
    ctx.cp_state.post_checked_hashes = sorted(ctx.already_post_checked_hashes)
    ctx.cp_state.direct_healthy_hashes = list(dict.fromkeys(r.canonical_hash for r in ctx.direct_healthy_sources))
    ctx.cp_state.upstream_healthy_hashes = list(dict.fromkeys(r.canonical_hash for r in ctx.upstream_healthy_sources))
    ctx.cp_state.finalmask_ready_by_hash = dict(ctx.finalmask_ready_by_hash)
    return True


def sync_checkpoint_sync(
    ctx: ScanContext,
    *,
    mark_stage: str | None = None,
    save_records: bool = False,
    save_failures: bool = False,
) -> None:
    """ذخیره همگام Checkpoint برای استفاده در مسیر خروج اضطراری (finally)."""
    if not prepare_checkpoint_state(ctx, mark_stage):
        return
    if ctx.cp_state is None:
        return
    ctx.checkpoint_mgr.save_snapshot_sync(
        ctx.cp_state,
        records=(ctx.active_records if (save_records and ctx.active_records) else None),
        pending_failures=(ctx.pending_fail_records_by_hash if save_failures else None),
    )


async def sync_checkpoint(
    ctx: ScanContext,
    *,
    mark_stage: str | None = None,
    save_records: bool = False,
    save_failures: bool = False,
) -> None:
    """ذخیره غیرمسدودکننده Checkpoint در Thread پس‌زمینه (رفع RISK-01؛ صفر فریز Event Loop)."""
    if not prepare_checkpoint_state(ctx, mark_stage):
        return
    if ctx.cp_state is None:
        return
    await ctx.checkpoint_mgr.save_all_async(
        ctx.cp_state,
        records=(ctx.active_records if (save_records and ctx.active_records) else None),
        pending_failures=(ctx.pending_fail_records_by_hash if save_failures else None),
    )


def merge_in_batch_post(ctx: ScanContext, obj: object) -> None:
    """ادغام نتایج پس‌آزمون درون‌دسته (Warm Ping / 64KB) و شمارنده خطاهای DB در ScanContext."""
    ctx.total_db_write_errors += int(getattr(obj, "db_write_errors", 0) or 0)
    ctx.total_live_write_errors += int(getattr(obj, "live_write_errors", 0) or 0)
    def_updates = getattr(obj, "deferred_post_updates", None)
    if def_updates:
        ctx.deferred_post_updates.extend(def_updates)
    p_res = getattr(obj, "post_check_result", None)
    p_done = getattr(obj, "post_checked_hashes", None)
    if p_res is not None:
        ctx.all_verified_hashes.update(p_res.passed_hashes)
        ctx.all_slow_hashes.update(p_res.slow_hashes)
        ctx.all_unconfirmed_cut_hashes.update(p_res.unconfirmed_cut_hashes)
        ctx.all_indeterminate_hashes.update(p_res.indeterminate_hashes)
        non_cut_now = (
            p_res.passed_hashes
            | p_res.slow_hashes
            | p_res.unconfirmed_cut_hashes
            | p_res.indeterminate_hashes
        )
        ctx.all_cut_hashes.difference_update(non_cut_now)
        ctx.all_cut_hashes.update(p_res.cut_hashes - ctx.all_verified_hashes)
        ctx.post_batch_errors += p_res.batch_errors
        # ثبت وضعیت ۶۴KB روی رکوردهای همین دسته جهت حفظ اولویت دقیق مسیر احیاشده نسبت به مسیر قطع‌شده قبلی
        batch_recs = getattr(obj, "healthy_records", None) or getattr(obj, "rescued_healthy", None) or ()
        for h_rec in batch_recs:
            ch = h_rec.canonical_hash
            if ch in p_res.passed_hashes:
                h_rec.dpi_cut_passed = True
                h_rec.dpi_status = "ok"
            elif ch in p_res.cut_hashes:
                h_rec.dpi_cut_passed = False
                h_rec.dpi_status = "dpi_cut"
            elif ch in p_res.slow_hashes:
                h_rec.dpi_cut_passed = None
                h_rec.dpi_status = "slow"
            elif ch in p_res.unconfirmed_cut_hashes:
                h_rec.dpi_cut_passed = None
                h_rec.dpi_status = "unconfirmed_cut"
            elif ch in p_res.indeterminate_hashes:
                h_rec.dpi_cut_passed = None
                h_rec.dpi_status = "indeterminate"
    if p_done:
        ctx.already_post_checked_hashes.update(p_done)
