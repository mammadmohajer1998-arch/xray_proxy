"""Pipeline Stages Facade, Emergency Resource Cleanup & OOP PipelineStage Hierarchy.

All stage implementations are organized into focused submodules:
- pipeline/stage_helpers.py  : Event-bus serializers, context guards & progress helpers
- pipeline/stage_setup.py    : Resume init, Stage 1 Parse/Subs, Stage 0 Preflight, Stage 2 DNS
- pipeline/stage_branches.py : Upstream-Only & Iran 5-Layer Funnel + Multi-Pass Retry
- pipeline/stage_finalize.py : Post-Check, parallel exports & final DB/summary reporting

All public and internal symbols (including test monkeypatch targets `RealtimeIpQualityAnalyzer`
and `run_tcp_precheck`) are re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
from typing import Any

from pipeline.checkpoint_sync import sync_checkpoint_sync
from pipeline.context import ScanContext, classify_healthy_outputs
from pipeline.stage_branches import (
    _build_remaining_failed_pool,
    _run_layer1_direct_and_rescue,
    _run_multi_pass_failed_retry,
    run_branch_iran_funnel,
    run_branch_upstream_only,
)
from pipeline.stage_finalize import (
    _db_finalize_reliability_and_subs,
    _export_optional_bundles_parallel,
    _write_core_output_files,
    run_stage_finalize,
    run_stage_post_check,
)
from pipeline.stage_helpers import (
    _emit,
    _emit_tcp_done_track,
    _emit_track,
    _make_stream_progress_callbacks,
    _require_ctx_fields,
    _resolve_stages_override,
    _serialize_healthy_for_bus,
    _serialize_ip_report_for_bus,
)
from pipeline.stage_setup import (
    _finalize_dns_results,
    _invoke_dns_precheck,
    _restore_resumed_source_lists,
    _start_startup_prewarm_tasks,
    initialize_resume_and_run,
    run_stage0_preflight,
    run_stage1_parse,
    run_stage2_dns_and_init_scanner,
)
from precheck.tcp_precheck import TcpPreCheckResult, run_streaming_tcp_precheck, run_tcp_precheck
from utils.io_helpers import atomic_write_lines, get_logger
from utils.ip_intelligence import RealtimeIpQualityAnalyzer
from utils.win_job import cleanup_stale_runtime_dir

_LOG = get_logger("pipeline.stages")


async def cleanup_pipeline_resources(ctx: ScanContext) -> None:
    """پاک‌سازی ایمن تمام منابع پس‌زمینه، ذخیره اضطراری Checkpoint/خروجی جزئی و بستن SQLite."""
    cfg = ctx.config
    await ctx.auto_tuner.stop()
    if ctx.resident_pool is not None:
        await ctx.resident_pool.stop()
    if ctx.ip_analyzer is not None:
        await ctx.ip_analyzer.stop()
    bg_prewarm_tasks = [
        t
        for t in (ctx.preflight_task, ctx.cf_task, ctx.host_ip_task, ctx.dns_cache_task, ctx.ip_analyzer_start_task)
        if t is not None and not t.done()
    ]
    for bt in bg_prewarm_tasks:
        bt.cancel()
    if bg_prewarm_tasks:
        await asyncio.gather(*bg_prewarm_tasks, return_exceptions=True)
    ctx.preflight_task = ctx.cf_task = ctx.host_ip_task = ctx.dns_cache_task = ctx.ip_analyzer_start_task = None

    if not ctx.wrote_final_outputs and ctx.args.stage == "all" and ctx.cp_state is not None and ctx.cp_state.completed_stages:
        try:
            sync_checkpoint_sync(ctx, save_records=bool(ctx.active_records), save_failures=True)
        except Exception as cp_exc:
            _LOG.warning("Failed to save emergency stage checkpoint on exit: %s", cp_exc)
            ctx.dashboard.console.print(f"[bold yellow]Warning:[/] Could not save stage checkpoint on exit: {cp_exc}")

    if not ctx.wrote_final_outputs and ctx.all_healthy:
        p_verified, p_unverified, p_cut = classify_healthy_outputs(
            ctx.all_healthy,
            all_cut_hashes=ctx.all_cut_hashes,
            all_verified_hashes=ctx.all_verified_hashes,
            enable_anti_dpi_cut_check=cfg.enable_anti_dpi_cut_check,
            resumed_verified_uris=ctx.resumed_healthy_uris,
            resumed_unverified_uris=ctx.resumed_unverified_uris,
            resumed_dpi_cut_uris=ctx.resumed_dpi_cut_uris,
        )
        if p_verified:
            atomic_write_lines(cfg.verified_working_txt, p_verified, preserve_nonempty_if_empty=True)
        if p_unverified:
            atomic_write_lines(cfg.unverified_64kb_txt, p_unverified)
        if p_cut:
            atomic_write_lines(cfg.dpi_cut_txt, p_cut)
        if ctx.ip_analyzer is not None and ctx.ip_analyzer.enabled:
            p_clean = [
                h
                for h in ctx.all_healthy
                if h.canonical_hash not in ctx.all_cut_hashes
                and h.clean_score is not None
                and h.clean_score >= cfg.ip_quality_min_clean_score
                and bool(h.is_clean_residential)
            ]
            p_clean.sort(key=lambda h: (-(h.clean_score or 0), h.ping_ms))
            p_clean_uris = list(dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in p_clean if (h.working_uri or h.revived_uri or h.raw_uri)))
            if p_clean_uris:
                atomic_write_lines(cfg.clean_residential_txt, p_clean_uris)

    try:
        if ctx.live_exporter is not None:
            ctx.live_exporter.close()
            if ctx.live_exporter.write_errors > 0 or ctx.live_exporter.dropped > 0:
                ctx.dashboard.console.print(
                    f"[bold yellow]Warning:[/] LiveExporter issues: write_errors={ctx.live_exporter.write_errors:,}, "
                    f"dropped={ctx.live_exporter.dropped:,}."
                )
    finally:
        try:
            if ctx.pending_fail_records_by_hash:
                try:
                    alive_final = {
                        h.canonical_hash for h in ctx.all_healthy if h.canonical_hash not in ctx.all_cut_hashes
                    }
                    unflushed_fails = [
                        f for h, f in ctx.pending_fail_records_by_hash.items() if h not in alive_final
                    ]
                    ctx.pending_fail_records_by_hash.clear()
                    if unflushed_fails:
                        await ctx.db.add_failures_bulk(unflushed_fails)
                except Exception as fl_exc:
                    _LOG.warning("Failed to flush pending scan_failures on exit: %s", fl_exc)
                    ctx.dashboard.console.print(f"[bold yellow]Warning:[/] Could not flush pending failures to SQLite: {fl_exc}")
            await ctx.db.close()
        finally:
            if ctx.sb_runner is not None:
                cleanup_fn = getattr(ctx.sb_runner, "cleanup", None)
                if callable(cleanup_fn):
                    cleanup_fn()
            cleanup_stale_runtime_dir(cfg.output_dir / ".runtime_sb")


# =============================================================================
# لایه شی‌ءگرا (OOP Stage Hierarchy) جهت اجرای ماژولار، توسعه‌پذیر و تست‌پذیر مراحل پایپ‌لاین
# =============================================================================
class PipelineStage:
    """کلاس پایه انتزاعی برای تمام مراحل مستقل پایپ‌لاین اسکن."""

    stage_id: str = "base"
    stage_label: str = ""

    async def execute(self, ctx: ScanContext) -> int | None:
        raise NotImplementedError


class ResumeInitStage(PipelineStage):
    stage_id = "resume_init"
    stage_label = "مقداردهی اولیه Checkpoint و SQLite Resume"

    def __init__(self, *, reset_cp: bool = False) -> None:
        self._reset_cp = reset_cp

    async def execute(self, ctx: ScanContext) -> int | None:
        await initialize_resume_and_run(ctx, reset_cp=self._reset_cp)
        return None


class ParseAndSubStage(PipelineStage):
    stage_id = "stage1_parse"
    stage_label = "مرحله ۱: دریافت ساب و پارس موازی JSON"

    async def execute(self, ctx: ScanContext) -> int | None:
        return await run_stage1_parse(ctx)


class PreflightStage(PipelineStage):
    stage_id = "stage0_preflight"
    stage_label = "مرحله ۰: ISP Preflight و آی‌پی تمیز کلودفلر"

    async def execute(self, ctx: ScanContext) -> int | None:
        await run_stage0_preflight(ctx)
        return None


class DnsAndScannerInitStage(PipelineStage):
    stage_id = "stage2_dns"
    stage_label = "مرحله ۲: DNS DoH و راه‌اندازی موتور اسکن و تحلیل‌گر ۴ سرویسه IP"

    async def execute(self, ctx: ScanContext) -> int | None:
        return await run_stage2_dns_and_init_scanner(ctx)


class UpstreamOnlyBranchStage(PipelineStage):
    stage_id = "branch_upstream_only"
    stage_label = "شاخه A: اسکن کامل از مسیر Proxy"

    async def execute(self, ctx: ScanContext) -> int | None:
        await run_branch_upstream_only(ctx)
        return None


class IranFunnelBranchStage(PipelineStage):
    stage_id = "branch_iran_funnel"
    stage_label = "شاخه B: قیف ۵ لایه‌ای ضد‌فیلترینگ ایران"

    async def execute(self, ctx: ScanContext) -> int | None:
        await run_branch_iran_funnel(ctx)
        return None


class PostCheckStage(PipelineStage):
    stage_id = "stage_post_check"
    stage_label = "پس‌آزمون Warm Ping و ۶۴KB ضدقطع DPI"

    async def execute(self, ctx: ScanContext) -> int | None:
        await run_stage_post_check(ctx)
        return None


class FinalizeStage(PipelineStage):
    stage_id = "stage_finalize"
    stage_label = "نهایی‌سازی اجماع ۴ سرویسه IP و خروجی‌های دوسطحی"

    async def execute(self, ctx: ScanContext) -> int | None:
        return await run_stage_finalize(ctx)


class ResourceCleanupStage(PipelineStage):
    stage_id = "cleanup"
    stage_label = "پاک‌سازی منابع و ذخیره اضطراری"

    async def execute(self, ctx: ScanContext) -> int | None:
        await cleanup_pipeline_resources(ctx)
        return None
