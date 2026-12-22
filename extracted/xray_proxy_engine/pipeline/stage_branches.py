"""Pipeline Scan & Revival Branches (Upstream-Only, Iran 5-Layer Funnel & Multi-Pass Retry).

Extracted from pipeline/stages.py:
- Imports BatchScanOutput & RescueSummary cleanly at module level (fixing NameError when
  tcp_res.passed_records is empty in non-streaming tiered-funnel mode).
- Deduplicates TCP completion track reporting and streaming progress callbacks.
- Replaces all production asserts with python -O safe guards.
"""
from __future__ import annotations

import asyncio
import inspect
from typing import Any

from models.schemas import FailureStage, ProxyRecord, ScanRoute, build_failure_record
from pipeline.checkpoint_sync import merge_in_batch_post, sync_checkpoint
from pipeline.context import ScanContext
from pipeline.stage_helpers import (
    _emit,
    _emit_tcp_done_track,
    _emit_track,
    _make_stream_progress_callbacks,
    _require_ctx_fields,
    _resolve_stages_override,
)
from pipeline.stage_setup import _finalize_dns_results, _invoke_dns_precheck
from precheck.tcp_precheck import TcpPreCheckResult, run_streaming_tcp_precheck, run_tcp_precheck
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.multi_pass_retry import MultiPassRetryEngine, RetryWavePlan
from scanner.rescue_engine import RescueSummary
from scanner.scanner_primitives import BatchScanOutput
from utils.async_helpers import gather_or_cancel
from utils.cdn_detector import annotate_cdn_on_proxy_record, apply_clean_cf_ip_to_records
from utils.io_helpers import get_logger
from utils.upstream import UpstreamProxy

_LOG = get_logger("pipeline.stage_branches")


async def _run_multi_pass_failed_retry(
    ctx: ScanContext,
    candidates: list[ProxyRecord],
    failures_by_hash: dict[str, object],
    *,
    upstream: UpstreamProxy | None,
    scan_route: str,
    alive_hashes: set[str],
    remaining_failed_map: dict[str, ProxyRecord] | None = None,
    defer_failure_db_writes: bool = False,
    stage_id: str = "stage_failed_retry",
    track_id: str = "failed_retry",
    max_passes_override: int | None = None,
) -> int:
    """
    بازاسکن چندمرحله‌ای (Multi-Pass Retry Waves) روی پراکسی‌های خراب قابل‌تکرار (نسخه v76):
    - فقط خطاهای گذرا (تایم‌اوت، EOF، Reset، 502/503 لحظه‌ای، شلوغی سوکت) را تکرار می‌کند
    - بین هر موج مکث تنفس (Cooldown) دارد، تایم‌اوت را بیشتر و هم‌زمانی را آرام‌تر می‌کند
    - آی‌پی‌های جایگزین DNS (resolved_ips) و اثرانگشت uTLS را به‌صورت خودکار می‌چرخاند.
    """
    _require_ctx_fields(ctx, "stats")
    cfg = ctx.config
    eff_passes = cfg.failed_retry_passes if max_passes_override is None else max_passes_override
    if eff_passes <= 0 or not candidates or ctx.scanner is None:
        return 0
    if ctx.early_stop_triggered or ctx.check_early_stop()[0]:
        return 0

    f_map = {h: f for h, f in failures_by_hash.items() if h not in alive_hashes}
    cands = [r for r in candidates if r.canonical_hash not in alive_hashes]
    if not cands:
        return 0

    route_lbl = "Proxy" if upstream is not None else "ایران"
    engine = MultiPassRetryEngine(cfg, ctx.scanner)

    with ctx.dashboard.create_progress() as progress:
        t_mp = progress.add_task(
            f"Multi-Pass Retry ({route_lbl}, max {eff_passes} waves)",
            total=max(1, len(cands)),
            info=ctx.auto_tuner.format_compact_status(),
        )

        def _on_wave(plan: RetryWavePlan, wave_total: int, rescued_so_far: int) -> None:
            progress.update(
                t_mp,
                description=f"Multi-Pass {plan.label} ({route_lbl})",
                total=max(1, wave_total),
                completed=0,
                info=f"rescued={rescued_so_far:,} | to={plan.timeout_sec:.1f}s",
            )
            _emit_track(
                ctx,
                track_id,
                label=f"🔁 بازاسکن چندمرحله‌ای خراب‌ها ({plan.label})",
                stage=stage_id,
                done=0,
                total=max(1, wave_total),
                status="running",
                ok=rescued_so_far,
                failed=wave_total,
                detail=f"موج {plan.wave_index}/{plan.total_waves} | تایم‌اوت={plan.timeout_sec:.1f}s | مکث={plan.cooldown_sec:.1f}s",
                color="cyan",
            )

        def _on_prog(plan: RetryWavePlan, done: int, total: int, ok: int) -> None:
            progress.update(
                t_mp,
                total=max(1, total),
                completed=done,
                info=f"w{plan.wave_index}/{plan.total_waves} ok={ok:,} | {ctx.auto_tuner.format_compact_status()}",
            )
            _emit_track(
                ctx,
                track_id,
                label=f"🔁 بازاسکن چندمرحله‌ای خراب‌ها ({plan.label})",
                stage=stage_id,
                done=done,
                total=max(1, total),
                status="running",
                ok=ok,
                failed=max(0, done - ok),
                detail=f"موج {plan.wave_index}/{plan.total_waves} | احیا={ok:,} از {total:,}",
                color="cyan",
            )
            _emit(
                ctx,
                "progress",
                stage=stage_id,
                done=done,
                total=max(1, total),
                rescued=ok,
                remaining=max(0, total - done),
            )

        mp_sum = await engine.run_waves(
            cands,
            failures_by_hash=f_map,  # type: ignore[arg-type]
            upstream=upstream,
            scan_route=scan_route,
            max_passes=eff_passes,
            defer_failure_db_writes=defer_failure_db_writes,
            run_in_batch_post_check=ctx.in_batch_post,
            should_stop_fn=lambda: bool(ctx.early_stop_triggered or ctx.check_early_stop()[0]),
            wave_cb=_on_wave,
            progress_cb=_on_prog,
        )

    revived_n = len(mp_sum.rescued_healthy)
    if revived_n > 0:
        ctx.stats.rescued_count += revived_n
        ctx.stats.multi_pass_rescued_count += revived_n
        if upstream is not None:
            ctx.stats.proxy_healthy_count += revived_n
            ctx.upstream_healthy_sources.extend(mp_sum.rescued_sources)
        else:
            ctx.stats.iran_healthy_count += revived_n
            ctx.direct_healthy_sources.extend(mp_sum.rescued_sources)
        ctx.all_healthy.extend(mp_sum.rescued_healthy)
        merge_in_batch_post(ctx, mp_sum)

        revived_h: set[str] = set()
        for h_rec in mp_sum.rescued_healthy:
            if h_rec.canonical_hash not in ctx.all_cut_hashes:
                alive_hashes.add(h_rec.canonical_hash)
                revived_h.add(h_rec.canonical_hash)
                if remaining_failed_map is not None:
                    remaining_failed_map.pop(h_rec.canonical_hash, None)
                ctx.pending_fail_records_by_hash.pop(h_rec.canonical_hash, None)
        if revived_h:
            await ctx.db.delete_failures_for_hashes(revived_h)

    for f_rem in mp_sum.remaining_failures:
        if f_rem.canonical_hash not in alive_hashes:
            ctx.pending_fail_records_by_hash[f_rem.canonical_hash] = f_rem

    if mp_sum.waves_executed > 0:
        _emit_track(
            ctx,
            track_id,
            label=f"🔁 بازاسکن چندمرحله‌ای خراب‌ها ({mp_sum.waves_executed} موج)",
            stage=stage_id,
            done=max(1, mp_sum.total_candidates_in),
            total=max(1, mp_sum.total_candidates_in),
            status="done",
            ok=revived_n,
            failed=max(0, mp_sum.total_candidates_in - revived_n),
            detail=f"احیا={revived_n:,} | رد قطعی={mp_sum.skipped_permanent_count:,} | موج={mp_sum.waves_executed}",
            color="green" if revived_n > 0 else "cyan",
        )
    return revived_n


async def run_branch_upstream_only(ctx: ScanContext) -> None:
    """شاخه A (--upstream-mode only): اسکن کامل پراکسی‌ها از طریق مسیر زنجیره‌ای 'Proxy'."""
    _require_ctx_fields(ctx, "upstream", "cp_state", "stats")
    cfg = ctx.config
    ctx.stats.tcp_passed = len(ctx.dns_passed_records)

    ctx.auto_tuner.set_stage("upstream")
    _emit(ctx, "stage", stage="stage_l5_upstream", label="شاخه Proxy: اسکن مستقیم از طریق پراکسی بالادستی")
    if not ctx.cp_state.has_stage("branch_a_p1"):
        p1_input = ctx.dns_passed_records
        if ctx.resuming_checkpoint:
            run_h, run_f = await ctx.db.load_scanned_hashes_for_run(ctx.run_id)
            done_a = run_h | run_f
            if done_a:
                p1_input = [r for r in ctx.dns_passed_records if r.canonical_hash not in done_a]
                ctx.dashboard.console.print(
                    f"[cyan]Checkpoint mid-stage resume (Proxy Pass 1):[/] skipping {len(ctx.dns_passed_records) - len(p1_input):,}, "
                    f"scanning remaining {len(p1_input):,}."
                )

        up_limiter = AdaptiveConcurrencyLimiter(
            initial_limit=min(cfg.upstream_concurrency, 60),
            min_limit=min(20, cfg.upstream_concurrency),
            max_limit=cfg.upstream_concurrency,
            additive_step=6,
            backoff_factor=0.70,
            window_size=40,
            upstream_hol_guard=True,
        )
        if ctx.deferred_streaming_dns:
            _emit(ctx, "stage", stage="stage_l5_upstream", label="حل موازی DNS + اسکن مستقیم از طریق پراکسی بالادستی")
            dns_label_a = f"Stage 2: DNS Parallel ({cfg.dns_mode.upper()}" + (
                " via Proxy)" if (ctx.upstream and cfg.dns_use_upstream and cfg.dns_mode != "udp") else ")"
            )
            with ctx.dashboard.create_progress() as progress:
                t_dns_a = progress.add_task(dns_label_a, total=max(1, len(p1_input)), info="streaming...")
                t_up = progress.add_task(
                    "Stage 5: Chained Scan (Route='Proxy')",
                    total=max(1, len(p1_input)),
                    info=ctx.auto_tuner.format_compact_status(),
                )

                def _on_dns_a(done: int, total: int, ok: int, dead: int) -> None:
                    progress.update(t_dns_a, total=max(1, total), completed=done, info=f"resolved={ok:,} nx={dead:,}")
                    _emit(ctx, "dns_progress", active=True, parallel=True, done=done, total=max(1, total), resolved=ok, nxdomain=dead)

                def _on_up(done: int, total: int, ok: int, rq: int, _aimd: int) -> None:
                    progress.update(
                        t_up,
                        total=max(1, total),
                        completed=done,
                        info=f"ok={ok:,} rq={rq:,} | {ctx.auto_tuner.format_compact_status()}",
                    )
                    _emit(ctx, "progress", stage="stage_l5_upstream", done=done, total=max(1, total), healthy=ok, rescued=rq, failed=max(0, done - ok - rq), remaining=max(0, total - done))

                async def _stream_dns_for_proxy(on_ready):
                    return await _invoke_dns_precheck(
                        ctx, p1_input, _on_dns_a, cached_dns=ctx.cached_dns, on_records_ready=on_ready
                    )

                dns_res_a, p1_out = await ctx.scanner.run_streaming_scan(
                    timeout_sec=cfg.upstream_probe_timeout_sec,
                    limiter=up_limiter,
                    producer_coro_factory=_stream_dns_for_proxy,
                    upstream=ctx.upstream,
                    scan_route=ScanRoute.PROXY.value,
                    batch_size_override=cfg.upstream_batch_size,
                    xray_instances_override=cfg.upstream_xray_instances,
                    singbox_instances_override=cfg.upstream_singbox_instances,
                    run_in_batch_post_check=ctx.in_batch_post,
                    progress_callback=_on_up,
                )
                progress.update(
                    t_dns_a,
                    total=max(1, getattr(dns_res_a, "unique_domains", 0)),
                    completed=getattr(dns_res_a, "unique_domains", 0),
                    info=(
                        f"cache={getattr(dns_res_a, 'cache_hits', 0):,} ok={getattr(dns_res_a, 'resolved_domains', 0):,} "
                        f"nx={getattr(dns_res_a, 'nxdomain_domains', 0):,}"
                    ),
                )
            await _finalize_dns_results(ctx, dns_res_a, mark_and_sync=False, parallel=True)
            ctx.stats.tcp_passed = len(ctx.dns_passed_records)
        else:
            with ctx.dashboard.create_progress() as progress:
                t_up = progress.add_task(
                    "Stage 5: Chained Scan (Route='Proxy')",
                    total=max(1, len(p1_input)),
                    info=ctx.auto_tuner.format_compact_status(),
                )

                def _on_up(done: int, total: int, ok: int, rq: int, _aimd: int) -> None:
                    progress.update(
                        t_up,
                        total=max(1, total),
                        completed=done,
                        info=f"ok={ok:,} rq={rq:,} | {ctx.auto_tuner.format_compact_status()}",
                    )
                    _emit(ctx, "progress", stage="stage_l5_upstream", done=done, total=max(1, total), healthy=ok, rescued=rq, failed=max(0, done - ok - rq), remaining=max(0, total - done))

                p1_out = await ctx.scanner.scan_records(
                    p1_input,
                    timeout_sec=cfg.upstream_probe_timeout_sec,
                    limiter=up_limiter,
                    rescue_pass=0,
                    upstream=ctx.upstream,
                    scan_route=ScanRoute.PROXY.value,
                    batch_size_override=cfg.upstream_batch_size,
                    xray_instances_override=cfg.upstream_xray_instances,
                    singbox_instances_override=cfg.upstream_singbox_instances,
                    run_in_batch_post_check=ctx.in_batch_post,
                    progress_callback=_on_up,
                )

        ctx.stats.healthy_pass1 += len(p1_out.healthy_records)
        ctx.stats.stuck_batches_rescued += p1_out.stuck_batches_rescued
        ctx.all_healthy.extend(p1_out.healthy_records)
        ctx.upstream_healthy_sources.extend(p1_out.healthy_source_proxies)
        merge_in_batch_post(ctx, p1_out)
        for f in p1_out.hard_failures:
            ctx.pending_fail_records_by_hash[f.canonical_hash] = f
        ctx.cp_state.rescue_timeout_hashes = [r.canonical_hash for r in p1_out.rescue_timeout_queue]
        ctx.cp_state.rescue_cert_hashes = [r.canonical_hash for r in p1_out.rescue_cert_queue]
        ctx.cp_state.failed_source_hashes = list(dict.fromkeys([*ctx.cp_state.failed_source_hashes, *(r.canonical_hash for r in p1_out.failed_source_proxies)]))
        await sync_checkpoint(ctx, mark_stage="branch_a_p1", save_records=True, save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Proxy Pass 1.[/]")

    if not ctx.cp_state.has_stage("branch_a_rescue"):
        alive_now = {h.canonical_hash for h in ctx.all_healthy}
        rt_q = [ctx.records_by_hash[h] for h in ctx.cp_state.rescue_timeout_hashes if h in ctx.records_by_hash and h not in alive_now]
        rc_q = [ctx.records_by_hash[h] for h in ctx.cp_state.rescue_cert_hashes if h in ctx.records_by_hash and h not in alive_now]
        if rt_q or rc_q:
            with ctx.dashboard.create_progress() as progress:
                t_cert = progress.add_task("Stage 6a: TLS Cert Rescue (Proxy)", total=len(rc_q), info="...") if rc_q else None
                t_tout = progress.add_task("Stage 6b: Timeout Rescue (Proxy)", total=len(rt_q), info="...") if rt_q else None

                r_tot_a = max(1, len(rc_q) + len(rt_q))
                r_prog_a = {"c_done": 0, "t_done": 0, "c_ok": 0, "t_ok": 0}

                def _on_c(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                    if t_cert is not None:
                        progress.update(t_cert, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                    r_prog_a["c_done"], r_prog_a["c_ok"] = done, ok
                    d_sum = r_prog_a["c_done"] + r_prog_a["t_done"]
                    _emit(ctx, "progress", stage="stage_l5_upstream", done=d_sum, total=r_tot_a, rescued=r_prog_a["c_ok"] + r_prog_a["t_ok"], remaining=max(0, r_tot_a - d_sum))

                def _on_t(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                    if t_tout is not None:
                        progress.update(t_tout, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                    r_prog_a["t_done"], r_prog_a["t_ok"] = done, ok
                    d_sum = r_prog_a["c_done"] + r_prog_a["t_done"]
                    _emit(ctx, "progress", stage="stage_l5_upstream", done=d_sum, total=r_tot_a, rescued=r_prog_a["c_ok"] + r_prog_a["t_ok"], remaining=max(0, r_tot_a - d_sum))

                r_sum = await ctx.rescue_engine.run_rescue(
                    rt_q,
                    rc_q,
                    upstream=ctx.upstream,
                    scan_route=ScanRoute.PROXY.value,
                    run_in_batch_post_check=ctx.in_batch_post,
                    timeout_progress_cb=_on_t,
                    cert_progress_cb=_on_c,
                )
            ctx.stats.rescued_count += len(r_sum.rescued_healthy)
            ctx.all_healthy.extend(r_sum.rescued_healthy)
            ctx.upstream_healthy_sources.extend(r_sum.rescued_sources)
            merge_in_batch_post(ctx, r_sum)
            ctx.cp_state.failed_source_hashes = list(dict.fromkeys([*ctx.cp_state.failed_source_hashes, *(r.canonical_hash for r in r_sum.failed_sources)]))
            for f in r_sum.failed_records:
                ctx.pending_fail_records_by_hash[f.canonical_hash] = f
        await sync_checkpoint(ctx, mark_stage="branch_a_rescue", save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Proxy Rescue.[/]")

    _emit(ctx, "stage", stage="stage_failed_retry", label="بازاسکن چندمرحله‌ای پراکسی‌های خراب (Proxy)")
    if not ctx.cp_state.has_stage("branch_a_failed_retry"):
        alive_a = {h.canonical_hash for h in ctx.all_healthy}
        retry_a_cands = [
            ctx.records_by_hash[h]
            for h in ctx.cp_state.failed_source_hashes
            if h in ctx.records_by_hash and h not in alive_a
        ]
        if retry_a_cands and cfg.failed_retry_passes > 0:
            await _run_multi_pass_failed_retry(
                ctx,
                retry_a_cands,
                ctx.pending_fail_records_by_hash,
                upstream=ctx.upstream,
                scan_route=ScanRoute.PROXY.value,
                alive_hashes=alive_a,
                defer_failure_db_writes=False,
                stage_id="stage_failed_retry",
                track_id="failed_retry",
            )
        await sync_checkpoint(ctx, mark_stage="branch_a_failed_retry", save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Proxy Multi-Pass Retry.[/]")

    ctx.stats.proxy_healthy_count = len(ctx.all_healthy)


async def _run_layer1_direct_and_rescue(ctx: ScanContext, *, has_later_rescue: bool) -> None:
    """مرحله ۳ (TCP Pre-Check) + لایه ۱ (اسکن مستقیم ایران و نجات گواهی/تایم‌اوت)."""
    _require_ctx_fields(ctx, "cp_state", "stats")
    cfg = ctx.config

    ctx.auto_tuner.set_stage("direct")
    _emit(ctx, "stage", stage="stage3_tcp_l1", label="مرحله ۳ و لایه ۱: پیش‌چک TCP + اسکن زنده مستقیم (ایران)")
    if not ctx.cp_state.has_stage("stage3_tcp_l1"):
        l1_input = ctx.dns_passed_records
        if ctx.resuming_checkpoint:
            run_h, run_f = await ctx.db.load_scanned_hashes_for_run(ctx.run_id)
            done_l1 = run_h | run_f | set(ctx.pending_fail_records_by_hash.keys())
            if done_l1:
                l1_input = [r for r in ctx.dns_passed_records if r.canonical_hash not in done_l1]
                ctx.dashboard.console.print(
                    f"[cyan]Checkpoint mid-stage resume (Layer 1 Direct):[/] skipping {len(ctx.dns_passed_records) - len(l1_input):,}, "
                    f"scanning remaining {len(l1_input):,}."
                )

        use_tiered_funnel = bool(getattr(cfg, "enable_tiered_funnel", True))
        tier_plan = ()
        if use_tiered_funnel:
            from scanner.tiered_funnel import build_three_tier_plan
            tier_plan = build_three_tier_plan(cfg)

        if use_tiered_funnel and tier_plan:
            _t1_spec = tier_plan[0]
            pass1_limiter = AdaptiveConcurrencyLimiter(
                initial_limit=_t1_spec.aimd_initial,
                min_limit=_t1_spec.aimd_min,
                max_limit=_t1_spec.aimd_max,
                additive_step=cfg.aimd_additive_step,
                backoff_factor=cfg.aimd_multiplicative_backoff,
            )
            _l1_stream_timeout = _t1_spec.probe_timeout_sec
            _l1_stream_bs = _t1_spec.batch_size
            _l1_stream_xr = _t1_spec.xray_instances
            _l1_stream_sb = _t1_spec.singbox_instances
            _l1_stream_hs = _t1_spec.xray_handshake_sec
            _l1_stream_in_batch = _t1_spec.run_in_batch_post_check if len(tier_plan) > 1 else ctx.in_batch_post
        else:
            pass1_limiter = AdaptiveConcurrencyLimiter(
                initial_limit=ctx.auto_tuner.params.probe_concurrency,
                min_limit=cfg.aimd_min_concurrency,
                max_limit=cfg.aimd_max_concurrency,
                additive_step=cfg.aimd_additive_step,
                backoff_factor=cfg.aimd_multiplicative_backoff,
            )
            _l1_stream_timeout = cfg.primary_probe_timeout_sec
            _l1_stream_bs = None
            _l1_stream_xr = None
            _l1_stream_sb = None
            _l1_stream_hs = None
            _l1_stream_in_batch = ctx.in_batch_post

        cf_clean_all_active = bool(
            getattr(cfg, 'scan_all_cf_with_clean_ip', True)
            and cfg.enable_clean_cf_revival
            and ctx.clean_cf_endpoints
        )
        cf_rr_counter = [0]
        if bool(getattr(cfg, "enable_edge_harvester", True)) and cfg.db_path.is_file():
            try:
                from utils.edge_harvester import load_harvested_edges_from_sqlite
                harv_cf, harv_other = await asyncio.to_thread(
                    load_harvested_edges_from_sqlite, cfg.db_path, isp_key=ctx.isp_profile_key or "default"
                )
                if harv_cf:
                    seen_cf_ip = {e.ip for e in ctx.clean_cf_endpoints}
                    ctx.clean_cf_endpoints = [*[e for e in harv_cf if e.ip not in seen_cf_ip], *ctx.clean_cf_endpoints]
                if harv_other:
                    for cdn_k, eps_h in harv_other.items():
                        cur_l = list(ctx.clean_multi_cdn_endpoints.get(cdn_k, []))
                        seen_m = {e.ip for e in cur_l}
                        ctx.clean_multi_cdn_endpoints[cdn_k] = [*[e for e in eps_h if e.ip not in seen_m], *cur_l]
            except Exception as hv_exc:
                _LOG.warning("Self-feeding harvested edges preload skipped safely: %s", hv_exc)
        if bool(getattr(cfg, "enable_multi_cdn_clean_ip", True)) and not ctx.clean_multi_cdn_endpoints:
            try:
                from utils.multi_cdn_cleaner import (
                    collect_needed_non_cf_cdns,
                    find_clean_multi_cdn_endpoints,
                    load_clean_cdn_file,
                )
                needed_cdns = collect_needed_non_cf_cdns(l1_input)
                if needed_cdns:
                    custom_cdn_map = load_clean_cdn_file(getattr(cfg, "clean_cdn_ips_file", None))
                    missing_cdns = [c for c in needed_cdns if not custom_cdn_map.get(c)]
                    discovered_cdns: dict[str, list] = {}
                    if missing_cdns:
                        discovered_cdns = await find_clean_multi_cdn_endpoints(
                            missing_cdns,
                            target_count_per_cdn=4,
                            sample_size_per_cdn=int(getattr(cfg, "multi_cdn_sample_per_provider", 24)),
                            timeout_sec=2.0,
                        )
                    ctx.clean_multi_cdn_endpoints = {**discovered_cdns, **{k: v for k, v in custom_cdn_map.items() if v}}
            except Exception as mcdn_exc:
                _LOG.warning("Multi-CDN Clean-IP discovery skipped safely: %s", mcdn_exc)

        mcdn_rr_counters: dict[str, int] = {}
        _apply_multi_cdn_fn = None
        if ctx.clean_multi_cdn_endpoints:
            from utils.multi_cdn_cleaner import apply_clean_cdn_ip_to_records as _apply_multi_cdn_fn
        if cf_clean_all_active and not ctx.deferred_streaming_dns:
            cf_pre_cnt = apply_clean_cf_ip_to_records(l1_input, ctx.clean_cf_endpoints, counter_box=cf_rr_counter)
            if cf_pre_cnt > 0:
                ctx.dashboard.console.print(
                    f"[bold cyan]Clean-CF Direct Scan Active (v84):[/] pre-assigned clean Cloudflare IPs to [bold]{cf_pre_cnt:,}[/] Cloudflare proxies before Layer 1."
                )
        else:
            for _r_cdn in l1_input:
                annotate_cdn_on_proxy_record(_r_cdn)
        if _apply_multi_cdn_fn is not None and not ctx.deferred_streaming_dns:
            mcdn_cnt = _apply_multi_cdn_fn(l1_input, ctx.clean_multi_cdn_endpoints, counters=mcdn_rr_counters)
            if mcdn_cnt > 0:
                ctx.dashboard.console.print(
                    f"[bold cyan]Multi-CDN Clean-IP Active (v86):[/] pre-assigned clean edge IPs to [bold]{mcdn_cnt:,}[/] non-CF CDN proxies ({', '.join(sorted(ctx.clean_multi_cdn_endpoints.keys()))})."
                )

        if cfg.enable_streaming and ctx.deferred_streaming_dns:
            _emit(ctx, "stage", stage="stage3_tcp_l1", label="حل موازی DNS + پیش‌چک TCP + اسکن زنده مستقیم (ایران)")
            dns_label_b = f"Stage 2: DNS Parallel ({cfg.dns_mode.upper()}" + (
                " via Proxy)" if (ctx.upstream and cfg.dns_use_upstream and cfg.dns_mode != "udp") else ")"
            )
            with ctx.dashboard.create_progress() as progress:
                t_dns_b = progress.add_task(dns_label_b, total=max(1, len(l1_input)), info="streaming...")
                t_tcp = progress.add_task("Stage 3: TCP Pre-Check (/24 Guard)", total=max(1, len(l1_input)), info=ctx.auto_tuner.format_compact_status())
                t_scan = progress.add_task("Layer 1: Direct Scan (Route='Iran')", total=max(1, len(l1_input)), info="waiting for live DNS/TCP...")

                def _on_dns_b(done: int, total: int, ok: int, dead: int) -> None:
                    progress.update(t_dns_b, total=max(1, total), completed=done, info=f"resolved={ok:,} nx={dead:,}")
                    _emit(ctx, "dns_progress", active=True, parallel=True, done=done, total=max(1, total), resolved=ok, nxdomain=dead)

                _on_tcp_stream, _on_scan_stream = _make_stream_progress_callbacks(ctx, progress, t_tcp, t_scan)

                async def _dns_tcp_stream_producer(on_scan_ready):
                    async def _dns_upstream(on_dns_ready):
                        async def _on_dns_with_cf_clean(chunk: list[ProxyRecord]) -> None:
                            if cf_clean_all_active:
                                apply_clean_cf_ip_to_records(chunk, ctx.clean_cf_endpoints, counter_box=cf_rr_counter)
                            else:
                                for _rc in chunk:
                                    annotate_cdn_on_proxy_record(_rc)
                            if _apply_multi_cdn_fn is not None:
                                _apply_multi_cdn_fn(chunk, ctx.clean_multi_cdn_endpoints, counters=mcdn_rr_counters)
                            r_cb = on_dns_ready(chunk)
                            if inspect.isawaitable(r_cb):
                                await r_cb
                        return await _invoke_dns_precheck(
                            ctx, l1_input, _on_dns_b, cached_dns=ctx.cached_dns, on_records_ready=_on_dns_with_cf_clean
                        )

                    try:
                        return await run_streaming_tcp_precheck(
                            upstream_producer_factory=_dns_upstream,
                            config=cfg,
                            progress_callback=_on_tcp_stream,
                            on_records_ready=on_scan_ready,
                            auto_tuner=ctx.auto_tuner,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as tcp_exc:
                        _LOG.warning("Stage 2+3 parallel DNS+TCP failed (bypassing TCP to core scan): %s", tcp_exc)
                        ctx.dashboard.console.print(f"[yellow]Stage 3 TCP Pre-Check bypassed due to error:[/] {tcp_exc}")
                        d_fb = await _invoke_dns_precheck(ctx, l1_input, _on_dns_b, cached_dns=ctx.cached_dns, on_records_ready=on_scan_ready)
                        p_fb = list(getattr(d_fb, "passed_records", l1_input))
                        return d_fb, TcpPreCheckResult(passed_records=p_fb, failures=[], udp_bypassed_count=0, unique_endpoints_tested=0, endpoints_alive_pass1=0, endpoints_rescued_pass2=0, endpoints_dead=0)

                _rs_kw1: dict[str, Any] = {
                    "timeout_sec": _l1_stream_timeout,
                    "limiter": pass1_limiter,
                    "producer_coro_factory": _dns_tcp_stream_producer,
                    "upstream": None,
                    "scan_route": ScanRoute.IRAN.value,
                    "batch_size_override": _l1_stream_bs,
                    "xray_instances_override": _l1_stream_xr,
                    "singbox_instances_override": _l1_stream_sb,
                    "defer_failure_db_writes": has_later_rescue or (use_tiered_funnel and len(tier_plan) > 1),
                    "run_in_batch_post_check": _l1_stream_in_batch,
                    "progress_callback": _on_scan_stream,
                }
                if _l1_stream_hs is not None:
                    _rs_kw1["handshake_timeout_sec_override"] = _l1_stream_hs
                prod_pair, p1_out = await ctx.scanner.run_streaming_scan(**_rs_kw1)
                dns_res_b, tcp_res = prod_pair  # type: ignore[misc]
                if not isinstance(tcp_res, TcpPreCheckResult):
                    raise TypeError(f"Expected TcpPreCheckResult, got {type(tcp_res).__name__}")
                progress.update(
                    t_dns_b,
                    total=max(1, getattr(dns_res_b, "unique_domains", 0)),
                    completed=getattr(dns_res_b, "unique_domains", 0),
                    info=(
                        f"cache={getattr(dns_res_b, 'cache_hits', 0):,} ok={getattr(dns_res_b, 'resolved_domains', 0):,} "
                        f"nx={getattr(dns_res_b, 'nxdomain_domains', 0):,} poison={getattr(dns_res_b, 'poisoned_detected', 0):,}"
                    ),
                )
                _emit_tcp_done_track(ctx, progress, t_tcp, tcp_res)
            await _finalize_dns_results(ctx, dns_res_b, mark_and_sync=False, parallel=True)
        elif cfg.enable_streaming:
            with ctx.dashboard.create_progress() as progress:
                t_tcp = progress.add_task("Stage 3: TCP Pre-Check (/24 Guard)", total=max(1, len(l1_input)), info=ctx.auto_tuner.format_compact_status())
                t_scan = progress.add_task("Layer 1: Direct Scan (Route='Iran')", total=max(1, len(l1_input)), info="waiting for live TCP...")

                _on_tcp_stream, _on_scan_stream = _make_stream_progress_callbacks(ctx, progress, t_tcp, t_scan)

                async def _safe_stream_tcp(on_ready):
                    try:
                        return await _resolve_stages_override("run_tcp_precheck", run_tcp_precheck)(
                            l1_input,
                            cfg,
                            progress_callback=_on_tcp_stream,
                            on_records_ready=on_ready,
                            auto_tuner=ctx.auto_tuner,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as tcp_exc:
                        _LOG.warning("Stage 3 streaming TCP precheck failed (bypassing directly to core scan): %s", tcp_exc)
                        ctx.dashboard.console.print(f"[yellow]Stage 3 TCP Pre-Check bypassed due to error:[/] {tcp_exc}")
                        if l1_input:
                            await on_ready(list(l1_input))
                        return TcpPreCheckResult(passed_records=list(l1_input), failures=[], udp_bypassed_count=0, unique_endpoints_tested=0, endpoints_alive_pass1=0, endpoints_rescued_pass2=0, endpoints_dead=0)

                _rs_kw2: dict[str, Any] = {
                    "timeout_sec": _l1_stream_timeout,
                    "limiter": pass1_limiter,
                    "producer_coro_factory": _safe_stream_tcp,
                    "upstream": None,
                    "scan_route": ScanRoute.IRAN.value,
                    "batch_size_override": _l1_stream_bs,
                    "xray_instances_override": _l1_stream_xr,
                    "singbox_instances_override": _l1_stream_sb,
                    "defer_failure_db_writes": has_later_rescue or (use_tiered_funnel and len(tier_plan) > 1),
                    "run_in_batch_post_check": _l1_stream_in_batch,
                    "progress_callback": _on_scan_stream,
                }
                if _l1_stream_hs is not None:
                    _rs_kw2["handshake_timeout_sec_override"] = _l1_stream_hs
                tcp_res_obj, p1_out = await ctx.scanner.run_streaming_scan(**_rs_kw2)
                if not isinstance(tcp_res_obj, TcpPreCheckResult):
                    raise TypeError(f"Expected TcpPreCheckResult, got {type(tcp_res_obj).__name__}")
                tcp_res = tcp_res_obj
                _emit_tcp_done_track(ctx, progress, t_tcp, tcp_res)
        else:
            ctx.auto_tuner.set_stage("tcp")
            with ctx.dashboard.create_progress() as progress:
                t_tcp = progress.add_task("Stage 3: TCP Pre-Check (/24 Guard)", total=max(1, len(l1_input)), info="deduplicating...")

                def _on_tcp(phase: str, done: int, total: int, alive: int) -> None:
                    label = "Stage 3a: TCP Fast (3.2s)" if phase == "tcp_pass1" else "Stage 3b: TCP Rescue (5.0s)"
                    fa_lbl = "🔌 مرحله ۳a: پیش‌چک TCP سریع" if phase == "tcp_pass1" else "🔌 مرحله ۳b: نجات TCP تایم‌اوت"
                    progress.update(t_tcp, description=label, total=max(1, total), completed=done, info=f"alive={alive:,} | {ctx.auto_tuner.format_compact_status()}")
                    _emit_track(ctx, "tcp_precheck", label=fa_lbl, stage="stage3_tcp", done=done, total=max(1, total), status="running", ok=alive, failed=max(0, done - alive), detail=f"پاسخ‌گو={alive:,}", color="amber")
                    _emit(ctx, "progress", stage="stage3_tcp_l1", done=done, total=max(1, total), remaining=max(0, total - done))

                try:
                    tcp_res = await _resolve_stages_override("run_tcp_precheck", run_tcp_precheck)(l1_input, cfg, _on_tcp, auto_tuner=ctx.auto_tuner)
                except asyncio.CancelledError:
                    raise
                except Exception as tcp_exc:
                    _LOG.warning("Stage 3 TCP precheck failed (bypassing directly to Layer 1 core scan): %s", tcp_exc)
                    ctx.dashboard.console.print(f"[yellow]Stage 3 TCP Pre-Check bypassed due to error:[/] {tcp_exc}")
                    tcp_res = TcpPreCheckResult(passed_records=list(l1_input), failures=[], udp_bypassed_count=0, unique_endpoints_tested=0, endpoints_alive_pass1=0, endpoints_rescued_pass2=0, endpoints_dead=0)
                _emit_tcp_done_track(ctx, progress, t_tcp, tcp_res)

            p1_out = None
            if not (use_tiered_funnel and tier_plan):
                ctx.auto_tuner.set_stage("direct")
                with ctx.dashboard.create_progress() as progress:
                    t_scan = progress.add_task("Layer 1: Direct Scan (Route='Iran')", total=max(1, len(tcp_res.passed_records)), info=ctx.auto_tuner.format_compact_status())

                    def _on_scan(done: int, total: int, ok: int, rq: int, _aimd: int) -> None:
                        progress.update(t_scan, total=max(1, total), completed=done, info=f"ok={ok:,} rq={rq:,} | {ctx.auto_tuner.format_compact_status()}")
                        _emit_track(ctx, "l1_scan", label="⚡ لایه ۱: اسکن زنده مستقیم (ایران)", stage="stage3_tcp_l1", done=done, total=max(1, total), status="running", ok=ok, failed=max(0, done - ok - rq), detail=f"سالم={ok:,} | صف نجات={rq:,}", color="green")
                        _emit(ctx, "progress", stage="stage3_tcp_l1", done=done, total=max(1, total), healthy=ok, rescued=rq, failed=max(0, done - ok - rq), remaining=max(0, total - done))

                    p1_out = await ctx.scanner.scan_records(
                        tcp_res.passed_records,
                        timeout_sec=cfg.primary_probe_timeout_sec,
                        limiter=pass1_limiter,
                        rescue_pass=0,
                        upstream=None,
                        scan_route=ScanRoute.IRAN.value,
                        defer_failure_db_writes=has_later_rescue,
                        run_in_batch_post_check=ctx.in_batch_post,
                        progress_callback=_on_scan,
                    )

        ctx.stats.udp_bypassed += tcp_res.udp_bypassed_count
        ctx.stats.subnet_quarantined_count += tcp_res.subnet_quarantined_count
        ctx.stats.tcp_passed += len(tcp_res.passed_records)
        for f in tcp_res.failures:
            ctx.pending_fail_records_by_hash[f.canonical_hash] = f

        if use_tiered_funnel and tier_plan and tcp_res.passed_records:
            from scanner.tiered_funnel import TieredCascadeEngine

            isp_prof_data = None
            if bool(getattr(cfg, "enable_isp_survival_profiler", True)):
                try:
                    from utils.isp_survival_profiler import load_isp_survival_profile
                    isp_prof_data = load_isp_survival_profile(
                        cfg.output_dir, isp_key=(ctx.isp_profile_key or "default")
                    )
                except Exception:
                    isp_prof_data = None

            cascade_engine = TieredCascadeEngine(cfg, ctx.scanner, auto_tuner=ctx.auto_tuner)
            with ctx.dashboard.create_progress() as progress:
                tier_tasks: dict[str, Any] = {}

                def _on_t_start(tier_spec, cand_cnt: int) -> None:
                    tier_tasks[tier_spec.name] = progress.add_task(
                        f"{tier_spec.label} ({tier_spec.probe_timeout_sec:.1f}s | x{tier_spec.xray_instances} | b{tier_spec.batch_size})",
                        total=max(1, cand_cnt),
                        info=ctx.auto_tuner.format_compact_status(),
                    )
                    _emit_track(
                        ctx,
                        tier_spec.track_id,
                        label=tier_spec.label,
                        stage="stage3_tcp_l1",
                        done=0,
                        total=max(1, cand_cnt),
                        status="running",
                        ok=0,
                        failed=0,
                        detail=f"TO={tier_spec.probe_timeout_sec:.1f}s | Xray={tier_spec.xray_instances} | Batch={tier_spec.batch_size}",
                        color=tier_spec.color,
                    )

                def _on_t_prog(tier_spec, done: int, total: int, ok: int, rq: int, _aimd: int) -> None:
                    tid = tier_tasks.get(tier_spec.name)
                    if tid is not None:
                        progress.update(
                            tid,
                            total=max(1, total),
                            completed=done,
                            info=f"ok={ok:,} rq={rq:,} | {ctx.auto_tuner.format_compact_status()}",
                        )
                    _emit_track(
                        ctx,
                        tier_spec.track_id,
                        label=tier_spec.label,
                        stage="stage3_tcp_l1",
                        done=done,
                        total=max(1, total),
                        status="running",
                        ok=ok,
                        failed=max(0, done - ok - rq),
                        detail=f"سالم={ok:,} | TO={tier_spec.probe_timeout_sec:.1f}s | b={tier_spec.batch_size}",
                        color=tier_spec.color,
                    )
                    _emit(
                        ctx,
                        "progress",
                        stage="stage3_tcp_l1",
                        done=done,
                        total=max(1, total),
                        healthy=len(ctx.all_healthy) + ok,
                        rescued=rq,
                        failed=max(0, done - ok - rq),
                        remaining=max(0, total - done),
                    )

                def _on_t_done(tier_spec, rep) -> None:
                    tid = tier_tasks.get(tier_spec.name)
                    extra_sp = f" | ⚡سرریز={rep.unstarted_spillover_count:,}" if rep.spillover_tripped else ""
                    if tid is not None:
                        progress.update(
                            tid,
                            total=max(1, rep.candidates_in),
                            completed=rep.candidates_in,
                            info=f"ok={rep.alive_count:,} drop={rep.hard_drop_count:,} next={rep.escalated_count:,} ({rep.elapsed_sec:.1f}s){extra_sp}",
                        )
                    _emit_track(
                        ctx,
                        tier_spec.track_id,
                        label=tier_spec.label,
                        stage="stage3_tcp_l1",
                        done=max(1, rep.candidates_in),
                        total=max(1, rep.candidates_in),
                        status="done",
                        ok=rep.alive_count,
                        failed=rep.hard_drop_count,
                        detail=f"سالم={rep.alive_count:,} | حذف‌قطعی={rep.hard_drop_count:,} | ارتقا={rep.escalated_count:,}{extra_sp}",
                        color=tier_spec.color,
                    )

                tier_summary = await cascade_engine.run_cascade(
                    tcp_res.passed_records,
                    tiers=tier_plan,
                    pre_tier1_output=p1_out,
                    upstream=None,
                    scan_route=ScanRoute.IRAN.value,
                    defer_failure_db_writes=has_later_rescue,
                    selected_dpi_profile=ctx.selected_dpi_profile,
                    isp_profile=isp_prof_data,
                    clean_cf_endpoints=ctx.clean_cf_endpoints,
                    side_lane_post_check=bool(ctx.in_batch_post),
                    on_tier_start=_on_t_start,
                    on_tier_progress=_on_t_prog,
                    on_tier_done=_on_t_done,
                    stop_check=lambda: ctx.check_early_stop()[0],
                    target_healthy_check=(
                        (lambda newly_ok: (len(ctx.all_healthy) + newly_ok) >= cfg.target_healthy_count)
                        if cfg.target_healthy_count > 0
                        else None
                    ),
                )

            ctx.tiered_cascade_summary = tier_summary
            ctx.stats.healthy_pass1 += len(tier_summary.healthy_records)
            ctx.stats.stuck_batches_rescued += tier_summary.stuck_batches_rescued
            ctx.all_healthy.extend(tier_summary.healthy_records)
            ctx.direct_healthy_sources.extend(tier_summary.healthy_source_proxies)
            merge_in_batch_post(ctx, tier_summary)

            for f in tier_summary.hard_failures:
                ctx.pending_fail_records_by_hash[f.canonical_hash] = f
            for f in tier_summary.remaining_failures:
                ctx.pending_fail_records_by_hash[f.canonical_hash] = f

            ctx.cp_state.rescue_timeout_hashes = list(dict.fromkeys([*ctx.cp_state.rescue_timeout_hashes, *(r.canonical_hash for r in tier_summary.rescue_timeout_queue)]))
            ctx.cp_state.rescue_cert_hashes = list(dict.fromkeys([*ctx.cp_state.rescue_cert_hashes, *(r.canonical_hash for r in tier_summary.rescue_cert_queue)]))
            ctx.cp_state.failed_source_hashes = list(dict.fromkeys([*ctx.cp_state.failed_source_hashes, *(r.canonical_hash for r in tier_summary.remaining_failed_sources)]))
            tier_digest = " → ".join(
                f"{r.name}:{r.alive_count}ok/{r.hard_drop_count}drop" for r in tier_summary.tier_reports
            )
            _emit_track(
                ctx,
                "l1_scan",
                label="⚡ لایه ۱: قیف سه‌مرحله‌ای (خیلی‌سریع→سریع→معمولی)",
                stage="stage3_tcp_l1",
                done=max(1, len(tcp_res.passed_records)),
                total=max(1, len(tcp_res.passed_records)),
                status="done",
                ok=len(tier_summary.healthy_records),
                failed=len(tier_summary.hard_failures),
                detail=f"سالم={len(tier_summary.healthy_records):,} | {tier_digest}",
                color="green",
            )
            _emit(
                ctx,
                "progress",
                stage="stage3_tcp_l1",
                done=max(1, len(tcp_res.passed_records)),
                total=max(1, len(tcp_res.passed_records)),
                healthy=len(ctx.all_healthy),
                rescued=len(tier_summary.rescue_cert_queue),
                failed=len(tier_summary.hard_failures),
                remaining=0,
            )
            if tier_summary.tier_reports:
                ctx.dashboard.console.print(
                    f"[bold cyan]3-Tier Cascade Summary ({tier_summary.mode}):[/] "
                    f"alive=[bold green]{len(tier_summary.healthy_records):,}[/] | "
                    f"hard_drop={len(tier_summary.hard_failures):,} | "
                    f"side_lane_64kb={tier_summary.side_lane_verified_count:,} | {tier_digest}"
                )
        else:
            if p1_out is None:
                p1_out = BatchScanOutput()
            ctx.stats.healthy_pass1 += len(p1_out.healthy_records)
            ctx.stats.stuck_batches_rescued += p1_out.stuck_batches_rescued

            ctx.all_healthy.extend(p1_out.healthy_records)
            ctx.direct_healthy_sources.extend(p1_out.healthy_source_proxies)
            merge_in_batch_post(ctx, p1_out)

            for f in p1_out.hard_failures:
                ctx.pending_fail_records_by_hash[f.canonical_hash] = f

            ctx.cp_state.rescue_timeout_hashes = list(dict.fromkeys([*ctx.cp_state.rescue_timeout_hashes, *(r.canonical_hash for r in p1_out.rescue_timeout_queue)]))
            ctx.cp_state.rescue_cert_hashes = list(dict.fromkeys([*ctx.cp_state.rescue_cert_hashes, *(r.canonical_hash for r in p1_out.rescue_cert_queue)]))
            ctx.cp_state.failed_source_hashes = list(dict.fromkeys([*ctx.cp_state.failed_source_hashes, *(r.canonical_hash for r in p1_out.failed_source_proxies)]))
            _emit_track(ctx, "l1_scan", label="⚡ لایه ۱: اسکن زنده مستقیم (ایران)", stage="stage3_tcp_l1", done=max(1, len(tcp_res.passed_records)), total=max(1, len(tcp_res.passed_records)), status="done", ok=len(p1_out.healthy_records), failed=len(p1_out.hard_failures), detail=f"سالم={len(p1_out.healthy_records):,} | صف نجات={len(p1_out.rescue_timeout_queue)+len(p1_out.rescue_cert_queue):,}", color="green")
        await sync_checkpoint(ctx, mark_stage="stage3_tcp_l1", save_records=True, save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Stage 3 & Layer 1 (Direct Iran Scan).[/]")

    ctx.auto_tuner.set_stage("rescue")
    _emit(ctx, "stage", stage="stage_l1_rescue", label="لایه ۱b: نجات موازی گواهی TLS و تایم‌اوت")
    if not ctx.cp_state.has_stage("stage_l1_rescue"):
        alive_now = {h.canonical_hash for h in ctx.all_healthy}
        rt_q = [ctx.records_by_hash[h] for h in ctx.cp_state.rescue_timeout_hashes if h in ctx.records_by_hash and h not in alive_now]
        rc_q = [ctx.records_by_hash[h] for h in ctx.cp_state.rescue_cert_hashes if h in ctx.records_by_hash and h not in alive_now]
        if rt_q or rc_q:
            with ctx.dashboard.create_progress() as progress:
                t_cert = progress.add_task("Layer 1b: TLS Cert Rescue (Iran)", total=len(rc_q), info="pinning / sing-box...") if rc_q else None
                t_tout = progress.add_task("Layer 1c: Timeout Rescue (Iran)", total=len(rt_q), info="waiting...") if rt_q else None

                r_tot_1 = max(1, len(rc_q) + len(rt_q))
                r_prog_1 = {"c_done": 0, "t_done": 0, "c_ok": 0, "t_ok": 0}

                def _on_cert(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                    if t_cert is not None:
                        progress.update(t_cert, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                    r_prog_1["c_done"], r_prog_1["c_ok"] = done, ok
                    _emit_track(ctx, "l1b_cert", label="🔐 لایه ۱b: نجات گواهی TLS", stage="stage_l1_rescue", done=done, total=max(1, total), status="done" if (total > 0 and done >= total) else "running", ok=ok, failed=max(0, done - ok), detail=f"نجات={ok:,}", color="purple")
                    d_sum = r_prog_1["c_done"] + r_prog_1["t_done"]
                    _emit(ctx, "progress", stage="stage_l1_rescue", done=d_sum, total=r_tot_1, rescued=r_prog_1["c_ok"] + r_prog_1["t_ok"], remaining=max(0, r_tot_1 - d_sum))

                def _on_tout(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                    if t_tout is not None:
                        progress.update(t_tout, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                    r_prog_1["t_done"], r_prog_1["t_ok"] = done, ok
                    _emit_track(ctx, "l1b_timeout", label="⏱️ لایه ۱c: نجات تایم‌اوت", stage="stage_l1_rescue", done=done, total=max(1, total), status="done" if (total > 0 and done >= total) else "running", ok=ok, failed=max(0, done - ok), detail=f"نجات={ok:,}", color="amber")
                    d_sum = r_prog_1["c_done"] + r_prog_1["t_done"]
                    _emit(ctx, "progress", stage="stage_l1_rescue", done=d_sum, total=r_tot_1, rescued=r_prog_1["c_ok"] + r_prog_1["t_ok"], remaining=max(0, r_tot_1 - d_sum))

                rescue_sum = await ctx.rescue_engine.run_rescue(
                    rt_q,
                    rc_q,
                    upstream=None,
                    scan_route=ScanRoute.IRAN.value,
                    defer_failure_db_writes=has_later_rescue,
                    run_in_batch_post_check=ctx.in_batch_post,
                    timeout_progress_cb=_on_tout,
                    cert_progress_cb=_on_cert,
                )

            ctx.stats.rescued_count += len(rescue_sum.rescued_healthy)
            ctx.all_healthy.extend(rescue_sum.rescued_healthy)
            ctx.direct_healthy_sources.extend(rescue_sum.rescued_sources)
            merge_in_batch_post(ctx, rescue_sum)
            ctx.cp_state.failed_source_hashes = list(dict.fromkeys([*ctx.cp_state.failed_source_hashes, *(r.canonical_hash for r in rescue_sum.failed_sources)]))
            for f in rescue_sum.failed_records:
                ctx.pending_fail_records_by_hash[f.canonical_hash] = f

        ctx.stats.iran_healthy_count = len(ctx.all_healthy)
        await ctx.db.update_run_stats(ctx.stats)
        await sync_checkpoint(ctx, mark_stage="stage_l1_rescue", save_records=True, save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Layer 1 Rescue.[/]")


def _build_remaining_failed_pool(ctx: ScanContext) -> tuple[set[str], dict[str, ProxyRecord]]:
    """ساخت استخر دقیق کاندیداهای باقی‌مانده قابل احیا برای لایه‌های ۲، ۳ و ۵."""
    _require_ctx_fields(ctx, "cp_state")
    alive_hashes = {r.canonical_hash for r in ctx.all_healthy if r.canonical_hash not in ctx.all_cut_hashes}
    non_rescuable_hashes = {
        h
        for h, f in ctx.pending_fail_records_by_hash.items()
        if f.failure_stage == "poison_config" or f.triage_reason == "host_ip_leak"
    }
    dns_passed_by_hash = {r.canonical_hash: r for r in ctx.dns_passed_records}
    remaining_failed_map: dict[str, ProxyRecord] = {}
    for h in ctx.pending_fail_records_by_hash:
        if h not in alive_hashes and h not in non_rescuable_hashes and h in dns_passed_by_hash:
            remaining_failed_map[h] = dns_passed_by_hash[h]
    for h in ctx.cp_state.failed_source_hashes:
        if h not in alive_hashes and h not in non_rescuable_hashes and h in ctx.records_by_hash:
            remaining_failed_map[h] = ctx.records_by_hash[h]
    if ctx.all_cut_hashes:
        for rec in ctx.direct_healthy_sources:
            if rec.canonical_hash in ctx.all_cut_hashes and rec.canonical_hash not in non_rescuable_hashes:
                if not rec.iran_failure_reason:
                    rec.iran_failure_reason = "post_handshake_cut: dpi_cut_before_64kb"
                remaining_failed_map[rec.canonical_hash] = rec
    return alive_hashes, remaining_failed_map


async def run_branch_iran_funnel(ctx: ScanContext) -> None:
    """شاخه B: قیف ۵ لایه‌ای ضد‌فیلترینگ ایران (L1 Direct -> L2 CleanCF -> L3 FinalMask -> L5 Upstream)."""
    _require_ctx_fields(ctx, "cp_state", "stats")
    cfg = ctx.config
    upstream_dual_mode = ctx.upstream is not None and cfg.upstream_mode == "dual"
    has_later_rescue = bool(ctx.clean_cf_endpoints) or cfg.enable_finalmask_rescue or upstream_dual_mode or (cfg.failed_retry_passes > 0)

    await _run_layer1_direct_and_rescue(ctx, has_later_rescue=has_later_rescue)
    alive_hashes, remaining_failed_map = _build_remaining_failed_pool(ctx)

    if ctx.early_stop_triggered:
        ctx.stats.early_stopped = True
        ctx.stats.early_stop_reason = ctx.early_stop_reason
        ctx.dashboard.console.print(f"[bold green]Early-Stop Target Reached:[/] {ctx.early_stop_reason} — skipping remaining rescue layers.")
        return

    # --- PARALLEL LAYERS 2 & 3: CleanCF (نودهای کلودفلر) ∥ FinalMask (نودهای غیرکلودفلر + بازتلاش CFهای ناموفق L2) ---
    async def _merge_rescue_outcome(
        r_sum: object,
        attempted: list[ProxyRecord],
        *,
        is_l2: bool,
    ) -> None:
        _require_ctx_fields(ctx, "cp_state", "stats")
        if not isinstance(r_sum, RescueSummary):
            raise TypeError(f"Expected RescueSummary, got {type(r_sum).__name__}")
        if is_l2:
            ctx.stats.clean_cf_rescued_count += r_sum.rescued_from_clean_cf
        else:
            ctx.stats.finalmask_rescued_count += r_sum.rescued_from_finalmask
            ctx.finalmask_ready_by_hash.update(r_sum.finalmask_ready_by_hash)
        ctx.all_healthy.extend(r_sum.rescued_healthy)
        ctx.direct_healthy_sources.extend(r_sum.rescued_sources)
        merge_in_batch_post(ctx, r_sum)
        rescued_h: set[str] = set()
        for h_rec in r_sum.rescued_healthy:
            if h_rec.canonical_hash not in ctx.all_cut_hashes:
                alive_hashes.add(h_rec.canonical_hash)
                rescued_h.add(h_rec.canonical_hash)
                remaining_failed_map.pop(h_rec.canonical_hash, None)
                ctx.pending_fail_records_by_hash.pop(h_rec.canonical_hash, None)
        if rescued_h:
            await ctx.db.delete_failures_for_hashes(rescued_h)
        if is_l2:
            ctx.cp_state.l2_attempted_hashes = list(dict.fromkeys([*ctx.cp_state.l2_attempted_hashes, *(r.canonical_hash for r in attempted)]))
        else:
            ctx.cp_state.l3_attempted_hashes = list(dict.fromkeys([*ctx.cp_state.l3_attempted_hashes, *(r.canonical_hash for r in attempted)]))
        await ctx.db.update_run_stats(ctx.stats)

    need_l2 = not ctx.cp_state.has_stage("stage_l2_cleancf")
    need_l3 = not ctx.cp_state.has_stage("stage_l3_finalmask")
    l2_done_set = set(ctx.cp_state.l2_attempted_hashes)
    l3_done_set = set(ctx.cp_state.l3_attempted_hashes)

    cf_cands = (
        [r for r in remaining_failed_map.values() if r.is_cloudflare and r.canonical_hash not in l2_done_set]
        if (need_l2 and cfg.enable_clean_cf_revival and ctx.clean_cf_endpoints and remaining_failed_map)
        else []
    )
    non_cf_l3_cands = (
        [r for r in remaining_failed_map.values() if (not r.is_cloudflare) and r.canonical_hash not in l3_done_set]
        if (need_l3 and cfg.enable_finalmask_rescue and remaining_failed_map)
        else []
    )

    if need_l2 and need_l3 and cf_cands and non_cf_l3_cands:
        # اجرای هم‌زمان و موازی لایه ۲ (CleanCF) کنار لایه ۳ (FinalMask غیرکلودفلر) با نوار پیشرفت جداگانه
        ctx.auto_tuner.set_stage("finalmask")
        _emit(ctx, "stage", stage="stage_l2_cleancf", label="موازی‌سازی لایه ۲ (CleanCF) ∥ لایه ۳ (FinalMask TCP/UDP)")
        with ctx.dashboard.create_progress() as progress:
            t_cf = progress.add_task("Layer 2: Clean-CF Revival (Parallel)", total=len(cf_cands), info=ctx.auto_tuner.format_compact_status())
            t_fmt = progress.add_task(f"Layer 3a: FinalMask Fragment ({ctx.selected_dpi_profile.name})", total=max(1, len(non_cf_l3_cands)), info=ctx.auto_tuner.format_compact_status())
            t_fmu = progress.add_task("Layer 3b: FinalMask UDP Noise (WG/Hy2)", total=max(1, len(non_cf_l3_cands)), info=ctx.auto_tuner.format_compact_status())

            par_p = {"cf_d": 0, "cf_t": len(cf_cands), "cf_ok": 0, "ft_d": 0, "ft_t": 0, "ft_ok": 0, "fu_d": 0, "fu_t": 0, "fu_ok": 0}

            def _emit_l23_comb() -> None:
                d_all = par_p["cf_d"] + par_p["ft_d"] + par_p["fu_d"]
                t_all = max(1, par_p["cf_t"] + par_p["ft_t"] + par_p["fu_t"])
                ok_all = par_p["cf_ok"] + par_p["ft_ok"] + par_p["fu_ok"]
                _emit(ctx, "progress", stage="stage_l2_cleancf", done=d_all, total=t_all, rescued=ok_all, remaining=max(0, t_all - d_all))

            def _on_cf_par(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                progress.update(t_cf, total=max(1, total), completed=done, info=f"revived={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                par_p["cf_d"], par_p["cf_t"], par_p["cf_ok"] = done, max(1, total), ok
                _emit_track(ctx, "l2_cleancf", label="☁️ لایه ۲: احیای کلودفلر (CleanCF)", stage="stage_l2_cleancf", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"احیا={ok:,}", color="cyan")
                _emit_l23_comb()

            def _on_fmt_par(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                progress.update(t_fmt, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                par_p["ft_d"], par_p["ft_t"], par_p["ft_ok"] = done, max(1, total), ok
                _emit_track(ctx, "l3_tcp_frag", label="🧩 لایه ۳a: FinalMask TCP Fragment", stage="stage_l3_finalmask", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"نجات={ok:,}", color="purple")
                _emit_l23_comb()

            def _on_fmu_par(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                progress.update(t_fmu, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                par_p["fu_d"], par_p["fu_t"], par_p["fu_ok"] = done, max(1, total), ok
                _emit_track(ctx, "l3_udp_noise", label="📡 لایه ۳b: FinalMask UDP Noise", stage="stage_l3_finalmask", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"نجات={ok:,}", color="blue")
                _emit_l23_comb()

            # تقسیم منصفانه بودجه هسته‌ها و هم‌زمانی بین L2 ∥ L3 جهت جلوگیری از اشباع مودم/CGNAT ایران (v83)
            l2_xr_budget = max(1, cfg.xray_instances // 2)
            l3_xr_budget = max(1, cfg.xray_instances - l2_xr_budget)
            l2_conc_budget = max(20, cfg.rescue_max_concurrency // 2)
            l3_conc_budget = max(20, cfg.rescue_max_concurrency - l2_conc_budget)

            async def _run_l2_safe():
                try:
                    return await ctx.rescue_engine.run_clean_cf_revival(
                        cf_cands, ctx.clean_cf_endpoints, defer_failure_db_writes=True,
                        run_in_batch_post_check=ctx.in_batch_post, progress_cb=_on_cf_par,
                        max_xray_instances=l2_xr_budget, max_concurrency_override=l2_conc_budget,
                    )
                except Exception as l2_exc:
                    ctx.dashboard.console.print(f"[yellow]Layer 2 (CleanCF) error skipped safely:[/] {l2_exc}")
                    return RescueSummary()

            async def _run_l3_safe():
                try:
                    return await ctx.rescue_engine.run_finalmask_dpi_rescue(
                        non_cf_l3_cands, ctx.selected_dpi_profile, defer_failure_db_writes=True,
                        run_in_batch_post_check=ctx.in_batch_post, tcp_progress_cb=_on_fmt_par, udp_progress_cb=_on_fmu_par,
                        max_xray_instances=l3_xr_budget, max_concurrency_override=l3_conc_budget,
                    )
                except Exception as l3_exc:
                    ctx.dashboard.console.print(f"[yellow]Layer 3 (FinalMask) error skipped safely:[/] {l3_exc}")
                    return RescueSummary()

            cf_sum_p, fm_sum_p = await gather_or_cancel([asyncio.create_task(_run_l2_safe()), asyncio.create_task(_run_l3_safe())])

        await _merge_rescue_outcome(cf_sum_p, cf_cands, is_l2=True)
        await sync_checkpoint(ctx, mark_stage="stage_l2_cleancf", save_records=True, save_failures=True)
        await _merge_rescue_outcome(fm_sum_p, non_cf_l3_cands, is_l2=False)

        # بازتلاش نهایی FinalMask صرفاً روی نودهای کلودفلر که در L2 احیا نشدند (حفظ ۱۰۰٪ دقت بدون افت Recall)
        _emit(ctx, "stage", stage="stage_l3_finalmask", label="لایه ۳: تکمیل FinalMask روی کلودفلرهای باقی‌مانده")
        l3_done_now = set(ctx.cp_state.l3_attempted_hashes)
        rem_cf_for_l3 = [r for r in remaining_failed_map.values() if r.canonical_hash not in l3_done_now]
        if rem_cf_for_l3:
            try:
                fm_cf_sum = await ctx.rescue_engine.run_finalmask_dpi_rescue(
                    rem_cf_for_l3, ctx.selected_dpi_profile, defer_failure_db_writes=True,
                    run_in_batch_post_check=ctx.in_batch_post,
                )
            except Exception as l3c_exc:
                ctx.dashboard.console.print(f"[yellow]Layer 3 (CF tail) error skipped safely:[/] {l3c_exc}")
                fm_cf_sum = RescueSummary()
            await _merge_rescue_outcome(fm_cf_sum, rem_cf_for_l3, is_l2=False)
        await sync_checkpoint(ctx, mark_stage="stage_l3_finalmask", save_records=True, save_failures=True)
    else:
        # --- LAYER 2: Cloudflare Clean-IP Resurrection ('Iran-CleanCF') ---
        _emit(ctx, "stage", stage="stage_l2_cleancf", label="لایه ۲: احیای کلودفلر با آی‌پی تمیز (Iran-CleanCF)")
        if need_l2:
            if cf_cands:
                with ctx.dashboard.create_progress() as progress:
                    t_cf = progress.add_task(
                        "Layer 2: Clean-CF Revival ('Iran-CleanCF')",
                        total=len(cf_cands),
                        info=ctx.auto_tuner.format_compact_status(),
                    )

                    def _on_cf(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                        progress.update(t_cf, total=max(1, total), completed=done, info=f"revived={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                        _emit_track(ctx, "l2_cleancf", label="☁️ لایه ۲: احیای کلودفلر (CleanCF)", stage="stage_l2_cleancf", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"احیا={ok:,}", color="cyan")
                        _emit(ctx, "progress", stage="stage_l2_cleancf", done=done, total=max(1, total), rescued=ok, remaining=max(0, total - done))

                    try:
                        cf_sum = await ctx.rescue_engine.run_clean_cf_revival(
                            cf_cands,
                            ctx.clean_cf_endpoints,
                            defer_failure_db_writes=True,
                            run_in_batch_post_check=ctx.in_batch_post,
                            progress_cb=_on_cf,
                        )
                    except Exception as l2_exc:
                        ctx.dashboard.console.print(f"[yellow]Layer 2 (CleanCF) error skipped safely:[/] {l2_exc}")
                        cf_sum = RescueSummary()

                await _merge_rescue_outcome(cf_sum, cf_cands, is_l2=True)
            await sync_checkpoint(ctx, mark_stage="stage_l2_cleancf", save_records=True, save_failures=True)
        else:
            ctx.dashboard.console.print("[dim]Checkpoint: Skipped Layer 2 (Clean-CF Revival).[/]")

        # --- LAYER 3: FinalMask DPI Rescue ('Iran-Fragment' & 'Iran-Noise') ---
        ctx.auto_tuner.set_stage("finalmask")
        _emit(ctx, "stage", stage="stage_l3_finalmask", label="لایه ۳: نجات موازی FinalMask (TCP Fragment + UDP Noise)")
        if need_l3:
            if cfg.enable_finalmask_rescue and remaining_failed_map:
                l3_done = set(ctx.cp_state.l3_attempted_hashes)
                fm_cands = [r for r in remaining_failed_map.values() if r.canonical_hash not in l3_done]
                if fm_cands:
                    with ctx.dashboard.create_progress() as progress:
                        t_fmt = progress.add_task(
                            f"Layer 3a: FinalMask Fragment ({ctx.selected_dpi_profile.name})",
                            total=max(1, len(fm_cands)),
                            info=ctx.auto_tuner.format_compact_status(),
                        )
                        t_fmu = progress.add_task(
                            "Layer 3b: FinalMask UDP Noise (WG/Hy2)",
                            total=max(1, len(fm_cands)),
                            info=ctx.auto_tuner.format_compact_status(),
                        )

                        fm_prog = {"t_done": 0, "t_tot": 0, "t_ok": 0, "u_done": 0, "u_tot": 0, "u_ok": 0}

                        def _on_fmt(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                            progress.update(t_fmt, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                            fm_prog["t_done"], fm_prog["t_tot"], fm_prog["t_ok"] = done, total, ok
                            _emit_track(ctx, "l3_tcp_frag", label="🧩 لایه ۳a: FinalMask TCP Fragment", stage="stage_l3_finalmask", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"نجات={ok:,}", color="purple")
                            d_all = fm_prog["t_done"] + fm_prog["u_done"]
                            t_all = max(1, fm_prog["t_tot"] + fm_prog["u_tot"])
                            _emit(ctx, "progress", stage="stage_l3_finalmask", done=d_all, total=t_all, rescued=fm_prog["t_ok"] + fm_prog["u_ok"], remaining=max(0, t_all - d_all))

                        def _on_fmu(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                            progress.update(t_fmu, total=max(1, total), completed=done, info=f"ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                            fm_prog["u_done"], fm_prog["u_tot"], fm_prog["u_ok"] = done, total, ok
                            _emit_track(ctx, "l3_udp_noise", label="📡 لایه ۳b: FinalMask UDP Noise", stage="stage_l3_finalmask", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"نجات={ok:,}", color="blue")
                            d_all = fm_prog["t_done"] + fm_prog["u_done"]
                            t_all = max(1, fm_prog["t_tot"] + fm_prog["u_tot"])
                            _emit(ctx, "progress", stage="stage_l3_finalmask", done=d_all, total=t_all, rescued=fm_prog["t_ok"] + fm_prog["u_ok"], remaining=max(0, t_all - d_all))

                        try:
                            fm_sum = await ctx.rescue_engine.run_finalmask_dpi_rescue(
                                fm_cands,
                                ctx.selected_dpi_profile,
                                defer_failure_db_writes=True,
                                run_in_batch_post_check=ctx.in_batch_post,
                                tcp_progress_cb=_on_fmt,
                                udp_progress_cb=_on_fmu,
                            )
                        except Exception as l3_exc:
                            ctx.dashboard.console.print(f"[yellow]Layer 3 (FinalMask) error skipped safely:[/] {l3_exc}")
                            fm_sum = RescueSummary()

                    await _merge_rescue_outcome(fm_sum, fm_cands, is_l2=False)
            await sync_checkpoint(ctx, mark_stage="stage_l3_finalmask", save_records=True, save_failures=True)
        else:
            ctx.dashboard.console.print("[dim]Checkpoint: Skipped Layer 3 (FinalMask Rescue).[/]")

    # --- LAYER 2b: Multi-CDN Clean-IP Revival (Fastly/Gcore/CloudFront/ArvanCloud/BunnyCDN — v86) ---
    if (
        bool(getattr(cfg, "enable_multi_cdn_clean_ip", True))
        and ctx.clean_multi_cdn_endpoints
        and remaining_failed_map
        and not ctx.cp_state.has_stage("stage_l2b_multicdn")
        and not (ctx.early_stop_triggered or ctx.check_early_stop()[0])
    ):
        mcdn_cands = [
            r for r in remaining_failed_map.values()
            if r.is_cdn and not r.is_cloudflare and r.cdn_type in ctx.clean_multi_cdn_endpoints
        ]
        if mcdn_cands:
            try:
                mcdn_sum = await ctx.rescue_engine.run_multi_cdn_revival(
                    mcdn_cands,
                    ctx.clean_multi_cdn_endpoints,
                    defer_failure_db_writes=True,
                    run_in_batch_post_check=ctx.in_batch_post,
                )
                if mcdn_sum.rescued_healthy:
                    await _merge_rescue_outcome(mcdn_sum, mcdn_cands, is_l2=True)
            except Exception as l2b_exc:
                _LOG.warning("Layer 2b (Multi-CDN) revival skipped safely: %s", l2b_exc)
        await sync_checkpoint(ctx, mark_stage="stage_l2b_multicdn", save_records=True, save_failures=True)

    # --- MULTI-PASS FAILED RETRY WAVES (v76): بازاسکن چندمرحله‌ای روی خراب‌های قابل‌تکرار ---
    ctx.auto_tuner.set_stage("rescue")
    _emit(ctx, "stage", stage="stage_failed_retry", label="بازاسکن چندمرحله‌ای پراکسی‌های خراب (چرخش IP و uTLS)")
    if not ctx.cp_state.has_stage("stage_failed_retry"):
        if cfg.failed_retry_passes > 0 and remaining_failed_map and ctx.scanner is not None:
            await _run_multi_pass_failed_retry(
                ctx,
                list(remaining_failed_map.values()),
                ctx.pending_fail_records_by_hash,
                upstream=None,
                scan_route=ScanRoute.IRAN.value,
                alive_hashes=alive_hashes,
                remaining_failed_map=remaining_failed_map,
                defer_failure_db_writes=upstream_dual_mode,
                stage_id="stage_failed_retry",
                track_id="failed_retry",
            )
            await ctx.db.update_run_stats(ctx.stats)
        await sync_checkpoint(ctx, mark_stage="stage_failed_retry", save_records=True, save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Multi-Pass Failed Retry.[/]")

    if ctx.early_stop_triggered or ctx.check_early_stop()[0]:
        ctx.stats.early_stopped = True
        ctx.stats.early_stop_reason = ctx.early_stop_reason
        ctx.dashboard.console.print(f"[bold green]Early-Stop Target Reached before Layer 5:[/] {ctx.early_stop_reason}")
        return

    # --- SMART CONFIG AUTO-HEALER (v85): درمان هوشمند کانفیگ‌های نیمه‌مرده (uTLS + ALPN + پورت جایگزین CF) ---
    if bool(getattr(cfg, "enable_smart_config_healer", True)) and not ctx.cp_state.has_stage("stage_smart_healer"):
        if remaining_failed_map and ctx.scanner is not None and not (ctx.early_stop_triggered or ctx.check_early_stop()[0]):
            _emit(ctx, "stage", stage="stage_smart_healer", label="درمانگر هوشمند کانفیگ‌های نیمه‌مرده (uTLS/ALPN/پورت جایگزین)")
            try:
                from scanner.config_healer import SmartConfigAutoHealer
                healer = SmartConfigAutoHealer(cfg, ctx.scanner)
                heal_cap = max(10, int(getattr(cfg, "smart_healer_max_candidates", 120)))
                heal_cands = list(remaining_failed_map.values())
                with ctx.dashboard.create_progress() as progress:
                    t_heal = progress.add_task(
                        "Smart Config Auto-Healer (uTLS/ALPN/CF-Port)",
                        total=min(heal_cap, len(heal_cands)),
                        info="healing...",
                    )

                    def _on_heal(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                        progress.update(t_heal, total=max(1, total), completed=done, info=f"healed={ok:,}")
                        _emit_track(ctx, "smart_healer", label="🩺 درمانگر هوشمند کانفیگ (uTLS/ALPN/Port)", stage="stage_smart_healer", done=done, total=max(1, total), status="done" if done >= total else "running", ok=ok, failed=max(0, done - ok), detail=f"درمان={ok:,}", color="green")

                    heal_sum = await healer.heal_candidates(
                        heal_cands,
                        upstream=None,
                        scan_route=ScanRoute.IRAN.value,
                        max_candidates=heal_cap,
                        defer_failure_db_writes=upstream_dual_mode,
                        run_in_batch_post_check=ctx.in_batch_post,
                        progress_cb=_on_heal,
                    )
                if heal_sum.healed_healthy:
                    ctx.stats.healed_rescued_count += len(heal_sum.healed_healthy)
                    ctx.stats.rescued_count += len(heal_sum.healed_healthy)
                    ctx.all_healthy.extend(heal_sum.healed_healthy)
                    ctx.direct_healthy_sources.extend(heal_sum.healed_sources)
                    merge_in_batch_post(ctx, heal_sum)
                    healed_h = {h.canonical_hash for h in heal_sum.healed_healthy}
                    alive_hashes.update(healed_h)
                    for hh in healed_h:
                        remaining_failed_map.pop(hh, None)
                        ctx.pending_fail_records_by_hash.pop(hh, None)
                    await ctx.db.delete_failures_for_hashes(healed_h)
                    await ctx.db.update_run_stats(ctx.stats)
                    mut_txt = ", ".join(f"{k}={v}" for k, v in heal_sum.mutations_won.items())
                    ctx.dashboard.console.print(
                        f"[bold green]Smart Config Auto-Healer Revived:[/] {len(heal_sum.healed_healthy):,} semi-dead proxies "
                        f"[dim]({mut_txt})[/]"
                    )
            except Exception as heal_exc:
                _LOG.warning("Smart Config Auto-Healer skipped safely: %s", heal_exc)
                ctx.dashboard.console.print(f"[yellow]Smart Config Auto-Healer skipped safely:[/] {heal_exc}")
        await sync_checkpoint(ctx, mark_stage="stage_smart_healer", save_records=True, save_failures=True)

    # --- LAYER 5: Upstream Chained Rescue (Route='Proxy') ---
    ctx.auto_tuner.set_stage("upstream")
    _emit(ctx, "stage", stage="stage_l5_upstream", label="لایه ۵: نجات از طریق پراکسی بالادستی (Route=Proxy)")
    if not ctx.cp_state.has_stage("stage_l5_upstream"):
        if upstream_dual_mode and remaining_failed_map:
            _require_ctx_fields(ctx, "upstream")
            l5_done = set(ctx.cp_state.l5_attempted_hashes)
            upstream_candidates = [r for r in remaining_failed_map.values() if r.canonical_hash not in l5_done]
            if upstream_candidates:
                up_limiter = AdaptiveConcurrencyLimiter(
                    initial_limit=min(cfg.upstream_concurrency, 60),
                    min_limit=min(20, cfg.upstream_concurrency),
                    max_limit=cfg.upstream_concurrency,
                    additive_step=6,
                    backoff_factor=0.70,
                    window_size=40,
                    upstream_hol_guard=True,
                )
                with ctx.dashboard.create_progress() as progress:
                    t_s7 = progress.add_task(
                        "Layer 5: Upstream Rescue (Route='Proxy')",
                        total=len(upstream_candidates),
                        info=ctx.auto_tuner.format_compact_status(),
                    )

                    def _on_s7(done: int, total: int, ok: int, _rq: int, _aimd: int) -> None:
                        progress.update(t_s7, total=max(1, total), completed=done, info=f"proxy_ok={ok:,} | {ctx.auto_tuner.format_compact_status()}")
                        _emit(ctx, "progress", stage="stage_l5_upstream", done=done, total=max(1, total), rescued=ok, remaining=max(0, total - done))

                    s7_out = await ctx.scanner.scan_records(
                        upstream_candidates,
                        timeout_sec=cfg.upstream_probe_timeout_sec,
                        limiter=up_limiter,
                        rescue_pass=3,
                        use_rescue_targets=True,
                        upstream=ctx.upstream,
                        scan_route=ScanRoute.PROXY.value,
                        batch_size_override=cfg.upstream_batch_size,
                        xray_instances_override=cfg.upstream_xray_instances,
                        singbox_instances_override=cfg.upstream_singbox_instances,
                        defer_failure_db_writes=False,
                        run_in_batch_post_check=ctx.in_batch_post,
                        progress_callback=_on_s7,
                    )

                ctx.stats.proxy_healthy_count += len(s7_out.healthy_records)
                ctx.stats.stuck_batches_rescued += s7_out.stuck_batches_rescued
                ctx.all_healthy.extend(s7_out.healthy_records)
                ctx.upstream_healthy_sources.extend(s7_out.healthy_source_proxies)
                merge_in_batch_post(ctx, s7_out)
                rescued_l5_h: set[str] = set()
                for h_rec in s7_out.healthy_records:
                    if h_rec.canonical_hash not in ctx.all_cut_hashes:
                        alive_hashes.add(h_rec.canonical_hash)
                        rescued_l5_h.add(h_rec.canonical_hash)
                if rescued_l5_h:
                    await ctx.db.delete_failures_for_hashes(rescued_l5_h)
                if cfg.failed_retry_passes > 0 and s7_out.failed_source_proxies:
                    l5_fail_map = {f.canonical_hash: f for f in s7_out.hard_failures}
                    await _run_multi_pass_failed_retry(
                        ctx,
                        list(s7_out.failed_source_proxies),
                        l5_fail_map,
                        upstream=ctx.upstream,
                        scan_route=ScanRoute.PROXY.value,
                        alive_hashes=alive_hashes,
                        remaining_failed_map=remaining_failed_map,
                        defer_failure_db_writes=False,
                        stage_id="stage_l5_upstream",
                        track_id="l5_failed_retry",
                        max_passes_override=min(2, cfg.failed_retry_passes),
                    )
                ctx.cp_state.l5_attempted_hashes = list(dict.fromkeys([*ctx.cp_state.l5_attempted_hashes, *(r.canonical_hash for r in upstream_candidates)]))
            ctx.pending_fail_records_by_hash.clear()
        elif ctx.pending_fail_records_by_hash:
            if has_later_rescue:
                final_unrescued = [f for h, f in ctx.pending_fail_records_by_hash.items() if h not in alive_hashes]
            else:
                final_unrescued = [
                    f
                    for h, f in ctx.pending_fail_records_by_hash.items()
                    if f.failure_stage == FailureStage.TCP_PRECHECK.value and h not in alive_hashes
                ]
            if final_unrescued:
                await ctx.db.add_failures_bulk(final_unrescued)
                await ctx.db.flush_all()
            ctx.pending_fail_records_by_hash.clear()
        await sync_checkpoint(ctx, mark_stage="stage_l5_upstream", save_failures=True)
    else:
        ctx.dashboard.console.print("[dim]Checkpoint: Skipped Layer 5 (Upstream Rescue).[/]")
