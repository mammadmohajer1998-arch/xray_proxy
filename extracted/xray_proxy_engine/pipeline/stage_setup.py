"""Pipeline Setup & Pre-Scan Stages (Resume Init, Stage 1 Parse/Subs, Stage 0 Preflight, Stage 2 DNS & Scanner Init).

Extracted from pipeline/stages.py for clean phase separation and zero production asserts.
"""
from __future__ import annotations

import asyncio
import inspect
import time
from typing import Any

from models.schemas import HealthyProxyRecord, ProxyRecord, ScanRoute, ScanRunStats
from parsers.json_exporter import StreamingSubParser
from pipeline.checkpoint_sync import sync_checkpoint
from pipeline.context import ScanContext
from pipeline.stage_helpers import (
    _emit,
    _emit_track,
    _require_ctx_fields,
    _resolve_stages_override,
    _serialize_healthy_for_bus,
    _serialize_ip_report_for_bus,
)
from scanner.health_scanner import HealthScanner
from scanner.scheduler import apply_smart_history_order
from storage.checkpoint import CheckpointState, compute_file_sha256, restore_runtime_overrides_from_healthy
from storage.live_exporter import LiveExporter
from utils.io_helpers import atomic_write_lines, get_logger
from utils.ip_intelligence import RealtimeIpQualityAnalyzer, apply_ip_report_to_healthy
from utils.isp_tuner import DEFAULT_DPI_PROFILES
from utils.port_pool import PortPool
from utils.sub_fetcher import (
    fetch_subscriptions_detailed,
    is_likely_subscription_url,
    load_subscription_urls_file,
)

_LOG = get_logger("pipeline.stage_setup")


async def initialize_resume_and_run(ctx: ScanContext, *, reset_cp: bool) -> None:
    """مقداردهی اولیه Checkpoint/SQLite Resume، اتصال یا شروع run_id و راه‌اندازی LiveExporter."""
    cfg = ctx.config
    if ctx.args.stage == "all":
        if cfg.resume_from_db and not reset_cp:
            loaded_cp = ctx.checkpoint_mgr.try_load_matching(ctx.input_sig, cfg.single_json_path)
            if loaded_cp is not None:
                cand_state, cand_recs, cand_fails = loaded_cp
                if await ctx.db.attach_existing_run(cand_state.run_id):
                    ctx.resuming_checkpoint = True
                    ctx.cp_state = cand_state
                    ctx.active_records = cand_recs
                    ctx.pending_fail_records_by_hash = cand_fails
                    ctx.all_healthy = await ctx.db.load_healthy_records_for_run(cand_state.run_id)
                    ctx.all_cut_hashes.update(cand_state.cut_hashes)
                    ctx.all_verified_hashes.update(cand_state.verified_hashes)
                    ctx.all_slow_hashes.update(cand_state.slow_hashes)
                    ctx.all_unconfirmed_cut_hashes.update(cand_state.unconfirmed_cut_hashes)
                    ctx.all_indeterminate_hashes.update(cand_state.indeterminate_hashes)
                    ctx.already_post_checked_hashes.update(cand_state.post_checked_hashes)
                    ctx.finalmask_ready_by_hash.update(cand_state.finalmask_ready_by_hash)
                    ctx.resumed_healthy_uris = list(cand_state.resumed_verified_uris)
                    ctx.resumed_unverified_uris = list(cand_state.resumed_unverified_uris)
                    ctx.resumed_dpi_cut_uris = list(cand_state.resumed_dpi_cut_uris)
                    for h_rec in ctx.all_healthy:
                        if h_rec.dpi_cut_passed is True or h_rec.dpi_status == "ok":
                            ctx.all_verified_hashes.add(h_rec.canonical_hash)
                            ctx.already_post_checked_hashes.add(h_rec.canonical_hash)
                        elif h_rec.dpi_cut_passed is False or h_rec.dpi_status == "dpi_cut":
                            if h_rec.canonical_hash not in ctx.all_verified_hashes:
                                ctx.all_cut_hashes.add(h_rec.canonical_hash)
                            ctx.already_post_checked_hashes.add(h_rec.canonical_hash)
                        elif h_rec.dpi_status == "slow":
                            ctx.all_slow_hashes.add(h_rec.canonical_hash)
                            ctx.already_post_checked_hashes.add(h_rec.canonical_hash)
                        elif h_rec.dpi_status == "unconfirmed_cut":
                            ctx.all_unconfirmed_cut_hashes.add(h_rec.canonical_hash)
                            ctx.already_post_checked_hashes.add(h_rec.canonical_hash)
                    ctx.dashboard.console.print(
                        f"[bold green]Stage Checkpoint Resume Active:[/] Attached to run [bold]#{cand_state.run_id}[/] | "
                        f"completed={cand_state.completed_stages} | "
                        f"restored healthy=[bold green]{len(ctx.all_healthy):,}[/] | "
                        f"deferred_fails={len(ctx.pending_fail_records_by_hash):,}"
                    )
                else:
                    ctx.checkpoint_mgr.clear()
            elif ctx.checkpoint_mgr.exists():
                ctx.dashboard.console.print(
                    "[yellow]Notice:[/] Existing checkpoint does not match current input/options; falling back to SQLite --resume."
                )
                ctx.checkpoint_mgr.clear()
        elif not cfg.resume_from_db:
            peek = ctx.checkpoint_mgr.peek_unfinished_summary()
            if peek is not None:
                p_rid, p_stage, p_done = peek
                ctx.dashboard.console.print(
                    f"[yellow]Notice:[/] Unfinished checkpoint found (run #{p_rid}, last_stage='{p_stage}', done={p_done}). "
                    "Starting fresh (use [bold cyan]--resume[/] to continue from that stage)."
                )
            ctx.checkpoint_mgr.clear()

        if not ctx.resuming_checkpoint and cfg.resume_from_db:
            ctx.already_scanned = await ctx.db.get_previously_scanned_hashes(
                mode=cfg.resume_mode,
                ttl_hours=cfg.resume_ttl_hours,
                require_post_check=cfg.enable_anti_dpi_cut_check,
            )
            (
                ctx.resumed_healthy_uris,
                ctx.resumed_unverified_uris,
                ctx.resumed_dpi_cut_uris,
            ) = await ctx.db.get_resumed_output_uris(
                ttl_hours=cfg.resume_ttl_hours,
                require_post_check=cfg.enable_anti_dpi_cut_check,
            )
            if cfg.resume_mode == "healthy-only":
                ctx.resumed_unverified_uris = []
                ctx.resumed_dpi_cut_uris = []
        if cfg.enable_smart_order:
            ctx.history_stats = await ctx.db.get_historical_proxy_stats(recent_runs=cfg.smart_history_recent_runs)

    if ctx.resuming_checkpoint and ctx.cp_state is not None:
        ctx.run_id = ctx.cp_state.run_id
    else:
        ctx.run_id = await ctx.db.start_run(
            input_file=ctx.input_source_label,
            json_output_file=cfg.single_json_path.name,
            xray_version=ctx.xray_ver,
            singbox_version=ctx.sb_ver,
            dns_mode=cfg.dns_mode,
            upstream_url=ctx.upstream.display_label() if ctx.upstream is not None else "",
            upstream_mode=cfg.upstream_mode if ctx.upstream is not None else "direct",
        )
        ctx.cp_state = CheckpointState(
            run_id=ctx.run_id,
            input_signature=ctx.input_sig,
            resumed_verified_uris=list(ctx.resumed_healthy_uris),
            resumed_unverified_uris=list(ctx.resumed_unverified_uris),
            resumed_dpi_cut_uris=list(ctx.resumed_dpi_cut_uris),
        )

    ctx.stats = ScanRunStats(
        run_id=ctx.run_id,
        xray_version=ctx.xray_ver,
        singbox_version=ctx.sb_ver,
        input_file=ctx.input_source_label,
        dns_mode=cfg.dns_mode,
        upstream_url=ctx.upstream.display_label() if ctx.upstream is not None else "",
        upstream_mode=cfg.upstream_mode if ctx.upstream is not None else "direct",
    )
    if ctx.resuming_checkpoint and ctx.cp_state is not None:
        ctx.cp_state.restore_into_stats(ctx.stats)

    ctx.live_exporter = LiveExporter(
        cfg.live_working_txt,
        cfg.live_working_jsonl,
        append=(cfg.resume_from_db or ctx.resuming_checkpoint),
        live_json_dir=cfg.live_json_dir,
    )
    ctx.working_doh_endpoints = cfg.doh_endpoints
    _start_startup_prewarm_tasks(ctx)


def _start_startup_prewarm_tasks(ctx: ScanContext) -> None:
    """
    پیش‌گرمایش موازی مرحله شروع (v65 — هم‌زمان با دانلود ساب و پارس Stage 1):
    - اجرای موازی ISP Preflight، کشف آی‌پی تمیز کلودفلر، کشف IP میزبان (ضدنشت)، لود کش DNS SQLite و لود کش IP Intelligence.
    - همه این تسک‌ها پیش از شروع اسکن پروب هسته‌ها به‌طور کامل await می‌شوند تا صفر تداخل با دقت پینگ یا جدول NAT وجود داشته باشد.
    """
    _require_ctx_fields(ctx, "cp_state")
    if ctx.args.stage != "all":
        return
    cfg = ctx.config
    if ctx.port_pool is None:
        ctx.port_pool = PortPool(cfg.core_port_range_start, cfg.core_port_range_end)

    upstream_only_mode = ctx.upstream is not None and cfg.upstream_mode == "only"
    if not ctx.cp_state.has_stage("stage0_preflight"):
        if cfg.enable_isp_preflight and ctx.preflight_task is None:
            ctx.preflight_task = asyncio.create_task(
                ctx.deps.run_isp_preflight(cfg, ctx.xray_ver, ctx.port_pool, upstream=ctx.upstream)
            )
        if cfg.enable_clean_cf_revival and not upstream_only_mode and ctx.cf_task is None:
            cf_kw: dict[str, object] = {
                "clean_ip_file": cfg.clean_cf_ips_file,
                "target_count": cfg.clean_cf_target_count,
                "sample_size": cfg.clean_cf_sample_size,
            }
            if getattr(cfg, "cf_scan_mode", "normal") != "normal":
                cf_kw["scan_mode"] = cfg.cf_scan_mode
            from utils.cf_cleaner import find_clean_cloudflare_ips as _real_find_cf
            if bool(getattr(cfg, "enable_cf_payload_verify", True)) and ctx.deps.find_clean_cloudflare_ips is _real_find_cf:
                cf_kw["verify_payload_bytes"] = 32768
            ctx.cf_task = asyncio.create_task(ctx.deps.find_clean_cloudflare_ips(**cf_kw))

    if cfg.reject_host_ip and ctx.host_ip_task is None:
        ctx.host_ip_task = asyncio.create_task(
            ctx.deps.detect_host_public_ips(cfg.host_ip_timeout_sec, upstream=ctx.upstream)
        )

    if not ctx.cp_state.has_stage("stage2_dns") and ctx.dns_cache_task is None:
        ctx.dns_cache_task = asyncio.create_task(ctx.db.load_dns_cache(cfg.dns_cache_ttl_hours))

    if ctx.ip_analyzer is None:
        def _on_ip_analyzed_prewarm(ip_addr: str, rep: object) -> None:
            _emit(ctx, "ip_analyzed", **_serialize_ip_report_for_bus(ip_addr, rep))

        ctx.ip_analyzer = _resolve_stages_override("RealtimeIpQualityAnalyzer", RealtimeIpQualityAnalyzer)(
            cfg,
            ctx.db,
            upstream=ctx.upstream,
            on_analyzed=_on_ip_analyzed_prewarm if ctx.event_bus is not None else None,
        )
        if ctx.ip_analyzer.enabled and ctx.ip_analyzer_start_task is None:
            ctx.ip_analyzer_start_task = asyncio.create_task(ctx.ip_analyzer.start())


async def run_stage1_parse(ctx: ScanContext) -> int | None:
    """
    مرحله ۱: دریافت لینک‌های ساب + پارس موازی و ساخت فایل واحد all_proxies.json.
    خروجی: کد خروج (int) در صورت پایان زودهنگام (مثل --stage convert یا نبود پراکسی باقی‌مانده)، وگرنه None.
    """
    _require_ctx_fields(ctx, "cp_state", "stats")
    cfg = ctx.config

    if not ctx.cp_state.has_stage("stage1_parsed"):
        extra_sub_lines: list[str] = []
        sub_urls_to_fetch: list[str] = []
        seen_sub_urls: set[str] = set()
        rescan_scope = str(getattr(cfg, "rescan_last_run", "") or "").strip().lower()
        is_last_run_rescan = rescan_scope in {"healthy", "failed", "both"}

        if is_last_run_rescan:
            raw_stgs = str(getattr(cfg, "rescan_failure_stages", "") or "").strip()
            stage_filter = [s.strip() for s in raw_stgs.replace(";", ",").split(",") if s.strip()] if raw_stgs else None
            req_rid = int(getattr(cfg, "rescan_run_id", 0) or 0)
            pool_res = await ctx.db.load_run_proxy_uris(
                rescan_scope,
                run_id=(req_rid if req_rid > 0 else None),
                exclude_run_id=ctx.run_id,
                failure_stages=stage_filter,
            )
            extra_sub_lines = list(pool_res.get("uris") or [])
            h_cnt = int(pool_res.get("healthy_count") or 0)
            f_cnt = int(pool_res.get("failed_count") or 0)
            src_rid = int(pool_res.get("run_id") or 0)

            # Fallback امن به output/verified.txt در صورت خالی بودن جدول healthy_proxies برای حالت healthy/both
            if rescan_scope in {"healthy", "both"} and h_cnt == 0 and req_rid == 0 and cfg.verified_working_txt.is_file():
                try:
                    ver_lines = [
                        ln.strip()
                        for ln in cfg.verified_working_txt.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.strip() and not ln.strip().startswith("#")
                    ]
                    if ver_lines:
                        seen_u = set(extra_sub_lines)
                        added_v = [u for u in dict.fromkeys(ver_lines) if u not in seen_u]
                        extra_sub_lines = [*added_v, *extra_sub_lines]
                        h_cnt = len(added_v)
                except OSError:
                    pass

            scope_fa = {"healthy": "فقط سالم‌ها", "failed": "فقط خراب‌ها", "both": "سالم + خراب"}.get(rescan_scope, rescan_scope)
            ctx.dashboard.console.print(
                f"[bold cyan]Last-Run Targeted Rescan Active:[/] source_run=#{src_rid or 'verified.txt'} | "
                f"scope=[bold]{rescan_scope}[/] ({scope_fa}) | healthy={h_cnt:,} | failed={f_cnt:,} | total={len(extra_sub_lines):,}"
            )
            _emit(
                ctx,
                "log",
                level="info",
                message=(
                    f"بازاسکن هدفمند آخرین تست (Run #{src_rid or 'file'} | {scope_fa}): "
                    f"{len(extra_sub_lines):,} پراکسی بارگذاری شد (سالم={h_cnt:,}، خراب={f_cnt:,})"
                ),
            )
            if not extra_sub_lines:
                ctx.dashboard.console.print(
                    f"[yellow]No proxies found in last run for rescan scope '{rescan_scope}'.[/]"
                )
                ctx.wrote_final_outputs = True
                await ctx.db.update_run_stats(ctx.stats, finished=True)
                ctx.checkpoint_mgr.clear()
                return 0
        elif cfg.sub_file is not None:
            sub_load = load_subscription_urls_file(cfg.sub_file)
            for u in sub_load.urls:
                if u not in seen_sub_urls:
                    seen_sub_urls.add(u)
                    sub_urls_to_fetch.append(u)
            if sub_load.duplicate_urls_skipped or sub_load.invalid_lines_skipped:
                ctx.dashboard.console.print(
                    f"[dim]Loaded {cfg.sub_file}: valid_urls={len(sub_load.urls):,} | "
                    f"dup_urls={sub_load.duplicate_urls_skipped:,} | skipped_non_urls={sub_load.invalid_lines_skipped:,}[/]"
                )
            elif not sub_load.urls:
                ctx.dashboard.console.print(f"[yellow]Warning:[/] No valid http(s) subscription URLs found in {cfg.sub_file}.")

        if (not is_last_run_rescan) and cfg.read_proxy_input_file and cfg.fetch_subscriptions:
            with cfg.input_file.open("r", encoding="utf-8-sig", errors="replace") as sf:
                for raw_ln in sf:
                    s_ln = raw_ln.strip()
                    if s_ln and is_likely_subscription_url(s_ln) and s_ln not in seen_sub_urls:
                        seen_sub_urls.add(s_ln)
                        sub_urls_to_fetch.append(s_ln)

        effective_dual_core = (
            (cfg.enable_dual_core and cfg.singbox_bin.exists())
            if ctx.args.stage == "all"
            else cfg.enable_dual_core
        )
        preparsed_sub_results = None
        if sub_urls_to_fetch:
            sub_route_txt = f" via {ctx.upstream.display_label()}" if ctx.upstream is not None else " (direct)"
            _emit(
                ctx,
                "stage",
                stage="stage1_sub",
                label=f"مرحله ۱a: دریافت و پارس هم‌زمان {len(sub_urls_to_fetch):,} لینک ساب{sub_route_txt}",
            )
            # پارس موازی هر لینک ساب بلافاصله پس از دانلود در ThreadPool پس‌زمینه (بدون معطلی برای ساب‌های کند)
            parse_fn = ctx.deps.parse_and_export_single_json
            supports_preparsed = False
            try:
                p_sig = inspect.signature(parse_fn)
                supports_preparsed = (
                    "preparsed_extra_results" in p_sig.parameters
                    or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in p_sig.parameters.values())
                )
            except (TypeError, ValueError):
                supports_preparsed = False

            sub_parser = (
                StreamingSubParser(
                    json_filename=cfg.single_json_path.name,
                    enable_dual_core=effective_dual_core,
                    strict_security=bool(getattr(cfg, "strict_security", False)),
                    chunk_size=max(500, cfg.parse_chunk_size),
                    max_workers=min(4, max(2, cfg.parse_workers)),
                )
                if supports_preparsed
                else None
            )
            try:
                with ctx.dashboard.create_progress() as progress:
                    t_sub = progress.add_task(
                        f"Stage 1a: Fetch+Parse Subs ({len(sub_urls_to_fetch):,} URL{sub_route_txt})",
                        total=len(sub_urls_to_fetch),
                        info="downloading & parsing...",
                    )

                    def _on_sub(done: int, total: int, ok: int, fail: int, proxies: int) -> None:
                        progress.update(
                            t_sub,
                            total=max(1, total),
                            completed=done,
                            info=f"ok={ok:,} fail={fail:,} proxies={proxies:,}",
                        )
                        _emit(
                            ctx,
                            "progress",
                            stage="stage1_sub",
                            done=done,
                            total=total,
                            remaining=max(0, total - done),
                            sub_ok=ok,
                            sub_fail=fail,
                            sub_proxies=proxies,
                        )

                    def _on_sub_item(s_idx: int, s_lines: list[str], _s_item: object) -> None:
                        if sub_parser is not None and s_lines:
                            sub_parser.submit_sub_lines(s_idx, s_lines)

                    q_skip_urls: set[str] | None = None
                    if bool(getattr(cfg, "enable_sub_backoff_quarantine", True)):
                        try:
                            q_skip_urls = await ctx.db.get_quarantined_sub_urls()
                            if q_skip_urls:
                                hit_q = len(q_skip_urls & set(sub_urls_to_fetch))
                                if hit_q > 0:
                                    ctx.dashboard.console.print(
                                        f"[dim]Sub Quarantine Backoff (v86): skipping {hit_q} zero-yield quarantined subscription(s).[/]"
                                    )
                        except Exception:
                            q_skip_urls = None
                    sub_summary = await fetch_subscriptions_detailed(
                        sub_urls_to_fetch,
                        upstream=ctx.upstream,
                        concurrency=cfg.sub_fetch_concurrency,
                        timeout=cfg.sub_fetch_timeout_sec,
                        max_bytes=cfg.sub_max_bytes_per_url,
                        max_redirects=cfg.sub_max_redirects,
                        retries=cfg.sub_fetch_retries,
                        progress_callback=_on_sub,
                        on_item_fetched=_on_sub_item if sub_parser is not None else None,
                        skip_quarantined_urls=q_skip_urls,
                    )
                if sub_parser is not None and sub_parser.has_submitted:
                    preparsed_sub_results = await asyncio.to_thread(sub_parser.collect_ordered)
            finally:
                if sub_parser is not None:
                    sub_parser.shutdown()

            extra_sub_lines = sub_summary.extracted_lines
            ctx.sub_fetch_items = list(sub_summary.items)
            for s_it in sub_summary.items:
                for raw_u in getattr(s_it, "extracted_uris", ()):
                    if raw_u:
                        if raw_u not in ctx.uri_to_sub_url:
                            ctx.uri_to_sub_url[raw_u] = s_it.url
                        u_srcs = ctx.uri_to_sub_urls.setdefault(raw_u, [])
                        if s_it.url not in u_srcs:
                            u_srcs.append(s_it.url)
            for raw_u, u_list in getattr(sub_summary, "uri_to_source_urls", {}).items():
                if raw_u not in ctx.uri_to_sub_url and u_list:
                    ctx.uri_to_sub_url[raw_u] = u_list[0]
                u_srcs = ctx.uri_to_sub_urls.setdefault(raw_u, [])
                for su in u_list:
                    if su not in u_srcs:
                        u_srcs.append(su)
            ctx.dashboard.print_subscription_summary(sub_summary)
            _emit(
                ctx,
                "sub_summary",
                total_urls=sub_summary.total_urls,
                succeeded_urls=sub_summary.succeeded_urls,
                failed_urls=sub_summary.failed_urls,
                extracted_proxies=len(extra_sub_lines),
                via_upstream=sub_summary.via_upstream,
                upstream_label=sub_summary.upstream_label,
                items=[
                    {
                        "url": it.url,
                        "ok": it.ok,
                        "proxy_count": it.proxy_count,
                        "status": it.status,
                        "elapsed_ms": it.elapsed_ms,
                    }
                    for it in sub_summary.items[:200]
                ],
            )
            if cfg.sub_file is not None:
                if extra_sub_lines:
                    await asyncio.to_thread(atomic_write_lines, cfg.sub_fetched_txt, extra_sub_lines)
                    ctx.dashboard.console.print(
                        f"[dim]Saved {len(extra_sub_lines):,} fetched raw proxies -> {cfg.sub_fetched_txt}[/]"
                    )
                elif cfg.sub_fetched_txt.exists():
                    cfg.sub_fetched_txt.unlink(missing_ok=True)

        _emit(ctx, "stage", stage="stage1_parse", label="مرحله ۱b: یکتاسازی و ساخت all_proxies.json")
        with ctx.dashboard.create_progress() as progress:
            t_parse = progress.add_task("Stage 1b: Parse -> Single JSON", total=100, info="starting...")

            def _on_parse(done: int, total: int, valid: int, errs: int) -> None:
                progress.update(
                    t_parse,
                    total=max(1, total),
                    completed=done,
                    info=f"unique={valid:,} err={errs:,}",
                )
                _emit(
                    ctx,
                    "progress",
                    stage="stage1_parse",
                    done=done,
                    total=max(1, total),
                    remaining=max(0, total - done),
                )
                _emit_track(
                    ctx,
                    "s1_stream_parse",
                    label="📦 مرحله ۱b: پارس و یکتاسازی موازی",
                    stage="stage1_parse",
                    done=done,
                    total=max(1, total),
                    status="done" if (total > 0 and done >= total) else "running",
                    ok=valid,
                    failed=errs,
                    detail=f"یکتا={valid:,} | خطا={errs:,}",
                    color="blue",
                    workers=max(1, cfg.parse_workers),
                )

            if preparsed_sub_results is not None:
                parse_res = await asyncio.to_thread(
                    ctx.deps.parse_and_export_single_json,
                    cfg,
                    _on_parse,
                    None,
                    effective_dual_core,
                    extra_sub_lines or None,
                    cfg.read_proxy_input_file and cfg.fetch_subscriptions,
                    cfg.read_proxy_input_file,
                    preparsed_extra_results=preparsed_sub_results,
                )
            else:
                parse_res = await asyncio.to_thread(
                    ctx.deps.parse_and_export_single_json,
                    cfg,
                    _on_parse,
                    None,
                    effective_dual_core,
                    extra_sub_lines or None,
                    cfg.read_proxy_input_file and cfg.fetch_subscriptions,
                    cfg.read_proxy_input_file,
                )
            progress.update(
                t_parse,
                total=max(1, parse_res.total_lines),
                completed=parse_res.total_lines,
                info=f"unique={len(parse_res.records):,} dup={parse_res.duplicate_count:,} err={len(parse_res.errors):,}",
            )

        if (
            cfg.read_proxy_input_file
            and not cfg.fetch_subscriptions
            and len(parse_res.records) == 0
            and parse_res.errors
            and all(e.error_category == "subscription_url_not_proxy" for e in parse_res.errors)
        ):
            ctx.dashboard.console.print(
                f"[bold yellow]Hint:[/] '{cfg.input_file}' appears to contain subscription URLs. "
                f"Run with [bold cyan]--sub {cfg.input_file}[/] (or [bold cyan]--fetch-subs[/])."
            )

        ctx.stats.total_lines = parse_res.total_lines
        ctx.stats.duplicate_count = parse_res.duplicate_count
        ctx.stats.parse_error_count = len(parse_res.errors)
        ctx.stats.unique_valid = len(parse_res.records)
        _emit(
            ctx,
            "parse_summary",
            total_lines=parse_res.total_lines,
            unique_valid=len(parse_res.records),
            duplicate_count=parse_res.duplicate_count,
            parse_error_count=len(parse_res.errors),
        )

        await ctx.db.add_parse_errors_bulk(parse_res.errors)
        await ctx.db.flush_all()
        await ctx.db.update_run_stats(ctx.stats, finished=(ctx.args.stage == "convert"))

        if ctx.args.stage == "convert":
            elapsed = time.perf_counter() - ctx.t_start
            ctx.dashboard.print_final_summary(ctx.stats, elapsed, [])
            return 0

        ctx.active_records = parse_res.records
        if ctx.already_scanned:
            before_cnt = len(ctx.active_records)
            ctx.active_records = [r for r in ctx.active_records if r.canonical_hash not in ctx.already_scanned]
            ctx.stats.resumed_skipped = before_cnt - len(ctx.active_records)
            ctx.dashboard.console.print(
                f"[cyan]Resume active:[/] skipped [bold]{ctx.stats.resumed_skipped:,}[/] previously scanned proxies; "
                f"[bold green]{len(ctx.active_records):,}[/] remaining."
            )

        if not ctx.active_records:
            ctx.dashboard.console.print("[yellow]No remaining valid proxies to scan.[/]")
            atomic_write_lines(cfg.verified_working_txt, list(dict.fromkeys(ctx.resumed_healthy_uris)), preserve_nonempty_if_empty=False)
            if ctx.resumed_unverified_uris:
                atomic_write_lines(cfg.unverified_64kb_txt, list(dict.fromkeys(ctx.resumed_unverified_uris)))
            elif cfg.unverified_64kb_txt.exists():
                cfg.unverified_64kb_txt.unlink(missing_ok=True)
            if ctx.resumed_dpi_cut_uris:
                atomic_write_lines(cfg.dpi_cut_txt, list(dict.fromkeys(ctx.resumed_dpi_cut_uris)))
            elif cfg.dpi_cut_txt.exists():
                cfg.dpi_cut_txt.unlink(missing_ok=True)
            if cfg.finalmask_ready_json.exists():
                cfg.finalmask_ready_json.unlink(missing_ok=True)
            ctx.wrote_final_outputs = True
            await ctx.db.update_run_stats(ctx.stats, finished=True)
            if cfg.sqlite_retain_runs > 0:
                await ctx.db.prune_old_runs(cfg.sqlite_retain_runs)
            ctx.checkpoint_mgr.clear()
            return 0

        if cfg.enable_smart_order:
            ctx.active_records, (t0_cnt, t1_cnt, t2_cnt) = apply_smart_history_order(ctx.active_records, ctx.history_stats)
            ctx.dashboard.console.print(
                f"[cyan]Smart History Order (--smart-order):[/] "
                f"prev_healthy=[bold green]{t0_cnt:,}[/] | new=[bold cyan]{t1_cnt:,}[/] | prev_failed=[dim]{t2_cnt:,}[/]"
            )

        ctx.cp_state.all_proxies_json_size = (
            cfg.single_json_path.stat().st_size if cfg.single_json_path.exists() else 0
        )
        ctx.cp_state.all_proxies_json_sha256 = compute_file_sha256(cfg.single_json_path)
        await sync_checkpoint(ctx, mark_stage="stage1_parsed", save_records=True)
    else:
        ctx.dashboard.console.print(
            f"[dim]Checkpoint: Skipped Stage 1 (Parse) — restored {len(ctx.active_records):,} parsed records.[/]"
        )

    ctx.records_by_hash = {r.canonical_hash: r for r in ctx.active_records}
    if ctx.resuming_checkpoint:
        _restore_resumed_source_lists(ctx)
    return None


def _restore_resumed_source_lists(ctx: ScanContext) -> None:
    """بازسازی لیست منابع سالم قبلی و فیلدهای runtime_* (CleanCF / FinalMask) هنگام Resume (رفع BUG-V31-03)."""
    _require_ctx_fields(ctx, "cp_state")
    seen_dh: set[str] = set()
    seen_uh: set[str] = set()
    for h_key in ctx.cp_state.direct_healthy_hashes:
        if h_key in ctx.records_by_hash and h_key not in seen_dh:
            ctx.direct_healthy_sources.append(ctx.records_by_hash[h_key])
            seen_dh.add(h_key)
    for h_key in ctx.cp_state.upstream_healthy_hashes:
        if h_key in ctx.records_by_hash and h_key not in seen_uh:
            ctx.upstream_healthy_sources.append(ctx.records_by_hash[h_key])
            seen_uh.add(h_key)

    # رفع BUG-V31-03: استفاده از تابع واحد restore_runtime_overrides_from_healthy (پارس صحیح tcp_frag:/udp_noise:/clean_cf:)
    restore_runtime_overrides_from_healthy(ctx.records_by_hash, ctx.all_healthy, DEFAULT_DPI_PROFILES)

    for h_rec in ctx.all_healthy:
        r_obj = ctx.records_by_hash.get(h_rec.canonical_hash)
        if r_obj is None:
            continue
        if h_rec.scan_route == ScanRoute.PROXY.value:
            if h_rec.canonical_hash not in seen_uh:
                ctx.upstream_healthy_sources.append(r_obj)
                seen_uh.add(h_rec.canonical_hash)
        elif h_rec.canonical_hash not in seen_dh:
            ctx.direct_healthy_sources.append(r_obj)
            seen_dh.add(h_rec.canonical_hash)


async def run_stage0_preflight(ctx: ScanContext) -> None:
    """مرحله ۰: کالیبراسیون ISP Auto-Tuner (سلامت DoH + FinalMask) و کشف آی‌پی تمیز کلودفلر."""
    _require_ctx_fields(ctx, "cp_state", "live_exporter")
    cfg = ctx.config
    ctx.live_exporter.open()
    ctx.auto_tuner.start()
    if ctx.port_pool is None:
        ctx.port_pool = PortPool(cfg.core_port_range_start, cfg.core_port_range_end)

    upstream_only_mode = ctx.upstream is not None and cfg.upstream_mode == "only"

    _emit(ctx, "stage", stage="stage0_preflight", label="مرحله ۰: کالیبراسیون ISP Auto-Tuner و آی‌پی تمیز کلودفلر")
    if not ctx.cp_state.has_stage("stage0_preflight"):
        preflight_task: asyncio.Task | None = ctx.preflight_task
        cf_task: asyncio.Task | None = ctx.cf_task
        ctx.preflight_task = None
        ctx.cf_task = None
        try:
            if cfg.enable_isp_preflight:
                _emit_track(ctx, "s0_isp", label="🧭 مرحله ۰a: کالیبراسیون ISP و DoH", stage="stage0_preflight", done=0, total=1, status="running", detail="در حال تست DoH/FinalMask...", color="purple")
                if preflight_task is None:
                    ctx.dashboard.console.print("[cyan]Stage 0: Running ISP Auto-Tuner (DoH health + FinalMask calibration)...[/]")
                    preflight_task = asyncio.create_task(
                        ctx.deps.run_isp_preflight(cfg, ctx.xray_ver, ctx.port_pool, upstream=ctx.upstream)
                    )
                else:
                    ctx.dashboard.console.print("[cyan]Stage 0: Collecting pre-warmed ISP Auto-Tuner & CleanCF results...[/]")
            if cfg.enable_clean_cf_revival and not upstream_only_mode:
                _emit_track(ctx, "s0_cf", label="☁️ مرحله ۰b: کشف آی‌پی تمیز کلودفلر", stage="stage0_preflight", done=0, total=max(1, cfg.clean_cf_target_count), status="running", detail="در حال اسکن رنج‌های CF...", color="cyan")
                if cf_task is None:
                    cf_kw: dict[str, object] = {
                        "clean_ip_file": cfg.clean_cf_ips_file,
                        "target_count": cfg.clean_cf_target_count,
                        "sample_size": cfg.clean_cf_sample_size,
                    }
                    if getattr(cfg, "cf_scan_mode", "normal") != "normal":
                        cf_kw["scan_mode"] = cfg.cf_scan_mode
                    cf_task = asyncio.create_task(ctx.deps.find_clean_cloudflare_ips(**cf_kw))

            if preflight_task is not None:
                try:
                    preflight = await preflight_task
                    if preflight.xray_version_warning:
                        ctx.dashboard.console.print(f"[bold red]{preflight.xray_version_warning}[/]")
                    ctx.working_doh_endpoints = preflight.working_doh_endpoints
                    ctx.selected_dpi_profile = preflight.selected_dpi_profile
                    if getattr(cfg, "enable_dpi_grid_scan", False) and cfg.enable_finalmask_rescue and cfg.xray_bin.exists():
                        from utils.isp_tuner import run_fragment_grid_scan
                        grid_rep = await run_fragment_grid_scan(
                            cfg, ctx.port_pool, db=ctx.db, isp_key="default_isp"
                        )
                        if grid_rep.best_ok_count > 0:
                            ctx.selected_dpi_profile = grid_rep.best_profile
                            ctx.dashboard.console.print(
                                f"[cyan]ISP Fragment Grid ({'cache' if grid_rep.from_cache else f'{grid_rep.tested_count} tested'}):[/] "
                                f"{grid_rep.best_profile.name} ({grid_rep.best_ms or 0:.0f}ms)"
                            )
                    dpi_ms_txt = f"{preflight.dpi_profile_ms:.0f}ms" if preflight.dpi_profile_ms is not None else "fallback"
                    ctx.dashboard.console.print(
                        f"[dim]ISP Pre-Flight: live DoH={len(ctx.working_doh_endpoints)}/{len(cfg.doh_endpoints)} "
                        f"| Best FinalMask={ctx.selected_dpi_profile.name} ({dpi_ms_txt})[/]"
                    )
                    _emit_track(ctx, "s0_isp", label="🧭 مرحله ۰a: کالیبراسیون ISP و DoH", stage="stage0_preflight", done=1, total=1, status="done", ok=len(ctx.working_doh_endpoints), detail=f"DoH={len(ctx.working_doh_endpoints)} | FM={ctx.selected_dpi_profile.name}", color="purple")
                except asyncio.CancelledError:
                    raise
                except Exception as pf_exc:
                    _LOG.warning("Stage 0 ISP preflight failed (falling back to defaults): %s", pf_exc)
                    ctx.dashboard.console.print(f"[yellow]Stage 0 ISP Pre-Flight skipped due to error:[/] {pf_exc}")

            if cf_task is not None:
                try:
                    ctx.clean_cf_endpoints = await cf_task
                    _emit_track(ctx, "s0_cf", label="☁️ مرحله ۰b: کشف آی‌پی تمیز کلودفلر", stage="stage0_preflight", done=max(1, len(ctx.clean_cf_endpoints)), total=max(1, cfg.clean_cf_target_count), status="done", ok=len(ctx.clean_cf_endpoints), detail=f"{len(ctx.clean_cf_endpoints)} آی‌پی تمیز یافت شد", color="cyan")
                    if ctx.clean_cf_endpoints:
                        best_cf = ", ".join(f"{e.ip}:{e.port}({e.latency_ms:.0f}ms)" for e in ctx.clean_cf_endpoints[:3])
                        ctx.dashboard.console.print(f"[green]Clean Cloudflare IPs found ({len(ctx.clean_cf_endpoints)}):[/] {best_cf}")
                    else:
                        ctx.dashboard.console.print("[dim]No reachable clean Cloudflare IPs found on this ISP; Layer 2 CleanCF will be skipped.[/]")
                except asyncio.CancelledError:
                    raise
                except Exception as cf_exc:
                    _LOG.warning("Stage 0 CleanCF discovery failed (Layer 2 will be skipped): %s", cf_exc)
                    ctx.clean_cf_endpoints = []
                    ctx.dashboard.console.print(f"[yellow]Stage 0 CleanCF skipped due to error:[/] {cf_exc}")
        except BaseException:
            for t_s0 in (preflight_task, cf_task):
                if t_s0 is not None and not t_s0.done():
                    t_s0.cancel()
            pending_s0 = [t_s0 for t_s0 in (preflight_task, cf_task) if t_s0 is not None]
            if pending_s0:
                await asyncio.gather(*pending_s0, return_exceptions=True)
            raise

        if bool(getattr(cfg, "enable_dpi_genome_auto_apply", True)) and cfg.enable_finalmask_rescue:
            try:
                from utils.dpi_genome import decode_isp_dna, load_isp_dna_recipe
                dna_doc = await asyncio.to_thread(load_isp_dna_recipe, cfg.output_dir, isp_key=ctx.isp_profile_key or "default")
                if dna_doc and dna_doc.get("dna_recipe"):
                    _, win_g = decode_isp_dna(str(dna_doc["dna_recipe"]))
                    ctx.selected_dpi_profile = win_g.to_dpi_profile()
                    ctx.dashboard.console.print(f"[bold magenta]ISP DNA Genome Applied (v87):[/] {dna_doc['dna_recipe']}")
            except Exception as dna_exc:
                _LOG.warning("ISP DNA genome auto-apply skipped safely: %s", dna_exc)
        ctx.cp_state.working_doh_endpoints = list(ctx.working_doh_endpoints)
        ctx.cp_state.selected_dpi_profile_name = ctx.selected_dpi_profile.name
        ctx.cp_state.set_clean_cf_endpoints(ctx.clean_cf_endpoints)
        _emit(ctx, "progress", stage="stage0_preflight", done=1, total=1, remaining=0)
        await sync_checkpoint(ctx, mark_stage="stage0_preflight")
    else:
        if ctx.cp_state.working_doh_endpoints:
            ctx.working_doh_endpoints = tuple(ctx.cp_state.working_doh_endpoints)
        if ctx.cp_state.selected_dpi_profile_name:
            for prof in DEFAULT_DPI_PROFILES:
                if prof.name == ctx.cp_state.selected_dpi_profile_name:
                    ctx.selected_dpi_profile = prof
                    break
        ctx.clean_cf_endpoints = ctx.cp_state.restore_clean_cf_endpoints()
        ctx.dashboard.console.print(
            f"[dim]Checkpoint: Skipped Stage 0 (Preflight) — DoH={len(ctx.working_doh_endpoints)}, "
            f"FinalMask={ctx.selected_dpi_profile.name}, CleanCF={len(ctx.clean_cf_endpoints)}.[/]"
        )



async def _invoke_dns_precheck(
    ctx: ScanContext,
    records: list[ProxyRecord],
    on_dns: object,
    *,
    cached_dns: dict[str, tuple],
    on_records_ready: object = None,
) -> object:
    """فراخوانی ایمن run_dns_precheck با پشتیبانی خودکار از استریم موازی (حتی در تست‌های دارای Spy)."""
    fn = ctx.deps.run_dns_precheck
    kwargs: dict[str, object] = {
        "upstream": ctx.upstream,
        "cached_dns": cached_dns,
        "doh_endpoints_override": ctx.working_doh_endpoints,
    }
    supports_stream = False
    if on_records_ready is not None:
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            if "on_records_ready" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
                kwargs["on_records_ready"] = on_records_ready
                supports_stream = True
        except (TypeError, ValueError):
            supports_stream = False

    dns_res = await fn(records, ctx.config, on_dns, **kwargs)
    if on_records_ready is not None and not supports_stream and getattr(dns_res, "passed_records", None):
        r_cb = on_records_ready(list(dns_res.passed_records))  # type: ignore[operator]
        if inspect.isawaitable(r_cb):
            await r_cb
    return dns_res


async def _finalize_dns_results(
    ctx: ScanContext,
    dns_res: object,
    *,
    mark_and_sync: bool = True,
    parallel: bool = False,
) -> None:
    """ثبت کش SQLite دامنه‌های تازه، خطاهای قطعی NXDOMAIN، آمار و وضعیت Checkpoint مرحله ۲."""
    _require_ctx_fields(ctx, "cp_state", "stats")
    newly = getattr(dns_res, "newly_resolved", None)
    if newly:
        await ctx.db.save_dns_cache_bulk(newly)
    ctx.stats.dns_cache_hits = int(getattr(dns_res, "cache_hits", 0) or 0)
    passed = list(getattr(dns_res, "passed_records", ()) or ())
    ctx.stats.dns_passed = len(passed)
    fails = list(getattr(dns_res, "failures", ()) or ())
    if fails:
        await ctx.db.add_failures_bulk(fails)
    await ctx.db.flush_all()

    ctx.dns_passed_records = passed
    ctx.cp_state.dns_passed_hashes = [r.canonical_hash for r in ctx.dns_passed_records]
    ctx.deferred_streaming_dns = False
    _emit(
        ctx,
        "dns_progress",
        active=False,
        parallel=parallel,
        done=int(getattr(dns_res, "unique_domains", 0) or 0),
        total=int(getattr(dns_res, "unique_domains", 0) or 0),
        resolved=int(getattr(dns_res, "resolved_domains", 0) or 0),
        nxdomain=int(getattr(dns_res, "nxdomain_domains", 0) or 0),
        cache_hits=ctx.stats.dns_cache_hits,
    )
    if mark_and_sync:
        await sync_checkpoint(ctx, mark_stage="stage2_dns", save_records=True)
    else:
        ctx.cp_state.mark_stage_done("stage2_dns")

async def run_stage2_dns_and_init_scanner(ctx: ScanContext) -> int | None:
    """مرحله ۲: حل نام دامنه‌ها با DoH + کش ماندگار SQLite، کشف IP عمومی میزبان و ساخت HealthScanner."""
    _require_ctx_fields(ctx, "cp_state", "stats")
    _require_ctx_fields(ctx, "live_exporter", "port_pool")
    cfg = ctx.config

    if cfg.reject_host_ip and ctx.host_ip_task is None:
        ctx.host_ip_task = asyncio.create_task(
            ctx.deps.detect_host_public_ips(cfg.host_ip_timeout_sec, upstream=ctx.upstream)
        )

    async def _get_dns_cache() -> dict[str, tuple]:
        if ctx.dns_cache_task is not None:
            t_dc = ctx.dns_cache_task
            ctx.dns_cache_task = None
            return await t_dc
        return await ctx.db.load_dns_cache(cfg.dns_cache_ttl_hours)

    if (
        bool(getattr(cfg, "enable_isp_profile_prioritize", True))
        and ctx.active_records
        and not ctx.cp_state.has_stage("stage2_dns")
    ):
        try:
            from utils.isp_survival_profiler import infer_isp_profile_key, load_isp_survival_profile, prioritize_records_by_isp_profile
            if bool(getattr(cfg, "enable_multi_isp_profiles", True)):
                ctx.isp_profile_key = infer_isp_profile_key(ctx.host_ips)
            prev_isp_prof = await asyncio.to_thread(
                load_isp_survival_profile, cfg.output_dir, isp_key=ctx.isp_profile_key
            )
            if prev_isp_prof:
                ctx.active_records, isp_boosted = await asyncio.to_thread(
                    prioritize_records_by_isp_profile, ctx.active_records, prev_isp_prof
                )
                if isp_boosted > 0:
                    ctx.dashboard.console.print(
                        f"[cyan]ISP Survival Profiler Prioritization:[/] boosted {isp_boosted:,}/{len(ctx.active_records):,} "
                        f"high-survival combos to front of queue."
                    )
        except Exception as isp_pr_exc:
            _LOG.warning("ISP profile prioritization skipped safely: %s", isp_pr_exc)

    upstream_only_branch = ctx.upstream is not None and cfg.upstream_mode == "only"
    can_parallel_dns = (
        cfg.enable_streaming
        and cfg.enable_parallel_dns
        and not ctx.cp_state.has_stage("stage2_dns")
        and len(ctx.active_records) > 0
        and (
            (upstream_only_branch and not ctx.cp_state.has_stage("branch_a_p1"))
            or (not upstream_only_branch and not ctx.cp_state.has_stage("stage3_tcp_l1"))
        )
    )

    if can_parallel_dns:
        ctx.cached_dns = await _get_dns_cache()
        ctx.deferred_streaming_dns = True
        ctx.dns_passed_records = list(ctx.active_records)
        _emit(ctx, "dns_progress", active=True, parallel=True, done=0, total=len(ctx.active_records), resolved=0, nxdomain=0, cache_hits=0)
        ctx.dashboard.console.print(
            "[bold cyan]Parallel Streaming DNS Enabled:[/] resolving domains concurrently alongside TCP precheck & proxy scan (0s wait)."
        )
    elif not ctx.cp_state.has_stage("stage2_dns"):
        _emit(ctx, "stage", stage="stage2_dns", label="مرحله ۲: حل نام دامنه (DoH + کش SQLite)")
        cached_dns = await _get_dns_cache()
        dns_label = f"Stage 2: DNS ({cfg.dns_mode.upper()}" + (
            " via Proxy)" if (ctx.upstream and cfg.dns_use_upstream and cfg.dns_mode != "udp") else ")"
        )
        with ctx.dashboard.create_progress() as progress:
            t_dns = progress.add_task(dns_label, total=100, info="loading cache...")

            def _on_dns(done: int, total: int, ok: int, dead: int) -> None:
                progress.update(t_dns, total=max(1, total), completed=done, info=f"resolved={ok:,} nx={dead:,}")
                _emit(ctx, "progress", stage="stage2_dns", done=done, total=max(1, total), failed=dead, remaining=max(0, total - done))
                _emit(ctx, "dns_progress", active=True, parallel=False, done=done, total=max(1, total), resolved=ok, nxdomain=dead)

            dns_res = await _invoke_dns_precheck(ctx, ctx.active_records, _on_dns, cached_dns=cached_dns)
            progress.update(
                t_dns,
                total=max(1, dns_res.unique_domains),
                completed=dns_res.unique_domains,
                info=(
                    f"cache={dns_res.cache_hits:,} ok={dns_res.resolved_domains:,} "
                    f"nx={dns_res.nxdomain_domains:,} poison={dns_res.poisoned_detected:,}"
                ),
            )

        await _finalize_dns_results(ctx, dns_res, mark_and_sync=True, parallel=False)
    else:
        ctx.dns_passed_records = [
            ctx.records_by_hash[h] for h in ctx.cp_state.dns_passed_hashes if h in ctx.records_by_hash
        ]
        if not ctx.dns_passed_records and ctx.active_records:
            ctx.dns_passed_records = list(ctx.active_records)
        ctx.dashboard.console.print(
            f"[dim]Checkpoint: Skipped Stage 2 (DNS) — restored {len(ctx.dns_passed_records):,} DNS-passed proxies.[/]"
        )

    ctx.host_ips = await ctx.host_ip_task if ctx.host_ip_task is not None else frozenset()
    if ctx.host_ips:
        ctx.dashboard.console.print(f"[dim]Anti-leak guard active for host/upstream IP(s): {', '.join(sorted(ctx.host_ips))}[/]")
    elif cfg.reject_host_ip:
        ctx.stats.leak_guard_active = False
        ctx.dashboard.console.print(
            "[bold yellow]Warning:[/] Could not detect host public IP for anti-leak guard (rows will be marked leak_guard_off=True)."
        )
        if cfg.strict_anti_leak:
            ctx.dashboard.console.print("[bold red]Aborting scan because --strict-anti-leak is enabled.[/]")
            await ctx.db.update_run_stats(ctx.stats, finished=True)
            ctx.checkpoint_mgr.clear()
            return 1

    if ctx.ip_analyzer is None:
        def _on_ip_analyzed(ip_addr: str, rep: object) -> None:
            _emit(ctx, "ip_analyzed", **_serialize_ip_report_for_bus(ip_addr, rep))

        ctx.ip_analyzer = _resolve_stages_override("RealtimeIpQualityAnalyzer", RealtimeIpQualityAnalyzer)(
            cfg,
            ctx.db,
            upstream=ctx.upstream,
            on_analyzed=_on_ip_analyzed if ctx.event_bus is not None else None,
        )
    if ctx.ip_analyzer.enabled:
        if ctx.ip_analyzer_start_task is not None:
            t_ips = ctx.ip_analyzer_start_task
            ctx.ip_analyzer_start_task = None
            await t_ips
        else:
            await ctx.ip_analyzer.start()
        if ctx.ip_analyzer.cache_load_failed:
            ctx.dashboard.console.print(
                "[bold yellow]Warning:[/] Could not preload SQLite ip_intelligence cache; previously checked IPs may be re-queried."
            )
        provs_lbl = "+".join(ctx.ip_analyzer.enabled_providers)
        ctx.dashboard.console.print(
            f"[bold cyan]Real-Time Multi-Provider IP Analyzer Active:[/] [{provs_lbl}] ({len(ctx.ip_analyzer.enabled_providers)}/4) | "
            f"cached={ctx.ip_analyzer.analyzed_count:,} | min_score={cfg.ip_quality_min_clean_score}/100"
        )
        for prev_h in ctx.all_healthy:
            if prev_h.clean_score is None:
                prev_rep = ctx.ip_analyzer.submit(prev_h.canonical_hash, prev_h.exit_ipv4, record=prev_h)
                if prev_rep is not None:
                    apply_ip_report_to_healthy(prev_h, prev_rep)

    ctx.xray_runner = ctx.deps.xray_runner_cls(cfg)
    ctx.sb_runner = ctx.deps.singbox_runner_cls(cfg)
    live_healthy_seen: set[str] = {h.canonical_hash for h in ctx.all_healthy}

    def _early_stop_check() -> tuple[bool, str]:
        if ctx.early_stop_triggered:
            return True, ctx.early_stop_reason
        t_h = int(getattr(cfg, "target_healthy_count", 0) or 0)
        if t_h > 0 and len(live_healthy_seen) >= t_h:
            ctx.early_stop_triggered = True
            ctx.early_stop_reason = f"target_healthy_reached({len(live_healthy_seen)}/{t_h})"
            return True, ctx.early_stop_reason
        return ctx.check_early_stop()

    def _on_live_healthy_all(rec: HealthyProxyRecord, jp: object = None) -> None:
        if rec.raw_uri in ctx.uri_to_sub_url and not rec.sub_source_url:
            rec.sub_source_url = ctx.uri_to_sub_url[rec.raw_uri]
        live_healthy_seen.add(rec.canonical_hash)
        if cfg.show_live_healthy:
            ctx.dashboard.print_live_healthy(rec, jp)
        if ctx.event_bus is not None:
            _emit(ctx, "healthy", **_serialize_healthy_for_bus(rec))
            if rec.clean_score is not None and ctx.ip_analyzer is not None:
                c_rep = ctx.ip_analyzer.get_report(rec.exit_ipv4)
                if c_rep is not None:
                    _emit(ctx, "ip_analyzed", **_serialize_ip_report_for_bus(rec.exit_ipv4, c_rep))

    if getattr(cfg, "enable_resident_pool", False):
        from cores.resident_pool import ResidentCorePool
        ctx.resident_pool = ResidentCorePool(cfg, ctx.port_pool, ctx.xray_runner, ctx.sb_runner)
        if await ctx.resident_pool.start(pool_size=min(4, max(1, cfg.xray_instances // 2))):
            ctx.stats.resident_pool_used = True
            ctx.dashboard.console.print("[cyan]Resident Core Pool Active:[/] pre-allocated resident core slots ready.")

    ctx.scanner = HealthScanner(
        cfg,
        ctx.db,
        ctx.live_exporter,
        ctx.port_pool,
        ctx.xray_runner,
        ctx.sb_runner,
        host_ips=ctx.host_ips,
        auto_tuner=ctx.auto_tuner,
        on_healthy_callback=_on_live_healthy_all,
        ip_analyzer=ctx.ip_analyzer,
        stop_check=_early_stop_check if (cfg.target_healthy_count > 0 or cfg.target_clean_count > 0) else None,
        resident_pool=ctx.resident_pool,
    )
    ctx.scanner.set_doh_servers(ctx.working_doh_endpoints)
    ctx.rescue_engine = ctx.deps.rescue_engine_cls(cfg, ctx.scanner, ctx.sb_runner, db=ctx.db)
    ctx.in_batch_post = cfg.speedtest_top_n == 0 and (cfg.enable_warm_ping or cfg.enable_anti_dpi_cut_check)
    return None
