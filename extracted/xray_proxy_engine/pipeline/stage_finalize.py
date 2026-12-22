"""Pipeline Post-Check, Multi-Format Export & Finalization Stages.

Extracted from pipeline/stages.py for focused separation of post-scan verification,
parallel bundle generation, DB reliability finalization, and summary reporting.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

from models.schemas import FailureStage, HealthyProxyRecord, ProxyRecord, ScanRoute, build_failure_record
from pipeline.checkpoint_sync import sync_checkpoint
from pipeline.context import ScanContext, classify_healthy_outputs
from pipeline.stage_helpers import (
    _emit,
    _emit_track,
    _require_ctx_fields,
    _serialize_healthy_for_bus,
)
from utils import json_compat as orjson
from utils.async_helpers import gather_or_cancel
from utils.cdn_detector import annotate_cdn_on_healthy
from utils.io_helpers import atomic_write_bytes, atomic_write_lines, get_logger
from utils.ip_intelligence import apply_ip_report_to_healthy
from utils.upstream import UpstreamProxy

_LOG = get_logger("pipeline.stage_finalize")


async def run_stage_post_check(ctx: ScanContext) -> None:
    """مرحله پس‌آزمون مستقل Warm Ping + ۶۴KB (با رد کردن مواردی که درون دسته تست شده‌اند)."""
    _require_ctx_fields(ctx, "cp_state")
    _emit(ctx, "stage", stage="stage_post_check", label="پس‌آزمون Warm Ping و تست ۶۴KB ضدقطع DPI")
    cfg = ctx.config
    if ctx.cp_state.has_stage("stage_post_check"):
        return

    pt_rank = {"trace_http": 0, "ipv4_http": 0, "gate_http": 1, "rescue_https": 2}
    ping_sort_key = {h.canonical_hash: (pt_rank.get(h.ping_type, 3), h.ping_ms) for h in ctx.all_healthy}

    verify_groups: list[tuple[str, list[ProxyRecord], UpstreamProxy | None]] = []
    if ctx.direct_healthy_sources:
        dedup_direct = list({r.canonical_hash: r for r in ctx.direct_healthy_sources}.values())
        verify_groups.append(("Iran-All", dedup_direct, None))
    if ctx.upstream_healthy_sources and ctx.upstream is not None:
        dedup_up = list({r.canonical_hash: r for r in ctx.upstream_healthy_sources}.values())
        verify_groups.append(("Proxy", dedup_up, ctx.upstream))

    prepared_groups: list[tuple[str, list[ProxyRecord], UpstreamProxy | None]] = []
    for grp_label, grp_targets, grp_up in verify_groups:
        if cfg.speedtest_top_n > 0 and len(grp_targets) > cfg.speedtest_top_n:
            grp_targets = sorted(
                grp_targets,
                key=lambda r: ping_sort_key.get(r.canonical_hash, (9, 99999.0)),
            )[: cfg.speedtest_top_n]
            ctx.dashboard.console.print(
                f"[dim]Speedtest top filter ({grp_label}, --speedtest-top {cfg.speedtest_top_n}): "
                f"running Warm Ping & 64KB check on top {len(grp_targets):,} lowest-ping proxies.[/]"
            )
        if ctx.already_post_checked_hashes:
            grp_targets = [r for r in grp_targets if r.canonical_hash not in ctx.already_post_checked_hashes]
        if (cfg.enable_warm_ping or cfg.enable_anti_dpi_cut_check) and grp_targets:
            prepared_groups.append((grp_label, grp_targets, grp_up))

    if prepared_groups:
        # بهینه‌سازی v78: اجرای موازی پس‌آزمون مسیر مستقیم ایران و مسیر Upstream Proxy (دو مسیر مستقل بدون تداخل)
        with ctx.dashboard.create_progress() as progress:
            async def _run_verify_group(g_lbl: str, g_targets: list[ProxyRecord], g_up: UpstreamProxy | None) -> None:
                t_post = progress.add_task(
                    f"Post-Check ({g_lbl}): Warm Ping + 64KB",
                    total=len(g_targets),
                    info="single-spawn verify...",
                )
                trk_id = "post_verify_proxy" if g_up is not None else "post_verify_iran"
                trk_lbl = f"⚡ پس‌آزمون ۶۴KB + Warm Ping ({g_lbl})"
                trk_w = max(4, cfg.anti_dpi_cut_concurrency // (2 if len(prepared_groups) > 1 else 1))

                def _on_post(done: int, total: int, ok: int) -> None:
                    progress.update(t_post, total=max(1, total), completed=done, info=f"ok={ok:,}")
                    _emit_track(
                        ctx,
                        trk_id,
                        label=trk_lbl,
                        stage="stage_post_check",
                        done=done,
                        total=max(1, total),
                        status="done" if (total > 0 and done >= total) else "running",
                        ok=ok,
                        failed=max(0, done - ok),
                        detail=f"تایید ۶۴KB={ok:,}",
                        color="cyan" if g_up is None else "purple",
                        workers=trk_w,
                    )
                    _emit(ctx, "progress", stage="stage_post_check", done=done, total=max(1, total), remaining=max(0, total - done))

                spd_res = await ctx.scanner.measure_post_checks(
                    g_targets,
                    run_warm_ping=cfg.enable_warm_ping,
                    run_anti_dpi=cfg.enable_anti_dpi_cut_check,
                    progress_callback=_on_post,
                    upstream=g_up,
                )
                ctx.all_cut_hashes.update(spd_res.cut_hashes)
                ctx.all_verified_hashes.update(spd_res.passed_hashes)
                ctx.all_slow_hashes.update(spd_res.slow_hashes)
                ctx.all_unconfirmed_cut_hashes.update(spd_res.unconfirmed_cut_hashes)
                ctx.all_indeterminate_hashes.update(spd_res.indeterminate_hashes)
                ctx.already_post_checked_hashes.update(r.canonical_hash for r in g_targets)
                ctx.post_batch_errors += spd_res.batch_errors
                _emit_track(
                    ctx,
                    trk_id,
                    label=trk_lbl,
                    stage="stage_post_check",
                    done=len(g_targets),
                    total=len(g_targets),
                    status="done",
                    ok=len(spd_res.passed_hashes),
                    failed=len(spd_res.cut_hashes),
                    detail=f"ok={len(spd_res.passed_hashes):,} | slow={len(spd_res.slow_hashes):,} | cut={len(spd_res.cut_hashes):,}",
                    color="cyan" if g_up is None else "purple",
                    workers=trk_w,
                )
                progress.update(
                    t_post,
                    completed=len(g_targets),
                    info=(
                        f"warm={spd_res.warm_ping_updated:,} ok={len(spd_res.passed_hashes):,} "
                        f"slow={len(spd_res.slow_hashes):,} cut={len(spd_res.cut_hashes):,}"
                    ),
                )

            await gather_or_cancel(
                [asyncio.create_task(_run_verify_group(gl, gt, gu)) for gl, gt, gu in prepared_groups]
            )
    # فاز ۱ و ۳: بنچمارک واقعی سرعت ترتیبی (concurrency=1) + آپلود + پایداری/Jitter + تست سایت‌محور
    if (cfg.serial_benchmark_top_n > 0 or cfg.site_check_targets or getattr(cfg, "enable_udp_nat_check", False)) and ctx.all_healthy:
        active_for_bench = [h for h in ctx.all_healthy if h.canonical_hash not in ctx.all_cut_hashes]
        src_map = {r.canonical_hash: r for r in (*ctx.direct_healthy_sources, *ctx.upstream_healthy_sources)}
        if active_for_bench and src_map:
            _emit(ctx, "stage", stage="stage_post_check", label="بنچمارک واقعی ترتیبی (تکی) + آپلود + پایداری + سایت‌محور")
            with ctx.dashboard.create_progress() as progress:
                t_bn = progress.add_task(
                    "Serial Benchmark (Top-N, concurrency=1)",
                    total=max(1, min(len(active_for_bench), cfg.serial_benchmark_top_n or 20)),
                    info="running...",
                )

                is_par_su = (cfg.serial_benchmark_top_n <= 0)
                bn_trk_id = "post_sites_udp" if is_par_su else "post_bench"
                bn_trk_lbl = "🔓 آنلاک موازی AI/سایت و UDP NAT" if is_par_su else "🚀 بنچمارک واقعی تکی + آنلاک موازی"
                bn_workers = (2 if cfg.is_android else 4) if is_par_su else 1

                def _on_bn(done_b: int, tot_b: int, info_b: str) -> None:
                    progress.update(t_bn, total=max(1, tot_b), completed=done_b, info=info_b)
                    _emit_track(
                        ctx,
                        bn_trk_id,
                        label=bn_trk_lbl,
                        stage="stage_post_check",
                        done=done_b,
                        total=max(1, tot_b),
                        status="done" if (tot_b > 0 and done_b >= tot_b) else "running",
                        ok=done_b,
                        detail=info_b,
                        color="blue",
                        workers=bn_workers,
                    )
                    _emit(ctx, "progress", stage="stage_post_check", done=done_b, total=max(1, tot_b), remaining=max(0, tot_b - done_b))

                bench_cnt = await ctx.scanner.run_serial_benchmark_and_site_checks(
                    active_for_bench,
                    src_map,
                    top_n=cfg.serial_benchmark_top_n,
                    download_bytes=cfg.serial_benchmark_bytes,
                    timeout_sec=cfg.serial_benchmark_timeout_sec,
                    test_upload=cfg.serial_benchmark_upload,
                    stability_rounds=cfg.stability_rounds,
                    site_targets=cfg.site_check_targets,
                    test_udp_nat=bool(getattr(cfg, "enable_udp_nat_check", False)),
                    upstream=(ctx.upstream if (ctx.upstream is not None and cfg.upstream_mode == "only") else None),
                    progress_callback=_on_bn,
                )
                ctx.stats.serial_benchmarked_count = bench_cnt
                for h_b in active_for_bench:
                    if h_b.real_speed_kbps is not None or h_b.site_unlocks or h_b.nat_type:
                        _emit(ctx, "healthy", **_serialize_healthy_for_bus(h_b))
    do_kyc_post = bool(getattr(cfg, "enable_kyc_audit", False)) and bool(ctx.all_healthy)
    do_sec_post = bool(getattr(cfg, "enable_security_audit", False)) and bool(ctx.all_healthy)
    if do_kyc_post or do_sec_post:
        active_for_audits = [h for h in ctx.all_healthy if h.canonical_hash not in ctx.all_cut_hashes]
        src_map_aud = {r.canonical_hash: r for r in (*ctx.direct_healthy_sources, *ctx.upstream_healthy_sources)}
        top_aud = max(1, int(getattr(cfg, "kyc_audit_top_n", 10) or 10))
        if active_for_audits:
            lbl_aud = (
                "ممیزی هم‌زمان بانکی/KYC و امنیتی درون‌تونل (MITM + DNS + DNSBL/RDAP)"
                if (do_kyc_post and do_sec_post)
                else (
                    "ممیزی رایگان بانکی / KYC (DNSBL + RDAP/BGP/RPKI + GeoIP + Elite + Sticky)"
                    if do_kyc_post
                    else "ممیزی امنیتی درون‌تونل (MITM + تزریق محتوا + نشت DNS)"
                )
            )
            _emit(ctx, "stage", stage="stage_post_check", label=lbl_aud)
            with ctx.dashboard.create_progress() as progress:
                t_kyc = (
                    progress.add_task(
                        f"Free KYC/Banking Audit (Top-{top_aud})",
                        total=max(1, min(len(active_for_audits), top_aud)),
                        info="auditing...",
                    )
                    if do_kyc_post
                    else None
                )
                t_sec = (
                    progress.add_task(
                        f"In-Tunnel Security Audit (Top-{top_aud})",
                        total=max(1, min(len(active_for_audits), top_aud)),
                        info="auditing...",
                    )
                    if (do_sec_post and src_map_aud)
                    else None
                )

                async def _run_kyc_phase() -> list:
                    if not do_kyc_post:
                        return []

                    def _on_kyc(done_k: int, tot_k: int, info_k: str) -> None:
                        if t_kyc is not None:
                            progress.update(t_kyc, total=max(1, tot_k), completed=done_k, info=info_k)
                        _emit_track(ctx, "post_kyc", label="🏦 ممیزی بانکی/KYC رایگان", stage="stage_post_check", done=done_k, total=max(1, tot_k), status="done" if (tot_k > 0 and done_k >= tot_k) else "running", detail=info_k, color="green")
                        _emit(ctx, "progress", stage="stage_post_check", done=done_k, total=max(1, tot_k), remaining=max(0, tot_k - done_k))

                    return await ctx.scanner.run_free_kyc_audit(
                        active_for_audits,
                        src_map_aud,
                        top_n=top_aud,
                        upstream=ctx.upstream,
                        progress_callback=_on_kyc,
                    )

                async def _run_sec_phase() -> list:
                    if not (do_sec_post and src_map_aud):
                        return []

                    def _on_sec(done_s: int, tot_s: int, info_s: str) -> None:
                        if t_sec is not None:
                            progress.update(t_sec, total=max(1, tot_s), completed=done_s, info=info_s)
                        _emit_track(ctx, "post_sec", label="🛡️ ممیزی امنیتی درون‌تونل (MITM/DNS)", stage="stage_post_check", done=done_s, total=max(1, tot_s), status="done" if (tot_s > 0 and done_s >= tot_s) else "running", detail=info_s, color="amber")
                        if not do_kyc_post:
                            _emit(ctx, "progress", stage="stage_post_check", done=done_s, total=max(1, tot_s), remaining=max(0, tot_s - done_s))

                    return await ctx.scanner.run_security_audit_top(
                        active_for_audits,
                        src_map_aud,
                        top_n=top_aud,
                        upstream=(ctx.upstream if (ctx.upstream is not None and cfg.upstream_mode == "only") else None),
                        progress_callback=_on_sec,
                    )

                # اجرای موازی ممیزی KYC و ممیزی امنیتی (هیچ‌کدام وابسته به سرعت خط نیستند؛ پس از پایان بنچمارک تکی)
                audit_results = await gather_or_cancel(
                    [asyncio.create_task(_run_kyc_phase()), asyncio.create_task(_run_sec_phase())]
                )
                kyc_pairs, sec_pairs = audit_results[0], audit_results[1]

            emitted_aud_hashes: set[str] = set()
            if kyc_pairs:
                from scanner.kyc_auditor import export_kyc_audit_outputs
                k_stats = await asyncio.to_thread(export_kyc_audit_outputs, cfg.output_dir, kyc_pairs)
                ctx.stats.kyc_bank_ready_count = k_stats["bank_ready"]
                ctx.dashboard.console.print(
                    f"[bold green]Free KYC/Banking Audit Complete:[/] audited={k_stats['audited']} | "
                    f"Bank-Ready=[bold]{k_stats['bank_ready']}[/] -> {cfg.kyc_bank_ready_txt.name} & {cfg.kyc_audit_report_json.name}"
                )
                for h_k, _rep_k in kyc_pairs:
                    emitted_aud_hashes.add(h_k.canonical_hash)
                    _emit(ctx, "healthy", **_serialize_healthy_for_bus(h_k))
            if sec_pairs:
                clean_s = sum(1 for _, r_s in sec_pairs if r_s.status == "clean")
                risk_s = sum(1 for _, r_s in sec_pairs if r_s.status in {"mitm", "tampered", "dns_leak"})
                ctx.dashboard.console.print(
                    f"[cyan]In-Tunnel Security Audit Complete:[/] audited={len(sec_pairs)} | clean={clean_s} | risks={risk_s}"
                )
                for h_s, _ in sec_pairs:
                    if h_s.canonical_hash not in emitted_aud_hashes:
                        _emit(ctx, "healthy", **_serialize_healthy_for_bus(h_s))
    await sync_checkpoint(ctx, mark_stage="stage_post_check")


def _write_core_output_files(
    ctx: ScanContext,
    verified_uris: list[str],
    unverified_uris: list[str],
    dpi_cut_uris: list[str],
    clean_res_uris: list[str],
    finalmask_ready_outbounds: list[dict],
) -> None:
    """نوشتن اتمیک فایل‌های اصلی خروجی (verified / unverified / dpi_cut / clean_residential / finalmask)."""
    cfg = ctx.config
    atomic_write_lines(cfg.verified_working_txt, verified_uris, preserve_nonempty_if_empty=False)
    for uris_list, path_obj in (
        (unverified_uris, cfg.unverified_64kb_txt),
        (dpi_cut_uris, cfg.dpi_cut_txt),
    ):
        if uris_list:
            atomic_write_lines(path_obj, uris_list)
        elif path_obj.exists():
            path_obj.unlink(missing_ok=True)
    if ctx.ip_analyzer is not None and ctx.ip_analyzer.enabled:
        if clean_res_uris:
            atomic_write_lines(cfg.clean_residential_txt, clean_res_uris)
        elif cfg.clean_residential_txt.exists():
            cfg.clean_residential_txt.unlink(missing_ok=True)
    if finalmask_ready_outbounds:
        atomic_write_bytes(
            cfg.finalmask_ready_json,
            orjson.dumps({"outbounds": finalmask_ready_outbounds}, option=orjson.OPT_INDENT_2),
        )
    elif cfg.finalmask_ready_json.exists():
        cfg.finalmask_ready_json.unlink(missing_ok=True)


async def _export_optional_bundles_parallel(
    ctx: ScanContext,
    healthy_snapshot: list[HealthyProxyRecord],
    active_rel: list[HealthyProxyRecord],
    cut_snapshot: frozenset[str],
) -> tuple[str | None, ...]:
    """اجرای موازی Exporterهای اختیاری (MultiFormat / AntiDetect / SmartChain / WARP) در ThreadPool."""
    cfg = ctx.config

    async def _exp_multi() -> str | None:
        if not (getattr(cfg, "enable_multi_export", True) and healthy_snapshot):
            return None
        try:
            from storage.multi_exporter import MultiFormatExporter
            mexp = MultiFormatExporter(cfg.output_dir)
            exp_info = await asyncio.to_thread(
                mexp.export_all,
                healthy_snapshot,
                cut_hashes=set(cut_snapshot),
                min_clean_score=cfg.ip_quality_min_clean_score,
                routing_mode=getattr(cfg, "export_routing_mode", "iran-smart"),
                block_ads=getattr(cfg, "export_block_ads", True),
            )
            return (
                f"[cyan]Multi-Format Exports Ready ({mexp.exports_dir}):[/] "
                f"Base64={exp_info['verified_count']} | Clash={exp_info['clash_verified_count']} | "
                f"sing-box={exp_info['singbox_verified_count']} | Countries={len(exp_info['countries'])}"
            )
        except Exception as me_exc:
            _LOG.warning("Multi-format export failed safely: %s", me_exc)
            return None

    async def _exp_antidetect() -> str | None:
        if not ((getattr(cfg, "enable_antidetect_export", False) or getattr(cfg, "enable_kyc_audit", False)) and active_rel):
            return None
        try:
            from utils.antidetect_exporter import export_antidetect_bundle
            ad_info = await asyncio.to_thread(
                export_antidetect_bundle,
                cfg.output_dir,
                active_rel,
                gateway_port=int(getattr(cfg, "gateway_port", 10888) or 10888),
            )
            if ad_info["count"] > 0:
                return f"[cyan]Anti-Detect Profiles Exported:[/] {ad_info['count']} profiles (Dolphin/AdsPower/GoLogin)"
        except Exception as ad_exc:
            _LOG.warning("Anti-Detect export failed safely: %s", ad_exc)
        return None

    async def _exp_smart_chain() -> str | None:
        if not (getattr(cfg, "enable_smart_chain", False) and healthy_snapshot):
            return None
        try:
            from utils.smart_chainer import SmartChainExporter
            sc_res = await asyncio.to_thread(
                SmartChainExporter(cfg.output_dir).export,
                healthy_snapshot,
                cut_hashes=set(cut_snapshot),
                min_clean_score=cfg.ip_quality_min_clean_score,
                block_ads=getattr(cfg, "export_block_ads", True),
            )
            if sc_res.pairs_built > 0:
                return (
                    f"[bold cyan]Smart 2-Hop Chains Ready (Iran Entry -> Clean/KYC Exit):[/] "
                    f"xray={sc_res.xray_chains} | sing-box={sc_res.singbox_chains} | clash={sc_res.clash_chains}"
                )
        except Exception as sc_exc:
            _LOG.warning("Smart chain export failed safely: %s", sc_exc)
        return None

    async def _exp_warp_chain() -> str | None:
        if not healthy_snapshot:
            return None
        try:
            from utils.warp_chainer import WarpChainExporter
            from utils.warp_toolkit import ensure_warp_credentials

            w_cfg, w_meta = await ensure_warp_credentials(
                cfg.output_dir,
                settings={
                    "warp_private_key": getattr(cfg, "warp_private_key", ""),
                    "warp_endpoint": getattr(cfg, "warp_endpoint", ""),
                    "warp_reserved": getattr(cfg, "warp_reserved", ""),
                },
                upstream=ctx.upstream,
                need_wireguard=True,
                need_masque=True,
                timeout=12.0,
            )
            exporter = WarpChainExporter(cfg.output_dir)
            all_info = await asyncio.to_thread(
                exporter.export_all_healthy,
                healthy_snapshot,
                w_cfg,
                cut_hashes=set(cut_snapshot),
                routing_mode=str(getattr(cfg, "export_routing_mode", "iran-smart") or "iran-smart"),
                block_ads=bool(getattr(cfg, "export_block_ads", True)),
            )
            await asyncio.to_thread(
                exporter.export_all_warp_before,
                healthy_snapshot,
                w_cfg,
                cut_hashes=set(cut_snapshot),
                routing_mode=str(getattr(cfg, "export_routing_mode", "iran-smart") or "iran-smart"),
                block_ads=bool(getattr(cfg, "export_block_ads", True)),
            )
            if getattr(cfg, "enable_warp_chain", False):
                await asyncio.to_thread(
                    exporter.export,
                    healthy_snapshot,
                    w_cfg,
                    cut_hashes=set(cut_snapshot),
                    min_clean_score=cfg.ip_quality_min_clean_score,
                )
            if all_info.get("candidates", 0) > 0:
                return (
                    f"[cyan]All-Healthy Behind WARP Ready (WG+MASQUE-H2):[/] "
                    f"xray={all_info['xray_auto']} (wg={all_info['xray_auto_wg']}, masque={all_info['xray_auto_masque']}) | "
                    f"sing-box={all_info['singbox_chains']} | clash={all_info['clash_chains']}"
                )
        except Exception as wc_exc:
            _LOG.warning("WARP chain export failed safely: %s", wc_exc)
        return None

    async def _exp_cf_multi_edge() -> str | None:
        if not (bool(getattr(cfg, "enable_cf_multi_edge_failover", True)) and healthy_snapshot):
            return None
        try:
            from utils.cf_cleaner import load_clean_cf_file
            from utils.multi_edge_failover import build_cf_multi_edge_bundle
            edges = list(ctx.clean_cf_endpoints or [])
            if not edges and cfg.clean_cf_ips_file.exists():
                edges = await asyncio.to_thread(load_clean_cf_file, cfg.clean_cf_ips_file)
            if not edges:
                return None
            me_res = await asyncio.to_thread(
                build_cf_multi_edge_bundle,
                healthy_snapshot,
                edges,
                output_dir=cfg.output_dir,
                cut_hashes=set(cut_snapshot),
                max_cf_nodes=int(getattr(cfg, "cf_multi_edge_max_nodes", 12)),
                edges_per_node=int(getattr(cfg, "cf_multi_edge_count", 4)),
                routing_mode=getattr(cfg, "export_routing_mode", "iran-smart"),
                block_ads=getattr(cfg, "export_block_ads", True),
            )
            if me_res.source_cf_nodes > 0:
                return (
                    f"[bold cyan]Multi-Edge CF Failover Ready ({me_res.source_cf_nodes} CF nodes x {me_res.edges_per_node} /24 edges):[/] "
                    f"variants={me_res.total_edge_variants} | xray={me_res.xray_outbounds} | sing-box={me_res.singbox_outbounds} | clash={me_res.clash_proxies}"
                )
        except Exception as me_cf_exc:
            _LOG.warning("Multi-Edge CF failover export failed safely: %s", me_cf_exc)
        return None

    async def _exp_isp_profile() -> str | None:
        if not bool(getattr(cfg, "enable_isp_survival_profiler", True)):
            return None
        try:
            from utils.isp_survival_profiler import build_isp_survival_profile, save_isp_survival_profile
            fail_rows = await ctx.db.load_failure_summary_rows_for_run(ctx.run_id)
            if ctx.pending_fail_records_by_hash:
                fail_rows.extend(list(ctx.pending_fail_records_by_hash.values()))
            if not healthy_snapshot and not fail_rows:
                return None
            prof = await asyncio.to_thread(
                build_isp_survival_profile,
                healthy_snapshot,
                fail_rows,
                cut_hashes=set(cut_snapshot),
                run_id=ctx.run_id,
            )
            from utils.isp_survival_profiler import infer_isp_profile_key
            eff_isp_k = ctx.isp_profile_key if (ctx.isp_profile_key and ctx.isp_profile_key != "default") else infer_isp_profile_key(ctx.host_ips)
            ctx.isp_profile_key = eff_isp_k
            out_p = await asyncio.to_thread(
                save_isp_survival_profile,
                cfg.output_dir,
                prof,
                isp_key=eff_isp_k if bool(getattr(cfg, "enable_multi_isp_profiles", True)) else "default",
            )
            tot = prof.get("totals") or {}
            top_c = (prof.get("top_combos") or [{}])[0]
            return (
                f"[bold magenta]ISP Survival Scorecard Saved ({out_p.name}):[/] "
                f"survival={tot.get('overall_survival_pct', 0)}% | dpi_cut={tot.get('overall_dpi_cut_pct', 0)}% "
                f"| winner={top_c.get('key', '--')} ({top_c.get('score', 0)}/100)"
            )
        except Exception as isp_exc:
            _LOG.warning("ISP survival profile export failed safely: %s", isp_exc)
        return None

    async def _exp_multi_cdn_failover() -> str | None:
        if not (bool(getattr(cfg, "enable_multi_cdn_edge_failover", True)) and healthy_snapshot and ctx.clean_multi_cdn_endpoints):
            return None
        try:
            from utils.multi_edge_failover import build_multi_cdn_failover_bundles
            m_res = await asyncio.to_thread(
                build_multi_cdn_failover_bundles,
                healthy_snapshot,
                ctx.clean_multi_cdn_endpoints,
                output_dir=cfg.output_dir,
                edges_per_node=int(getattr(cfg, "cf_multi_edge_count", 4)),
                routing_mode=getattr(cfg, "export_routing_mode", "iran-smart"),
                block_ads=getattr(cfg, "export_block_ads", True),
            )
            if m_res.get("source_nodes", 0) > 0:
                return f"[bold cyan]Multi-CDN Failover Ready (v86):[/] nodes={m_res['source_nodes']} | variants={m_res['total_variants']} | CDNs={m_res['by_cdn']}"
        except Exception as mce:
            _LOG.warning("Multi-CDN failover export failed safely: %s", mce)
        return None

    async def _exp_fragment_bundle() -> str | None:
        if not (bool(getattr(cfg, "export_fragment_client_bundle", True)) and healthy_snapshot):
            return None
        try:
            from utils.ech_and_fragment import discover_ech_for_domains, export_fragment_client_bundle
            ech_map: dict[str, str] = {}
            if bool(getattr(cfg, "enable_auto_ech_discovery", False)):
                sni_set = {(h.sni or h.host_header or h.server_host).strip().lower() for h in healthy_snapshot[:25] if h.security == "tls"}
                ech_map = await discover_ech_for_domains(sni_set, upstream=ctx.upstream)
            dp_s = (ctx.selected_dpi_profile.tcp_finalmask or {}).get("settings", {}) if ctx.selected_dpi_profile else {}
            fb_res = await asyncio.to_thread(
                export_fragment_client_bundle,
                healthy_snapshot,
                output_dir=cfg.output_dir,
                fragment_packets=str(dp_s.get("packets") or "tlshello"),
                fragment_length=str(dp_s.get("length") or "40-80"),
                fragment_interval=str(dp_s.get("interval") or "1-5"),
                routing_mode=getattr(cfg, "export_routing_mode", "iran-smart"),
                block_ads=getattr(cfg, "export_block_ads", True),
                ech_by_sni=ech_map,
            )
            if fb_res.source_nodes > 0:
                return f"[bold yellow]Fragment Client Bundle Ready (v86):[/] nodes={fb_res.source_nodes} | xray={fb_res.xray_outbounds} | sing-box={fb_res.singbox_outbounds} | ECH={len(ech_map)}"
        except Exception as fbe:
            _LOG.warning("Fragment client bundle export failed safely: %s", fbe)
        return None

    async def _exp_v87_intelligence() -> str | None:
        msgs: list[str] = []
        eff_isp = ctx.isp_profile_key or "default"
        if bool(getattr(cfg, "enable_edge_harvester", True)) and healthy_snapshot:
            try:
                from utils.edge_harvester import harvest_verified_cdn_edges
                h_rows = await asyncio.to_thread(
                    harvest_verified_cdn_edges, healthy_snapshot, cut_hashes=set(cut_snapshot), isp_key=eff_isp
                )
                if h_rows:
                    saved_n = await ctx.db.upsert_harvested_edges_bulk(h_rows)
                    msgs.append(f"64KB-Edges={saved_n}")
            except Exception as he:
                _LOG.warning("Edge harvester skipped safely: %s", he)
        if bool(getattr(cfg, "enable_circadian_radar", True)):
            try:
                from utils.circadian_radar import build_circadian_heatmap, extract_hourly_telemetry_rows, save_circadian_radar
                f_rows = await ctx.db.load_failure_summary_rows_for_run(ctx.run_id)
                hr_rows = await asyncio.to_thread(
                    extract_hourly_telemetry_rows, healthy_snapshot, f_rows, cut_hashes=set(cut_snapshot), isp_key=eff_isp
                )
                if hr_rows:
                    await ctx.db.upsert_hourly_telemetry_bulk(hr_rows)
                all_t = await ctx.db.load_hourly_telemetry(isp_key=eff_isp)
                hm = await asyncio.to_thread(build_circadian_heatmap, all_t, isp_key=eff_isp)
                await asyncio.to_thread(save_circadian_radar, cfg.output_dir, hm)
                msgs.append(f"Circadian-Peaks={len(hm.get('peak_censorship_hours') or [])}")
            except Exception as ce:
                _LOG.warning("Circadian radar skipped safely: %s", ce)
        if bool(getattr(cfg, "enable_sub_set_cover_report", True)) and ctx.uri_to_sub_urls and active_rel:
            try:
                from utils.sub_optimizer import optimize_subscription_set_cover, save_sub_optimization_report
                s_map: dict[str, set[str]] = {}
                for h_r in active_rel:
                    for su in ctx.uri_to_sub_urls.get(h_r.raw_uri, ()):
                        s_map.setdefault(su, set()).add(h_r.canonical_hash)
                if s_map:
                    sc_rep = await asyncio.to_thread(optimize_subscription_set_cover, s_map)
                    await asyncio.to_thread(save_sub_optimization_report, cfg.output_dir, sc_rep)
                    msgs.append(f"SetCover={sc_rep.minimal_cover_count}/{sc_rep.total_subs}({sc_rep.coverage_pct}%)")
            except Exception as se:
                _LOG.warning("Sub Set-Cover report skipped safely: %s", se)
        return f"[bold magenta]v87 Intelligence Updated:[/] {' | '.join(msgs)}" if msgs else None

    async def _exp_regional_batches() -> str | None:
        if not (bool(getattr(cfg, "enable_regional_batches", True)) and healthy_snapshot):
            return None
        try:
            from utils.regional_batch import (
                build_regional_failover_batches,
                export_regional_failover_batches,
                load_ip_geo_lookup_from_sqlite,
            )
            ip_geo = await asyncio.to_thread(load_ip_geo_lookup_from_sqlite, cfg.db_path)
            eligible_snap = [h for h in healthy_snapshot if h.canonical_hash not in cut_snapshot]
            batches = await asyncio.to_thread(
                build_regional_failover_batches,
                eligible_snap,
                batch_size=int(getattr(cfg, "regional_batch_size", 5) or 5),
                max_batches=int(getattr(cfg, "regional_batch_max_batches", 12) or 12),
                country_code=str(getattr(cfg, "regional_batch_country", "") or ""),
                preferred_region=str(getattr(cfg, "regional_batch_region", "") or ""),
                strategy=str(getattr(cfg, "regional_batch_strategy", "leastPing") or "leastPing"),
                direct_iran_only=bool(getattr(cfg, "regional_batch_direct_iran_only", False)),
                clean_only=bool(getattr(cfg, "regional_batch_clean_only", False)),
                ip_geo_map=ip_geo,
            )
            if not batches:
                return None
            man = await asyncio.to_thread(
                export_regional_failover_batches,
                batches,
                output_dir=cfg.output_dir,
                routing_mode=getattr(cfg, "export_routing_mode", "iran-smart"),
                block_ads=getattr(cfg, "export_block_ads", True),
            )
            top_b = batches[0]
            return (
                f"[bold cyan]Regional Failover Batches Ready (v89):[/] {man['total_batches']} batch(es) | "
                f"primary={top_b.country_flag} {top_b.country_code} ({top_b.primary_region_label}, "
                f"{top_b.total_nodes} nodes, indep={top_b.independence_score}%)"
            )
        except Exception as rb_exc:
            _LOG.warning("Regional failover batch export failed safely: %s", rb_exc)
        return None

    return tuple(await asyncio.gather(_exp_multi(), _exp_antidetect(), _exp_smart_chain(), _exp_warp_chain(), _exp_cf_multi_edge(), _exp_isp_profile(), _exp_multi_cdn_failover(), _exp_fragment_bundle(), _exp_v87_intelligence(), _exp_regional_batches()))


async def _db_finalize_reliability_and_subs(ctx: ScanContext, active_rel: list[HealthyProxyRecord]) -> None:
    """به‌روزرسانی پایداری نودها (node_reliability) و جدول کیفیت ساب‌ها (sub_sources) در SQLite."""
    if active_rel:
        try:
            await ctx.db.record_node_reliability_bulk([(h, True) for h in active_rel])
        except Exception as rel_exc:
            _LOG.warning("Relay/reliability DB update failed safely: %s", rel_exc)
    if ctx.sub_fetch_items:
        try:
            sub_healthy_cnt: dict[str, int] = {}
            sub_clean_cnt: dict[str, int] = {}
            sub_kyc_cnt: dict[str, int] = {}
            sub_pings: dict[str, list[float]] = {}
            use_multi_attr = bool(getattr(ctx.config, "enable_sub_yield_attribution", True))
            for h_rec in active_rel:
                src_urls = list(ctx.uri_to_sub_urls.get(h_rec.raw_uri, ())) if use_multi_attr else []
                fallback_u = h_rec.sub_source_url or ctx.uri_to_sub_url.get(h_rec.raw_uri, "")
                if fallback_u and fallback_u not in src_urls:
                    src_urls.append(fallback_u)
                for s_u in src_urls:
                    sub_healthy_cnt[s_u] = sub_healthy_cnt.get(s_u, 0) + 1
                    sub_pings.setdefault(s_u, []).append(float(h_rec.ping_ms))
                    if h_rec.is_clean_residential:
                        sub_clean_cnt[s_u] = sub_clean_cnt.get(s_u, 0) + 1
                    if h_rec.kyc_grade == "Bank-Ready" or (h_rec.kyc_score is not None and h_rec.kyc_score >= 85):
                        sub_kyc_cnt[s_u] = sub_kyc_cnt.get(s_u, 0) + 1
            lb_entries = [
                {
                    "url": it.url,
                    "ok": it.ok,
                    "status": it.status,
                    "extracted_count": it.proxy_count,
                    "unique_valid_count": it.proxy_count,
                    "healthy_count": sub_healthy_cnt.get(it.url, 0),
                    "clean_count": sub_clean_cnt.get(it.url, 0),
                    "kyc_count": sub_kyc_cnt.get(it.url, 0),
                    "yield_evaluated": True,
                    "avg_ping_ms": round(sum(sub_pings[it.url]) / len(sub_pings[it.url]), 1) if sub_pings.get(it.url) else None,
                    "elapsed_ms": it.elapsed_ms,
                }
                for it in ctx.sub_fetch_items
            ]
            q_thr = int(getattr(ctx.config, "sub_quarantine_zero_streak", 3))
            await ctx.db.upsert_sub_sources_bulk(lb_entries, quarantine_streak_threshold=q_thr)
        except Exception as lb_exc:
            _LOG.warning("Sub leaderboard update failed safely: %s", lb_exc)


async def run_stage_finalize(ctx: ScanContext) -> int:
    """یکتاسازی خروجی نهایی، نوشتن فایل‌های دوسطحی، بستن آمار SQLite و پاک‌سازی Checkpoint."""
    _require_ctx_fields(ctx, "stats", "live_exporter")
    _emit(ctx, "stage", stage="stage_finalize", label="نهایی‌سازی اجماع ۴ سرویسه IP و ذخیره خروجی‌ها")
    cfg = ctx.config

    # بازتلاش یک‌باره به‌روزرسانی‌های پس‌آزمون معوق در SQLite (رفع BUG-02)
    if ctx.deferred_post_updates:
        retry_warm: list[tuple[float, str]] = []
        retry_dpi: list[tuple[float | None, int | None, str, str]] = []
        for w_u, d_u in ctx.deferred_post_updates:
            retry_warm.extend(w_u)
            retry_dpi.extend(d_u)
        ctx.deferred_post_updates.clear()
        try:
            await ctx.db.update_post_check_bulk(retry_warm, retry_dpi)
        except Exception as dp_exc:
            ctx.total_db_write_errors += 1
            _LOG.warning("Deferred post-check DB retry failed: %s", dp_exc)

    if ctx.all_healthy:
        # انتخاب بهترین رکورد برای هر canonical_hash بر اساس کیفیت مسیر (نه آخرین کشف!)
        route_rank_map = {
            ScanRoute.IRAN.value: 0,
            ScanRoute.IRAN_CLEAN_CF.value: 1,
            ScanRoute.IRAN_FRAGMENT.value: 2,
            ScanRoute.IRAN_NOISE.value: 3,
            ScanRoute.PROXY.value: 4,
        }

        def _healthy_rank(h: HealthyProxyRecord) -> tuple[int, int, int, float]:
            if h.dpi_cut_passed is True or h.dpi_status == "ok":
                dpi_tier = 0
            elif h.dpi_cut_passed is False or h.dpi_status == "dpi_cut":
                dpi_tier = 2
            else:
                dpi_tier = 1
            return (dpi_tier, route_rank_map.get(h.scan_route, 9), h.rescue_pass, h.ping_ms)

        best_by_hash: dict[str, HealthyProxyRecord] = {}
        for h_rec in ctx.all_healthy:
            prev_h = best_by_hash.get(h_rec.canonical_hash)
            if prev_h is None or _healthy_rank(h_rec) < _healthy_rank(prev_h):
                best_by_hash[h_rec.canonical_hash] = h_rec
        ctx.all_healthy = list(best_by_hash.values())

    if ctx.ip_analyzer is not None and ctx.ip_analyzer.enabled:
        if ctx.ip_analyzer.pending_count > 0:
            with ctx.dashboard.create_progress() as progress:
                t_ipq = progress.add_task(
                    "IP Cleanliness Analysis (0-100 Score)",
                    total=max(1, ctx.ip_analyzer.unique_submitted_count),
                    info="draining queue...",
                )

                def _on_ipq(done: int, total: int, clean_n: int) -> None:
                    progress.update(t_ipq, total=max(1, total), completed=done, info=f"clean_res={clean_n:,}")
                    _emit_track(ctx, "fin_ip_quality", label="🧼 اجماع ۴ سرویسه کیفیت IP", stage="stage_finalize", done=done, total=max(1, total), status="done" if (total > 0 and done >= total) else "running", ok=clean_n, detail=f"آی‌پی تمیز={clean_n:,}", color="cyan")
                    _emit(ctx, "progress", stage="stage_finalize", done=done, total=max(1, total), clean_ip_count=clean_n, remaining=max(0, total - done))

                await ctx.ip_analyzer.drain(progress_callback=_on_ipq)
        else:
            await ctx.ip_analyzer.drain()

        enriched_cnt = await ctx.ip_analyzer.enrich_healthy_records(ctx.all_healthy)
        ctx.stats.ip_quality_analyzed_count = enriched_cnt
        if ctx.ip_analyzer.halted_reason:
            ctx.dashboard.console.print(
                f"[yellow]IP Cleanliness API halted early:[/] {ctx.ip_analyzer.halted_reason}"
            )
        if ctx.ip_analyzer.db_errors > 0:
            ctx.dashboard.console.print(
                f"[bold yellow]Warning:[/] IP intelligence encountered {ctx.ip_analyzer.db_errors:,} SQLite cache/write error(s)."
            )

    if ctx.all_cut_hashes:
        ctx.live_exporter.remove_proxy_jsons(ctx.all_cut_hashes)
        _emit(ctx, "dpi_cut", hashes=sorted(ctx.all_cut_hashes))
        src_by_h = {r.canonical_hash: r for r in (*ctx.direct_healthy_sources, *ctx.upstream_healthy_sources)}
        route_by_h = {h.canonical_hash: h.scan_route for h in ctx.all_healthy}
        cut_fails = [
            build_failure_record(
                src_by_h[h],
                failure_stage=FailureStage.POST_HANDSHAKE_CUT.value,
                triage_reason="dpi_post_handshake_cut",
                attempts=1,
                last_error="dpi_post_handshake_cut_before_64kb",
                scan_route=route_by_h.get(h, ScanRoute.IRAN.value),
            )
            for h in ctx.all_cut_hashes
            if h in src_by_h
        ]
        if cut_fails:
            await ctx.db.add_failures_bulk(cut_fails)

    ctx.stats.iran_healthy_count = 0
    ctx.stats.clean_cf_rescued_count = 0
    ctx.stats.finalmask_rescued_count = 0
    ctx.stats.proxy_healthy_count = 0
    for h_rec in ctx.all_healthy:
        if h_rec.canonical_hash in ctx.all_cut_hashes:
            continue
        rt = h_rec.scan_route
        if rt == ScanRoute.IRAN.value:
            ctx.stats.iran_healthy_count += 1
        elif rt == ScanRoute.IRAN_CLEAN_CF.value:
            ctx.stats.clean_cf_rescued_count += 1
        elif rt in {ScanRoute.IRAN_FRAGMENT.value, ScanRoute.IRAN_NOISE.value}:
            ctx.stats.finalmask_rescued_count += 1
        elif rt == ScanRoute.PROXY.value:
            ctx.stats.proxy_healthy_count += 1

    verified_uris, unverified_uris, dpi_cut_uris = classify_healthy_outputs(
        ctx.all_healthy,
        all_cut_hashes=ctx.all_cut_hashes,
        all_verified_hashes=ctx.all_verified_hashes,
        enable_anti_dpi_cut_check=cfg.enable_anti_dpi_cut_check,
        resumed_verified_uris=ctx.resumed_healthy_uris,
        resumed_unverified_uris=ctx.resumed_unverified_uris,
        resumed_dpi_cut_uris=ctx.resumed_dpi_cut_uris,
    )

    # برچسب‌گذاری دقیق CDN (پس از دریافت ISP/UsageType) و Relay/Transit پیش از خروجی‌گیری موازی (v84)
    for _h_cdn in ctx.all_healthy:
        annotate_cdn_on_healthy(_h_cdn)
    active_rel = [h for h in ctx.all_healthy if h.canonical_hash not in ctx.all_cut_hashes]
    rel_cnt = 0
    if active_rel:
        try:
            from utils.relay_and_reliability import annotate_relay_records
            rel_cnt = annotate_relay_records(active_rel)
        except Exception as rel_exc:
            _LOG.warning("Relay annotation failed safely: %s", rel_exc)

    clean_res_uris: list[str] = []
    if ctx.ip_analyzer is not None and ctx.ip_analyzer.enabled:
        clean_res_recs = [
            h
            for h in active_rel
            if h.exit_ipv4 != "204_ok_ip_blocked"
            and h.clean_score is not None
            and h.clean_score >= cfg.ip_quality_min_clean_score
            and bool(h.is_clean_residential)
        ]
        clean_res_recs.sort(key=lambda h: (-(h.clean_score or 0), h.ping_ms))
        clean_res_uris = list(
            dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in clean_res_recs if (h.working_uri or h.revived_uri or h.raw_uri))
        )
        ctx.stats.clean_residential_count = len(clean_res_uris)

    finalmask_ready_outbounds = [
        ob for h_fm, ob in ctx.finalmask_ready_by_hash.items() if h_fm not in ctx.all_cut_hashes
    ]
    healthy_snapshot = list(ctx.all_healthy)
    cut_snapshot = frozenset(ctx.all_cut_hashes)

    _emit_track(ctx, "fin_exports", label="📦 خروجی‌گیری موازی (Base64/Clash/sing-box/Chains)", stage="stage_finalize", done=0, total=1, status="running", detail="در حال نوشتن اتمیک فایل‌ها...", color="green")
    exp_core_res, bundle_msgs, _db_fin_res = await asyncio.gather(
        asyncio.to_thread(
            _write_core_output_files,
            ctx, verified_uris, unverified_uris, dpi_cut_uris, clean_res_uris, finalmask_ready_outbounds,
        ),
        _export_optional_bundles_parallel(ctx, healthy_snapshot, active_rel, cut_snapshot),
        _db_finalize_reliability_and_subs(ctx, active_rel),
        return_exceptions=True,
    )
    exp_results = [exp_core_res, *(bundle_msgs if isinstance(bundle_msgs, tuple) else (None, None, None, None))]
    if isinstance(exp_results[0], BaseException):
        raise exp_results[0]
    ctx.wrote_final_outputs = True
    _emit_track(ctx, "fin_exports", label="📦 خروجی‌گیری موازی (Base64/Clash/sing-box/Chains)", stage="stage_finalize", done=1, total=1, status="done", ok=len(verified_uris), detail=f"تاییدشده={len(verified_uris):,}", color="green")

    if clean_res_uris and ctx.ip_analyzer is not None:
        ctx.dashboard.console.print(
            f"[bold cyan]Clean Residential Exported:[/] {len(clean_res_uris):,} proxies "
            f"(score >= {cfg.ip_quality_min_clean_score}/100) -> {cfg.clean_residential_txt} "
            f"[dim](cache={ctx.ip_analyzer.cache_hits:,}, api={ctx.ip_analyzer.api_fetched:,}, err={ctx.ip_analyzer.api_failed:,})[/]"
        )
    if rel_cnt > 0:
        ctx.dashboard.console.print(f"[cyan]Relay/Transit Nodes Detected:[/] {rel_cnt} tunnel nodes annotated")
    for msg_res in exp_results[1:]:
        if isinstance(msg_res, str) and msg_res:
            ctx.dashboard.console.print(msg_res)
    if finalmask_ready_outbounds:
        ctx.dashboard.console.print(
            f"[cyan]Exported {len(finalmask_ready_outbounds):,} ready-to-run FinalMask Xray outbounds ->[/] "
            f"{cfg.finalmask_ready_json}"
        )

    ctx.dashboard.console.print(
        f"[bold green]Tiered Output Ready:[/] verified=[bold]{len(verified_uris):,}[/] ({cfg.verified_working_txt.name}) | "
        f"live_json_dir=[cyan]{cfg.live_json_dir}[/] | "
        f"slow=[cyan]{len(ctx.all_slow_hashes):,}[/] | unconfirmed_cut=[yellow]{len(ctx.all_unconfirmed_cut_hashes):,}[/] | "
        f"unverified_64kb=[yellow]{len(unverified_uris):,}[/] | dpi_cut_saved=[red]{len(ctx.all_cut_hashes):,}[/]"
        + (f" | post_batch_err={ctx.post_batch_errors}" if ctx.post_batch_errors else "")
        + (f" | [bold red]db_write_err={ctx.total_db_write_errors}[/]" if ctx.total_db_write_errors else "")
        + (f" | [yellow]live_write_err={ctx.total_live_write_errors}[/]" if ctx.total_live_write_errors else "")
        + (" | [bold yellow]LEAK_GUARD_OFF[/]" if not ctx.stats.leak_guard_active else "")
    )
    ctx.dashboard.console.print(f"[dim]Final {ctx.auto_tuner.format_detailed_status()}[/]")
    if ctx.total_db_write_errors > 0:
        ctx.dashboard.console.print(
            f"[bold yellow]Warning:[/] Isolated {ctx.total_db_write_errors:,} DB/Live write error(s) during scan; "
            "check disk space or SQLite file permissions."
        )

    await ctx.db.flush_all()
    ctx.stats.final_failed_count = await ctx.db.count_failures_for_run()
    await ctx.db.update_run_stats(ctx.stats, finished=True)
    total_final_healthy = (
        ctx.stats.iran_healthy_count
        + ctx.stats.clean_cf_rescued_count
        + ctx.stats.finalmask_rescued_count
        + ctx.stats.proxy_healthy_count
    )
    total_final_rescued = (
        ctx.stats.rescued_count
        + ctx.stats.clean_cf_rescued_count
        + ctx.stats.finalmask_rescued_count
    )
    _emit(
        ctx,
        "progress",
        stage="stage_finalize",
        done=1,
        total=1,
        remaining=0,
        healthy=total_final_healthy,
        rescued=total_final_rescued,
        failed=ctx.stats.final_failed_count,
        clean_ip_count=ctx.stats.clean_residential_count,
    )
    if cfg.sqlite_retain_runs > 0:
        await ctx.db.prune_old_runs(cfg.sqlite_retain_runs)
    ctx.checkpoint_mgr.clear()

    elapsed_total = time.perf_counter() - ctx.t_start
    final_healthy_display = [h for h in ctx.all_healthy if h.canonical_hash not in ctx.all_cut_hashes]
    ctx.dashboard.print_final_summary(ctx.stats, elapsed_total, final_healthy_display)
    return 0
