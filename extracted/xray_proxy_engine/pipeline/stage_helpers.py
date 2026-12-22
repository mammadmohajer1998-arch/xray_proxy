"""Shared event-bus emitters, context guards, and progress helpers for pipeline stages.

Extracted from pipeline/stages.py to prevent duplication across stage_setup,
stage_branches, and stage_finalize while keeping 100% monkeypatch compatibility.
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any, TypeVar

from models.schemas import HealthyProxyRecord
from pipeline.context import ScanContext
from precheck.tcp_precheck import TcpPreCheckResult

_T = TypeVar("_T")


def _require_ctx_fields(ctx: ScanContext, *names: str) -> None:
    """بررسی صریح مقداردهی فیلدهای حیاتی ScanContext بدون اتکا به assert (ایمن در حالت python -O)."""
    for nm in names:
        if getattr(ctx, nm, None) is None:
            raise RuntimeError(f"ScanContext.{nm} must be initialized before running this stage")


def _resolve_stages_override(attr_name: str, default_obj: _T) -> _T:
    """پشتیبانی شفاف از Monkeypatch تست‌ها روی ماژول نما (pipeline.stages)."""
    mod = sys.modules.get("pipeline.stages")
    if mod is not None and hasattr(mod, attr_name):
        return getattr(mod, attr_name)
    return default_obj


def _emit(ctx: ScanContext, event_type: str, **payload: object) -> None:
    if ctx.event_bus is not None:
        ctx.event_bus.emit(event_type, **payload)


def _emit_track(
    ctx: ScanContext,
    track: str,
    *,
    label: str,
    stage: str,
    done: int,
    total: int,
    status: str = "running",
    ok: int = 0,
    failed: int = 0,
    detail: str = "",
    color: str = "blue",
    workers: int | None = None,
) -> None:
    """ارسال پیشرفت مستقل یک مسیر موازی (Parallel Track) همراه با تعداد Worker و آمار زنده در وب‌پنل (v78)."""
    extra: dict[str, object] = {}
    if workers is not None:
        extra["workers"] = max(1, int(workers))
    _emit(
        ctx,
        "track_progress",
        track=track,
        label=label,
        stage=stage,
        status=status,
        done=int(done),
        total=max(1, int(total)),
        ok=int(ok),
        failed=int(failed),
        detail=detail,
        color=color,
        **extra,
    )


def _serialize_healthy_for_bus(rec: HealthyProxyRecord) -> dict[str, object]:
    return {
        "canonical_hash": rec.canonical_hash,
        "uri": rec.working_uri or rec.revived_uri or rec.raw_uri,
        "raw_uri": rec.raw_uri,
        "protocol": rec.protocol,
        "remark": rec.remark,
        "core": rec.core_engine,
        "scan_route": rec.scan_route,
        "is_cloudflare": bool(rec.is_cloudflare),
        "is_cdn": bool(rec.is_cdn),
        "cdn_type": rec.cdn_type or ("Cloudflare" if rec.is_cloudflare else "Direct"),
        "exit_ipv4": rec.exit_ipv4,
        "country_code": rec.country_code,
        "country_name": rec.country_name,
        "colo": rec.colo,
        "ping_ms": round(float(rec.ping_ms or 0.0), 1),
        "tcp_ms": None if rec.tcp_ms is None else round(float(rec.tcp_ms), 1),
        "warm_ping_ms": None if rec.warm_ping_ms is None else round(float(rec.warm_ping_ms), 1),
        "speed_kbps": None if rec.speed_kbps is None else round(float(rec.speed_kbps), 1),
        "dpi_status": rec.dpi_status or ("ok" if rec.dpi_cut_passed else ""),
        "dpi_profile": rec.dpi_profile,
        "rescue_pass": rec.rescue_pass,
        "clean_score": rec.clean_score,
        "clean_grade": rec.clean_grade,
        "is_clean_residential": rec.is_clean_residential,
        "ip_consensus_summary": rec.ip_consensus_summary,
        "real_speed_kbps": None if rec.real_speed_kbps is None else round(float(rec.real_speed_kbps), 1),
        "upload_ok": rec.upload_ok,
        "jitter_ms": None if rec.jitter_ms is None else round(float(rec.jitter_ms), 1),
        "stability_score": rec.stability_score,
        "site_unlocks": rec.site_unlocks,
        "udp_ok": rec.udp_ok,
        "nat_type": rec.nat_type,
        "kyc_score": rec.kyc_score,
        "kyc_grade": rec.kyc_grade,
        "kyc_timezone": rec.kyc_timezone,
        "kyc_flags": rec.kyc_flags,
        "kyc_summary": rec.kyc_summary,
        "entry_country": rec.entry_country,
        "is_relay": rec.is_relay,
        "uptime_pct": rec.uptime_pct,
        "alive_streak": rec.alive_streak,
        "ip_churn_count": rec.ip_churn_count,
        "security_status": rec.security_status,
    }


def _serialize_ip_report_for_bus(ip_addr: str, rep: object) -> dict[str, object]:
    ps_raw = getattr(rep, "provider_scores", None)
    ps = ps_raw if isinstance(ps_raw, dict) else {}
    return {
        "ip": ip_addr,
        "country_code": getattr(rep, "country_code", ""),
        "country_name": getattr(rep, "country_name", ""),
        "city_name": getattr(rep, "city_name", ""),
        "isp": getattr(rep, "isp", ""),
        "usage_type": getattr(rep, "usage_type", ""),
        "clean_score": getattr(rep, "clean_score", 0),
        "clean_grade": getattr(rep, "clean_grade", ""),
        "fraud_score": getattr(rep, "fraud_score", None),
        "is_clean_residential": bool(getattr(rep, "is_clean_residential", False)),
        "risk_flags": getattr(rep, "risk_flags_csv", ""),
        "status_reason": getattr(rep, "status_reason", ""),
        "providers_checked": int(getattr(rep, "providers_checked", 0) or 0),
        "providers_clean": int(getattr(rep, "providers_clean", 0) or 0),
        "providers_flagged": int(getattr(rep, "providers_flagged", 0) or 0),
        "providers_used": getattr(rep, "providers_used", ""),
        "ip2location_score": ps.get("ip2location", getattr(rep, "ip2location_score", None)),
        "proxycheck_score": ps.get("proxycheck", getattr(rep, "proxycheck_score", None)),
        "ipapi_is_score": ps.get("ipapi_is", getattr(rep, "ipapi_is_score", None)),
        "abuseipdb_score": ps.get("abuseipdb", getattr(rep, "abuseipdb_score", None)),
        "consensus_summary": getattr(rep, "consensus_summary", ""),
    }

def _emit_tcp_done_track(ctx: ScanContext, progress: Any, t_tcp: Any, tcp_res: TcpPreCheckResult) -> None:
    """گزارش یکپارچه اتمام مرحله ۳ (TCP Pre-Check) در نوار پیشرفت ترمینال و وب‌پنل."""
    alive_tot = tcp_res.endpoints_alive_pass1 + tcp_res.endpoints_rescued_pass2
    progress.update(
        t_tcp,
        description="Stage 3: TCP Pre-Check Done",
        total=max(1, tcp_res.unique_endpoints_tested),
        completed=tcp_res.unique_endpoints_tested,
        info=(
            f"alive={alive_tot:,} p2={tcp_res.pass2_effective_timeout_sec:.1f}s"
            f"({tcp_res.pass2_yield_pct:.1f}%) /24q={tcp_res.subnet_quarantined_count:,}"
        ),
    )
    _emit_track(
        ctx,
        "tcp_precheck",
        label="🔌 مرحله ۳: پیش‌چک TCP (/24 Guard)",
        stage="stage3_tcp",
        done=max(1, tcp_res.unique_endpoints_tested),
        total=max(1, tcp_res.unique_endpoints_tested),
        status="done",
        ok=alive_tot,
        failed=tcp_res.endpoints_dead,
        detail=f"سالم={alive_tot:,} | قرنطینه/24={tcp_res.subnet_quarantined_count:,}",
        color="amber",
    )


def _make_stream_progress_callbacks(
    ctx: ScanContext,
    progress: Any,
    t_tcp: Any,
    t_scan: Any,
) -> tuple[Callable[[str, int, int, int], None], Callable[[int, int, int, int, int], None]]:
    """سازنده مشترک callbackهای پیشرفت TCP و اسکن لایه ۱ در حالت Streaming (حذف تکرار ۲ برابری)."""
    stream_scan_started = {"yes": False}

    def _on_tcp_stream(phase: str, done: int, total: int, alive: int) -> None:
        label = "Stage 3a: TCP Fast (3.2s)" if phase == "tcp_pass1" else "Stage 3b: TCP Rescue (5.0s)"
        fa_lbl = "🔌 مرحله ۳a: پیش‌چک TCP سریع" if phase == "tcp_pass1" else "🔌 مرحله ۳b: نجات TCP تایم‌اوت"
        progress.update(
            t_tcp,
            description=label,
            total=max(1, total),
            completed=done,
            info=f"alive={alive:,} | {ctx.auto_tuner.format_compact_status()}",
        )
        _emit_track(
            ctx,
            "tcp_precheck",
            label=fa_lbl,
            stage="stage3_tcp",
            done=done,
            total=max(1, total),
            status="done" if (total > 0 and done >= total and phase != "tcp_pass1") else "running",
            ok=alive,
            failed=max(0, done - alive),
            detail=f"پاسخ‌گو={alive:,} | {phase}",
            color="amber",
        )
        if not stream_scan_started["yes"]:
            _emit(ctx, "progress", stage="stage3_tcp_l1", done=done, total=max(1, total), remaining=max(0, total - done))

    def _on_scan_stream(done: int, total: int, ok: int, rq: int, _aimd: int) -> None:
        stream_scan_started["yes"] = True
        progress.update(
            t_scan,
            total=max(1, total),
            completed=done,
            info=f"ok={ok:,} rq={rq:,} | {ctx.auto_tuner.format_compact_status()}",
        )
        _emit_track(
            ctx,
            "l1_scan",
            label="⚡ لایه ۱: اسکن زنده مستقیم (ایران)",
            stage="stage3_tcp_l1",
            done=done,
            total=max(1, total),
            status="running",
            ok=ok,
            failed=max(0, done - ok - rq),
            detail=f"سالم={ok:,} | صف نجات={rq:,}",
            color="green",
        )
        _emit(
            ctx,
            "progress",
            stage="stage3_tcp_l1",
            done=done,
            total=total,
            healthy=ok,
            rescued=rq,
            failed=max(0, done - ok - rq),
            remaining=max(0, total - done),
        )

    return _on_tcp_stream, _on_scan_stream
