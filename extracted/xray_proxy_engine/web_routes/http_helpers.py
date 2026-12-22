"""HTTP request parsing helpers, WebDashboardAdapter & Settings->CLI namespace builder.

Extracted from web_server.py so input validation, dashboard progress proxying, and
CLI namespace translation are cleanly reusable across route modules.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

from pipeline.events import ScanEventBus
from utils import json_compat as orjson

_RICH_TAG_RE = re.compile(r"\[/?[a-zA-Z0-9_ #=]+\]")


class _BadRequestError(ValueError):
    """خطای درخواست نامعتبر (تبدیل خودکار به HTTP 400 Bad Request به‌جای 500)."""


def _safe_int(
    raw: Any,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
    name: str = "parameter",
) -> int:
    """پارس ایمن پارامتر عددی صحیح از ورودی HTTP (در صورت نامعتبر بودن HTTP 400 برمی‌گرداند)."""
    if raw is None or raw == "":
        val = int(default)
    else:
        try:
            val = int(float(raw)) if isinstance(raw, str) and "." in raw else int(raw)
        except (TypeError, ValueError) as exc:
            raise _BadRequestError(f"مقدار عددی نامعتبر برای {name}: {raw!r}") from exc
    if min_val is not None:
        val = max(min_val, val)
    if max_val is not None:
        val = min(max_val, val)
    return val


def _safe_float(
    raw: Any,
    default: float,
    *,
    min_val: float | None = None,
    max_val: float | None = None,
    name: str = "parameter",
) -> float:
    """پارس ایمن پارامتر اعشاری از ورودی HTTP (در صورت نامعتبر بودن HTTP 400 برمی‌گرداند)."""
    if raw is None or raw == "":
        val = float(default)
    else:
        try:
            val = float(raw)
        except (TypeError, ValueError) as exc:
            raise _BadRequestError(f"مقدار اعشاری نامعتبر برای {name}: {raw!r}") from exc
    if min_val is not None:
        val = max(min_val, val)
    if max_val is not None:
        val = min(max_val, val)
    return val


def _parse_json_dict(body: bytes, *, strict_object: bool = False) -> dict[str, Any]:
    """پارس ایمن بدنه JSON درخواست وب؛ در صورت JSON خراب _BadRequestError (HTTP 400) پرتاب می‌کند."""
    if not body:
        return {}
    try:
        parsed = orjson.loads(body)
    except Exception as exc:
        raise _BadRequestError(f"بدنه JSON نامعتبر است: {exc}") from exc
    if not isinstance(parsed, dict):
        if strict_object:
            raise _BadRequestError("Expected JSON object")
        return {}
    return parsed


class _WebConsoleProxy:
    """آداپتور کنسول برای هدایت پیام‌های پایپ‌لاین به ScanEventBus بدون مسدود کردن Event Loop."""

    def __init__(self, event_bus: ScanEventBus) -> None:
        self._bus = event_bus

    def print(self, *args: Any, **_kwargs: Any) -> None:
        text = " ".join(str(a) for a in args).strip()
        if not text:
            return
        clean = _RICH_TAG_RE.sub("", text).strip()
        if not clean:
            return
        low = clean.lower()
        lvl = "error" if ("error" in low or "fail" in low) else ("warn" if "warning" in low else "info")
        self._bus.emit("log", level=lvl, message=clean)


class _WebProgressProxy:
    """آداپتور غیرمسدودکننده Progress برای اجرای پایپ‌لاین در حالت Web UI."""

    def __init__(self, event_bus: ScanEventBus) -> None:
        self._bus = event_bus
        self._seq = 0
        self._tasks: dict[int, dict[str, Any]] = {}

    def __enter__(self) -> _WebProgressProxy:
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def add_task(self, description: str, total: float | None = 100, **_fields: Any) -> int:
        self._seq += 1
        self._tasks[self._seq] = {"description": description, "total": int(total or 0), "completed": 0}
        return self._seq

    def update(self, task_id: int, **kwargs: Any) -> None:
        st = self._tasks.get(task_id)
        if st is None:
            return
        if "description" in kwargs and kwargs["description"] is not None:
            st["description"] = str(kwargs["description"])
        if "total" in kwargs and kwargs["total"] is not None:
            st["total"] = int(kwargs["total"])
        if "completed" in kwargs and kwargs["completed"] is not None:
            st["completed"] = int(kwargs["completed"])


class WebDashboardAdapter:
    """جایگزین شی‌ءگرای Dashboard ترمینال هنگام اجرای موتور اسکن از طریق رابط وب."""

    def __init__(self, event_bus: ScanEventBus) -> None:
        self._bus = event_bus
        self.console = _WebConsoleProxy(event_bus)

    def print_banner(self, *args: Any, **_kwargs: Any) -> None:
        if args:
            self._bus.emit("log", level="info", message=f"Pipeline started for source: {args[0]}")

    def print_live_healthy(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def print_autotune_event(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def create_progress(self) -> _WebProgressProxy:
        return _WebProgressProxy(self._bus)

    def print_final_summary(self, stats: Any, elapsed_sec: float, _top: Any) -> None:
        total_h = (
            int(getattr(stats, "iran_healthy_count", 0))
            + int(getattr(stats, "clean_cf_rescued_count", 0))
            + int(getattr(stats, "finalmask_rescued_count", 0))
            + int(getattr(stats, "proxy_healthy_count", 0))
        )
        self._bus.emit(
            "log",
            level="ok",
            message=(
                f"اسکن Run #{getattr(stats, 'run_id', 0)} در {elapsed_sec:.1f}s پایان یافت | "
                f"سالم={total_h:,} | خراب={getattr(stats, 'final_failed_count', 0):,} | "
                f"آی‌پی تمیز={getattr(stats, 'clean_residential_count', 0):,}"
            ),
        )

    def print_subscription_summary(self, summary: Any, **_kwargs: Any) -> None:
        via = f" via {getattr(summary, 'upstream_label', '')}" if getattr(summary, "via_upstream", False) else " (direct)"
        self._bus.emit(
            "log",
            level="info",
            message=(
                f"لینک‌های ساب{via}: {getattr(summary, 'succeeded_urls', 0)}/{getattr(summary, 'total_urls', 0)} موفق | "
                f"{len(getattr(summary, 'extracted_lines', [])):,} پراکسی استخراج شد"
            ),
        )


def _get_web_advanced_config_schema() -> dict[str, Any]:
    from utils.advanced_config_registry import get_advanced_config_schema
    return get_advanced_config_schema()


def _extract_web_advanced_overrides(settings: dict[str, Any]) -> dict[str, Any]:
    from utils.advanced_config_registry import extract_advanced_overrides_from_settings
    return extract_advanced_overrides_from_settings(settings)


def _settings_to_cli_namespace(settings: dict[str, Any], project_root: Path) -> argparse.Namespace:
    """تبدیل ساختاریافته دیکشنری تنظیمات وب به argparse.Namespace کاملاً سازگار با main._build_config."""
    def _p(raw: Any, default_rel: str) -> Path:
        s = str(raw or default_rel).strip() or default_rel
        p = Path(s)
        return p if p.is_absolute() else (project_root / p)

    use_proxies = bool(settings.get("use_proxies_file", True))
    use_sub = bool(settings.get("use_sub_file", False))
    inp_path = _p(settings.get("input_file"), "proxies.txt") if use_proxies else None
    sub_path = _p(settings.get("sub_file"), "sub.txt") if use_sub else None
    if inp_path is None and sub_path is None:
        inp_path = _p(settings.get("input_file"), "proxies.txt")

    xr_raw = str(settings.get("xray_path") or "").strip()
    sb_raw = str(settings.get("singbox_path") or "").strip()
    cf_raw = str(settings.get("clean_cf_ips_file") or settings.get("clean_cf_file") or "").strip()

    def _opt_int(k: str) -> int | None:
        v = settings.get(k)
        if v is None or v == "":
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    def _opt_float(k: str) -> float | None:
        v = settings.get(k)
        if v is None or v == "":
            return None
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    return argparse.Namespace(
        input=inp_path,
        sub=sub_path,
        sub_concurrency=_opt_int("sub_concurrency"),
        sub_timeout=_opt_float("sub_timeout"),
        output_dir=_p(settings.get("output_dir"), "output"),
        json_out=_p(settings.get("json_out"), "") if str(settings.get("json_out") or "").strip() else None,
        live_json_dir=_p(settings.get("live_json_dir"), "") if str(settings.get("live_json_dir") or "").strip() else None,
        show_live_healthy=bool(settings.get("show_live_healthy", False)),
        quiet_live=not bool(settings.get("show_live_healthy", False)),
        db=_p(settings.get("db_path"), "") if str(settings.get("db_path") or "").strip() else None,
        xray=_p(xr_raw, "") if xr_raw else None,
        singbox=_p(sb_raw, "") if sb_raw else None,
        platform=str(settings.get("platform") or "auto"),
        stage=str(settings.get("stage") or "all") if str(settings.get("stage") or "all") in {"all", "convert"} else "all",
        doctor=False,
        doctor_network=False,
        doctor_json=False,
        dns_mode=str(settings.get("dns_mode") or "doh"),
        no_dns_cache=not bool(settings.get("enable_dns_cache", True)),
        upstream=str(settings.get("upstream") or "").strip(),
        upstream_mode=str(settings.get("upstream_mode") or "dual"),
        upstream_concurrency=_opt_int("upstream_concurrency"),
        clean_cf_file=_p(cf_raw, "clean_cf_ips.txt") if cf_raw else None,
        no_preflight=not bool(settings.get("enable_preflight", True)),
        no_clean_cf=not bool(settings.get("enable_clean_cf", True)),
        no_cf_clean_all=not bool(settings.get("scan_all_cf_with_clean_ip", True)),
        no_cdn_remark_tag=not bool(settings.get("tag_cdn_in_remark", True)),
        no_finalmask=not bool(settings.get("enable_finalmask", True)),
        no_anti_dpi_cut=not bool(settings.get("enable_anti_dpi_cut", True)),
        no_subnet_quarantine=not bool(settings.get("enable_subnet_quarantine", True)),
        resume=bool(settings.get("resume", False)),
        reset_checkpoint=bool(settings.get("reset_checkpoint", False)),
        resume_mode=str(settings.get("resume_mode") or "all"),
        resume_ttl=float(settings.get("resume_ttl", 24.0) or 24.0),
        rescan_last=str(settings.get("rescan_last_run") or "").strip().lower(),
        rescan_run_id=int(settings.get("rescan_run_id") or 0),
        rescan_failure_stages=str(settings.get("rescan_failure_stages") or "").strip(),
        smart_order=bool(settings.get("enable_smart_order", True)),
        auto_tune=bool(settings.get("enable_auto_tune", True)),
        no_auto_tune=not bool(settings.get("enable_auto_tune", True)),
        auto_tune_interval=_opt_float("auto_tune_interval"),
        scan_mode="",
        auto_tune_profile=str(settings.get("auto_tune_profile") or "balanced").strip().lower(),
        retain_runs=int(settings.get("retain_runs", 20) or 20),
        fetch_subs=bool(settings.get("fetch_subs", False)),
        no_shuffle=not bool(settings.get("enable_shuffle", True)),
        speedtest_top=int(settings.get("speedtest_top", 0) or 0),
        speed_url=str(settings.get("speed_url") or "").strip(),
        no_streaming=not bool(settings.get("enable_streaming", True)),
        no_parallel_dns=not bool(settings.get("enable_parallel_dns", True)),
        no_tcp_precheck=not bool(settings.get("enable_tcp_precheck", True)),
        no_dual_core=not bool(settings.get("enable_dual_core", True)),
        no_warm_ping=not bool(settings.get("enable_warm_ping", True)),
        # وقتی AutoTuner روشن است، مقادیر فرم به‌عنوان سقف سخت CLI قفل نمی‌شوند تا AutoTuner بتواند scale-up کند
        batch_size=None if bool(settings.get("enable_auto_tune", True)) else _opt_int("batch_size"),
        xray_instances=None if bool(settings.get("enable_auto_tune", True)) else _opt_int("xray_instances"),
        singbox_instances=None if bool(settings.get("enable_auto_tune", True)) else _opt_int("singbox_instances"),
        tcp_concurrency=None if bool(settings.get("enable_auto_tune", True)) else _opt_int("tcp_concurrency"),
        strict_anti_leak=bool(settings.get("strict_anti_leak", False)),
        require_verified_ip=bool(settings.get("require_verified_ip", False)),
        ip2location_key=str(settings.get("ip2location_key") or "").strip(),
        proxycheck_key=str(settings.get("proxycheck_key") or "").strip(),
        ipapi_key=str(settings.get("ipapi_key") or "").strip(),
        abuseipdb_key=str(settings.get("abuseipdb_key") or "").strip(),
        ip_check_keyless=bool(settings.get("ip_check_keyless", False)),
        accept_basic_clean=bool(settings.get("accept_basic_clean", False)),
        no_ip_quality=not bool(settings.get("enable_ip_quality", True)),
        min_clean_score=_opt_int("min_clean_score"),
        ip_cache_days=_opt_int("ip_cache_days"),
        ip_api_delay=_opt_float("ip_api_delay"),
        ip_concurrency=_opt_int("ip_concurrency"),
        target_healthy=int(settings.get("target_healthy", 0) or 0),
        target_clean=int(settings.get("target_clean", 0) or 0),
        cf_mode=str(settings.get("cf_mode") or "normal"),
        serial_benchmark_top=int(settings.get("serial_benchmark_top", 0) or 0),
        serial_benchmark_bytes=int(settings.get("serial_benchmark_bytes", 1048576) or 1048576),
        no_upload_check=not bool(settings.get("enable_upload_check", True)),
        site_check=str(settings.get("site_check") or "").strip(),
        no_multi_export=not bool(settings.get("enable_multi_export", True)),
        routing_mode=str(settings.get("export_routing_mode") or "iran-smart").strip().lower(),
        no_block_ads=not bool(settings.get("export_block_ads", True)),
        utls_rotate=bool(settings.get("enable_utls_rotate", False)),
        failed_retry_passes=max(0, min(5, int(settings.get("failed_retry_passes", 2) or 0))),
        failed_retry_cooldown=max(0.0, min(15.0, float(settings.get("failed_retry_cooldown_sec", 2.0) if settings.get("failed_retry_cooldown_sec") is not None else 2.0))),
        no_failed_retry_rotate_ip=not bool(settings.get("failed_retry_rotate_ip", True)),
        no_failed_retry_rotate_utls=not bool(settings.get("failed_retry_rotate_utls", True)),
        no_tiered_funnel=not bool(settings.get("enable_tiered_funnel", True)),
        tiered_mode=str(settings.get("tiered_funnel_mode") or "cascade").strip().lower(),
        no_region_batch=not bool(settings.get("enable_regional_batches", True)),
        region_batch_size=max(2, min(50, int(settings.get("regional_batch_size") or 5))),
        region_batch_country=str(settings.get("regional_batch_country") or "").strip().upper()[:2],
        region_batch_region=str(settings.get("regional_batch_region") or "").strip(),
        region_batch_strategy=str(settings.get("regional_batch_strategy") or "leastPing").strip(),
        antidetect_export=bool(settings.get("enable_antidetect_export", False)),
        smart_chain=bool(settings.get("enable_smart_chain", False)),
        security_audit=bool(settings.get("enable_security_audit", False)),
        resident_pool=bool(settings.get("enable_resident_pool", False)),
        install_cores=False,
        mtproto=None,
        strict_security=bool(settings.get("strict_security", False)),
        udp_nat_check=bool(settings.get("enable_udp_nat_check", False)),
        dpi_grid_scan=bool(settings.get("enable_dpi_grid_scan", False)),
        warp_chain=bool(settings.get("enable_warp_chain", False)),
        warp_key=str(settings.get("warp_private_key") or "").strip(),
        warp_endpoint=str(settings.get("warp_endpoint") or "162.159.192.1:2408").strip(),
        warp_reserved=str(settings.get("warp_reserved") or "").strip(),
        gateway_strategy=str(settings.get("gateway_strategy") or "lowest-ping").strip(),
        kyc_audit=bool(settings.get("enable_kyc_audit", False)),
        kyc_audit_top=int(settings.get("kyc_audit_top", 10) or 10),
        ipqs_key=str(settings.get("ipqs_key") or "").strip(),
        scamalytics_user=str(settings.get("scamalytics_username") or "").strip(),
        scamalytics_key=str(settings.get("scamalytics_key") or "").strip(),
        no_shodan_idb=not bool(settings.get("enable_shodan_idb", True)),
        advanced_overrides=_extract_web_advanced_overrides(settings),
        project_root=project_root,
    )
