from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from models.schemas import (
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRunStats,
)
from utils.isp_tuner import DEFAULT_DPI_PROFILES

if TYPE_CHECKING:
    from config import AppConfig
    from pipeline.events import ScanEventBus
    from storage.checkpoint import CheckpointManager, CheckpointState
    from storage.live_exporter import LiveExporter
    from storage.sqlite_manager import SQLiteManager
    from utils.auto_tuner import AutoTuner
    from utils.cf_cleaner import CleanCfEndpoint
    from utils.ip_intelligence import RealtimeIpQualityAnalyzer
    from utils.isp_tuner import DpiProfile
    from utils.port_pool import PortPool
    from utils.upstream import UpstreamProxy


def classify_healthy_outputs(
    healthy_records: list[HealthyProxyRecord],
    *,
    all_cut_hashes: set[str],
    all_verified_hashes: set[str],
    enable_anti_dpi_cut_check: bool,
    resumed_verified_uris: list[str] | tuple[str, ...] = (),
    resumed_unverified_uris: list[str] | tuple[str, ...] = (),
    resumed_dpi_cut_uris: list[str] | tuple[str, ...] = (),
) -> tuple[list[str], list[str], list[str]]:
    """
    قرارداد واحد طبقه‌بندی خروجی‌ها (رفع H-05، H-3 و M-04):
    در هر دو مسیر عادی و خروج اضطراری (finally)، هیچ پراکسی آزمایش‌نشده ۶۴KB یا 204 ضعیف وارد verified.txt نمی‌شود.
    خروجی: (verified_uris, unverified_uris, dpi_cut_uris)
    """
    verified_uris: list[str] = list(dict.fromkeys(u for u in resumed_verified_uris if u))
    seen_v: set[str] = set(verified_uris)
    unverified_uris: list[str] = list(dict.fromkeys(u for u in resumed_unverified_uris if u and u not in seen_v))
    seen_u: set[str] = set(unverified_uris)
    dpi_cut_uris: list[str] = list(dict.fromkeys(u for u in resumed_dpi_cut_uris if u and u not in seen_v))
    seen_c: set[str] = set(dpi_cut_uris)

    for h in healthy_records:
        eff_u = h.working_uri or h.revived_uri or h.raw_uri
        if not eff_u or eff_u in seen_v:
            continue
        if h.canonical_hash not in all_cut_hashes:
            is_verified = (
                (not enable_anti_dpi_cut_check or h.canonical_hash in all_verified_hashes)
                and h.exit_ipv4 != "204_ok_ip_blocked"
            )
            if is_verified:
                verified_uris.append(eff_u)
                seen_v.add(eff_u)
            elif eff_u not in seen_u:
                unverified_uris.append(eff_u)
                seen_u.add(eff_u)
        elif eff_u not in seen_c:
            dpi_cut_uris.append(eff_u)
            seen_c.add(eff_u)

    return verified_uris, unverified_uris, dpi_cut_uris


@dataclass(slots=True)
class PipelineDeps:
    """تزریق وابستگی‌های اجرایی پایپ‌لاین جهت جداسازی کامل منطق اسکن از CLI/UI و تست‌پذیری مستقل."""

    build_config: Callable[[Any], tuple[AppConfig, UpstreamProxy | None]]
    dashboard_cls: Callable[[], Any]
    xray_runner_cls: Callable[[AppConfig], Any]
    singbox_runner_cls: Callable[[AppConfig], Any]
    rescue_engine_cls: Callable[..., Any]
    detect_core_versions: Callable[[AppConfig], tuple[str, str]]
    detect_host_public_ips: Callable[..., Any]
    parse_and_export_single_json: Callable[..., Any]
    run_isp_preflight: Callable[..., Any]
    find_clean_cloudflare_ips: Callable[..., Any]
    run_dns_precheck: Callable[..., Any]


@dataclass(slots=True)
class ScanContext:
    """ظرف خالص وضعیت اجرا در طول مراحل پایپ‌لاین (بدون منطق ذخیره‌سازی Checkpoint)."""

    args: Any
    config: AppConfig
    upstream: UpstreamProxy | None
    dashboard: Any
    deps: PipelineDeps
    db: SQLiteManager
    checkpoint_mgr: CheckpointManager
    auto_tuner: AutoTuner
    input_source_label: str
    xray_ver: str
    sb_ver: str
    input_sig: str
    t_start: float = field(default_factory=time.perf_counter)

    # وضعیت اجرا و Checkpoint
    run_id: int = 0
    resuming_checkpoint: bool = False
    cp_state: CheckpointState | None = None
    stats: ScanRunStats | None = None
    live_exporter: LiveExporter | None = None
    port_pool: PortPool | None = None
    host_ip_task: asyncio.Task[frozenset[str]] | None = None
    preflight_task: asyncio.Task[Any] | None = None
    cf_task: asyncio.Task[Any] | None = None
    dns_cache_task: asyncio.Task[dict[str, tuple]] | None = None
    ip_analyzer_start_task: asyncio.Task[None] | None = None
    host_ips: frozenset[str] = frozenset()

    # اشیای موتور اسکن
    xray_runner: Any = None
    sb_runner: Any = None
    scanner: Any = None
    rescue_engine: Any = None
    ip_analyzer: RealtimeIpQualityAnalyzer | None = None

    # داده‌های مراحل ۱ تا ۶
    active_records: list[ProxyRecord] = field(default_factory=list)
    records_by_hash: dict[str, ProxyRecord] = field(default_factory=dict)
    dns_passed_records: list[ProxyRecord] = field(default_factory=list)
    deferred_streaming_dns: bool = False
    cached_dns: dict[str, tuple] = field(default_factory=dict)
    pending_fail_records_by_hash: dict[str, ScanFailureRecord] = field(default_factory=dict)
    all_healthy: list[HealthyProxyRecord] = field(default_factory=list)
    direct_healthy_sources: list[ProxyRecord] = field(default_factory=list)
    upstream_healthy_sources: list[ProxyRecord] = field(default_factory=list)

    # وضعیت پس‌آزمون و خروجی‌ها
    all_cut_hashes: set[str] = field(default_factory=set)
    all_verified_hashes: set[str] = field(default_factory=set)
    all_slow_hashes: set[str] = field(default_factory=set)
    all_unconfirmed_cut_hashes: set[str] = field(default_factory=set)
    all_indeterminate_hashes: set[str] = field(default_factory=set)
    already_post_checked_hashes: set[str] = field(default_factory=set)
    finalmask_ready_by_hash: dict[str, dict] = field(default_factory=dict)

    # تاریخچه و Resume
    already_scanned: set[str] = field(default_factory=set)
    resumed_healthy_uris: list[str] = field(default_factory=list)
    resumed_unverified_uris: list[str] = field(default_factory=list)
    resumed_dpi_cut_uris: list[str] = field(default_factory=list)
    history_stats: dict[str, tuple] = field(default_factory=dict)

    # نتایج مرحله ۰ (ISP Preflight + CleanCF)
    working_doh_endpoints: tuple[str, ...] = ()
    selected_dpi_profile: DpiProfile = field(default_factory=lambda: DEFAULT_DPI_PROFILES[0])
    clean_cf_endpoints: list[CleanCfEndpoint] = field(default_factory=list)
    clean_multi_cdn_endpoints: dict[str, list[Any]] = field(default_factory=dict)
    isp_profile_key: str = "default"

    # شمارنده‌ها و پرچم‌های کنترلی
    in_batch_post: bool = False
    post_batch_errors: int = 0
    total_db_write_errors: int = 0
    total_live_write_errors: int = 0
    deferred_post_updates: list[tuple[list[tuple[float, str]], list[tuple[float | None, int | None, str, str]]]] = field(default_factory=list)
    wrote_final_outputs: bool = False
    event_bus: ScanEventBus | None = None
    sub_fetch_items: list[Any] = field(default_factory=list)
    uri_to_sub_url: dict[str, str] = field(default_factory=dict)
    uri_to_sub_urls: dict[str, list[str]] = field(default_factory=dict)
    resident_pool: Any = None
    early_stop_triggered: bool = False
    early_stop_reason: str = ""
    tiered_cascade_summary: Any = None

    def check_early_stop(self) -> tuple[bool, str]:
        """بررسی هدف توقف زودهنگام (--target-healthy / --target-clean) بدون قطع خشن."""
        if self.early_stop_triggered:
            return True, self.early_stop_reason
        t_h = int(getattr(self.config, "target_healthy_count", 0) or 0)
        t_c = int(getattr(self.config, "target_clean_count", 0) or 0)
        if t_h > 0:
            live_h = len(self.all_healthy)
            if self.scanner is not None:
                # شمارش رکوردهای کشف‌شده زنده حتی در میانه دسته جاری
                live_h = max(live_h, len(self.all_healthy))
            if live_h >= t_h:
                self.early_stop_triggered = True
                self.early_stop_reason = f"target_healthy_reached({live_h}/{t_h})"
                return True, self.early_stop_reason
        if t_c > 0 and self.ip_analyzer is not None and self.ip_analyzer.enabled:
            clean_now = int(getattr(self.ip_analyzer, "clean_residential_count", 0) or 0)
            if clean_now >= t_c:
                self.early_stop_triggered = True
                self.early_stop_reason = f"target_clean_reached({clean_now}/{t_c})"
                return True, self.early_stop_reason
        return False, ""
