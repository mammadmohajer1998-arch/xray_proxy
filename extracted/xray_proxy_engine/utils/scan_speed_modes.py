"""v100 Unified Scan Speed Modes & Complete Speed-Factors Engine.

Single Source of Truth for all scan-speed factors (timeouts, concurrency, AIMD,
TCP Pre-Check, DNS/DoH, 64KB Anti-DPI, Warm Ping, Rescue, Multi-Pass Retry,
3-Tier Cascade Funnel, and Speed Engine Accelerators).

Every scan mode (`ultra_fast`, `fast`, `balanced`, `deep`, `overdrive`, `kyc`, `dual10808`)
automatically calculates hardware-calibrated values for both Desktop/Windows 11 and
unrooted Android 16 (Termux), while allowing every single factor to be individually
customized in the UI or via CLI/settings.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from utils.platform_env import PlatformInfo, compute_obfs_lab_auto_instances, detect_platform

if TYPE_CHECKING:
    from config import AppConfig

VALID_SCAN_SPEED_MODES: tuple[str, ...] = (
    "ultra_fast",
    "fast",
    "balanced",
    "deep",
    "overdrive",
    "kyc",
    "dual10808",
)

SCAN_SPEED_MODE_META: dict[str, dict[str, str]] = {
    "ultra_fast": {
        "id": "ultra_fast",
        "icon": "⚡",
        "title_fa": "خیلی سریع (Ultra-Fast)",
        "badge": "Ultra-Fast",
        "badge_cls": "b-info",
        "desc_fa": "تایم‌اوت‌های فوق‌کوتاه + Macro-Batching + فقط مرحله ۱ قیف برای غربال سریع لیست‌های چندده‌هزارتایی",
    },
    "fast": {
        "id": "fast",
        "icon": "🏎️",
        "title_fa": "سریع (Fast)",
        "badge": "Fast",
        "badge_cls": "b-info",
        "desc_fa": "قیف دومرحله‌ای (خیلی‌سریع←سریع) + تایم‌اوت‌های کوتاه + ۱ موج بازاسکن برای سرعت بالا با دقت مناسب",
    },
    "balanced": {
        "id": "balanced",
        "icon": "⚖️",
        "title_fa": "متعادل ایران (Balanced)",
        "badge": "Balanced",
        "badge_cls": "b-ok",
        "desc_fa": "توازن ایده‌آل سرعت و دقت با قیف کامل سه‌مرحله‌ای، ۲ موج بازاسکن و شتاب‌دهنده‌های ضدسانسور ایران",
    },
    "deep": {
        "id": "deep",
        "icon": "🛡️",
        "title_fa": "عمیق / دقیق (Deep)",
        "badge": "Deep Recall",
        "badge_cls": "b-purp",
        "desc_fa": "حداکثر کشف پراکسی روی اینترنت کند/پرفیلتر با تایم‌اوت‌های بلند، هم‌زمانی آرام و ۳ موج بازاسکن",
    },
    "overdrive": {
        "id": "overdrive",
        "icon": "🚀",
        "title_fa": "حداکثر توان (Overdrive)",
        "badge": "Overdrive",
        "badge_cls": "b-warn",
        "desc_fa": "بهره‌گیری حداکثری از CPU/RAM/TCP + قیف کامل سه‌مرحله‌ای با بیشترین هم‌زمانی AIMD و هسته‌ها",
    },
    "kyc": {
        "id": "kyc",
        "icon": "🏦",
        "title_fa": "شکار آی‌پی خانگی و بانکی (KYC)",
        "badge": "KYC Ready",
        "badge_cls": "b-ok",
        "desc_fa": "اسکن سریع+دقیق به همراه اجماع ۴سرویسه IP، ممیزی رایگان بانکی KYC، زنجیره ۲پرشی و Anti-Detect",
    },
    "dual10808": {
        "id": "dual10808",
        "icon": "🛰️",
        "title_fa": "دوگانه با پراکسی 10808",
        "badge": "Dual + 10808",
        "badge_cls": "b-purp",
        "desc_fa": "کالیبره‌شده برای حالت Dual + socks5://127.0.0.1:10808 با سقف ایمن هم‌زمانی جهت جلوگیری از HoL",
    },
}

# نقشه نگاشت کلیدهای فرم وب -> فیلدهای AppConfig (در مواردی که نام کوتاه‌تر در فرم وب است)
WEB_TO_APPCFG_SPEED_MAP: dict[str, str] = {
    "batch_size": "batch_size_per_core",
    "tcp_concurrency": "tcp_precheck_concurrency",
    "sub_concurrency": "sub_fetch_concurrency",
    "sub_timeout": "sub_fetch_timeout_sec",
    "ip_concurrency": "ip_quality_concurrency",
    "cf_mode": "cf_scan_mode",
    "enable_clean_cf": "enable_clean_cf_revival",
    "enable_finalmask": "enable_finalmask_rescue",
    "enable_anti_dpi_cut": "enable_anti_dpi_cut_check",
    "enable_subnet_quarantine": "enable_subnet_24_quarantine",
    "enable_ip_quality": "enable_ip_quality_check",
}

SCAN_SPEED_FACTOR_GROUPS: tuple[dict[str, Any], ...] = (
    {
        "id": "timeouts",
        "title_fa": "⏱️ تایم‌اوت‌های کلیدی اسکن (Timeouts)",
        "keys": [
            "primary_probe_timeout_sec",
            "tcp_precheck_timeout_sec",
            "tcp_rescue_timeout_sec",
            "doh_timeout_sec",
            "dns_timeout_sec",
            "rescue_timeout_sec",
            "upstream_probe_timeout_sec",
            "anti_dpi_cut_timeout_sec",
            "anti_dpi_stall_timeout_sec",
            "warm_ping_timeout_sec",
            "core_startup_timeout_sec",
            "batch_watchdog_min_sec",
            "xray_policy_handshake",
            "xray_policy_conn_idle",
            "sub_timeout",
        ],
    },
    {
        "id": "concurrency_aimd",
        "title_fa": "🚀 هم‌زمانی، AIMD، هسته‌ها، TCP و DNS",
        "keys": [
            "xray_instances",
            "singbox_instances",
            "obfs_lab_instances",
            "batch_size",
            "tcp_concurrency",
            "tcp_rescue_concurrency",
            "tcp_syn_rate_per_sec",
            "aimd_initial_concurrency",
            "aimd_min_concurrency",
            "aimd_max_concurrency",
            "rescue_initial_concurrency",
            "rescue_max_concurrency",
            "upstream_concurrency",
            "upstream_dpi_concurrency",
            "anti_dpi_cut_concurrency",
            "warm_ping_concurrency",
            "warm_ping_samples",
            "doh_workers_per_endpoint",
            "doh_qps_per_endpoint",
            "hedged_doh_delay_ms",
            "sub_concurrency",
            "stream_min_batch_size",
            "stream_fill_max_wait_sec",
            "macro_batch_size_desktop",
            "macro_batch_size_android",
        ],
    },
    {
        "id": "tiers_retries",
        "title_fa": "🔁 قیف سه‌مرحله‌ای، بازاسکن خراب‌ها و قرنطینه",
        "keys": [
            "enable_tiered_funnel",
            "tiered_funnel_mode",
            "tiered_spillover_timeout_pct",
            "tier1_tcp_timeout_sec",
            "tier1_probe_timeout_sec",
            "tier1_xray_instances",
            "tier1_batch_size",
            "tier1_aimd_max",
            "tier1_cooldown_sec",
            "tier2_tcp_timeout_sec",
            "tier2_probe_timeout_sec",
            "tier2_xray_instances",
            "tier2_batch_size",
            "tier2_aimd_max",
            "tier2_cooldown_sec",
            "tier3_tcp_timeout_sec",
            "tier3_probe_timeout_sec",
            "tier3_xray_instances",
            "tier3_batch_size",
            "tier3_aimd_max",
            "tier3_max_candidates",
            "tier3_max_duration_sec",
            "failed_retry_passes",
            "failed_retry_cooldown_sec",
            "subnet_24_timeout_threshold",
            "subnet_16_timeout_threshold",
            "cf_mode",
        ],
    },
    {
        "id": "accelerators",
        "title_fa": "⚡ شتاب‌دهنده‌های موتور اسکن (Speed Accelerators)",
        "keys": [
            "enable_streaming",
            "enable_parallel_dns",
            "enable_tcp_precheck",
            "enable_subnet_quarantine",
            "enable_macro_batching",
            "enable_dynamic_tcp_p99_timeout",
            "enable_hedged_doh",
            "enable_doh_http2",
            "enable_isp_fast_track",
            "enable_saturation_oracle",
            "enable_cdn_origin_collapse",
            "enable_raw_byte_splicing",
            "enable_keepalive_warm_ping",
            "enable_tls_session_resumption",
            "enable_dpi_dual_mirror_race",
            "enable_adaptive_dpi_bytes",
            "enable_dynamic_xray_handshake",
            "enable_zero_core_tls_prefilter",
            "enable_fused_tcp_tls_peek",
        ],
    },
)


def normalize_scan_speed_mode(raw: str | None) -> str:
    m = (raw or "balanced").strip().lower().replace("-", "_")
    alias = {
        "normal": "deep",
        "cascade": "balanced",
        "turbo": "fast",
        "ultrafast": "ultra_fast",
        "max": "overdrive",
        "banking": "kyc",
        "dual": "dual10808",
    }
    m = alias.get(m, m)
    return m if m in VALID_SCAN_SPEED_MODES else "balanced"


def _apply_android_safety_caps(vals: dict[str, Any], plat: PlatformInfo) -> None:
    """محدودسازی خودکار مقادیر پرسرعت روی اندروید ۱۶ بدون روت جهت حفظ حاشیه RAM، FD و Phantom Process Killer."""
    ram_gb = plat.total_ram_mb / 1024.0
    fd_budget = max(32, (plat.nofile_soft - 160) // 2)
    xr_cap = 8 if ram_gb >= 7.0 else (6 if ram_gb >= 5.0 else 4)
    sb_cap = 2 if ram_gb >= 7.0 else 1

    vals["xray_instances"] = min(int(vals["xray_instances"]), xr_cap)
    vals["singbox_instances"] = min(int(vals["singbox_instances"]), sb_cap)
    vals["batch_size"] = min(int(vals["batch_size"]), 12)
    vals["stream_min_batch_size"] = min(int(vals["stream_min_batch_size"]), int(vals["batch_size"]))
    vals["tcp_concurrency"] = min(int(vals["tcp_concurrency"]), min(96, fd_budget))
    vals["tcp_rescue_concurrency"] = min(int(vals["tcp_rescue_concurrency"]), min(72, fd_budget))
    vals["aimd_max_concurrency"] = min(int(vals["aimd_max_concurrency"]), min(160, fd_budget))
    vals["aimd_initial_concurrency"] = min(int(vals["aimd_initial_concurrency"]), int(vals["aimd_max_concurrency"]))
    vals["aimd_min_concurrency"] = min(int(vals["aimd_min_concurrency"]), int(vals["aimd_initial_concurrency"]))
    vals["rescue_max_concurrency"] = min(int(vals["rescue_max_concurrency"]), min(80, fd_budget))
    vals["rescue_initial_concurrency"] = min(int(vals["rescue_initial_concurrency"]), int(vals["rescue_max_concurrency"]))
    vals["upstream_concurrency"] = min(int(vals["upstream_concurrency"]), min(56, fd_budget))
    vals["anti_dpi_cut_concurrency"] = min(int(vals["anti_dpi_cut_concurrency"]), min(32, fd_budget))
    vals["warm_ping_concurrency"] = min(int(vals["warm_ping_concurrency"]), 10)
    vals["doh_workers_per_endpoint"] = min(int(vals["doh_workers_per_endpoint"]), 12)
    vals["doh_qps_per_endpoint"] = min(int(vals["doh_qps_per_endpoint"]), 80)
    vals["sub_concurrency"] = min(int(vals["sub_concurrency"]), 6)
    vals["ip_concurrency"] = min(int(vals["ip_concurrency"]), 2)
    vals["core_startup_timeout_sec"] = max(float(vals["core_startup_timeout_sec"]), 12.0)

    vals["tier1_xray_instances"] = min(int(vals["tier1_xray_instances"]), xr_cap)
    vals["tier1_batch_size"] = min(int(vals["tier1_batch_size"]), 20)
    vals["tier1_aimd_max"] = min(int(vals["tier1_aimd_max"]), min(160, fd_budget))
    vals["tier2_xray_instances"] = min(int(vals["tier2_xray_instances"]), max(2, xr_cap - 1))
    vals["tier2_batch_size"] = min(int(vals["tier2_batch_size"]), 12)
    vals["tier2_aimd_max"] = min(int(vals["tier2_aimd_max"]), min(110, fd_budget))
    vals["tier3_xray_instances"] = min(int(vals["tier3_xray_instances"]), max(2, xr_cap // 2))
    vals["tier3_batch_size"] = min(int(vals["tier3_batch_size"]), 8)
    vals["tier3_aimd_max"] = min(int(vals["tier3_aimd_max"]), min(64, fd_budget))


def compute_scan_mode_values(
    mode: str,
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    """
    محاسبه کامل و دقیق تمامی فاکتورهای مؤثر بر سرعت اسکن برای یک مُد مشخص
    (کاملاً کالیبره‌شده بر اساس سخت‌افزار و سیستم‌عامل دستگاه جاری).
    """
    eff_mode = normalize_scan_speed_mode(mode)
    plat = platform_info or detect_platform("auto")

    # پایه استاندارد (balanced — دسکتاپ/ویندوز ۱۱)
    vals: dict[str, Any] = {
        "scan_speed_mode": eff_mode,
        "enable_auto_tune": True,
        "auto_tune_profile": "balanced",
        "auto_tune_interval": 2.5 if plat.is_android else 2.0,
        # --- تایم‌اوت‌ها ---
        "primary_probe_timeout_sec": 4.5,
        "tcp_precheck_timeout_sec": 3.2,
        "tcp_rescue_timeout_sec": 5.0,
        "tcp_rescue_min_timeout_sec": 3.5,
        "doh_timeout_sec": 4.5,
        "dns_timeout_sec": 3.0,
        "rescue_timeout_sec": 11.5,
        "upstream_probe_timeout_sec": 9.0,
        "anti_dpi_cut_timeout_sec": 8.0,
        "anti_dpi_stall_timeout_sec": 2.5,
        "warm_ping_timeout_sec": 6.0,
        "core_startup_timeout_sec": 10.0,
        "batch_watchdog_min_sec": 24.0,
        "xray_policy_handshake": 4,
        "xray_policy_conn_idle": 12,
        "sub_timeout": 15.0,
        # --- هسته‌ها، دسته‌بندی و هم‌زمانی ---
        "xray_instances": 20 if plat.cpu_cores >= 12 else (14 if plat.cpu_cores >= 8 else 8),
        "singbox_instances": 4 if plat.cpu_cores >= 8 else 2,
        "batch_size": 10,
        "tcp_concurrency": 150,
        "tcp_rescue_concurrency": 120,
        "tcp_syn_rate_per_sec": 0.0,
        "aimd_initial_concurrency": 240,
        "aimd_min_concurrency": 100,
        "aimd_max_concurrency": 360,
        "rescue_initial_concurrency": 100,
        "rescue_max_concurrency": 180,
        "upstream_concurrency": 80,
        "upstream_dpi_concurrency": 10,
        "anti_dpi_cut_concurrency": 60,
        "warm_ping_concurrency": 16,
        "warm_ping_samples": 3,
        "doh_workers_per_endpoint": 24,
        "doh_qps_per_endpoint": 120,
        "hedged_doh_delay_ms": 600.0,
        "sub_concurrency": 8,
        "ip_concurrency": 3,
        "stream_min_batch_size": 10,
        "stream_fill_max_wait_sec": 1.5,
        "macro_batch_size_desktop": 32,
        "macro_batch_size_android": 20,
        # --- قیف سه‌مرحله‌ای، بازاسکن و قرنطینه ---
        "enable_tiered_funnel": True,
        "tiered_funnel_mode": "cascade",
        "tiered_spillover_timeout_pct": 90.0,
        "tier1_tcp_timeout_sec": 1.2,
        "tier1_probe_timeout_sec": 2.2,
        "tier1_xray_instances": 24,
        "tier1_batch_size": 32,
        "tier1_aimd_max": 340,
        "tier1_cooldown_sec": 1.5,
        "tier2_tcp_timeout_sec": 2.8,
        "tier2_probe_timeout_sec": 4.5,
        "tier2_xray_instances": 14,
        "tier2_batch_size": 16,
        "tier2_aimd_max": 180,
        "tier2_cooldown_sec": 2.5,
        "tier3_tcp_timeout_sec": 5.0,
        "tier3_probe_timeout_sec": 9.5,
        "tier3_xray_instances": 8,
        "tier3_batch_size": 10,
        "tier3_aimd_max": 75,
        "tier3_max_candidates": 800,
        "tier3_max_duration_sec": 120.0,
        "failed_retry_passes": 2,
        "failed_retry_cooldown_sec": 2.0,
        "subnet_24_timeout_threshold": 10,
        "subnet_16_timeout_threshold": 24,
        "cf_mode": "normal",
        # --- شتاب‌دهنده‌های سرعت و پایپ‌لاین ---
        "enable_streaming": True,
        "enable_parallel_dns": True,
        "enable_tcp_precheck": True,
        "enable_subnet_quarantine": True,
        "enable_clean_cf": True,
        "enable_finalmask": True,
        "enable_anti_dpi_cut": True,
        "enable_warm_ping": True,
        "enable_macro_batching": True,
        "enable_dynamic_tcp_p99_timeout": True,
        "enable_hedged_doh": True,
        "enable_doh_http2": True,
        "enable_isp_fast_track": True,
        "enable_saturation_oracle": True,
        "enable_cdn_origin_collapse": True,
        "enable_raw_byte_splicing": True,
        "enable_keepalive_warm_ping": True,
        "enable_tls_session_resumption": True,
        "enable_dpi_dual_mirror_race": True,
        "enable_adaptive_dpi_bytes": True,
        "enable_dynamic_xray_handshake": True,
        "enable_zero_core_tls_prefilter": False,
        "enable_fused_tcp_tls_peek": False,
    }

    if eff_mode == "ultra_fast":
        vals.update(
            {
                "auto_tune_profile": "turbo",
                "auto_tune_interval": 1.5,
                "primary_probe_timeout_sec": 2.2,
                "tcp_precheck_timeout_sec": 1.4,
                "tcp_rescue_timeout_sec": 2.6,
                "tcp_rescue_min_timeout_sec": 1.8,
                "doh_timeout_sec": 2.5,
                "dns_timeout_sec": 1.8,
                "rescue_timeout_sec": 5.5,
                "upstream_probe_timeout_sec": 5.0,
                "anti_dpi_cut_timeout_sec": 4.5,
                "anti_dpi_stall_timeout_sec": 1.5,
                "warm_ping_timeout_sec": 3.0,
                "core_startup_timeout_sec": 7.0,
                "batch_watchdog_min_sec": 14.0,
                "xray_policy_handshake": 3,
                "xray_policy_conn_idle": 8,
                "sub_timeout": 10.0,
                "xray_instances": 28 if plat.cpu_cores >= 12 else 18,
                "singbox_instances": 4,
                "batch_size": 24,
                "tcp_concurrency": 260,
                "tcp_rescue_concurrency": 180,
                "aimd_initial_concurrency": 320,
                "aimd_min_concurrency": 140,
                "aimd_max_concurrency": 480,
                "rescue_initial_concurrency": 120,
                "rescue_max_concurrency": 220,
                "anti_dpi_cut_concurrency": 90,
                "warm_ping_concurrency": 24,
                "warm_ping_samples": 1,
                "doh_workers_per_endpoint": 36,
                "doh_qps_per_endpoint": 200,
                "hedged_doh_delay_ms": 350.0,
                "sub_concurrency": 12,
                "stream_min_batch_size": 16,
                "stream_fill_max_wait_sec": 0.6,
                "macro_batch_size_desktop": 40,
                "macro_batch_size_android": 24,
                "enable_tiered_funnel": True,
                "tiered_funnel_mode": "ultra_fast",
                "tiered_spillover_timeout_pct": 85.0,
                "tier1_tcp_timeout_sec": 1.0,
                "tier1_probe_timeout_sec": 1.8,
                "tier1_xray_instances": 28,
                "tier1_batch_size": 40,
                "tier1_aimd_max": 420,
                "tier1_cooldown_sec": 0.5,
                "failed_retry_passes": 0,
                "failed_retry_cooldown_sec": 0.5,
                "subnet_24_timeout_threshold": 6,
                "subnet_16_timeout_threshold": 16,
                "cf_mode": "quick",
                "enable_finalmask": False,
                "enable_warm_ping": False,
                "enable_zero_core_tls_prefilter": True,
            }
        )
    elif eff_mode == "fast":
        vals.update(
            {
                "auto_tune_profile": "turbo",
                "auto_tune_interval": 1.5,
                "primary_probe_timeout_sec": 3.2,
                "tcp_precheck_timeout_sec": 2.2,
                "tcp_rescue_timeout_sec": 3.8,
                "tcp_rescue_min_timeout_sec": 2.6,
                "doh_timeout_sec": 3.5,
                "dns_timeout_sec": 2.2,
                "rescue_timeout_sec": 8.0,
                "upstream_probe_timeout_sec": 6.5,
                "anti_dpi_cut_timeout_sec": 6.0,
                "anti_dpi_stall_timeout_sec": 2.0,
                "warm_ping_timeout_sec": 4.5,
                "core_startup_timeout_sec": 8.5,
                "batch_watchdog_min_sec": 18.0,
                "xray_policy_handshake": 3,
                "xray_policy_conn_idle": 10,
                "sub_timeout": 12.0,
                "xray_instances": 24 if plat.cpu_cores >= 12 else 16,
                "singbox_instances": 4,
                "batch_size": 16,
                "tcp_concurrency": 200,
                "tcp_rescue_concurrency": 150,
                "aimd_initial_concurrency": 280,
                "aimd_min_concurrency": 120,
                "aimd_max_concurrency": 420,
                "rescue_initial_concurrency": 110,
                "rescue_max_concurrency": 200,
                "anti_dpi_cut_concurrency": 75,
                "warm_ping_concurrency": 20,
                "warm_ping_samples": 2,
                "doh_workers_per_endpoint": 30,
                "doh_qps_per_endpoint": 160,
                "hedged_doh_delay_ms": 450.0,
                "sub_concurrency": 10,
                "stream_min_batch_size": 12,
                "stream_fill_max_wait_sec": 1.0,
                "macro_batch_size_desktop": 36,
                "macro_batch_size_android": 22,
                "enable_tiered_funnel": True,
                "tiered_funnel_mode": "fast",
                "tier1_tcp_timeout_sec": 1.1,
                "tier1_probe_timeout_sec": 2.0,
                "tier1_xray_instances": 26,
                "tier1_batch_size": 36,
                "tier1_aimd_max": 380,
                "tier1_cooldown_sec": 1.0,
                "tier2_tcp_timeout_sec": 2.4,
                "tier2_probe_timeout_sec": 3.8,
                "tier2_xray_instances": 16,
                "tier2_batch_size": 18,
                "tier2_aimd_max": 220,
                "tier2_cooldown_sec": 1.5,
                "failed_retry_passes": 1,
                "failed_retry_cooldown_sec": 1.5,
                "subnet_24_timeout_threshold": 8,
                "subnet_16_timeout_threshold": 20,
                "cf_mode": "quick",
            }
        )
    elif eff_mode == "deep":
        vals.update(
            {
                "auto_tune_profile": "balanced",
                "auto_tune_interval": 2.5,
                "primary_probe_timeout_sec": 8.0,
                "tcp_precheck_timeout_sec": 4.8,
                "tcp_rescue_timeout_sec": 8.0,
                "tcp_rescue_min_timeout_sec": 5.2,
                "doh_timeout_sec": 7.0,
                "dns_timeout_sec": 5.0,
                "rescue_timeout_sec": 16.0,
                "upstream_probe_timeout_sec": 13.0,
                "anti_dpi_cut_timeout_sec": 12.0,
                "anti_dpi_stall_timeout_sec": 3.5,
                "warm_ping_timeout_sec": 8.0,
                "core_startup_timeout_sec": 14.0,
                "batch_watchdog_min_sec": 36.0,
                "xray_policy_handshake": 8,
                "xray_policy_conn_idle": 18,
                "sub_timeout": 25.0,
                "xray_instances": 10 if plat.cpu_cores >= 8 else 6,
                "singbox_instances": 2,
                "batch_size": 8,
                "tcp_concurrency": 90,
                "tcp_rescue_concurrency": 65,
                "tcp_syn_rate_per_sec": 180.0,
                "aimd_initial_concurrency": 110,
                "aimd_min_concurrency": 40,
                "aimd_max_concurrency": 180,
                "rescue_initial_concurrency": 50,
                "rescue_max_concurrency": 100,
                "anti_dpi_cut_concurrency": 36,
                "warm_ping_concurrency": 12,
                "warm_ping_samples": 5,
                "doh_workers_per_endpoint": 16,
                "doh_qps_per_endpoint": 80,
                "hedged_doh_delay_ms": 900.0,
                "sub_concurrency": 6,
                "stream_min_batch_size": 8,
                "stream_fill_max_wait_sec": 2.0,
                "macro_batch_size_desktop": 16,
                "macro_batch_size_android": 12,
                "enable_tiered_funnel": True,
                "tiered_funnel_mode": "normal",
                "tier3_tcp_timeout_sec": 5.5,
                "tier3_probe_timeout_sec": 11.0,
                "tier3_xray_instances": 8,
                "tier3_batch_size": 8,
                "tier3_aimd_max": 75,
                "tier3_max_candidates": 0,
                "tier3_max_duration_sec": 0.0,
                "failed_retry_passes": 3,
                "failed_retry_cooldown_sec": 3.0,
                "subnet_24_timeout_threshold": 16,
                "subnet_16_timeout_threshold": 36,
                "cf_mode": "full",
                "enable_macro_batching": False,
                "enable_dynamic_tcp_p99_timeout": False,
                "enable_isp_fast_track": False,
            }
        )
    elif eff_mode == "overdrive":
        vals.update(
            {
                "auto_tune_profile": "overdrive",
                "auto_tune_interval": 1.0,
                "primary_probe_timeout_sec": 3.5,
                "tcp_precheck_timeout_sec": 2.4,
                "tcp_rescue_timeout_sec": 4.2,
                "tcp_rescue_min_timeout_sec": 2.8,
                "doh_timeout_sec": 3.5,
                "dns_timeout_sec": 2.5,
                "rescue_timeout_sec": 9.5,
                "upstream_probe_timeout_sec": 7.5,
                "anti_dpi_cut_timeout_sec": 6.5,
                "anti_dpi_stall_timeout_sec": 2.0,
                "warm_ping_timeout_sec": 4.5,
                "core_startup_timeout_sec": 8.0,
                "batch_watchdog_min_sec": 20.0,
                "xray_policy_handshake": 4,
                "xray_policy_conn_idle": 10,
                "sub_timeout": 12.0,
                "xray_instances": 32 if plat.cpu_cores >= 12 else 20,
                "singbox_instances": 6 if plat.cpu_cores >= 12 else 4,
                "batch_size": 20,
                "tcp_concurrency": 320,
                "tcp_rescue_concurrency": 220,
                "aimd_initial_concurrency": 360,
                "aimd_min_concurrency": 160,
                "aimd_max_concurrency": 560,
                "rescue_initial_concurrency": 150,
                "rescue_max_concurrency": 280,
                "upstream_concurrency": 110,
                "anti_dpi_cut_concurrency": 100,
                "warm_ping_concurrency": 24,
                "warm_ping_samples": 2,
                "doh_workers_per_endpoint": 40,
                "doh_qps_per_endpoint": 220,
                "hedged_doh_delay_ms": 400.0,
                "sub_concurrency": 14,
                "stream_min_batch_size": 16,
                "stream_fill_max_wait_sec": 0.7,
                "macro_batch_size_desktop": 48,
                "macro_batch_size_android": 24,
                "enable_tiered_funnel": True,
                "tiered_funnel_mode": "cascade",
                "tier1_tcp_timeout_sec": 1.1,
                "tier1_probe_timeout_sec": 2.0,
                "tier1_xray_instances": 32,
                "tier1_batch_size": 44,
                "tier1_aimd_max": 480,
                "tier1_cooldown_sec": 1.0,
                "tier2_tcp_timeout_sec": 2.4,
                "tier2_probe_timeout_sec": 4.0,
                "tier2_xray_instances": 20,
                "tier2_batch_size": 20,
                "tier2_aimd_max": 260,
                "tier2_cooldown_sec": 1.5,
                "tier3_tcp_timeout_sec": 4.5,
                "tier3_probe_timeout_sec": 8.5,
                "tier3_xray_instances": 12,
                "tier3_batch_size": 12,
                "tier3_aimd_max": 120,
                "tier3_max_candidates": 1000,
                "tier3_max_duration_sec": 90.0,
                "failed_retry_passes": 1,
                "failed_retry_cooldown_sec": 1.0,
                "cf_mode": "quick",
            }
        )
    elif eff_mode == "kyc":
        vals.update(
            {
                "auto_tune_profile": "turbo",
                "primary_probe_timeout_sec": 5.0,
                "tcp_precheck_timeout_sec": 3.5,
                "tcp_rescue_timeout_sec": 5.5,
                "rescue_timeout_sec": 12.0,
                "anti_dpi_cut_timeout_sec": 9.0,
                "warm_ping_samples": 3,
                "enable_ip_quality": True,
                "enable_kyc_audit": True,
                "kyc_audit_top": 15,
                "enable_antidetect_export": True,
                "enable_smart_chain": True,
                "enable_security_audit": True,
                "failed_retry_passes": 2,
                "cf_mode": "normal",
            }
        )
    elif eff_mode == "dual10808":
        vals.update(
            {
                "auto_tune_profile": "balanced",
                "upstream": "socks5://127.0.0.1:10808",
                "upstream_mode": "dual",
                "upstream_concurrency": 60,
                "upstream_dpi_concurrency": 10,
                "upstream_probe_timeout_sec": 10.0,
                "enable_smart_chain": True,
                "failed_retry_passes": 2,
            }
        )

    # محاسبه هم‌تراز تعداد هسته‌های جداگانه آزمایشگاه مخفی‌سازی بر اساس پروفایل این مُد
    obfs_n, _, _, _ = compute_obfs_lab_auto_instances(plat, profile=str(vals["auto_tune_profile"]))
    vals["obfs_lab_instances"] = obfs_n

    if plat.is_android:
        _apply_android_safety_caps(vals, plat)

    return vals


def apply_scan_mode_to_config(
    cfg: AppConfig,
    mode: str,
    *,
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    """اعمال مستقیم مقادیر یک مُد اسکن روی شیء AppConfig (مناسب برای CLI --scan-mode و API)."""
    vals = compute_scan_mode_values(mode, platform_info=platform_info)
    for k, v in vals.items():
        if k == "upstream":
            cfg.upstream_url = str(v)
            continue
        if k == "kyc_audit_top":
            cfg.kyc_audit_top_n = int(v)
            continue
        if k == "auto_tune_interval":
            cfg.auto_tune_interval_sec = float(v)
            continue
        attr = WEB_TO_APPCFG_SPEED_MAP.get(k, k)
        if hasattr(cfg, attr):
            setattr(cfg, attr, v)
    return vals


def get_scan_modes_catalog(platform_info: PlatformInfo | None = None) -> dict[str, Any]:
    """برگرداندن کاتالوگ کامل تمام مُدهای اسکن + مقادیر خودکار هر مُد برای دستگاه فعلی."""
    plat = platform_info or detect_platform("auto")
    modes_list: list[dict[str, Any]] = []
    values_by_mode: dict[str, dict[str, Any]] = {}
    for mid in VALID_SCAN_SPEED_MODES:
        meta = dict(SCAN_SPEED_MODE_META[mid])
        m_vals = compute_scan_mode_values(mid, platform_info=plat)
        values_by_mode[mid] = m_vals
        meta["summary_fa"] = (
            f"پروب {m_vals['primary_probe_timeout_sec']}s · TCP {m_vals['tcp_precheck_timeout_sec']}s · "
            f"DoH {m_vals['doh_timeout_sec']}s · Xray×{m_vals['xray_instances']} · "
            f"AIMD≤{m_vals['aimd_max_concurrency']} · قیف {m_vals['tiered_funnel_mode']}"
        )
        modes_list.append(meta)
    return {
        "platform_label": plat.display_label,
        "is_android": plat.is_android,
        "modes": modes_list,
        "values_by_mode": values_by_mode,
        "factor_groups": list(SCAN_SPEED_FACTOR_GROUPS),
    }
