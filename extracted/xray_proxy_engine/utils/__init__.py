from __future__ import annotations

from importlib import import_module
from typing import Any

# نگاشت Lazy Export (PEP 562): از بارگذاری سنگین rich/AutoTuner/ip_intelligence
# هنگام import یک ماژول سبک مانند `from utils import json_compat` جلوگیری می‌کند.
_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AutoTuneEvent": (".auto_tuner_policy", "AutoTuneEvent"),
    "AutoTuner": (".auto_tuner", "AutoTuner"),
    "DynamicConcurrencyGate": (".concurrency_gate", "DynamicConcurrencyGate"),
    "ReplayFrame": (".auto_tuner", "ReplayFrame"),
    "SystemSnapshot": (".system_metrics", "SystemSnapshot"),
    "TunedParams": (".auto_tuner_policy", "TunedParams"),
    "TuningThresholds": (".auto_tuner_policy", "TuningThresholds"),
    "replay_auto_tune": (".auto_tuner", "replay_auto_tune"),
    "is_cloudflare_ip": (".cloudflare_ips", "is_cloudflare_ip"),
    "COUNTRY_NAMES": (".country_meta", "COUNTRY_NAMES"),
    "apply_remark_to_uri": (".country_meta", "apply_remark_to_uri"),
    "country_code_to_flag": (".country_meta", "country_code_to_flag"),
    "format_remark_with_country": (".country_meta", "format_remark_with_country"),
    "get_country_full_name": (".country_meta", "get_country_full_name"),
    "Dashboard": (".dashboard", "Dashboard"),
    "DoctorCheck": (".doctor", "DoctorCheck"),
    "DoctorReport": (".doctor", "DoctorReport"),
    "render_doctor_report": (".doctor", "render_doctor_report"),
    "run_doctor": (".doctor", "run_doctor"),
    "atomic_write_bytes": (".io_helpers", "atomic_write_bytes"),
    "atomic_write_lines": (".io_helpers", "atomic_write_lines"),
    "safe_os_replace": (".io_helpers", "safe_os_replace"),
    "ensure_utf8_console": (".io_helpers", "ensure_utf8_console"),
    "get_logger": (".io_helpers", "get_logger"),
    "load_dotenv_file": (".io_helpers", "load_dotenv_file"),
    "IpQualityReport": (".ip_intelligence", "IpQualityReport"),
    "RealtimeIpQualityAnalyzer": (".ip_intelligence", "RealtimeIpQualityAnalyzer"),
    "evaluate_ip_cleanliness": (".ip_intelligence", "evaluate_ip_cleanliness"),
    "ProviderScore": (".ip_providers", "ProviderScore"),
    "aggregate_provider_scores": (".ip_providers", "aggregate_provider_scores"),
    "evaluate_abuseipdb": (".ip_providers", "evaluate_abuseipdb"),
    "evaluate_ipapi_is": (".ip_providers", "evaluate_ipapi_is"),
    "evaluate_proxycheck": (".ip_providers", "evaluate_proxycheck"),
    "cancel_and_drain": (".async_helpers", "cancel_and_drain"),
    "gather_or_cancel": (".async_helpers", "gather_or_cancel"),
    "PlatformInfo": (".platform_env", "PlatformInfo"),
    "apply_android_profile": (".platform_env", "apply_android_profile"),
    "detect_platform": (".platform_env", "detect_platform"),
    "is_android_shared_storage": (".platform_env", "is_android_shared_storage"),
    "prepare_executable_binary": (".platform_env", "prepare_executable_binary"),
    "resolve_core_binary": (".platform_env", "resolve_core_binary"),
    "RecommendedDefaults": (".platform_env", "RecommendedDefaults"),
    "compute_recommended_defaults": (".platform_env", "compute_recommended_defaults"),
    "probe_network_and_compute_defaults": (".platform_env", "probe_network_and_compute_defaults"),
    "SettingsStore": (".settings_store", "SettingsStore"),
    "CorePortLease": (".port_pool", "CorePortLease"),
    "PortPool": (".port_pool", "PortPool"),
    "PortPoolExhausted": (".port_pool", "PortPoolExhausted"),
    "UPSTREAM_OUTBOUND_TAG": (".upstream", "UPSTREAM_OUTBOUND_TAG"),
    "UpstreamProxy": (".upstream", "UpstreamProxy"),
    "build_singbox_upstream_outbound": (".upstream", "build_singbox_upstream_outbound"),
    "build_xray_upstream_outbound": (".upstream", "build_xray_upstream_outbound"),
    "parse_upstream_url": (".upstream", "parse_upstream_url"),
}

__all__ = sorted(_LAZY_EXPORTS.keys())


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = import_module(target[0], __name__)
    val = getattr(mod, target[1])
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(_LAZY_EXPORTS.keys()))
