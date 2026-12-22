from __future__ import annotations

from dataclasses import dataclass

try:
    from enum import StrEnum
except ImportError:
    from enum import Enum

    class StrEnum(str, Enum):
        pass


class CoreEngine(StrEnum):
    XRAY = "xray"
    SINGBOX = "singbox"


class TransportLayer(StrEnum):
    TCP = "tcp"
    UDP = "udp"


class ScanRoute(StrEnum):
    IRAN = "Iran"
    IRAN_CLEAN_CF = "Iran-CleanCF"
    IRAN_FRAGMENT = "Iran-Fragment"
    IRAN_NOISE = "Iran-Noise"
    PROXY = "Proxy"


# مجموعه واحد مسیرهای قابل اتصال مستقیم از اینترنت ایران (Single Source of Truth)
IRAN_ENTRY_ROUTES: frozenset[str] = frozenset(
    {
        ScanRoute.IRAN.value,
        ScanRoute.IRAN_CLEAN_CF.value,
        ScanRoute.IRAN_FRAGMENT.value,
        ScanRoute.IRAN_NOISE.value,
    }
)

# رنج‌های واحد شبکه محلی/خصوصی (Single Source of Truth در سراسر اکسپورترها)
PRIVATE_LAN_IPV4_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
)

PRIVATE_LAN_CIDRS: tuple[str, ...] = (
    *PRIVATE_LAN_IPV4_CIDRS,
    "fc00::/7",
    "::1/128",
)


class FailureStage(StrEnum):
    PARSE = "parse"
    DNS = "dns"
    TCP_PRECHECK = "tcp_precheck"
    SUBNET_QUARANTINE = "subnet_quarantine"
    POISON_CONFIG = "poison_config"
    TRIAGE_HARD = "triage_hard"
    CERT_ERROR = "cert_error"
    RESCUE_TIMEOUT = "rescue_timeout"
    UPSTREAM_FAILED = "upstream_failed"
    POST_HANDSHAKE_CUT = "post_handshake_cut"
    CORE_ERROR = "core_error"


class TriageClass(StrEnum):
    ALIVE = "alive"
    HARD_FAIL = "hard_fail"
    CERT_FAIL = "cert_fail"
    CF_BLOCKED = "cf_blocked"
    AMBIGUOUS_TIMEOUT = "ambiguous_timeout"
    LOCAL_CONGESTION = "local_congestion"


@dataclass(slots=True)
class ProxyRecord:
    """رکورد فشرده هر پراکسی یکتا در رم (بدون نگهداری دیکشنری کامل JSON)."""

    canonical_hash: str
    raw_uri: str
    protocol: str
    remark: str
    server_host: str
    server_port: int
    transport: str
    security: str
    transport_layer: TransportLayer
    allow_insecure: bool
    core_engine: CoreEngine
    outbound_tag: str
    json_filename: str
    json_offset: int = 0
    json_length: int = 0
    resolved_ip: str = ""
    resolved_ips: tuple[str, ...] = ()
    tcp_ms: float | None = None
    is_cloudflare: bool = False
    is_cdn: bool = False            # آیا پراکسی پشت CDN است (v84)
    cdn_type: str = "Direct"        # نوع دقیق CDN (Cloudflare, Cloudflare-Workers, Fastly, Gcore, ArvanCloud, ..., Direct)
    sni: str = ""
    host_header: str = ""
    has_finalmask: bool = False
    iran_failure_reason: str = ""
    revived_uri: str = ""           # لینک احیاشده با آی‌پی تمیز کلودفلر (در صورت موفقیت در لایه CleanCF)
    dpi_profile: str = ""           # نام پروفایل FinalMask که پراکسی را نجات داده است
    history_tier: int = 1           # 0: سالم قبلی، 1: جدید، 2: ناموفق قبلی (برای --smart-order)
    runtime_address_override: tuple[str, int | None] | None = None
    runtime_finalmask_tcp: dict | None = None
    runtime_finalmask_udp: dict | None = None
    runtime_utls_fp: str = ""
    runtime_pinned_cert: str = ""
    tcp_state: str = "untested"     # alive | dead | untested (رفع A8)
    tls_peek_state: str = ""        # "" | ok | reset | tls_alert | ambiguous (v82)
    tls_rtt_ms: float | None = None # RTT پاسخ ServerHello در هم‌جوشی TCP+TLS (v82)
    dns_was_poisoned: bool = False  # دامنه در DNS مسموم بوده -> جایگزینی IP در working_uri (رفع A1)
    runtime_outbound: dict | None = None  # نگهداری Outbound بازپارس‌شده برای جلوگیری از mmap[0:0] (رفع B1)

    def copy_runtime_state_from(self, src: ProxyRecord, *, include_overrides: bool = True) -> None:
        """کپی یکپارچه متادیتای زمان اجرا (DNS/TCP/تاریخچه/تنظیمات احیا) هنگام بازپارس بین هسته‌ها."""
        self.resolved_ip = src.resolved_ip
        self.resolved_ips = src.resolved_ips
        self.tcp_ms = src.tcp_ms
        self.tcp_state = src.tcp_state
        self.tls_peek_state = src.tls_peek_state
        self.tls_rtt_ms = src.tls_rtt_ms
        self.dns_was_poisoned = src.dns_was_poisoned
        self.is_cloudflare = src.is_cloudflare
        self.is_cdn = src.is_cdn
        self.cdn_type = src.cdn_type
        self.iran_failure_reason = src.iran_failure_reason
        self.history_tier = src.history_tier
        self.runtime_pinned_cert = src.runtime_pinned_cert
        if include_overrides:
            self.runtime_address_override = src.runtime_address_override
            self.runtime_finalmask_tcp = src.runtime_finalmask_tcp
            self.runtime_finalmask_udp = src.runtime_finalmask_udp
            self.runtime_utls_fp = src.runtime_utls_fp


@dataclass(slots=True)
class ParseErrorRecord:
    line_number: int
    raw_uri: str
    detected_protocol: str
    error_category: str
    error_message: str
    remark: str = ""
    failure_cause: str = ""


@dataclass(slots=True)
class HealthyProxyRecord:
    """رکورد کامل پراکسی سالم تاییدشده برای ثبت در جدول healthy_proxies."""

    canonical_hash: str
    raw_uri: str
    protocol: str
    remark: str
    server_host: str
    resolved_ip: str
    server_port: int
    transport: str
    security: str
    allow_insecure: bool
    core_engine: str
    json_filename: str
    outbound_tag: str
    exit_ipv4: str
    country_code: str
    colo: str
    tcp_ms: float | None
    ping_ms: float
    warm_ping_ms: float | None
    probe_source: str
    rescue_pass: int                # 0: مستقیم، 1: تایم‌اوت، 2: گواهی، 3: Proxy، 4: CleanCF، 5: Fragment/Noise
    is_cloudflare: bool = False
    is_cdn: bool = False
    cdn_type: str = "Direct"
    scan_route: str = ScanRoute.IRAN.value
    transport_layer: str = "tcp"
    sni: str = ""
    host_header: str = ""
    has_finalmask: bool = False
    iran_failure_reason: str = ""
    revived_uri: str = ""
    speed_kbps: float | None = None
    dpi_cut_passed: bool | None = None
    dpi_profile: str = ""
    country_name: str = ""          # نام کامل کشور (مثلاً Germany)
    working_uri: str = ""           # لینک آماده با ایموجی و نام کشور در remark (و آی‌پی تمیز در CleanCF)
    ping_type: str = "unknown"      # gate_http | trace_http | ipv4_http | rescue_https | fallback_204
    dpi_status: str = ""            # ok | dpi_cut | unconfirmed_cut | slow | unknown (رفع A6/H-5)
    loop_lag_ms: float | None = None  # تاخیر Event Loop حین سنجش (رفع O-2)
    leak_guard_off: bool = False    # True اگر IP میزبان کشف نشده بود (رفع M-5)
    # امتیاز و متادیتای تحلیل هم‌زمان تمیزی آی‌پی (۰ تا ۱۰۰ — بالاتر = تمیزتر)
    clean_score: int | None = None
    clean_grade: str = ""           # Elite | Clean | Acceptable | Suspicious | Dirty
    fraud_score: int | None = None  # نمره ریسک IP2Proxy (0..100؛ پایین‌تر بهتر)
    is_clean_residential: bool | None = None
    ip_isp: str = ""
    ip_usage_type: str = ""
    ip_risk_flags: str = ""         # پرچم‌های ریسک کشف‌شده (VPN,BOTNET,DATACENTER,...)
    ip_status_reason: str = ""      # توضیح دقیق علت امتیازدهی
    ip_providers_checked: int = 0   # تعداد سرویس‌های پاسخ‌دهنده (۱ تا ۴)
    ip_consensus_summary: str = ""  # خلاصه اجماع سرویس‌ها (مثلاً 3/4 clean | ip2loc=95 proxycheck=100 ...)
    # متریک‌های پیشرفته v49: بنچمارک سرعت واقعی ترتیبی، آپلود، پایداری/Jitter، دسترسی سایت‌محور و منبع ساب
    real_speed_kbps: float | None = None
    upload_ok: bool | None = None
    jitter_ms: float | None = None
    stability_score: int | None = None
    site_unlocks: str = ""
    sub_source_url: str = ""
    udp_ok: bool | None = None
    nat_type: str = ""
    kyc_score: int | None = None
    kyc_grade: str = ""
    kyc_timezone: str = ""
    kyc_flags: str = ""
    kyc_summary: str = ""
    entry_country: str = ""                 # کشور سرور ورودی (مثلاً IR برای تانل‌های ایران->خارج)
    is_relay: bool = False                  # True وقتی سرور ورودی و خروجی در کشور/شبکه متفاوت باشند (تانل/Relay)
    uptime_pct: float | None = None         # درصد آپتایم تاریخی نود در جدول node_reliability
    alive_streak: int = 0                   # تعداد چرخه‌های متوالی زنده بودن نود
    ip_churn_count: int = 0                 # دفعات تغییر Exit-IP همین نود در طول زمان (0 = کاملاً ثابت)
    security_status: str = ""               # clean | warn | mitm | tampered | dns_leak


@dataclass(slots=True)
class ScanFailureRecord:
    """رکورد کامل پراکسی ناموفق همراه با علت دقیق خرابی و تمامی متادیتای فنی."""

    canonical_hash: str
    raw_uri: str
    protocol: str
    json_filename: str
    failure_stage: str
    triage_reason: str
    attempts: int
    last_error: str
    failure_cause: str = ""
    scan_route: str = ScanRoute.IRAN.value
    remark: str = ""
    server_host: str = ""
    resolved_ip: str = ""
    server_port: int = 0
    transport: str = ""
    transport_layer: str = "tcp"
    security: str = ""
    sni: str = ""
    host_header: str = ""
    allow_insecure: bool = False
    has_finalmask: bool = False
    core_engine: str = ""
    outbound_tag: str = ""
    tcp_ms: float | None = None
    is_cloudflare: bool = False
    iran_failure_reason: str = ""


def build_failure_record(
    rec: ProxyRecord,
    *,
    failure_stage: str,
    triage_reason: str,
    attempts: int,
    last_error: str,
    scan_route: str = ScanRoute.IRAN.value,
    core_engine_override: str | None = None,
) -> ScanFailureRecord:
    from utils.failure_explainer import explain_scan_failure

    cause = explain_scan_failure(failure_stage, triage_reason, last_error, scan_route)
    return ScanFailureRecord(
        canonical_hash=rec.canonical_hash,
        raw_uri=rec.raw_uri,
        protocol=rec.protocol,
        json_filename=rec.json_filename,
        failure_stage=failure_stage,
        triage_reason=triage_reason,
        attempts=attempts,
        last_error=last_error,
        failure_cause=cause,
        scan_route=scan_route,
        remark=rec.remark,
        server_host=rec.server_host,
        resolved_ip=rec.resolved_ip,
        server_port=rec.server_port,
        transport=rec.transport,
        transport_layer=rec.transport_layer.value,
        security=rec.security,
        sni=rec.sni,
        host_header=rec.host_header,
        allow_insecure=rec.allow_insecure,
        has_finalmask=rec.has_finalmask,
        core_engine=core_engine_override or rec.core_engine.value,
        outbound_tag=rec.outbound_tag,
        tcp_ms=rec.tcp_ms,
        is_cloudflare=rec.is_cloudflare,
        iran_failure_reason=rec.iran_failure_reason,
    )


@dataclass(slots=True)
class ScanRunStats:
    run_id: int = 0
    xray_version: str = "unknown"
    singbox_version: str = "unknown"
    input_file: str = ""
    dns_mode: str = "doh"
    upstream_url: str = ""
    upstream_mode: str = "dual"
    total_lines: int = 0
    parse_error_count: int = 0
    duplicate_count: int = 0
    unique_valid: int = 0
    resumed_skipped: int = 0
    dns_cache_hits: int = 0
    dns_passed: int = 0
    udp_bypassed: int = 0
    subnet_quarantined_count: int = 0
    tcp_passed: int = 0
    healthy_pass1: int = 0
    rescued_count: int = 0
    multi_pass_rescued_count: int = 0
    clean_cf_rescued_count: int = 0
    finalmask_rescued_count: int = 0
    iran_healthy_count: int = 0
    proxy_healthy_count: int = 0
    stuck_batches_rescued: int = 0
    final_failed_count: int = 0
    clean_residential_count: int = 0
    ip_quality_analyzed_count: int = 0
    leak_guard_active: bool = True
    early_stopped: bool = False
    early_stop_reason: str = ""
    serial_benchmarked_count: int = 0
    resident_pool_used: bool = False
    kyc_bank_ready_count: int = 0
    healed_rescued_count: int = 0
