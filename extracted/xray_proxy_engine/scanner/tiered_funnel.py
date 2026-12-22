"""Three-Tier Cascade Scanning Engine (Ultra-Fast -> Fast -> Normal) for Restricted Networks (v88).

Designed specifically for Iran's multi-layered censorship and router/CGNAT constraints:
  Tier 1 (ultra_fast): Aggressive short timeouts, large batches, high Xray concurrency,
                       1-shot probe, NO in-batch 64KB stall -> sweeps dead nodes & harvests fast nodes.
  Tier 2 (fast):       Moderate timeouts/batches/concurrency, rotates to alternate DNS IP & Clean-CF IP.
  Tier 3 (normal):     Generous timeouts, small batches, low calm concurrency, rotates uTLS/ALPN +
                       optional FinalMask Fragment, prioritized by tcp_ms & ISP Survival Profiler,
                       capped by max_candidates / max_duration_sec.

Key safety mechanisms:
  1) 3-Way Triage Router: ALIVE | HARD_DROP (never re-scanned) | ESCALATE (retryable soft failure).
  2) Async Side-Lane 64KB + WarmPing Verification: Tier 1/2 ALIVE nodes verify in background while
     later tiers run, preventing 64KB downloads from stalling Ultra-Fast sweeps.
  3) Spillover & Saturation Circuit-Breaker: If Tier 1 suffers >=90% soft timeouts (zero/tiny alive)
     or router/NAT saturation, remaining unscanned nodes bypass Tier 1 directly to Tier 2.
  4) Xray Policy Handshake Lock: handshake_timeout_sec = ceil(probe_timeout_sec) per tier so
     Xray goroutines never outlive cancelled Python probes.
  5) Inter-Tier Router Cooldown + Early-Stop (target_healthy) + Per-Tier Budget Caps.
"""
from __future__ import annotations

import asyncio
import inspect
import math
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from config import AppConfig
from models.schemas import (
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
)
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, SpeedCheckResult
from scanner.multi_pass_retry import is_failure_retryable
from utils.async_helpers import cancel_and_drain
from utils.cf_cleaner import CleanCfEndpoint, build_revived_uri
from utils.isp_tuner import DpiProfile
from utils.upstream import UpstreamProxy

if TYPE_CHECKING:
    from scanner.health_scanner import HealthScanner

TierName = Literal["ultra_fast", "fast", "normal"]
TierMode = Literal["cascade", "ultra_fast", "fast", "normal"]
TriageDecision = Literal["ALIVE", "HARD_DROP", "ESCALATE"]

_VALID_TIER_MODES: frozenset[str] = frozenset({"cascade", "ultra_fast", "fast", "normal"})
_TIER3_UTLS_RING: tuple[str, ...] = ("firefox", "safari", "randomized", "edge", "chrome")
_SOFT_TIMEOUT_TOKENS: tuple[str, ...] = (
    "timeout",
    "timed_out",
    "eof",
    "reset",
    "congestion",
    "stall",
    "broken_pipe",
    "tls_handshake",
)


@dataclass(frozen=True, slots=True)
class ScanTierSpec:
    name: TierName
    label: str
    track_id: str
    color: str
    tcp_timeout_sec: float
    probe_timeout_sec: float
    xray_handshake_sec: int
    xray_instances: int
    singbox_instances: int
    batch_size: int
    aimd_initial: int
    aimd_min: int
    aimd_max: int
    use_rescue_targets: bool
    run_in_batch_post_check: bool
    rotate_dns_ip: bool
    rotate_utls: bool
    enable_fragment: bool
    cooldown_after_sec: float
    max_candidates: int = 0        # 0 = نامحدود
    max_duration_sec: float = 0.0  # 0 = نامحدود

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_tier_mode(raw: str | None) -> TierMode:
    v = (raw or "cascade").strip().lower()
    if v in _VALID_TIER_MODES:
        return v  # type: ignore[return-value]
    return "cascade"


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _clamp_float(val: Any, default: float, lo: float, hi: float) -> float:
    try:
        f = float(val)
        if not math.isfinite(f):
            f = default
    except (TypeError, ValueError):
        f = default
    return max(lo, min(hi, f))


def build_three_tier_plan(
    config: AppConfig,
    *,
    is_android: bool | None = None,
    selected_mode: str | None = None,
) -> tuple[ScanTierSpec, ...]:
    """
    ساخت ماتریس ایمن سه‌مرحله‌ای (خیلی سریع / سریع / معمولی) متناسب با ویندوز ۱۱ یا اندروید ۱۶:
    - در اندروید ۱۶ سقف هسته‌های Xray و Batch به شکل خودکار زیر سقف Phantom Process و RAM محدود می‌شود.
    - تایم‌اوت Handshake داخلی Xray دقیقاً همگام با probe_timeout هر مرحله محاسبه می‌شود.
    """
    android = bool(config.is_android) if is_android is None else bool(is_android)
    mode = normalize_tier_mode(selected_mode or getattr(config, "tiered_funnel_mode", "cascade"))

    # --- Tier 1: Ultra-Fast (خیلی سریع) ---
    t1_to = _clamp_float(getattr(config, "tier1_probe_timeout_sec", 2.2), 2.2, 1.0, 6.0)
    t1_tcp = _clamp_float(getattr(config, "tier1_tcp_timeout_sec", 1.2), 1.2, 0.5, 4.0)
    t1_xr = _clamp_int(getattr(config, "tier1_xray_instances", 24), 24, 1, 64)
    t1_sb = _clamp_int(getattr(config, "tier1_singbox_instances", 4), 4, 1, 16)
    t1_bs = _clamp_int(getattr(config, "tier1_batch_size", 32), 32, 4, 64)
    t1_aimd_max = _clamp_int(getattr(config, "tier1_aimd_max", 340), 340, 20, 600)
    t1_cd = _clamp_float(getattr(config, "tier1_cooldown_sec", 1.5), 1.5, 0.0, 10.0)

    # --- Tier 2: Fast (سریع) ---
    t2_to = _clamp_float(getattr(config, "tier2_probe_timeout_sec", 4.5), 4.5, 2.0, 12.0)
    t2_tcp = _clamp_float(getattr(config, "tier2_tcp_timeout_sec", 2.8), 2.8, 1.0, 6.0)
    t2_xr = _clamp_int(getattr(config, "tier2_xray_instances", 14), 14, 1, 48)
    t2_sb = _clamp_int(getattr(config, "tier2_singbox_instances", 3), 3, 1, 12)
    t2_bs = _clamp_int(getattr(config, "tier2_batch_size", 16), 16, 4, 40)
    t2_aimd_max = _clamp_int(getattr(config, "tier2_aimd_max", 180), 180, 16, 400)
    t2_cd = _clamp_float(getattr(config, "tier2_cooldown_sec", 2.5), 2.5, 0.0, 12.0)

    # --- Tier 3: Normal (معمولی / عمیق) ---
    t3_to = _clamp_float(getattr(config, "tier3_probe_timeout_sec", 9.5), 9.5, 4.0, 22.0)
    t3_tcp = _clamp_float(getattr(config, "tier3_tcp_timeout_sec", 5.0), 5.0, 2.0, 10.0)
    t3_xr = _clamp_int(getattr(config, "tier3_xray_instances", 8), 8, 1, 32)
    t3_sb = _clamp_int(getattr(config, "tier3_singbox_instances", 2), 2, 1, 8)
    t3_bs = _clamp_int(getattr(config, "tier3_batch_size", 10), 10, 2, 24)
    t3_aimd_max = _clamp_int(getattr(config, "tier3_aimd_max", 75), 75, 8, 220)
    t3_max_cand = _clamp_int(getattr(config, "tier3_max_candidates", 800), 800, 0, 50000)
    t3_max_dur = _clamp_float(getattr(config, "tier3_max_duration_sec", 120.0), 120.0, 0.0, 3600.0)

    if android:
        t1_to = max(t1_to, 2.5)
        t1_tcp = max(t1_tcp, 1.4)
        t1_xr = min(t1_xr, 8)
        t1_sb = min(t1_sb, 2)
        t1_bs = min(t1_bs, 20)
        t1_aimd_max = min(t1_aimd_max, 160)

        t2_to = max(t2_to, 4.8)
        t2_xr = min(t2_xr, 6)
        t2_sb = min(t2_sb, 2)
        t2_bs = min(t2_bs, 12)
        t2_aimd_max = min(t2_aimd_max, 100)

        t3_xr = min(t3_xr, 4)
        t3_sb = min(t3_sb, 1)
        t3_bs = min(t3_bs, 8)
        t3_aimd_max = min(t3_aimd_max, 48)
        if t3_max_cand > 0:
            t3_max_cand = min(t3_max_cand, 400)

    # رعایت سقف صریح کاربر در صورت تنظیم CLI --xray-instances / --singbox-instances
    explicit_bounds = getattr(config, "explicit_resource_bounds", None) or ()
    if "xray_instances" in explicit_bounds:
        xr_cap = max(1, int(explicit_bounds["xray_instances"] if isinstance(explicit_bounds, dict) else config.xray_instances))
        t1_xr, t2_xr, t3_xr = min(t1_xr, xr_cap), min(t2_xr, xr_cap), min(t3_xr, xr_cap)
    if "singbox_instances" in explicit_bounds:
        sb_cap = max(1, int(explicit_bounds["singbox_instances"] if isinstance(explicit_bounds, dict) else config.singbox_instances))
        t1_sb, t2_sb, t3_sb = min(t1_sb, sb_cap), min(t2_sb, sb_cap), min(t3_sb, sb_cap)

    tier1 = ScanTierSpec(
        name="ultra_fast",
        label="⚡ مرحله ۱: خیلی سریع (Ultra-Fast)",
        track_id="tier1_ultrafast",
        color="cyan",
        tcp_timeout_sec=t1_tcp,
        probe_timeout_sec=t1_to,
        xray_handshake_sec=max(2, min(15, int(math.ceil(t1_to)))),
        xray_instances=t1_xr,
        singbox_instances=t1_sb,
        batch_size=t1_bs,
        aimd_initial=max(16, int(round(t1_aimd_max * 0.82))),
        aimd_min=max(12, int(round(t1_aimd_max * 0.35))),
        aimd_max=t1_aimd_max,
        use_rescue_targets=False,
        run_in_batch_post_check=False,
        rotate_dns_ip=False,
        rotate_utls=False,
        enable_fragment=False,
        cooldown_after_sec=t1_cd,
    )
    tier2 = ScanTierSpec(
        name="fast",
        label="🚀 مرحله ۲: سریع (Fast + چرخش IP)",
        track_id="tier2_fast",
        color="blue",
        tcp_timeout_sec=t2_tcp,
        probe_timeout_sec=t2_to,
        xray_handshake_sec=max(3, min(15, int(math.ceil(t2_to)))),
        xray_instances=t2_xr,
        singbox_instances=t2_sb,
        batch_size=t2_bs,
        aimd_initial=max(12, int(round(t2_aimd_max * 0.80))),
        aimd_min=max(8, int(round(t2_aimd_max * 0.35))),
        aimd_max=t2_aimd_max,
        use_rescue_targets=False,
        run_in_batch_post_check=False,
        rotate_dns_ip=True,
        rotate_utls=False,
        enable_fragment=False,
        cooldown_after_sec=t2_cd,
    )
    tier3 = ScanTierSpec(
        name="normal",
        label="🛡️ مرحله ۳: معمولی عمیق (Normal + uTLS/ALPN)",
        track_id="tier3_normal",
        color="purple",
        tcp_timeout_sec=t3_tcp,
        probe_timeout_sec=t3_to,
        xray_handshake_sec=max(4, min(15, int(math.ceil(t3_to)))),
        xray_instances=t3_xr,
        singbox_instances=t3_sb,
        batch_size=t3_bs,
        aimd_initial=max(8, int(round(t3_aimd_max * 0.75))),
        aimd_min=max(4, int(round(t3_aimd_max * 0.32))),
        aimd_max=t3_aimd_max,
        use_rescue_targets=True,
        run_in_batch_post_check=bool(config.enable_anti_dpi_cut_check or config.enable_warm_ping),
        rotate_dns_ip=True,
        rotate_utls=True,
        # تزریق FinalMask Fragment/UDP-Noise در لایه اختصاصی L3 (stage_l3_finalmask) انجام می‌شود
        # تا مسیر Iran-Fragment، خروجی finalmask_ready.json و Checkpoint لایه ۳ کاملاً دقیق بمانند.
        enable_fragment=False,
        cooldown_after_sec=0.0,
        max_candidates=t3_max_cand,
        max_duration_sec=t3_max_dur,
    )

    if mode == "ultra_fast":
        return (tier1,)
    if mode == "fast":
        return (tier1, tier2)
    if mode == "normal":
        return (tier3,)
    return (tier1, tier2, tier3)


def classify_tier_outcome(
    rec: ProxyRecord,
    failure: ScanFailureRecord | None,
    *,
    is_alive: bool,
) -> TriageDecision:
    """مسیریاب سه‌طرفه شکست (3-Way Triage): زنده / حذف قطعی (عدم بازاسکن) / ارتقا به مرحله بعد."""
    if is_alive:
        return "ALIVE"
    if not is_failure_retryable(failure, rec):
        return "HARD_DROP"
    return "ESCALATE"


def _is_soft_timeout_failure(failure: ScanFailureRecord | None, rec: ProxyRecord) -> bool:
    blob = " ".join(
        (
            (failure.failure_stage if failure else ""),
            (failure.triage_reason if failure else ""),
            (failure.last_error if failure else ""),
            (rec.iran_failure_reason or ""),
        )
    ).lower()
    return any(tok in blob for tok in _SOFT_TIMEOUT_TOKENS)


class SpilloverGuard:
    """
    مدارشکن هوشمند سرریز و اشباع (Tier 1 -> Tier 2):
    اگر در مرحله «خیلی سریع» به دلیل اختلال شدید یا اشباع NAT تقریباً همه نودها دچار
    تایم‌اوت نرم شوند و نود زنده‌ای کشف نشود، باقی صف بدون اتلاف وقت به مرحله «سریع» منتقل می‌شود.
    """

    def __init__(
        self,
        *,
        min_samples: int = 200,
        max_soft_timeout_pct: float = 90.0,
        min_alive_rescue_pct: float = 1.5,
    ) -> None:
        self.min_samples = max(10, int(min_samples))
        self.max_soft_timeout_pct = max(50.0, min(99.5, float(max_soft_timeout_pct)))
        self.min_alive_rescue_pct = max(0.0, float(min_alive_rescue_pct))
        self.total_seen = 0
        self.alive_seen = 0
        self.soft_timeout_seen = 0
        self.hard_drop_seen = 0
        self.tripped = False
        self.trip_reason = ""

    def record(
        self,
        *,
        alive: int = 0,
        soft_timeout: int = 0,
        hard_drop: int = 0,
        saturated: bool = False,
    ) -> bool:
        self.alive_seen += max(0, int(alive))
        self.soft_timeout_seen += max(0, int(soft_timeout))
        self.hard_drop_seen += max(0, int(hard_drop))
        self.total_seen = self.alive_seen + self.soft_timeout_seen + self.hard_drop_seen
        if self.tripped:
            return True
        if saturated and self.total_seen >= max(20, self.min_samples // 4):
            self.tripped = True
            self.trip_reason = "router_nat_saturation"
            return True
        if self.total_seen >= self.min_samples:
            soft_pct = (self.soft_timeout_seen / self.total_seen) * 100.0
            alive_pct = (self.alive_seen / self.total_seen) * 100.0
            if soft_pct >= self.max_soft_timeout_pct and alive_pct < self.min_alive_rescue_pct:
                self.tripped = True
                self.trip_reason = (
                    f"high_soft_timeout_spillover({soft_pct:.1f}%>= {self.max_soft_timeout_pct:.0f}%, "
                    f"alive={alive_pct:.1f}%)"
                )
                return True
        return False


def prioritize_escalation_candidates(
    records: list[ProxyRecord],
    *,
    isp_profile: dict[str, Any] | None = None,
    tier_name: TierName = "normal",
) -> list[ProxyRecord]:
    """
    مرتب‌سازی کاندیداهای ارتقایافته به مرحله ۲ و ۳ بر اساس بیشترین شانس بقا:
    ۱) نودهایی که TCP سالم و سریع (<= 250ms) داشته‌اند (سرور زنده است اما هندشیک کند یا DPI-زده بوده).
    ۲) نودهای دارای IP جایگزین DNS (resolved_ips >= 2).
    ۳) امتیاز بقا در کارنامه زنده ISP (در صورت وجود).
    ۴) کمترین پینگ TCP.
    """
    if len(records) <= 1:
        return list(records)

    combo_scores: dict[str, float] = {}
    if isinstance(isp_profile, dict):
        for c in (isp_profile.get("top_combos") or isp_profile.get("combos") or []):
            if isinstance(c, dict) and c.get("key"):
                try:
                    combo_scores[str(c["key"])] = float(c.get("score") or 0.0)
                except (TypeError, ValueError):
                    pass

    def _rank_key(rec: ProxyRecord) -> tuple[int, int, float, float]:
        tcp = float(rec.tcp_ms) if (rec.tcp_ms is not None and rec.tcp_ms > 0) else 9999.0
        fast_tcp_bucket = 0 if tcp <= 250.0 else (1 if tcp <= 800.0 else 2)
        has_alt_ip = 0 if len(rec.resolved_ips) >= 2 else 1
        cdn_t = rec.cdn_type or ("Cloudflare" if rec.is_cloudflare else "Direct")
        ckey = f"{rec.protocol or 'other'}+{rec.transport or 'tcp'}+{rec.security or 'none'}|{cdn_t}"
        isp_sc = combo_scores.get(ckey, 50.0)
        if tier_name == "fast":
            return (has_alt_ip, fast_tcp_bucket, -isp_sc, tcp)
        return (fast_tcp_bucket, has_alt_ip, -isp_sc, tcp)

    return sorted(records, key=_rank_key)


@dataclass(slots=True)
class TierRunReport:
    name: TierName
    label: str
    candidates_in: int
    scanned_count: int
    alive_count: int
    hard_drop_count: int
    escalated_count: int
    unstarted_spillover_count: int
    elapsed_sec: float
    spillover_tripped: bool = False
    spillover_reason: str = ""
    skipped_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TieredCascadeSummary:
    mode: str = "cascade"
    healthy_records: list[HealthyProxyRecord] = field(default_factory=list)
    healthy_source_proxies: list[ProxyRecord] = field(default_factory=list)
    hard_failures: list[ScanFailureRecord] = field(default_factory=list)
    remaining_failed_sources: list[ProxyRecord] = field(default_factory=list)
    remaining_failures: list[ScanFailureRecord] = field(default_factory=list)
    rescue_timeout_queue: list[ProxyRecord] = field(default_factory=list)
    rescue_cert_queue: list[ProxyRecord] = field(default_factory=list)
    post_check_result: SpeedCheckResult = field(default_factory=SpeedCheckResult)
    post_checked_hashes: set[str] = field(default_factory=set)
    stuck_batches_rescued: int = 0
    db_write_errors: int = 0
    tier_reports: list[TierRunReport] = field(default_factory=list)
    side_lane_verified_count: int = 0
    total_elapsed_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "healthy_total": len(self.healthy_records),
            "hard_drops_total": len(self.hard_failures),
            "remaining_failed_total": len(self.remaining_failed_sources),
            "side_lane_verified_count": self.side_lane_verified_count,
            "total_elapsed_sec": round(self.total_elapsed_sec, 2),
            "tiers": [r.to_dict() for r in self.tier_reports],
        }


class TieredCascadeEngine:
    """
    موتور اجرای آبشاری سه‌مرحله‌ای (خیلی سریع -> سریع -> معمولی) با:
    - مسیریاب سه‌طرفه (ALIVE / HARD_DROP / ESCALATE)
    - لاین جانبی غیرمسدودکننده برای تست ۶۴KB و Warm-Ping نودهای زنده مرحله ۱ و ۲
    - مدارشکن سرریز و اشباع NAT در مرحله ۱
    - چرخش هوشمند IP دوم DNS، IP کلودفلر، uTLS و Fragment در مراحل ۲ و ۳
    """

    def __init__(
        self,
        config: AppConfig,
        scanner: HealthScanner,
        *,
        auto_tuner: Any = None,
    ) -> None:
        self._config = config
        self._scanner = scanner
        self._auto_tuner = auto_tuner

    def _build_tier_overrides(
        self,
        tier: ScanTierSpec,
        candidates: list[ProxyRecord],
        *,
        clean_cf_endpoints: list[CleanCfEndpoint] | None = None,
    ) -> tuple[
        dict[str, tuple[str, int | None]],
        dict[str, str],
        dict[str, str],
    ]:
        addr_ov: dict[str, tuple[str, int | None]] = {}
        utls_ov: dict[str, str] = {}
        alpn_ov: dict[str, str] = {}
        cf_eps = clean_cf_endpoints or []

        for idx, rec in enumerate(candidates):
            # ۱) چرخش آی‌پی جایگزین DNS یا آی‌پی تمیز بعدی کلودفلر
            if tier.rotate_dns_ip:
                if rec.is_cloudflare and cf_eps:
                    cur_ip = rec.runtime_address_override[0] if rec.runtime_address_override else rec.resolved_ip
                    start_i = (idx + (1 if tier.name == "fast" else 2)) % len(cf_eps)
                    ep = next(
                        (cf_eps[(start_i + off) % len(cf_eps)] for off in range(len(cf_eps)) if cf_eps[(start_i + off) % len(cf_eps)].ip != cur_ip),
                        None,
                    )
                    if ep is not None:
                        use_p = ep.port if rec.security == "tls" else None
                        addr_ov[rec.canonical_hash] = (ep.ip, use_p)
                        rec.revived_uri = build_revived_uri(rec.raw_uri, ep.ip, new_port=use_p)
                elif len(rec.resolved_ips) >= 2:
                    ip_idx = 1 if tier.name == "fast" else min(2, len(rec.resolved_ips) - 1)
                    alt_ip = rec.resolved_ips[ip_idx]
                    if alt_ip and alt_ip != rec.resolved_ip:
                        rec.resolved_ip = alt_ip
                        addr_ov[rec.canonical_hash] = (alt_ip, None)

            # ۲) چرخش اثرانگشت uTLS و ALPN در مرحله ۳ (معمولی عمیق)
            if tier.rotate_utls and rec.security in {"tls", "reality"}:
                fp = _TIER3_UTLS_RING[idx % len(_TIER3_UTLS_RING)]
                utls_ov[rec.canonical_hash] = fp
                rec.runtime_utls_fp = fp
                if rec.security == "tls" and rec.transport in {"ws", "tcp", "httpupgrade", "xhttp"}:
                    alpn_ov[rec.canonical_hash] = "http/1.1"

        return addr_ov, utls_ov, alpn_ov

    def _triage_tier_output(
        self,
        out: BatchScanOutput,
        tier_candidates: list[ProxyRecord],
        summary: TieredCascadeSummary,
        alive_hashes: set[str],
        hard_dropped_hashes: set[str],
        all_failures_by_hash: dict[str, ScanFailureRecord],
    ) -> tuple[list[ProxyRecord], int, int]:
        """جداسازی خروجی هر مرحله به ۳ سبد: ALIVE / HARD_DROP / ESCALATE."""
        tier_alive_h: set[str] = set()
        for h_rec in out.healthy_records:
            if h_rec.canonical_hash not in alive_hashes:
                alive_hashes.add(h_rec.canonical_hash)
                summary.healthy_records.append(h_rec)
            tier_alive_h.add(h_rec.canonical_hash)
        for s_rec in out.healthy_source_proxies:
            if s_rec.canonical_hash in tier_alive_h:
                summary.healthy_source_proxies.append(s_rec)

        summary.post_check_result.merge(out.post_check_result)
        summary.post_checked_hashes.update(out.post_checked_hashes)
        summary.stuck_batches_rescued += int(out.stuck_batches_rescued)
        summary.db_write_errors += int(out.db_write_errors)

        for f in out.hard_failures:
            all_failures_by_hash[f.canonical_hash] = f

        cand_by_h = {r.canonical_hash: r for r in tier_candidates}
        unstarted_h = {r.canonical_hash for r in (getattr(out, 'unstarted_records', None) or [])}

        # ترکیب همه شکست‌های این مرحله (failed_source_proxies + rescue_timeout_queue + rescue_cert_queue)
        seen_escalate: set[str] = set()
        escalate_list: list[ProxyRecord] = []
        hard_drop_cnt = 0

        # اول رکوردهای اسکن‌نشده (بر اثر Spillover یا سقف زمان) مستقیم به مرحله بعد می‌روند
        for r_un in (getattr(out, 'unstarted_records', None) or []):
            if r_un.canonical_hash not in alive_hashes and r_un.canonical_hash not in hard_dropped_hashes:
                if r_un.canonical_hash not in seen_escalate:
                    seen_escalate.add(r_un.canonical_hash)
                    escalate_list.append(r_un)

        # سپس رکوردهای ناموفق مرحله فعلی را ۳طرفه دسته‌بندی می‌کنیم
        failed_pool: list[ProxyRecord] = [
            *out.rescue_timeout_queue,
            *out.rescue_cert_queue,
            *out.failed_source_proxies,
        ]
        # اگر در hard_failures رکوردی هست که در failed_pool نیست هم بررسی شود
        for fh_rec in out.hard_failures:
            if fh_rec.canonical_hash in cand_by_h and fh_rec.canonical_hash not in tier_alive_h:
                failed_pool.append(cand_by_h[fh_rec.canonical_hash])

        processed_h: set[str] = set(tier_alive_h) | unstarted_h
        for rec in failed_pool:
            h = rec.canonical_hash
            if h in processed_h or h in alive_hashes or h in hard_dropped_hashes:
                continue
            processed_h.add(h)
            f_rec = all_failures_by_hash.get(h)
            dec = classify_tier_outcome(rec, f_rec, is_alive=False)
            if dec == "HARD_DROP":
                hard_dropped_hashes.add(h)
                hard_drop_cnt += 1
                if f_rec is not None:
                    summary.hard_failures.append(f_rec)
            else:
                if h not in seen_escalate:
                    seen_escalate.add(h)
                    escalate_list.append(rec)

        # حفظ صف نجات گواهی TLS برای لایه L1b در صورت وجود
        for rc in out.rescue_cert_queue:
            if rc.canonical_hash not in alive_hashes and rc.canonical_hash not in hard_dropped_hashes:
                summary.rescue_cert_queue.append(rc)

        return escalate_list, len(tier_alive_h), hard_drop_cnt

    async def run_cascade(
        self,
        records: list[ProxyRecord],
        *,
        tiers: tuple[ScanTierSpec, ...] | None = None,
        pre_tier1_output: BatchScanOutput | None = None,
        upstream: UpstreamProxy | None = None,
        scan_route: str | None = None,
        defer_failure_db_writes: bool = False,
        selected_dpi_profile: DpiProfile | None = None,
        isp_profile: dict[str, Any] | None = None,
        clean_cf_endpoints: list[CleanCfEndpoint] | None = None,
        side_lane_post_check: bool = True,
        on_tier_start: Callable[[ScanTierSpec, int], None] | None = None,
        on_tier_progress: Callable[[ScanTierSpec, int, int, int, int, int], None] | None = None,
        on_tier_done: Callable[[ScanTierSpec, TierRunReport], None] | None = None,
        stop_check: Callable[[], bool] | None = None,
        target_healthy_check: Callable[[int], bool] | None = None,
    ) -> TieredCascadeSummary:
        """اجرای کامل قیف آبشاری سه‌مرحله‌ای با مدیریت کامل لاین جانبی ۶۴KB و مدارشکن سرریز."""
        t_all = time.perf_counter()
        mode = normalize_tier_mode(getattr(self._config, "tiered_funnel_mode", "cascade"))
        plan = tiers if tiers is not None else build_three_tier_plan(self._config, selected_mode=mode)
        summary = TieredCascadeSummary(mode=mode)
        if not records or not plan:
            return summary

        eff_route = scan_route or (ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value)
        alive_hashes: set[str] = set()
        hard_dropped_hashes: set[str] = set()
        all_failures_by_hash: dict[str, ScanFailureRecord] = {}
        side_lane_tasks: list[asyncio.Task[None]] = []
        side_lane_sem = asyncio.Semaphore(1)

        async def _run_side_lane_verify(batch_sources: list[ProxyRecord], batch_healthy: list[HealthyProxyRecord]) -> None:
            if not batch_sources or not batch_healthy:
                return
            if not (self._config.enable_anti_dpi_cut_check or self._config.enable_warm_ping):
                return
            measure_fn = getattr(self._scanner, "measure_post_checks", None)
            if not callable(measure_fn):
                return
            async with side_lane_sem:
                try:
                    sp_res = await measure_fn(
                        batch_sources,
                        upstream=upstream,
                    )
                    if isinstance(sp_res, SpeedCheckResult):
                        summary.post_check_result.merge(sp_res)
                        summary.post_checked_hashes.update(h.canonical_hash for h in batch_healthy)
                        summary.side_lane_verified_count += len(batch_healthy)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    # در صورت خطای لاین جانبی، مرحله Post-Check اصلی آن‌ها را پوشش می‌دهد
                    return

        def _spawn_side_lane(out: BatchScanOutput, tier: ScanTierSpec) -> None:
            if not side_lane_post_check or tier.run_in_batch_post_check:
                return
            unverified_h = [
                h for h in out.healthy_records if h.canonical_hash not in out.post_checked_hashes
            ]
            if not unverified_h:
                return
            uh_set = {h.canonical_hash for h in unverified_h}
            unverified_src = [r for r in out.healthy_source_proxies if r.canonical_hash in uh_set]
            if not unverified_src:
                return
            side_lane_tasks.append(asyncio.create_task(_run_side_lane_verify(unverified_src, unverified_h)))

        current_pool: list[ProxyRecord] = list(records)
        aborted_by_exc = False

        try:
            for t_idx, tier in enumerate(plan):
                is_last_tier = (t_idx == len(plan) - 1)
                if not current_pool:
                    break
                if stop_check is not None and stop_check():
                    break
                if target_healthy_check is not None and target_healthy_check(len(alive_hashes)):
                    summary.tier_reports.append(
                        TierRunReport(
                            name=tier.name,
                            label=tier.label,
                            candidates_in=len(current_pool),
                            scanned_count=0,
                            alive_count=0,
                            hard_drop_count=0,
                            escalated_count=len(current_pool),
                            unstarted_spillover_count=0,
                            elapsed_sec=0.0,
                            skipped_reason="target_healthy_reached",
                        )
                    )
                    break

                # اولویت‌بندی کاندیداها قبل از مرحله ۲ و ۳ + اعمال سقف max_candidates در مرحله ۳
                if t_idx > 0:
                    current_pool = prioritize_escalation_candidates(
                        current_pool, isp_profile=isp_profile, tier_name=tier.name
                    )
                deferred_overflow: list[ProxyRecord] = []
                if tier.max_candidates > 0 and len(current_pool) > tier.max_candidates:
                    deferred_overflow = current_pool[tier.max_candidates :]
                    current_pool = current_pool[: tier.max_candidates]

                if on_tier_start is not None:
                    on_tier_start(tier, len(current_pool))

                t0 = time.perf_counter()
                spill_guard = SpilloverGuard(
                    min_samples=int(getattr(self._config, "tiered_spillover_min_samples", 200)),
                    max_soft_timeout_pct=float(getattr(self._config, "tiered_spillover_timeout_pct", 90.0)),
                )

                # حالت ویژه: اگر مرحله ۱ قبلاً در حالت Streaming اجرا شده باشد، فقط Triage و Side-Lane انجام می‌شود
                if t_idx == 0 and pre_tier1_output is not None:
                    out = pre_tier1_output
                else:
                    if self._auto_tuner is not None and hasattr(self._auto_tuner, "set_stage"):
                        st_name = "direct" if tier.name == "ultra_fast" else ("rescue" if tier.name == "fast" else "finalmask")
                        self._auto_tuner.set_stage(st_name)

                    limiter = AdaptiveConcurrencyLimiter(
                        initial_limit=tier.aimd_initial,
                        min_limit=tier.aimd_min,
                        max_limit=tier.aimd_max,
                        upstream_hol_guard=(upstream is not None),
                    )
                    addr_ov, utls_ov, alpn_ov = self._build_tier_overrides(
                        tier, current_pool, clean_cf_endpoints=clean_cf_endpoints
                    )
                    fm_tcp = (
                        selected_dpi_profile.tcp_finalmask
                        if (tier.enable_fragment and selected_dpi_profile is not None and upstream is None)
                        else None
                    )
                    fm_udp = (
                        selected_dpi_profile.udp_finalmask
                        if (tier.enable_fragment and selected_dpi_profile is not None and upstream is None)
                        else None
                    )

                    prev_done = 0
                    prev_ok = 0

                    def _tier_prog(done: int, total: int, ok: int, rq: int, aimd: int) -> None:
                        nonlocal prev_done, prev_ok
                        if tier.name == "ultra_fast" and not is_last_tier:
                            d_inc = max(0, done - prev_done)
                            ok_inc = max(0, ok - prev_ok)
                            fail_inc = max(0, d_inc - ok_inc)
                            prev_done, prev_ok = done, ok
                            sat_now = False
                            oracle = getattr(self._scanner, "_saturation_oracle", None)
                            if oracle is not None and hasattr(oracle, "is_currently_saturated"):
                                sat_now = bool(oracle.is_currently_saturated())
                            spill_guard.record(alive=ok_inc, soft_timeout=fail_inc, saturated=sat_now)
                        if on_tier_progress is not None:
                            on_tier_progress(tier, done, total, ok, rq, aimd)

                    def _tier_abort_check() -> bool:
                        if stop_check is not None and stop_check():
                            return True
                        if tier.name == "ultra_fast" and not is_last_tier and spill_guard.tripped:
                            return True
                        if tier.max_duration_sec > 0.0 and (time.perf_counter() - t0) >= tier.max_duration_sec:
                            return True
                        return False

                    scan_kwargs: dict[str, Any] = {
                        "timeout_sec": tier.probe_timeout_sec,
                        "limiter": limiter,
                        "rescue_pass": t_idx,
                        "use_rescue_targets": tier.use_rescue_targets,
                        "upstream": upstream,
                        "scan_route": eff_route,
                        "batch_size_override": tier.batch_size,
                        "xray_instances_override": tier.xray_instances,
                        "singbox_instances_override": tier.singbox_instances,
                        "defer_failure_db_writes": (not is_last_tier) or defer_failure_db_writes,
                        "address_overrides": addr_ov or None,
                        "finalmask_tcp": fm_tcp,
                        "finalmask_udp": fm_udp,
                        "utls_fp_overrides": utls_ov or None,
                        "alpn_overrides": alpn_ov or None,
                        "run_in_batch_post_check": tier.run_in_batch_post_check,
                        "progress_callback": _tier_prog,
                        "handshake_timeout_sec_override": tier.xray_handshake_sec,
                        "extra_stop_check": _tier_abort_check,
                    }
                    try:
                        sig_params = inspect.signature(self._scanner.scan_records).parameters
                        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
                        if not has_var_kw:
                            scan_kwargs = {k: v for k, v in scan_kwargs.items() if k in sig_params}
                    except (TypeError, ValueError):
                        pass
                    out = await self._scanner.scan_records(current_pool, **scan_kwargs)

                _spawn_side_lane(out, tier)
                next_pool, tier_alive_cnt, tier_hard_drop_cnt = self._triage_tier_output(
                    out,
                    current_pool,
                    summary,
                    alive_hashes,
                    hard_dropped_hashes,
                    all_failures_by_hash,
                )
                if deferred_overflow:
                    next_pool.extend(deferred_overflow)

                elapsed_t = round(time.perf_counter() - t0, 2)
                rep = TierRunReport(
                    name=tier.name,
                    label=tier.label,
                    candidates_in=len(current_pool),
                    scanned_count=max(0, len(current_pool) - len((getattr(out, 'unstarted_records', None) or []))),
                    alive_count=tier_alive_cnt,
                    hard_drop_count=tier_hard_drop_cnt,
                    escalated_count=len(next_pool),
                    unstarted_spillover_count=len((getattr(out, 'unstarted_records', None) or [])),
                    elapsed_sec=elapsed_t,
                    spillover_tripped=spill_guard.tripped,
                    spillover_reason=spill_guard.trip_reason,
                )
                summary.tier_reports.append(rep)
                if on_tier_done is not None:
                    on_tier_done(tier, rep)

                current_pool = next_pool
                if (
                    not is_last_tier
                    and current_pool
                    and tier.cooldown_after_sec > 0.0
                    and (stop_check is None or not stop_check())
                    and (target_healthy_check is None or not target_healthy_check(len(alive_hashes)))
                ):
                    await asyncio.sleep(tier.cooldown_after_sec)
        except BaseException:
            aborted_by_exc = True
            raise
        finally:
            if side_lane_tasks:
                if aborted_by_exc:
                    await cancel_and_drain(side_lane_tasks)
                else:
                    await asyncio.gather(*side_lane_tasks, return_exceptions=True)

        # باقی‌مانده نهایی پس از آخرین مرحله
        summary.remaining_failed_sources = [
            r for r in current_pool if r.canonical_hash not in alive_hashes and r.canonical_hash not in hard_dropped_hashes
        ]
        summary.remaining_failures = [
            f
            for h, f in all_failures_by_hash.items()
            if h not in alive_hashes and h not in hard_dropped_hashes
        ]
        summary.total_elapsed_sec = round(time.perf_counter() - t_all, 2)
        return summary
