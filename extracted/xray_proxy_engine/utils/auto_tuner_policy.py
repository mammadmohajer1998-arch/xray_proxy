"""Pure, stateless AutoTuner threshold tables, pressure analysis & event models.

Zero OS I/O, zero asyncio loops, and zero mutable controller state — designed for
direct unit testing and deterministic replay.
"""
from __future__ import annotations

from dataclasses import dataclass

from utils.system_metrics import SystemSnapshot


@dataclass(slots=True)
class TunedParams:
    probe_concurrency: int
    xray_instances: int
    singbox_instances: int
    tcp_concurrency: int
    batch_size: int


@dataclass(frozen=True, slots=True)
class TuningThresholds:
    """جدول نام‌گذاری‌شده و مستند آستانه‌های تصمیم‌گیری AutoTuner (جایگزین اعداد جادویی)."""

    high_cpu_pct: float = 82.0
    high_cpu_ewma_pct: float = 84.0
    crit_cpu_pct: float = 92.0
    scale_up_cpu_max_pct: float = 65.0

    high_ram_pct: float = 85.0
    crit_ram_pct: float = 92.0
    min_ram_avail_down_mb: float = 1536.0
    crit_ram_avail_mb: float = 900.0
    scale_up_ram_max_pct: float = 75.0
    scale_up_ram_avail_min_mb: float = 2048.0
    ram_reserve_os_mb: float = 1536.0
    ram_per_xray_mb: float = 96.0
    ram_per_singbox_mb: float = 110.0

    high_net_pct: float = 80.0
    high_net_ewma_pct: float = 82.0
    crit_net_pct: float = 92.0
    scale_up_net_max_pct: float = 65.0

    high_lag_ms: float = 100.0
    high_lag_ewma_ms: float = 110.0
    crit_lag_ms: float = 220.0
    scale_up_lag_max_ms: float = 45.0

    socket_congestion_min: int = 2
    crit_socket_min: int = 6

    sustained_err_min_samples: int = 15
    sustained_err_floor: float = 0.50
    sustained_err_delta: float = 0.14

    latency_knee_floor_ms: float = 350.0
    latency_knee_mult: float = 1.85
    latency_pressure_floor_ms: float = 450.0
    latency_pressure_mult: float = 2.40


DEFAULT_TUNING_THRESHOLDS = TuningThresholds()


VALID_AUTO_TUNE_PROFILES: tuple[str, ...] = ("balanced", "turbo", "overdrive")


def thresholds_for_platform(
    *,
    is_android: bool = False,
    total_ram_mb: float = 16384.0,
    profile: str = "balanced",
) -> TuningThresholds:
    """تولید جدول آستانه‌های متناسب با سیستم‌عامل، کل رم و پروفایل بهره‌وری (balanced | turbo | overdrive)."""
    prof = (profile or "balanced").strip().lower()
    if prof not in VALID_AUTO_TUNE_PROFILES:
        prof = "balanced"

    if is_android:
        low_ram = total_ram_mb <= 4200.0
        if prof == "overdrive":
            return TuningThresholds(
                high_cpu_pct=88.0,
                high_cpu_ewma_pct=89.5,
                crit_cpu_pct=95.0,
                scale_up_cpu_max_pct=76.0,
                high_ram_pct=91.0,
                crit_ram_pct=95.5,
                min_ram_avail_down_mb=360.0 if low_ram else 512.0,
                crit_ram_avail_mb=200.0 if low_ram else 300.0,
                scale_up_ram_max_pct=85.0,
                scale_up_ram_avail_min_mb=540.0 if low_ram else 768.0,
                ram_reserve_os_mb=360.0 if low_ram else 512.0,
                ram_per_xray_mb=46.0 if low_ram else 52.0,
                ram_per_singbox_mb=60.0,
                high_net_pct=88.0,
                high_net_ewma_pct=90.0,
                crit_net_pct=96.0,
                scale_up_net_max_pct=78.0,
                high_lag_ms=135.0,
                high_lag_ewma_ms=145.0,
                crit_lag_ms=280.0,
                scale_up_lag_max_ms=68.0,
            )
        if prof == "turbo":
            return TuningThresholds(
                high_cpu_pct=85.0,
                high_cpu_ewma_pct=86.5,
                crit_cpu_pct=93.0,
                scale_up_cpu_max_pct=70.0,
                high_ram_pct=89.5,
                crit_ram_pct=95.0,
                min_ram_avail_down_mb=400.0 if low_ram else 576.0,
                crit_ram_avail_mb=224.0 if low_ram else 340.0,
                scale_up_ram_max_pct=82.5,
                scale_up_ram_avail_min_mb=620.0 if low_ram else 840.0,
                ram_reserve_os_mb=400.0 if low_ram else 576.0,
                ram_per_xray_mb=48.0 if low_ram else 56.0,
                ram_per_singbox_mb=64.0,
                high_net_pct=85.0,
                high_net_ewma_pct=87.0,
                crit_net_pct=94.0,
                scale_up_net_max_pct=72.0,
                high_lag_ms=125.0,
                high_lag_ewma_ms=135.0,
                crit_lag_ms=260.0,
                scale_up_lag_max_ms=60.0,
            )
        return TuningThresholds(
            high_cpu_pct=80.0,
            high_cpu_ewma_pct=82.0,
            crit_cpu_pct=90.0,
            scale_up_cpu_max_pct=62.0,
            high_ram_pct=88.0,
            crit_ram_pct=94.0,
            min_ram_avail_down_mb=450.0 if low_ram else 640.0,
            crit_ram_avail_mb=256.0 if low_ram else 384.0,
            scale_up_ram_max_pct=80.0,
            scale_up_ram_avail_min_mb=700.0 if low_ram else 960.0,
            ram_reserve_os_mb=450.0 if low_ram else 640.0,
            ram_per_xray_mb=52.0 if low_ram else 60.0,
            ram_per_singbox_mb=68.0,
            high_net_pct=80.0,
            high_net_ewma_pct=82.0,
            crit_net_pct=92.0,
            scale_up_net_max_pct=65.0,
            high_lag_ms=110.0,
            high_lag_ewma_ms=120.0,
            crit_lag_ms=240.0,
            scale_up_lag_max_ms=50.0,
        )

    high_ram_desktop = total_ram_mb >= 10000.0
    if prof == "overdrive":
        return TuningThresholds(
            high_cpu_pct=91.0,
            high_cpu_ewma_pct=92.0,
            crit_cpu_pct=96.5,
            scale_up_cpu_max_pct=82.0,
            high_ram_pct=90.0,
            crit_ram_pct=95.0,
            min_ram_avail_down_mb=1024.0 if high_ram_desktop else 700.0,
            crit_ram_avail_mb=640.0 if high_ram_desktop else 420.0,
            scale_up_ram_max_pct=85.0,
            scale_up_ram_avail_min_mb=1280.0 if high_ram_desktop else 960.0,
            ram_reserve_os_mb=1024.0 if high_ram_desktop else 700.0,
            ram_per_xray_mb=76.0,
            ram_per_singbox_mb=92.0,
            high_net_pct=89.0,
            high_net_ewma_pct=91.0,
            crit_net_pct=96.0,
            scale_up_net_max_pct=82.0,
            high_lag_ms=130.0,
            high_lag_ewma_ms=140.0,
            crit_lag_ms=260.0,
            scale_up_lag_max_ms=65.0,
        )
    if prof == "turbo":
        return TuningThresholds(
            high_cpu_pct=87.0,
            high_cpu_ewma_pct=88.5,
            crit_cpu_pct=94.5,
            scale_up_cpu_max_pct=74.0,
            high_ram_pct=88.0,
            crit_ram_pct=94.0,
            min_ram_avail_down_mb=1280.0 if high_ram_desktop else 800.0,
            crit_ram_avail_mb=768.0 if high_ram_desktop else 460.0,
            scale_up_ram_max_pct=80.0,
            scale_up_ram_avail_min_mb=1536.0 if high_ram_desktop else 1100.0,
            ram_reserve_os_mb=1280.0 if high_ram_desktop else 800.0,
            ram_per_xray_mb=84.0,
            ram_per_singbox_mb=100.0,
            high_net_pct=85.0,
            high_net_ewma_pct=87.0,
            crit_net_pct=94.0,
            scale_up_net_max_pct=74.0,
            high_lag_ms=115.0,
            high_lag_ewma_ms=125.0,
            crit_lag_ms=240.0,
            scale_up_lag_max_ms=55.0,
        )
    if high_ram_desktop:
        return DEFAULT_TUNING_THRESHOLDS
    return TuningThresholds(
        min_ram_avail_down_mb=900.0,
        crit_ram_avail_mb=512.0,
        scale_up_ram_avail_min_mb=1280.0,
        ram_reserve_os_mb=900.0,
    )


@dataclass(slots=True)
class PressureAnalysis:
    """نتیجه خالص تحلیل فشار گلوگاه‌ها در یک تیک (قابل تست مستقل)."""

    post_up_error_spike: bool
    post_up_latency_knee: bool
    sustained_error_spike: bool
    high_cpu: bool
    crit_cpu: bool
    high_ram: bool
    crit_ram: bool
    high_net: bool
    crit_net: bool
    high_lag: bool
    crit_lag: bool
    socket_congestion: bool
    crit_socket: bool
    latency_pressure: bool
    eff_lat_knee: float

    @property
    def any_rollback(self) -> bool:
        return self.post_up_error_spike or self.post_up_latency_knee

    @property
    def any_pressure(self) -> bool:
        return (
            self.high_cpu
            or self.high_ram
            or self.high_net
            or self.high_lag
            or self.socket_congestion
            or self.sustained_error_spike
            or self.latency_pressure
        )

    @property
    def is_severe(self) -> bool:
        return self.crit_cpu or self.crit_ram or self.crit_net or self.crit_lag or self.crit_socket


def analyze_pressure(
    *,
    snap: SystemSnapshot,
    cpu_ewma: float,
    net_ewma: float,
    lag_ms: float,
    lag_ewma: float,
    d_ok: int,
    d_loc: int,
    d_total: int,
    err_rate: float,
    baseline_err_ewma: float | None,
    pre_step_err_rate: float,
    err_margin: float,
    ticks_since_scale_up: int,
    win_lat_ms: float,
    latency_ewma_ms: float,
    min_latency_ms: float,
    pre_step_latency_ms: float,
    goodput_pps: float,
    pre_step_goodput_pps: float,
    thresholds: TuningThresholds = DEFAULT_TUNING_THRESHOLDS,
) -> PressureAnalysis:
    """تابع خالص تحلیل فشار منابع، خطاها و زانوی اشباع تأخیر (بدون عارضه جانبی)."""
    t = thresholds
    eff_cpu = max(snap.cpu_pct, cpu_ewma)
    eff_net = max(snap.net_util_pct, net_ewma)
    eff_lag = max(lag_ms, lag_ewma)
    eff_lat_knee = max(win_lat_ms, latency_ewma_ms)

    return PressureAnalysis(
        post_up_error_spike=(
            ticks_since_scale_up <= 2
            and d_total >= 12
            and err_rate > (pre_step_err_rate + err_margin)
        ),
        post_up_latency_knee=(
            ticks_since_scale_up <= 2
            and d_ok >= 10
            and pre_step_latency_ms >= 30.0
            and eff_lat_knee >= max(t.latency_knee_floor_ms, pre_step_latency_ms * t.latency_knee_mult)
            and goodput_pps <= (pre_step_goodput_pps * 1.02)
        ),
        sustained_error_spike=(
            d_total >= t.sustained_err_min_samples
            and baseline_err_ewma is not None
            and err_rate >= t.sustained_err_floor
            and (err_rate - baseline_err_ewma) >= t.sustained_err_delta
        ),
        high_cpu=(snap.cpu_pct >= t.high_cpu_pct or eff_cpu >= t.high_cpu_ewma_pct),
        crit_cpu=(snap.cpu_pct >= t.crit_cpu_pct),
        high_ram=(snap.ram_pct >= t.high_ram_pct or snap.ram_avail_mb < t.min_ram_avail_down_mb),
        crit_ram=(snap.ram_pct >= t.crit_ram_pct or snap.ram_avail_mb < t.crit_ram_avail_mb),
        high_net=(snap.net_util_pct >= t.high_net_pct or eff_net >= t.high_net_ewma_pct),
        crit_net=(snap.net_util_pct >= t.crit_net_pct),
        high_lag=(lag_ms >= t.high_lag_ms or eff_lag >= t.high_lag_ewma_ms),
        crit_lag=(lag_ms >= t.crit_lag_ms),
        socket_congestion=(d_loc >= t.socket_congestion_min),
        crit_socket=(d_loc >= t.crit_socket_min),
        latency_pressure=(
            min_latency_ms >= 20.0
            and latency_ewma_ms >= max(t.latency_pressure_floor_ms, min_latency_ms * t.latency_pressure_mult)
            and d_total >= 15
        ),
        eff_lat_knee=eff_lat_knee,
    )


@dataclass(slots=True)
class AutoTuneEvent:
    action: str                     # "init" | "up" | "down" | "rollback" | "hold" | "disabled"
    reason: str
    snapshot: SystemSnapshot
    params: TunedParams
    prev_params: TunedParams | None
    error_rate_pct: float
    local_errors: int
    loop_lag_ms: float
    bottleneck: str = "none"
    throughput_pps: float = 0.0
    goodput_pps: float = 0.0
    latency_ms: float = 0.0
    stage: str = "direct"

