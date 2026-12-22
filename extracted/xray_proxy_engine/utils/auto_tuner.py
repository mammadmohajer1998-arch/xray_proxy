"""Adaptive resource & performance controller (AutoTuner) + deterministic replay.

Refactored architecture:
- Concurrency primitive -> utils/concurrency_gate.py (DynamicConcurrencyGate)
- OS telemetry sampler  -> utils/system_metrics.py (SystemSnapshot, SystemMetricsSampler)
- Pure decision policy  -> utils/auto_tuner_policy.py (TuningThresholds, analyze_pressure, ...)
- Stateful controller   -> utils/auto_tuner.py (AutoTuner, ReplayFrame, replay_auto_tune)

All moved public symbols are re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from config import AppConfig
from utils.auto_tuner_policy import (
    DEFAULT_TUNING_THRESHOLDS,
    VALID_AUTO_TUNE_PROFILES,
    AutoTuneEvent,
    PressureAnalysis,
    TunedParams,
    TuningThresholds,
    analyze_pressure,
    thresholds_for_platform,
)
from utils.concurrency_gate import DynamicConcurrencyGate
from utils.io_helpers import get_logger
from utils.system_metrics import (
    _WIN_FILETIME,
    _WIN_GUID,
    _WIN_MEMORYSTATUSEX,
    _WIN_MIB_IF_ROW2,
    _WIN_MIB_IFROW,
    SystemMetricsSampler,
    SystemSnapshot,
)

_LOG = get_logger("auto_tuner")


class AutoTuner:
    """
    کنترلر حرفه‌ای و تطبیقی منابع و کارایی (نسخه v36 — Fail-Safe Sensor + Named Thresholds + Pure Pressure Analysis):
    - در صورت خطای سنسور منابع (None یا sample_ok=False)، به حالت hold می‌رود و هرگز پارامترها را بالا نمی‌برد.
    - فیلتر نامتقارن EWMA، تفکیک گلوگاه‌ها (CPU / RAM / NIC / Lag / Socket / Error-Spike / Latency-Knee)،
      محاسبه بودجه واقعی RAM به ازای هر هسته Go و پشتیبانی از تست Replay روی traceهای ضبط‌شده.
    """

    _STAGE_PROFILES: dict[str, dict[str, float | int]] = {
        "direct": {"max_bs_cap": 20, "ramp_mult": 1.0, "err_margin": 0.08},
        "tcp": {"max_bs_cap": 20, "ramp_mult": 1.0, "err_margin": 0.09},
        "rescue": {"max_bs_cap": 14, "ramp_mult": 0.75, "err_margin": 0.07},
        "finalmask": {"max_bs_cap": 12, "ramp_mult": 0.70, "err_margin": 0.07},
        "upstream": {"max_bs_cap": 12, "ramp_mult": 0.70, "err_margin": 0.06},
    }

    def __init__(
        self,
        config: AppConfig,
        *,
        enabled: bool | None = None,
        interval_sec: float | None = None,
        sampler_fn: Callable[[], SystemSnapshot | None] | None = None,
        on_event: Callable[[AutoTuneEvent], None] | None = None,
        on_telemetry: Callable[[AutoTuneEvent], None] | None = None,
        thresholds: TuningThresholds | None = None,
    ) -> None:
        self._config = config
        self._enabled = bool(config.enable_auto_tune if enabled is None else enabled)
        self._interval_sec = max(0.5, float(config.auto_tune_interval_sec if interval_sec is None else interval_sec))
        self._sampler = SystemMetricsSampler() if sampler_fn is None else None
        self._sampler_fn = sampler_fn or self._sampler.sample  # type: ignore[union-attr]
        self._on_event = on_event
        self._on_telemetry = on_telemetry
        is_android = bool(getattr(config, "is_android", False))
        self._is_android = is_android

        prof = str(getattr(config, "auto_tune_profile", "balanced") or "balanced").strip().lower()
        self._profile: str = prof if prof in VALID_AUTO_TUNE_PROFILES else "balanced"

        cores = max(2, os.cpu_count() or 4)
        self._min_probe = max(16 if is_android else 20, min(config.aimd_min_concurrency, config.aimd_initial_concurrency))
        base_max_probe = max(config.aimd_max_concurrency, config.aimd_initial_concurrency)

        explicit_bounds = set(getattr(config, "explicit_resource_bounds", ()) or ())
        self._min_xray = 1 if ("xray_instances" in explicit_bounds and config.xray_instances <= 1) else max(2, min(4, config.xray_instances))
        self._min_sb = 1
        self._min_bs = max(1, min(6, config.batch_size_per_core)) if "batch_size" in explicit_bounds else max(4, min(6, config.batch_size_per_core))

        if is_android:
            if self._profile == "overdrive":
                auto_max_xray = max(config.xray_instances, min(14, max(8, cores + 2)))
                auto_max_sb = max(config.singbox_instances, 3)
                auto_max_tcp = max(config.tcp_precheck_concurrency, 240)
                auto_max_bs = max(config.batch_size_per_core, 20)
                self._max_probe = max(base_max_probe, 280)
            elif self._profile == "turbo":
                auto_max_xray = max(config.xray_instances, min(12, max(8, cores)))
                auto_max_sb = max(config.singbox_instances, 3)
                auto_max_tcp = max(config.tcp_precheck_concurrency, 180)
                auto_max_bs = max(config.batch_size_per_core, 16)
                self._max_probe = max(base_max_probe, 220)
            else:
                auto_max_xray = max(config.xray_instances, min(10, max(6, cores)))
                auto_max_sb = max(config.singbox_instances, 2)
                auto_max_tcp = max(config.tcp_precheck_concurrency, 120)
                auto_max_bs = max(config.batch_size_per_core, 12)
                self._max_probe = base_max_probe
            self._min_tcp = max(10, min(32, config.tcp_precheck_concurrency))
        else:
            if self._profile == "overdrive":
                auto_max_xray = max(config.xray_instances, min(72, max(44, cores * 4)))
                auto_max_sb = max(config.singbox_instances, min(16, max(8, cores // 2)))
                auto_max_tcp = max(config.tcp_precheck_concurrency, 600)
                auto_max_bs = max(config.batch_size_per_core, 32)
                self._max_probe = max(base_max_probe, min(720, max(480, cores * 36)))
            elif self._profile == "turbo":
                auto_max_xray = max(config.xray_instances, min(56, max(32, cores * 3)))
                auto_max_sb = max(config.singbox_instances, min(12, max(6, cores // 2)))
                auto_max_tcp = max(config.tcp_precheck_concurrency, 450)
                auto_max_bs = max(config.batch_size_per_core, 26)
                self._max_probe = max(base_max_probe, min(560, max(420, cores * 28)))
            else:
                auto_max_xray = max(config.xray_instances, min(40, max(24, cores * 2)))
                auto_max_sb = max(config.singbox_instances, min(8, max(4, cores // 3)))
                auto_max_tcp = max(config.tcp_precheck_concurrency, 300)
                auto_max_bs = max(config.batch_size_per_core, 20)
                self._max_probe = base_max_probe
            self._min_tcp = max(10, min(60, config.tcp_precheck_concurrency))

        # احترام کامل به سقف‌های صریح CLI (مقدار کاربر سقف سخت است، نه کف!)
        self._max_xray = max(self._min_xray, config.xray_instances) if "xray_instances" in explicit_bounds else auto_max_xray
        self._max_sb = max(self._min_sb, config.singbox_instances) if "singbox_instances" in explicit_bounds else auto_max_sb
        self._max_tcp = max(self._min_tcp, config.tcp_precheck_concurrency) if "tcp_concurrency" in explicit_bounds else auto_max_tcp
        self._max_bs = max(self._min_bs, config.batch_size_per_core) if "batch_size" in explicit_bounds else auto_max_bs

        self._params = TunedParams(
            probe_concurrency=config.aimd_initial_concurrency,
            xray_instances=config.xray_instances,
            singbox_instances=config.singbox_instances,
            tcp_concurrency=config.tcp_precheck_concurrency,
            batch_size=config.batch_size_per_core,
        )

        self.xray_gate = DynamicConcurrencyGate(self._params.xray_instances, self._min_xray, self._max_xray)
        self.singbox_gate = DynamicConcurrencyGate(self._params.singbox_instances, self._min_sb, self._max_sb)
        self.tcp_gate = DynamicConcurrencyGate(self._params.tcp_concurrency, self._min_tcp, self._max_tcp)

        self._active_limiters: dict[int, tuple[Any, int | None]] = {}

        self._cnt_ok = 0
        self._cnt_timeout = 0
        self._cnt_local_err = 0
        self._cnt_hard_fail = 0
        self._prev_totals = (0, 0, 0, 0)
        self._lat_sum_ms: float = 0.0
        self._lat_cnt: int = 0
        self._latency_ewma_ms: float = 0.0
        self._min_latency_ms: float = 0.0
        self._pre_step_latency_ms: float = 0.0
        self._pre_step_goodput_pps: float = 0.0

        self._cpu_ewma: float | None = None
        self._net_ewma: float | None = None
        self._lag_ewma: float | None = None
        self._baseline_err_ewma: float | None = None

        self._last_err_rate: float = 0.0
        self._last_local_errs: int = 0
        self._last_loop_lag_ms: float = 0.0
        self._last_throughput_pps: float = 0.0
        self._last_goodput_pps: float = 0.0
        self._last_bottleneck: str = "none"
        self._stage: str = "direct"
        self._last_action: str = "init" if self._enabled else "disabled"
        self._last_reason: str = "startup" if self._enabled else "manual_disabled"

        self._ticks_since_scale_up: int = 99
        self._consecutive_rollbacks: int = 0
        self._healthy_ticks_streak: int = 0
        self._total_rollbacks: int = 0
        self.sensor_failures: int = 0
        self._pre_step_err_rate: float = 0.0
        self._scale_up_cooldown_until: float = 0.0
        self._last_tick_ts: float | None = None

        self._soft_probe_ceiling: int = self._max_probe
        self._soft_xray_ceiling: int = self._max_xray
        self._best_goodput_pps: float = 0.0
        self._best_params: TunedParams | None = None

        init_snap = self._safe_sample()
        self._last_snapshot: SystemSnapshot = (
            init_snap if init_snap is not None else SystemSnapshot(cpu_cores=cores, sample_ok=False)
        )
        self._explicit_thresholds = thresholds is not None
        self._thresholds_calibrated = self._explicit_thresholds or self._last_snapshot.sample_ok
        self._warned_suspend = False
        if thresholds is not None:
            self._thresholds = thresholds
        else:
            default_ram = 6144.0 if is_android else 16384.0
            ram_mb = self._last_snapshot.ram_total_mb if self._last_snapshot.sample_ok else default_ram
            self._thresholds = thresholds_for_platform(is_android=is_android, total_ram_mb=ram_mb, profile=self._profile)
            if is_android and "xray_instances" not in explicit_bounds:
                if self._profile == "overdrive":
                    ram_tier_xr = 8 if ram_mb <= 4200.0 else (11 if ram_mb <= 7500.0 else 14)
                elif self._profile == "turbo":
                    ram_tier_xr = 7 if ram_mb <= 4200.0 else (10 if ram_mb <= 7500.0 else 12)
                else:
                    ram_tier_xr = 6 if ram_mb <= 4200.0 else (8 if ram_mb <= 7500.0 else 10)
                self._max_xray = max(self._min_xray, min(self._max_xray, max(config.xray_instances, ram_tier_xr)))
                self.xray_gate = DynamicConcurrencyGate(self._params.xray_instances, self._min_xray, self._max_xray)
        self._task: asyncio.Task[None] | None = None
        self._last_periodic_report_ts: float = time.monotonic()

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def params(self) -> TunedParams:
        return self._params

    @property
    def current_batch_size(self) -> int:
        return max(self._min_bs, min(self._params.batch_size, self._stage_max_batch()))

    @property
    def max_xray_instances(self) -> int:
        return self._max_xray

    @property
    def max_singbox_instances(self) -> int:
        return self._max_sb

    @property
    def max_tcp_concurrency(self) -> int:
        return self._max_tcp

    @property
    def profile(self) -> str:
        return self._profile

    @property
    def stage(self) -> str:
        return self._stage

    def set_stage(self, stage_name: str) -> None:
        """تنظیم پروفایل مرحله فعلی اسکن (direct | tcp | rescue | finalmask | upstream) و اعمال فوری سقف دسته."""
        norm = (stage_name or "direct").strip().lower()
        self._stage = norm if norm in self._STAGE_PROFILES else "direct"
        self._params.batch_size = max(self._min_bs, min(self._params.batch_size, self._stage_max_batch()))
        self._min_latency_ms = 0.0
        self._latency_ewma_ms = 0.0

    def _safe_sample(self) -> SystemSnapshot | None:
        """خواندن امن سنسور: در صورت خطا یا نمونه نامعتبر، None برمی‌گرداند (هرگز مقادیر جعلی سالم نمی‌سازد)."""
        try:
            snap = self._sampler_fn()
            if snap is None or not getattr(snap, "sample_ok", True):
                return None
            return snap
        except Exception as exc:
            if self.sensor_failures == 0:
                _LOG.warning("AutoTuner system metrics sampler failed (holding parameters safely): %s", exc)
            return None

    @staticmethod
    def _ewma_asym(prev: float | None, val: float, *, alpha_up: float = 0.65, alpha_down: float = 0.30) -> float:
        """فیلتر نامتقارن EWMA: واکنش سریع به جهش بار (alpha_up) و تثبیت نرم در افت (alpha_down)."""
        if prev is None:
            return val
        alpha = alpha_up if val >= prev else alpha_down
        return alpha * val + (1.0 - alpha) * prev

    def _ram_safe_xray_cap(self, snap: SystemSnapshot) -> int:
        """محاسبه سقف ایمن هسته‌های Xray بر اساس رم آزاد و بودجه واقعی هر هسته Go."""
        t = self._thresholds
        sb_mem_mb = self._params.singbox_instances * t.ram_per_singbox_mb
        headroom_mb = snap.ram_avail_mb - t.ram_reserve_os_mb - sb_mem_mb
        if headroom_mb <= 0:
            return self._min_xray
        extra_possible = int(headroom_mb // t.ram_per_xray_mb)
        return max(self._min_xray, min(self._max_xray, self._params.xray_instances + extra_possible))

    def _stage_max_batch(self) -> int:
        prof = self._STAGE_PROFILES.get(self._stage, self._STAGE_PROFILES["direct"])
        return min(self._max_bs, int(prof["max_bs_cap"]))

    def register_limiter(self, limiter: Any, *, max_cap: int | None = None) -> None:
        if limiter is not None:
            self._active_limiters[id(limiter)] = (limiter, max_cap)

    def unregister_limiter(self, limiter: Any | None = None) -> None:
        if limiter is None:
            self._active_limiters.clear()
        else:
            self._active_limiters.pop(id(limiter), None)

    def attach_limiter(self, limiter: Any, *, max_cap: int | None = None) -> None:
        self.register_limiter(limiter, max_cap=max_cap)

    def record_probe_outcome(self, kind: str, *, latency_ms: float | None = None) -> None:
        if kind == "ok":
            self._cnt_ok += 1
            if latency_ms is not None and latency_ms > 0.0:
                self._lat_sum_ms += float(latency_ms)
                self._lat_cnt += 1
        elif kind == "timeout":
            self._cnt_timeout += 1
        elif kind == "local_err":
            self._cnt_local_err += 1
        else:
            self._cnt_hard_fail += 1

    def get_telemetry_summary(self) -> dict[str, Any]:
        s = self._last_snapshot
        p = self._params
        return {
            "enabled": self._enabled,
            "profile": self._profile,
            "stage": self._stage,
            "ceilings": {
                "probe_concurrency": self._max_probe,
                "xray_instances": self._max_xray,
                "singbox_instances": self._max_sb,
                "tcp_concurrency": self._max_tcp,
                "batch_size": self._max_bs,
            },
            "action": self._last_action,
            "reason": self._last_reason,
            "bottleneck": self._last_bottleneck,
            "sensor_ok": s.sample_ok,
            "sensor_failures": self.sensor_failures,
            "cpu_pct": s.cpu_pct,
            "ram_pct": s.ram_pct,
            "ram_avail_mb": s.ram_avail_mb,
            "net_util_pct": s.net_util_pct,
            "net_valid": bool(getattr(s, "net_valid", True)),
            "ram_valid": bool(getattr(s, "ram_valid", True)),
            "cpu_source": str(getattr(s, "cpu_source", "os")),
            "loop_lag_ms": round(self._last_loop_lag_ms, 1),
            "error_rate_pct": round(self._last_err_rate * 100.0, 1),
            "throughput_pps": round(self._last_throughput_pps, 1),
            "goodput_pps": round(self._last_goodput_pps, 1),
            "latency_ewma_ms": round(self._latency_ewma_ms, 1),
            "soft_probe_ceiling": self._soft_probe_ceiling,
            "soft_xray_ceiling": self._soft_xray_ceiling,
            "total_rollbacks": self._total_rollbacks,
            "params": {
                "probe_concurrency": p.probe_concurrency,
                "xray_instances": p.xray_instances,
                "singbox_instances": p.singbox_instances,
                "tcp_concurrency": p.tcp_concurrency,
                "batch_size": p.batch_size,
            },
        }

    def format_compact_status(self) -> str:
        p = self._params
        if not self._enabled:
            return f"AT:OFF conc={p.probe_concurrency} xr={p.xray_instances} tcp={p.tcp_concurrency} bs={p.batch_size}"
        s = self._last_snapshot
        if not s.sample_ok:
            return f"AT! sensor=ERR conc={p.probe_concurrency} xr={p.xray_instances} tcp={p.tcp_concurrency} bs={p.batch_size}"
        arrow = {"up": "↑", "down": "↓", "rollback": "⇊", "hold": "=", "init": "•"}.get(self._last_action, "•")
        net_txt = (
            (f"{s.net_kbps / 1024.0:.1f}MB/s" if s.net_kbps >= 1024.0 else f"{s.net_kbps:.0f}KB/s")
            if getattr(s, "net_valid", True)
            else "SELinux"
        )
        pps_txt = f" {self._last_throughput_pps:.0f}p/s" if self._last_throughput_pps >= 1.0 else ""
        return (
            f"AT{arrow} C={s.cpu_pct:.0f}% R={s.ram_pct:.0f}% N={net_txt}{pps_txt} "
            f"conc={p.probe_concurrency} xr={p.xray_instances} tcp={p.tcp_concurrency} bs={p.batch_size} "
            f"err={self._last_err_rate * 100.0:.0f}%"
        )

    def format_detailed_status(self) -> str:
        p = self._params
        s = self._last_snapshot
        mode = "ON (Adaptive Pro)" if self._enabled else "OFF (Manual Fixed)"
        if getattr(s, "net_valid", True):
            net_val_s = f"{s.net_kbps / 1024.0:.2f} MB/s" if s.net_kbps >= 1024.0 else f"{s.net_kbps:.0f} KB/s"
            nic_part = f"NIC={net_val_s} ({s.net_util_pct:.0f}% of {s.net_link_mbps:.0f}Mbps)"
        else:
            nic_part = "NIC=N/A(SELinux)"
        perf_part = (
            f" | rate={self._last_throughput_pps:.1f}p/s(ok={self._last_goodput_pps:.1f}/s)"
            if self._last_throughput_pps > 0
            else ""
        )
        sensor_part = f" | sensor_fail={self.sensor_failures}" if self.sensor_failures else ""
        return (
            f"AutoTuner={mode}[{self._stage}] | CPU={s.cpu_pct:.1f}% ({s.cpu_cores}T,{getattr(s, 'cpu_source', 'os')}) | "
            f"RAM={s.ram_pct:.1f}% ({s.ram_avail_mb:.0f}MB free) | "
            f"{nic_part}{perf_part}{sensor_part} | "
            f"Params: conc={p.probe_concurrency}, xray={p.xray_instances}, "
            f"singbox={p.singbox_instances}, tcp={p.tcp_concurrency}, batch={p.batch_size}"
        )

    async def _apply_params_to_runtime(self, *, action: str = "set") -> None:
        await self.xray_gate.set_limit(self._params.xray_instances)
        await self.singbox_gate.set_limit(self._params.singbox_instances)
        await self.tcp_gate.set_limit(self._params.tcp_concurrency)
        active_items = list(self._active_limiters.values())
        if not active_items:
            return
        share_div = len(active_items)
        for limiter, cap in active_items:
            if limiter is None or not hasattr(limiter, "apply_auto_tune_target"):
                continue
            target = max(1, self._params.probe_concurrency // share_div)
            if cap is not None:
                target = min(target, cap)
            await limiter.apply_auto_tune_target(target, action=action)

    def _clone_params(self) -> TunedParams:
        return TunedParams(
            probe_concurrency=self._params.probe_concurrency,
            xray_instances=self._params.xray_instances,
            singbox_instances=self._params.singbox_instances,
            tcp_concurrency=self._params.tcp_concurrency,
            batch_size=self._params.batch_size,
        )

    def _consume_window_deltas(self, dt_sec: float) -> tuple[int, int, int, float]:
        """مصرف شمارنده‌های پنجره اخیر و به‌روزرسانی گذردهی، نرخ خطا و EWMA تأخیر."""
        cur_totals = (self._cnt_ok, self._cnt_timeout, self._cnt_local_err, self._cnt_hard_fail)
        d_ok = cur_totals[0] - self._prev_totals[0]
        d_to = cur_totals[1] - self._prev_totals[1]
        d_loc = cur_totals[2] - self._prev_totals[2]
        d_hard = cur_totals[3] - self._prev_totals[3]
        self._prev_totals = cur_totals

        d_total = d_ok + d_to + d_loc + d_hard
        self._last_local_errs = d_loc
        self._last_throughput_pps = d_total / dt_sec if d_total > 0 else 0.0
        self._last_goodput_pps = d_ok / dt_sec if d_ok > 0 else 0.0
        if d_total >= 10:
            self._last_err_rate = (d_to + d_loc) / max(1, d_total)
        elif d_total > 0:
            inst_err = (d_to + d_loc) / d_total
            w_alpha = min(0.5, d_total / 10.0)
            self._last_err_rate = w_alpha * inst_err + (1.0 - w_alpha) * self._last_err_rate
        elif self._last_err_rate > 0.0:
            # افت آرام نرخ خطای کهنه در پنجره‌های بدون ترافیک تا تصمیم‌های بعدی قفل نشوند
            target_err = self._baseline_err_ewma if self._baseline_err_ewma is not None else 0.0
            self._last_err_rate = 0.70 * self._last_err_rate + 0.30 * target_err

        win_lat = 0.0
        if self._lat_cnt > 0:
            win_lat = self._lat_sum_ms / self._lat_cnt
            self._lat_sum_ms = 0.0
            self._lat_cnt = 0
            self._latency_ewma_ms = (
                win_lat if self._latency_ewma_ms <= 0.0 else (0.35 * win_lat + 0.65 * self._latency_ewma_ms)
            )
            if self._min_latency_ms <= 0.0 or win_lat < self._min_latency_ms:
                self._min_latency_ms = win_lat
            else:
                self._min_latency_ms = 0.02 * win_lat + 0.98 * self._min_latency_ms
        return d_ok, d_loc, d_total, win_lat

    def _apply_decision_rules(
        self,
        *,
        snap: SystemSnapshot,
        pressure: PressureAnalysis,
        d_ok: int,
        d_loc: int,
        d_total: int,
        cur_now: float,
        ramp_mult: float,
    ) -> tuple[str, str, str]:
        """اعمال قوانین تصمیم‌گیری روی self._params؛ خروجی: (action, reason, bottleneck)."""
        t = self._thresholds

        if pressure.any_rollback:
            self._consecutive_rollbacks += 1
            self._total_rollbacks += 1
            self._healthy_ticks_streak = 0
            if pressure.post_up_error_spike:
                bottleneck = "error_spike"
                reason = f"error_spike_after_scale_up({self._pre_step_err_rate*100:.0f}%->{self._last_err_rate*100:.0f}%)"
            else:
                bottleneck = "latency_knee"
                reason = f"latency_knee({self._pre_step_latency_ms:.0f}ms->{pressure.eff_lat_knee:.0f}ms)"

            self._scale_down_targeted(
                cpu=False, ram=False, net=True, lag=False, err=True, severe=(self._consecutive_rollbacks >= 2)
            )
            if self._best_params is not None and self._best_params.probe_concurrency < self._params.probe_concurrency:
                self._params.probe_concurrency = max(self._min_probe, self._best_params.probe_concurrency)
                self._params.xray_instances = max(self._min_xray, min(self._params.xray_instances, self._best_params.xray_instances))

            self._soft_probe_ceiling = max(self._min_probe, self._params.probe_concurrency + 12)
            self._soft_xray_ceiling = max(self._min_xray, self._params.xray_instances + 1)
            cooldown = min(60.0, 18.0 * (1.55 ** (self._consecutive_rollbacks - 1)))
            self._scale_up_cooldown_until = cur_now + cooldown
            self._ticks_since_scale_up = 99
            return "rollback", reason, bottleneck

        if pressure.any_pressure:
            self._healthy_ticks_streak = 0
            reasons: list[str] = []
            b_tags: list[str] = []
            if pressure.high_cpu:
                reasons.append(f"cpu={snap.cpu_pct:.0f}%")
                b_tags.append("cpu")
            if pressure.high_ram:
                reasons.append(f"ram={snap.ram_pct:.0f}%({snap.ram_avail_mb:.0f}MB)")
                b_tags.append("ram")
            if pressure.high_net:
                reasons.append(f"net={snap.net_util_pct:.0f}%")
                b_tags.append("net")
            if pressure.high_lag:
                reasons.append(f"lag={self._last_loop_lag_ms:.0f}ms")
                b_tags.append("lag")
            if pressure.socket_congestion:
                reasons.append(f"local_err={d_loc}")
                b_tags.append("socket")
            if pressure.sustained_error_spike:
                reasons.append(f"err_spike={self._last_err_rate*100:.0f}%")
                b_tags.append("err_spike")
            if pressure.latency_pressure and not reasons:
                reasons.append(f"lat_grad={self._latency_ewma_ms:.0f}ms")
                b_tags.append("latency")

            self._scale_down_targeted(
                cpu=pressure.high_cpu,
                ram=pressure.high_ram,
                net=pressure.high_net or pressure.socket_congestion,
                lag=pressure.high_lag,
                err=pressure.sustained_error_spike or pressure.latency_pressure,
                severe=pressure.is_severe,
            )
            self._scale_up_cooldown_until = cur_now + (16.0 if pressure.is_severe else 12.0)
            self._ticks_since_scale_up = 99
            return "down", "+".join(reasons), "+".join(b_tags) or "pressure"

        # وضعیت سالم و بدون فشار بحرانی
        self._healthy_ticks_streak += 1
        if self._healthy_ticks_streak >= 3:
            self._consecutive_rollbacks = 0
        if (
            d_ok >= 8
            and self._last_goodput_pps >= self._best_goodput_pps
            and (self._baseline_err_ewma is None or self._last_err_rate <= self._baseline_err_ewma + 0.04)
        ):
            self._best_goodput_pps = self._last_goodput_pps
            self._best_params = self._clone_params()

        can_probe_up = (
            cur_now >= self._scale_up_cooldown_until
            and snap.cpu_pct <= t.scale_up_cpu_max_pct
            and snap.ram_pct <= t.scale_up_ram_max_pct
            and snap.ram_avail_mb >= t.scale_up_ram_avail_min_mb
            and (getattr(snap, "net_valid", True) or self._is_android)
            and snap.net_util_pct < t.scale_up_net_max_pct
            and self._last_loop_lag_ms < t.scale_up_lag_max_ms
            and d_loc == 0
            and (
                d_total < 12
                or self._baseline_err_ewma is None
                or self._last_err_rate <= (self._baseline_err_ewma + 0.03)
            )
        )
        if can_probe_up:
            soft_p_step = 20 if self._profile == "overdrive" else (14 if self._profile == "turbo" else 8)
            soft_x_step = 3 if self._profile == "overdrive" else (2 if self._profile == "turbo" else 1)
            self._soft_probe_ceiling = min(self._max_probe, self._soft_probe_ceiling + soft_p_step)
            ram_cap_xr = self._ram_safe_xray_cap(snap)
            self._soft_xray_ceiling = min(self._max_xray, ram_cap_xr, self._soft_xray_ceiling + soft_x_step)

            if self._can_scale_up(ram_cap_xr):
                headroom = self._compute_headroom_score(snap)
                goodput_boost = (
                    1.25
                    if (
                        self._profile in {"turbo", "overdrive"}
                        and self._pre_step_goodput_pps > 0.0
                        and self._last_goodput_pps > self._pre_step_goodput_pps * 1.05
                    )
                    else 1.0
                )
                self._pre_step_err_rate = self._last_err_rate
                self._pre_step_latency_ms = self._latency_ewma_ms
                self._pre_step_goodput_pps = self._last_goodput_pps
                self._scale_up_proportional(headroom, ram_cap_xr, ramp_mult * goodput_boost)
                self._ticks_since_scale_up = 0
                cd_sec = (
                    max(2.0, self._interval_sec * 1.25)
                    if self._profile == "overdrive"
                    else (max(3.0, self._interval_sec * 1.5) if self._profile == "turbo" else max(4.0, self._interval_sec * 2.0))
                )
                self._scale_up_cooldown_until = cur_now + cd_sec
                return (
                    "up",
                    f"headroom({headroom*100:.0f}%|cpu={snap.cpu_pct:.0f}%,ram={snap.ram_pct:.0f}%,err={self._last_err_rate*100:.0f}%)",
                    "none",
                )

        return "hold", "steady", "none"

    def _emit_telemetry(self, ev: AutoTuneEvent) -> None:
        """ارسال زنده تله‌متری در هر تیک (مخصوص وب‌داشبورد SSE — فعال حتی هنگام خاموش بودن AutoTuner)."""
        if self._on_telemetry is not None:
            try:
                self._on_telemetry(ev)
            except Exception as exc:
                _LOG.warning("AutoTuner on_telemetry callback error: %s", exc)

    def _make_event(
        self,
        *,
        action: str,
        reason: str,
        snapshot: SystemSnapshot,
        d_loc: int,
        bottleneck: str,
        prev_params: TunedParams | None = None,
        lag_override: float | None = None,
    ) -> AutoTuneEvent:
        """سازنده یکپارچه AutoTuneEvent جهت حذف تکرار در شاخه‌های step_once."""
        return AutoTuneEvent(
            action=action,
            reason=reason,
            snapshot=snapshot,
            params=self._clone_params(),
            prev_params=prev_params,
            error_rate_pct=round(self._last_err_rate * 100.0, 1),
            local_errors=d_loc,
            loop_lag_ms=round(self._last_loop_lag_ms if lag_override is None else lag_override, 1),
            bottleneck=bottleneck,
            throughput_pps=round(self._last_throughput_pps, 1),
            goodput_pps=round(self._last_goodput_pps, 1),
            latency_ms=round(self._latency_ewma_ms, 1),
            stage=self._stage,
        )

    async def step_once(self, *, loop_lag_ms: float | None = None, now: float | None = None) -> AutoTuneEvent:
        """اجرای یک گام کامل نمونه‌برداری + تحلیل گلوگاه + تصمیم‌گیری تطبیقی (ایمن در خطای سنسور)."""
        cur_now = time.monotonic() if now is None else now
        dt_sec = self._interval_sec if self._last_tick_ts is None else max(0.25, cur_now - self._last_tick_ts)
        self._last_tick_ts = cur_now

        raw_lag_ms = 0.0
        if loop_lag_ms is not None:
            raw_lag_ms = max(0.0, float(loop_lag_ms))
        elif self._active_limiters:
            raw_lag_ms = max(
                float(getattr(lim, "last_loop_lag_ms", 0.0) or 0.0)
                for lim, _ in self._active_limiters.values()
            )
        # جلوگیری از مسموم شدن طولانی _lag_ewma پس از یک مکث لحظه‌ای سیستم‌عامل/Doze
        self._last_loop_lag_ms = min(1500.0, raw_lag_ms)

        d_ok, d_loc, d_total, win_lat = self._consume_window_deltas(dt_sec)
        snap = self._safe_sample()

        if not self._enabled:
            if snap is not None:
                self._last_snapshot = snap
            self._last_action = "disabled"
            self._last_reason = "manual_disabled"
            self._last_bottleneck = "none"
            ev_dis = self._make_event(action="disabled", reason="manual_disabled", snapshot=self._last_snapshot, d_loc=d_loc, bottleneck="none")
            self._emit_telemetry(ev_dis)
            return ev_dis

        # Fail-Safe: در خطای سنسور منابع هرگز scale-up انجام نمی‌شود و پارامترها دست‌نخورده می‌مانند
        if snap is None:
            self.sensor_failures += 1
            bad_snap = SystemSnapshot(
                cpu_pct=self._last_snapshot.cpu_pct,
                ram_pct=self._last_snapshot.ram_pct,
                ram_avail_mb=self._last_snapshot.ram_avail_mb,
                ram_total_mb=self._last_snapshot.ram_total_mb,
                net_kbps=self._last_snapshot.net_kbps,
                net_link_mbps=self._last_snapshot.net_link_mbps,
                net_util_pct=self._last_snapshot.net_util_pct,
                cpu_cores=self._last_snapshot.cpu_cores,
                sample_ok=False,
            )
            self._last_snapshot = bad_snap
            self._last_action = "hold"
            self._last_reason = "sensor_unavailable"
            self._last_bottleneck = "sensor"
            ev_sens = self._make_event(action="hold", reason="sensor_unavailable", snapshot=bad_snap, d_loc=d_loc, bottleneck="sensor")
            self._emit_telemetry(ev_sens)
            return ev_sens

        self._last_snapshot = snap
        if not self._thresholds_calibrated and snap.ram_total_mb > 0:
            self._thresholds = thresholds_for_platform(is_android=self._is_android, total_ram_mb=snap.ram_total_mb, profile=self._profile)
            self._thresholds_calibrated = True

        # تشخیص تعلیق/Doze سیستم‌عامل (مخصوصاً اندروید ۱۶ هنگام خاموش شدن صفحه بدون termux-wake-lock)
        suspend_gap = max(6.0, self._interval_sec * 3.5)
        if self._is_android and (dt_sec > suspend_gap or raw_lag_ms > 3000.0):
            self._lag_ewma = 0.0
            self._last_loop_lag_ms = 0.0
            self._last_action = "hold"
            self._last_reason = "os_suspend_resume"
            self._last_bottleneck = "doze"
            if not self._warned_suspend:
                self._warned_suspend = True
                _LOG.warning(
                    "Detected Android Doze/suspend pause (dt=%.1fs, lag=%.0fms); holding AutoTuner safely. "
                    "Tip: run 'termux-wake-lock' before long scans.",
                    dt_sec,
                    raw_lag_ms,
                )
            ev_doze = self._make_event(action="hold", reason="os_suspend_resume", snapshot=snap, d_loc=d_loc, bottleneck="doze", lag_override=0.0)
            self._emit_telemetry(ev_doze)
            return ev_doze

        self._cpu_ewma = self._ewma_asym(self._cpu_ewma, snap.cpu_pct)
        self._net_ewma = self._ewma_asym(self._net_ewma, snap.net_util_pct)
        self._lag_ewma = self._ewma_asym(self._lag_ewma, self._last_loop_lag_ms)

        prev_params = self._clone_params()
        prof = self._STAGE_PROFILES.get(self._stage, self._STAGE_PROFILES["direct"])
        self._ticks_since_scale_up += 1

        pressure = analyze_pressure(
            snap=snap,
            cpu_ewma=self._cpu_ewma,
            net_ewma=self._net_ewma,
            lag_ms=self._last_loop_lag_ms,
            lag_ewma=self._lag_ewma,
            d_ok=d_ok,
            d_loc=d_loc,
            d_total=d_total,
            err_rate=self._last_err_rate,
            baseline_err_ewma=self._baseline_err_ewma,
            pre_step_err_rate=self._pre_step_err_rate,
            err_margin=float(prof["err_margin"]),
            ticks_since_scale_up=self._ticks_since_scale_up,
            win_lat_ms=win_lat,
            latency_ewma_ms=self._latency_ewma_ms,
            min_latency_ms=self._min_latency_ms,
            pre_step_latency_ms=self._pre_step_latency_ms,
            goodput_pps=self._last_goodput_pps,
            pre_step_goodput_pps=self._pre_step_goodput_pps,
            thresholds=self._thresholds,
        )

        action, reason, bottleneck = self._apply_decision_rules(
            snap=snap,
            pressure=pressure,
            d_ok=d_ok,
            d_loc=d_loc,
            d_total=d_total,
            cur_now=cur_now,
            ramp_mult=float(prof["ramp_mult"]),
        )

        if d_total >= 12:
            if self._baseline_err_ewma is None:
                self._baseline_err_ewma = self._last_err_rate
            else:
                self._baseline_err_ewma = 0.25 * self._last_err_rate + 0.75 * self._baseline_err_ewma

        changed = (
            self._params.probe_concurrency != prev_params.probe_concurrency
            or self._params.xray_instances != prev_params.xray_instances
            or self._params.singbox_instances != prev_params.singbox_instances
            or self._params.tcp_concurrency != prev_params.tcp_concurrency
            or self._params.batch_size != prev_params.batch_size
        )
        if changed:
            await self._apply_params_to_runtime(action=action)

        self._last_action = action if changed else "hold"
        self._last_reason = reason
        self._last_bottleneck = bottleneck

        ev = self._make_event(action=self._last_action, reason=reason, snapshot=snap, d_loc=d_loc, bottleneck=bottleneck, prev_params=prev_params if changed else None)

        self._emit_telemetry(ev)
        should_emit = changed or (cur_now - self._last_periodic_report_ts >= 20.0)
        if should_emit and self._on_event is not None:
            self._last_periodic_report_ts = cur_now
            try:
                self._on_event(ev)
            except Exception as exc:
                _LOG.warning("AutoTuner on_event callback error: %s", exc)
        return ev

    def _compute_headroom_score(self, snap: SystemSnapshot) -> float:
        t = self._thresholds
        cpu_ceil = max(70.0, t.scale_up_cpu_max_pct + 5.0)
        ram_ceil = max(80.0, t.scale_up_ram_max_pct + 5.0)
        net_ceil = max(75.0, t.scale_up_net_max_pct + 6.0)
        lag_ceil = max(50.0, t.scale_up_lag_max_ms + 8.0)
        cpu_h = max(0.0, min(1.0, (cpu_ceil - snap.cpu_pct) / cpu_ceil))
        ram_h = max(0.0, min(1.0, (ram_ceil - snap.ram_pct) / ram_ceil))
        net_h = max(0.0, min(1.0, (net_ceil - snap.net_util_pct) / net_ceil))
        lag_h = max(0.0, min(1.0, (lag_ceil - self._last_loop_lag_ms) / lag_ceil))
        return min(cpu_h, ram_h, net_h, lag_h)

    def _can_scale_up_singbox(self, ram_cap_xray: int) -> bool:
        """شرط یکسان افزایش singbox_instances (رفع قفل‌شدن دائمی در اندروید ۱۶ که سقف xray <= 10 است)."""
        p = self._params
        if p.singbox_instances >= self._max_sb:
            return False
        sb_up_xr_min = max(self._min_xray + 2, 6) if self._is_android else 16
        return p.xray_instances >= sb_up_xr_min and ram_cap_xray >= p.xray_instances

    def _can_scale_up(self, ram_cap_xray: int) -> bool:
        p = self._params
        eff_xr_ceil = min(self._soft_xray_ceiling, ram_cap_xray)
        return (
            p.probe_concurrency < self._soft_probe_ceiling
            or p.xray_instances < eff_xr_ceil
            or self._can_scale_up_singbox(ram_cap_xray)
            or p.tcp_concurrency < self._max_tcp
            or p.batch_size < self._stage_max_batch()
        )

    def _scale_up_proportional(self, headroom: float, ram_cap_xray: int, ramp_mult: float) -> None:
        p = self._params
        prof_mult = 1.80 if self._profile == "overdrive" else (1.35 if self._profile == "turbo" else 1.0)
        scale = (1.35 if headroom >= 0.45 else 0.75) * ramp_mult * prof_mult
        if self._is_android:
            step_probe = max(4, int(round(10 * scale)))
            step_xray = 2 if (self._profile == "overdrive" and headroom >= 0.50) else 1
            step_tcp = max(6, int(round(12 * scale)))
            step_bs = 2 if (self._profile == "overdrive" and headroom >= 0.45) else 1
        else:
            step_probe = max(8, int(round(16 * scale)))
            step_xray = max(1, int(round(2 * scale)))
            step_tcp = max(10, int(round(20 * scale)))
            step_bs = 3 if (self._profile == "overdrive" and headroom >= 0.45) else (2 if headroom >= 0.40 else 1)

        eff_xr_ceil = min(self._soft_xray_ceiling, ram_cap_xray)
        p.probe_concurrency = min(self._soft_probe_ceiling, p.probe_concurrency + step_probe)
        if p.xray_instances < eff_xr_ceil:
            p.xray_instances = min(eff_xr_ceil, p.xray_instances + step_xray)
        if self._can_scale_up_singbox(ram_cap_xray):
            p.singbox_instances = min(self._max_sb, p.singbox_instances + 1)
        p.tcp_concurrency = min(self._max_tcp, p.tcp_concurrency + step_tcp)
        p.batch_size = min(self._stage_max_batch(), p.batch_size + step_bs)

    def _scale_down_targeted(
        self,
        *,
        cpu: bool,
        ram: bool,
        net: bool,
        lag: bool,
        err: bool,
        severe: bool,
    ) -> None:
        p = self._params
        if self._is_android:
            if severe:
                probe_factor = 0.72 if (net or lag or err) else 0.80
                step_xr = 2 if (cpu or ram) else 1
                step_tcp = 20 if (net or lag or err) else 12
                step_bs = 1 if (cpu or ram) else 0
            else:
                probe_factor = 0.80 if (net or lag or err) else 0.88
                step_xr = 1
                step_tcp = 15 if (net or lag or err) else 8
                step_bs = 1 if (cpu or ram) else 0
            sb_down_xr = max(self._min_xray + 1, 4)
        else:
            if severe:
                probe_factor = 0.70 if (net or lag or err) else 0.78
                step_xr = 4 if (cpu or ram) else 2
                step_tcp = 40 if (net or lag or err) else 20
                step_bs = 2 if (cpu or ram) else 0
            else:
                probe_factor = 0.76 if (net or lag or err) else 0.85
                step_xr = 3 if (cpu or ram) else 1
                step_tcp = 30 if (net or lag or err) else 15
                step_bs = 2 if (cpu or ram) else 0
            sb_down_xr = max(self._min_xray + 2, 8)

        p.probe_concurrency = max(self._min_probe, int(p.probe_concurrency * probe_factor))
        p.xray_instances = max(self._min_xray, p.xray_instances - step_xr)
        if ram or p.xray_instances <= sb_down_xr:
            p.singbox_instances = max(self._min_sb, p.singbox_instances - 1)
        p.tcp_concurrency = max(self._min_tcp, p.tcp_concurrency - step_tcp)
        if step_bs > 0:
            p.batch_size = max(self._min_bs, p.batch_size - step_bs)

    def start(self) -> None:
        if (not self._enabled and self._on_telemetry is None) or (self._task is not None and not self._task.done()):
            return

        async def _loop() -> None:
            try:
                while True:
                    t0 = time.perf_counter()
                    await asyncio.sleep(self._interval_sec)
                    lag_ms = max(0.0, (time.perf_counter() - t0 - self._interval_sec) * 1000.0)
                    try:
                        await self.step_once(loop_lag_ms=lag_ms)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass
            except asyncio.CancelledError:
                return

        self._task = asyncio.create_task(_loop())

    async def stop(self) -> None:
        if self._task is not None:
            if not self._task.done():
                self._task.cancel()
                try:
                    await self._task
                except asyncio.CancelledError:
                    pass
            self._task = None


@dataclass(slots=True)
class ReplayFrame:
    """یک فریم ضبط‌شده برای تست قطعی (Deterministic Replay) رفتار AutoTuner بدون نیاز به OS یا شبکه."""

    now: float
    snapshot: SystemSnapshot | None
    loop_lag_ms: float = 5.0
    ok_count: int = 0
    timeout_count: int = 0
    local_err_count: int = 0
    hard_fail_count: int = 0
    avg_latency_ms: float = 0.0
    stage: str | None = None


async def replay_auto_tune(
    config: AppConfig,
    frames: Iterable[ReplayFrame],
    *,
    interval_sec: float = 2.0,
    thresholds: TuningThresholds = DEFAULT_TUNING_THRESHOLDS,
) -> list[AutoTuneEvent]:
    """بازپخش قطعی یک سناریوی ضبط‌شده روی AutoTuner جهت ارزیابی و تست رگرسیون تصمیم‌ها."""
    cur_snap: list[SystemSnapshot | None] = [None]
    at = AutoTuner(
        config,
        enabled=True,
        interval_sec=interval_sec,
        sampler_fn=lambda: cur_snap[0],
        thresholds=thresholds,
    )
    events: list[AutoTuneEvent] = []
    for fr in frames:
        if fr.stage is not None:
            at.set_stage(fr.stage)
        cur_snap[0] = fr.snapshot
        for _ in range(fr.ok_count):
            at.record_probe_outcome("ok", latency_ms=fr.avg_latency_ms if fr.avg_latency_ms > 0 else None)
        for _ in range(fr.timeout_count):
            at.record_probe_outcome("timeout")
        for _ in range(fr.local_err_count):
            at.record_probe_outcome("local_err")
        for _ in range(fr.hard_fail_count):
            at.record_probe_outcome("hard_fail")
        ev = await at.step_once(loop_lag_ms=fr.loop_lag_ms, now=fr.now)
        events.append(ev)
    return events
