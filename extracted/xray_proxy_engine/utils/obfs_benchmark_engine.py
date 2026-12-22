"""v99 Native Obfuscation & Anti-Censorship Permutation Lab Engine (Live Runner & Manager).

Catalog, capability inspection & permutation generation live in utils/obfs_catalog.py;
scoring, delta analysis & Markdown/CSV reporting live in utils/obfs_reporting.py.
All symbols are re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import secrets
import statistics
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from config import AppConfig
from cores.batch_builder import (
    build_singbox_batch_config,
    build_xray_batch_config,
    prepare_outbound_for_runtime,
)
from cores.singbox_runner import SingBoxRunner
from cores.xray_runner import XrayRunner
from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass
from parsers.registry import parse_uri
from scanner.ip_prober import IpProber
from utils import json_compat as orjson
from utils.async_helpers import cancel_and_drain, gather_or_cancel
from utils.concurrency_gate import DynamicConcurrencyGate
from utils.io_helpers import atomic_write_bytes, get_logger, utc_now_iso
from utils.obfs_catalog import (
    VALID_PERM_MODES,
    DIMENSION_ORDER,
    DEFAULT_FRAGMENT_PACKETS,
    DEFAULT_FRAGMENT_LENGTHS,
    DEFAULT_FRAGMENT_INTERVALS,
    DIMENSION_META,
    ObfsOption,
    OBFS_OPTIONS,
    _OPTION_LOOKUP,
    _sanitize_range_token,
    _parse_grid_tokens,
    make_custom_frag_id,
    parse_custom_frag_id,
    _describe_fragment_id,
    _detect_is_vision,
    _detect_network_name,
    inspect_proxy_capabilities,
    resolve_obfs_core_control,
    get_obfs_catalog,
    ObfsPermutationVariant,
    _extract_frag_triplet,
    _build_variant_from_combo,
    generate_obfs_permutations,
    apply_obfs_variant_to_outbound,
    build_variant_client_config,
)
from utils.obfs_reporting import (
    ObfsBenchmarkResult,
    compute_obfs_scores_and_deltas,
    compute_dimension_impact,
    _build_recommendations_fa,
    render_obfs_report_markdown,
    render_obfs_report_csv,
)
from utils.platform_env import PlatformInfo, compute_obfs_lab_auto_instances, detect_platform
from utils.port_pool import PortPool
from utils.system_metrics import SystemMetricsSampler

_LOG = get_logger("utils.obfs_benchmark_engine")


class ObfsAutoTunerController:
    """
    کنترلر زنده تعداد هسته‌های جداگانه آزمایشگاه مخفی‌سازی متصل به SystemMetricsSampler:
    - در حالت Auto (`enable_auto_tune=True`): CPU، RAM و نرخ خطای/تایم‌اوت هسته‌ها را می‌سنجد و تعداد
      هسته‌های جداگانه هم‌زمان را به‌صورت پویا افزایش یا کاهش می‌دهد.
    - در حالت Manual (`enable_auto_tune=False`): تعداد هسته‌های هم‌زمان را دقیقاً ثابت روی عدد دستی نگه می‌دارد.
    """

    def __init__(
        self,
        core_control: dict[str, Any],
        *,
        sampler: SystemMetricsSampler | None = None,
    ) -> None:
        self.mode: str = str(core_control.get("mode") or "auto")
        self.profile: str = str(core_control.get("profile") or "balanced")
        self.interval_sec: float = float(core_control.get("interval_sec") or 2.0)
        self.min_instances: int = int(core_control.get("min_instances") or 1)
        self.max_instances: int = int(core_control.get("max_instances") or 4)
        self.gate = DynamicConcurrencyGate(
            int(core_control.get("resolved_instances") or 2),
            min_limit=self.min_instances,
            max_limit=self.max_instances,
        )
        self._sampler = sampler or SystemMetricsSampler()
        self.last_cpu_pct: float | None = None
        self.last_ram_pct: float | None = None
        self.last_action: str = "init"
        self.last_reason: str = str(core_control.get("reason_fa") or "")
        self._recent_outcomes: list[bool] = []

    def record_outcome(self, *, timed_out_or_failed: bool) -> None:
        self._recent_outcomes.append(bool(timed_out_or_failed))
        if len(self._recent_outcomes) > 12:
            self._recent_outcomes.pop(0)

    def snapshot(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "profile": self.profile,
            "active_cores": self.gate.active,
            "target_cores": self.gate.limit,
            "min_cores": self.min_instances,
            "max_cores": self.max_instances,
            "cpu_pct": round(self.last_cpu_pct, 1) if self.last_cpu_pct is not None else None,
            "ram_pct": round(self.last_ram_pct, 1) if self.last_ram_pct is not None else None,
            "action": self.last_action,
            "reason": self.last_reason,
        }

    async def step_once(self) -> dict[str, Any]:
        if self.mode != "auto":
            self.last_action = "manual_fixed"
            return self.snapshot()
        try:
            snap = await asyncio.to_thread(self._sampler.sample)
        except Exception:
            snap = None
        if snap is None or not getattr(snap, "sample_ok", True):
            self.last_action = "hold"
            self.last_reason = "سنسور سیستم در دسترس نیست"
            return self.snapshot()

        cpu = snap.cpu_pct
        ram = snap.ram_pct
        self.last_cpu_pct = cpu
        self.last_ram_pct = ram

        # آستانه‌های پویا متناسب با پروفایل AutoTuner
        cpu_hi = 88.0 if self.profile == "overdrive" else (80.0 if self.profile == "turbo" else 72.0)
        cpu_lo = 65.0 if self.profile == "overdrive" else (55.0 if self.profile == "turbo" else 48.0)
        ram_hi = 88.0 if self.profile == "overdrive" else 82.0
        err_rate = (sum(1 for x in self._recent_outcomes if x) / len(self._recent_outcomes)) if len(self._recent_outcomes) >= 4 else 0.0

        cur = self.gate.limit
        if (cpu is not None and cpu >= cpu_hi) or (ram is not None and ram >= ram_hi) or (err_rate >= 0.65 and cur > 1):
            nxt = max(self.min_instances, cur - 1)
            await self.gate.set_limit(nxt)
            self.last_action = "down" if nxt < cur else "hold"
            self.last_reason = (
                f"کاهش هسته‌ها به {nxt} (فشار منابع: CPU={cpu or 0:.0f}% RAM={ram or 0:.0f}% Err={err_rate*100:.0f}%)"
                if nxt < cur
                else f"حداقل هسته ({nxt}) فعال است"
            )
        elif (cpu is None or cpu <= cpu_lo) and (ram is None or ram <= ram_hi - 8.0) and err_rate < 0.35 and cur < self.max_instances:
            nxt = min(self.max_instances, cur + 1)
            await self.gate.set_limit(nxt)
            self.last_action = "up"
            self.last_reason = f"افزایش هوشمند هسته‌های هم‌زمان به {nxt} (CPU={cpu or 0:.0f}% RAM={ram or 0:.0f}%)"
        else:
            self.last_action = "steady"
            self.last_reason = f"پایدار روی {cur} هسته جداگانه (CPU={cpu or 0:.0f}% RAM={ram or 0:.0f}%)"
        return self.snapshot()


async def evaluate_variant_live(
    record: ProxyRecord,
    base_outbound: dict[str, Any],
    variant: ObfsPermutationVariant,
    *,
    config: AppConfig,
    port_pool: PortPool,
    rounds: int = 3,
    download_bytes: int = 262_144,
    timeout_sec: float = 6.0,
    validate_config: bool = True,
) -> ObfsBenchmarkResult:
    """
    اجرای بنچمارک واقعی برای یک جایگشت مخفی‌سازی روی یک **هسته کاملاً جداگانه** Xray یا sing-box:
    ۱) تخصیص پورت اختصاصی از PortPool و راه‌اندازی پروسه مستقل هسته برای همین جایگشت
    ۲) تست اتصال اولیه (Cold Ping + Exit IP)
    ۳) چند راند متوالی پایداری و پینگ گرم (Stability % + Median/Min/Max/P95 + Jitter)
    ۴) تست ۶۴KB ضد-DPI و اندازه‌گیری سرعت دانلود واقعی (KB/s)
    ۵) توقف کامل و پاک‌سازی پروسه هسته پس از اتمام
    """
    t0 = time.perf_counter()
    core_id = f"{record.core_engine.value}_{secrets.token_hex(3)}"
    res = ObfsBenchmarkResult(
        variant_id=variant.variant_id,
        label=variant.label,
        is_baseline=variant.is_baseline,
        applied_methods=dict(variant.applied_methods),
        tags=list(variant.tags),
        method_count=variant.method_count,
        fragment_packets=variant.fragment_packets,
        fragment_length=variant.fragment_length,
        fragment_interval=variant.fragment_interval,
        core_instance_id=core_id,
        rounds_total=max(1, int(rounds)),
    )

    mut_ob, extra_obs = apply_obfs_variant_to_outbound(record, base_outbound, variant)
    mut_ob["tag"] = record.outbound_tag
    auth_pw = secrets.token_hex(8)
    prober = IpProber(config)

    async with port_pool.lease() as lease:
        port = lease.port
        runner: Any = None
        handle: Any = None
        try:
            if record.core_engine == CoreEngine.XRAY:
                runner = XrayRunner(config)
                if not runner.is_available():
                    res.status = "failed"
                    res.error = "باینری Xray-core یافت نشد"
                    return res
                cfg_bytes = build_xray_batch_config(
                    [(record, mut_ob)],
                    port=port,
                    auth_password=auth_pw,
                    config=config,
                    has_udp=(record.transport_layer == TransportLayer.UDP),
                    handshake_timeout_sec=max(6, int(timeout_sec) + 2),
                )
                if extra_obs:
                    cfg_dict = orjson.loads(cfg_bytes)
                    cfg_dict.setdefault("outbounds", []).extend(extra_obs)
                    cfg_bytes = orjson.dumps(cfg_dict)
                if validate_config:
                    v_ok, v_err = await runner.validate_config_bytes(cfg_bytes)
                    if not v_ok:
                        res.status = "invalid_config"
                        res.error = f"ناسازگار با این نسخه Xray: {v_err[:120]}"
                        return res
                handle = await runner._start_from_cfg_bytes(cfg_bytes, port, auth_pw)
            else:
                runner = SingBoxRunner(config)
                if not runner.is_available():
                    res.status = "failed"
                    res.error = "باینری sing-box یافت نشد"
                    return res
                cfg_bytes = build_singbox_batch_config([(record, mut_ob)], port=port, auth_password=auth_pw)
                if validate_config:
                    v_ok, v_err = await runner.validate_config_bytes(cfg_bytes)
                    if not v_ok:
                        res.status = "invalid_config"
                        res.error = f"ناسازگار با این نسخه sing-box: {v_err[:120]}"
                        return res
                handle = await runner.start_batch([(record, mut_ob)], port, auth_pw, record.transport_layer == TransportLayer.UDP)
            probe_out = await prober.probe_proxy(
                port=port,
                username=record.outbound_tag,
                password=auth_pw,
                record=record,
                timeout_sec=timeout_sec,
            )
            if probe_out.triage != TriageClass.ALIVE:
                res.status = "timeout" if probe_out.triage == TriageClass.AMBIGUOUS_TIMEOUT else "failed"
                res.error = probe_out.error_message or probe_out.triage.value
                res.elapsed_sec = round(time.perf_counter() - t0, 2)
                return res

            res.status = "ok"
            res.exit_ip = probe_out.exit_ipv4 or ""
            res.country_code = probe_out.country_code or ""
            res.cold_ping_ms = round(float(probe_out.ping_ms), 1) if probe_out.ping_ms else None

            round_pings: list[float] = []
            for _ in range(res.rounds_total):
                wp = await prober.probe_warm_ping(
                    port=port,
                    username=record.outbound_tag,
                    password=auth_pw,
                    timeout_sec=min(timeout_sec, 5.0),
                    samples=1,
                )
                if wp is not None and wp > 0:
                    round_pings.append(float(wp))
                await asyncio.sleep(0.06)

            res.rounds_passed = len(round_pings)
            res.stability_pct = round((res.rounds_passed / max(1, res.rounds_total)) * 100.0, 1)
            if round_pings:
                sorted_p = sorted(round_pings)
                res.ping_median_ms = round(statistics.median(sorted_p), 1)
                res.ping_min_ms = round(sorted_p[0], 1)
                res.ping_max_ms = round(sorted_p[-1], 1)
                p95_idx = min(len(sorted_p) - 1, int(len(sorted_p) * 0.95))
                res.ping_p95_ms = round(sorted_p[p95_idx], 1)
                res.jitter_ms = round(statistics.pstdev(sorted_p), 1) if len(sorted_p) >= 2 else 0.0
            else:
                res.ping_median_ms = res.cold_ping_ms
                res.jitter_ms = None

            dl_target = max(65_536, min(2_097_152, int(download_bytes or 262_144)))
            dpi_status, spd_kbps, dpi_ttfb = await prober.probe_anti_dpi_cut_with_ttfb(
                port=port,
                username=record.outbound_tag,
                password=auth_pw,
                target_bytes=dl_target,
                timeout_sec=max(timeout_sec + 3.0, 10.0),
                prefer_non_cf=bool(record.is_cloudflare),
            )
            dpi_ok = dpi_status == "ok"
            res.dpi_64kb_ok = bool(dpi_ok)
            res.dpi_bytes_read = dl_target if dpi_ok else 0
            res.dpi_ttfb_ms = round(float(dpi_ttfb), 1) if dpi_ttfb else None
            if spd_kbps is not None and spd_kbps > 0:
                res.speed_kbps = round(float(spd_kbps), 1)
                res.speed_mbps = round(float(spd_kbps) / 1024.0, 2)
                res.speed_bytes = dl_target if dpi_ok else 0
            elif not res.dpi_64kb_ok and dpi_status in {"dpi_cut", "unconfirmed_cut"}:
                res.error = dpi_status
        except Exception as exc:
            res.status = "failed"
            res.error = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                if runner is not None and handle is not None:
                    try:
                        await runner.stop_instance(handle)
                    except Exception:
                        pass
            finally:
                if runner is not None and hasattr(runner, "cleanup"):
                    try:
                        runner.cleanup()
                    except Exception:
                        pass
                res.elapsed_sec = round(time.perf_counter() - t0, 2)

    return res


class ObfsBenchmarkManager:
    """مدیریت چرخه عمر اجرای زنده آزمایشگاه جایگشت مخفی‌سازی با کنترل پویای AutoTuner یا دستی."""

    def __init__(
        self,
        *,
        project_root: Path,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        on_result: Callable[[dict[str, Any]], None] | None = None,
        on_done: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self._root = project_root.resolve()
        self._on_progress = on_progress
        self._on_result = on_result
        self._on_done = on_done
        self._on_error = on_error
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._running: bool = False
        self._started_at: float = 0.0
        self._total: int = 0
        self._done: int = 0
        self._current_label: str = ""
        self._controller: ObfsAutoTunerController | None = None
        self._core_control_meta: dict[str, Any] = {}
        self._live_results: list[ObfsBenchmarkResult] = []
        self._last_report: dict[str, Any] | None = None
        self._last_record: ProxyRecord | None = None
        self._last_outbound: dict[str, Any] | None = None
        self._last_variants: dict[str, ObfsPermutationVariant] = {}

    @property
    def running(self) -> bool:
        return self._running and self._task is not None and not self._task.done()

    def status(self, *, settings: dict[str, Any] | None = None) -> dict[str, Any]:
        cc = self._core_control_meta if (self.running and self._core_control_meta) else resolve_obfs_core_control(settings)
        return {
            "running": self.running,
            "done": self._done,
            "total": self._total,
            "current_label": self._current_label,
            "elapsed_sec": round(time.time() - self._started_at, 1) if (self.running and self._started_at > 0) else 0.0,
            "core_control": cc,
            "tuner": self._controller.snapshot() if self._controller is not None else None,
            "live_results": [r.to_dict() for r in self._live_results],
            "report": self._last_report,
        }

    def export_variant_config(self, variant_id: str = "", *, iran_direct: bool = True) -> dict[str, Any] | None:
        if self._last_record is None or self._last_outbound is None:
            return None
        vid = (variant_id or "").strip()
        if not vid and self._last_report and self._last_report.get("best_overall"):
            vid = str(self._last_report["best_overall"].get("variant_id") or "")
        variant = self._last_variants.get(vid)
        if variant is None and self._last_variants:
            variant = next(iter(self._last_variants.values()))
        if variant is None:
            return None
        return build_variant_client_config(
            self._last_record,
            self._last_outbound,
            variant,
            iran_direct=iran_direct,
        )

    async def start(
        self,
        *,
        uri: str,
        config: AppConfig,
        output_dir: Path,
        settings: dict[str, Any] | None = None,
        mode: str = "smart_full",
        selected_dimensions: dict[str, list[str]] | None = None,
        fragment_packets: list[str] | str | None = None,
        fragment_lengths: list[str] | str | None = None,
        fragment_intervals: list[str] | str | None = None,
        fragment_engine: str = "finalmask",
        max_permutations: int = 80,
        rounds: int = 3,
        download_bytes: int = 262_144,
        timeout_sec: float = 6.0,
        validate_configs: bool = True,
        eval_fn: Callable[[ProxyRecord, dict[str, Any], ObfsPermutationVariant], Awaitable[ObfsBenchmarkResult]] | None = None,
        sampler: SystemMetricsSampler | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            return await self._start_locked(
                uri=uri,
                config=config,
                output_dir=output_dir,
                settings=settings,
                mode=mode,
                selected_dimensions=selected_dimensions,
                fragment_packets=fragment_packets,
                fragment_lengths=fragment_lengths,
                fragment_intervals=fragment_intervals,
                fragment_engine=fragment_engine,
                max_permutations=max_permutations,
                rounds=rounds,
                download_bytes=download_bytes,
                timeout_sec=timeout_sec,
                validate_configs=validate_configs,
                eval_fn=eval_fn,
                sampler=sampler,
            )

    async def _start_locked(
        self,
        *,
        uri: str,
        config: AppConfig,
        output_dir: Path,
        settings: dict[str, Any] | None = None,
        mode: str = "smart_full",
        selected_dimensions: dict[str, list[str]] | None = None,
        fragment_packets: list[str] | str | None = None,
        fragment_lengths: list[str] | str | None = None,
        fragment_intervals: list[str] | str | None = None,
        fragment_engine: str = "finalmask",
        max_permutations: int = 80,
        rounds: int = 3,
        download_bytes: int = 262_144,
        timeout_sec: float = 6.0,
        validate_configs: bool = True,
        eval_fn: Callable[[ProxyRecord, dict[str, Any], ObfsPermutationVariant], Awaitable[ObfsBenchmarkResult]] | None = None,
        sampler: SystemMetricsSampler | None = None,
    ) -> dict[str, Any]:
        if self.running:
            raise RuntimeError("آزمایشگاه مخفی‌سازی هم‌اکنون در حال اجرا است؛ ابتدا آن را متوقف کنید.")

        record, outbound = parse_uri(uri, enable_dual_core=config.enable_dual_core)
        caps, variants = generate_obfs_permutations(
            uri,
            mode=mode,
            selected_dimensions=selected_dimensions,
            fragment_packets=fragment_packets,
            fragment_lengths=fragment_lengths,
            fragment_intervals=fragment_intervals,
            fragment_engine=fragment_engine,
            max_permutations=max_permutations,
            enable_dual_core=config.enable_dual_core,
        )
        if not variants:
            raise ValueError("هیچ جایگشت معتبری برای این پراکسی تولید نشد.")

        core_ctrl = resolve_obfs_core_control(settings)
        controller = ObfsAutoTunerController(core_ctrl, sampler=sampler)

        self._stop_event.clear()
        self._running = True
        self._started_at = time.time()
        self._total = len(variants)
        self._done = 0
        self._current_label = variants[0].label
        self._controller = controller
        self._core_control_meta = core_ctrl
        self._live_results = []
        self._last_record = record
        self._last_outbound = outbound
        self._last_variants = {v.variant_id: v for v in variants}

        eff_rounds = max(1, min(10, int(rounds or 3)))
        eff_dl = max(65_536, min(2_097_152, int(download_bytes or 262_144)))
        eff_to = max(2.0, min(25.0, float(timeout_sec or 6.0)))

        async def _worker() -> None:
            t_start = time.perf_counter()
            port_pool = PortPool(36500, 36700, cooldown_sec=0.2)
            tuner_task: asyncio.Task[None] | None = None
            try:
                results_acc: list[ObfsBenchmarkResult] = []
                results_lock = asyncio.Lock()

                def _emit_prog(cur_lbl: str, vid: str) -> None:
                    if self._on_progress is not None:
                        self._on_progress(
                            {
                                "done": self._done,
                                "total": self._total,
                                "current_label": cur_lbl,
                                "variant_id": vid,
                                "tuner": controller.snapshot(),
                                "core_control": core_ctrl,
                            }
                        )

                async def _tuner_loop() -> None:
                    try:
                        while not self._stop_event.is_set() and self._running:
                            await asyncio.sleep(max(0.5, controller.interval_sec))
                            if self._stop_event.is_set():
                                break
                            await controller.step_once()
                            _emit_prog(self._current_label, "")
                    except asyncio.CancelledError:
                        return

                if controller.mode == "auto":
                    tuner_task = asyncio.create_task(_tuner_loop())

                async def _run_one(var: ObfsPermutationVariant) -> ObfsBenchmarkResult | None:
                    if self._stop_event.is_set():
                        return None
                    async with controller.gate.slot():
                        if self._stop_event.is_set():
                            return None
                        self._current_label = var.label
                        _emit_prog(var.label, var.variant_id)
                        if eval_fn is not None:
                            r = await eval_fn(record, outbound, var)
                        else:
                            r = await evaluate_variant_live(
                                record,
                                outbound,
                                var,
                                config=config,
                                port_pool=port_pool,
                                rounds=eff_rounds,
                                download_bytes=eff_dl,
                                timeout_sec=eff_to,
                                validate_config=validate_configs,
                            )
                        controller.record_outcome(timed_out_or_failed=(r.status != "ok"))
                        async with results_lock:
                            self._done += 1
                            results_acc.append(r)
                            self._live_results = list(results_acc)
                            compute_obfs_scores_and_deltas(self._live_results)
                        if self._on_result is not None:
                            self._on_result(r.to_dict())
                        _emit_prog(var.label, var.variant_id)
                        return r

                # ۱) اجرای تکی Baseline روی یک هسته جداگانه برای ثبت مرجع کاملاً پاک
                await _run_one(variants[0])

                # ۲) اجرای بقیه جایگشت‌ها هر کدام روی یک هسته جداگانه با هم‌زمانی پویای AutoTuner یا دستی
                if not self._stop_event.is_set() and len(variants) > 1:
                    if controller.max_instances <= 1:
                        for v in variants[1:]:
                            if self._stop_event.is_set():
                                break
                            await _run_one(v)
                    else:
                        await gather_or_cancel([asyncio.create_task(_run_one(v)) for v in variants[1:]])

                compute_obfs_scores_and_deltas(results_acc)
                dim_impact = compute_dimension_impact(results_acc)
                recs_fa = _build_recommendations_fa(results_acc, dim_impact)
                ok_rows = [r for r in results_acc if r.status == "ok"]
                base_row = next((r for r in results_acc if r.is_baseline), None)
                best_overall = ok_rows[0] if ok_rows else None
                fastest = max(ok_rows, key=lambda r: (r.speed_kbps, r.score)) if ok_rows else None
                most_stable = (
                    max(
                        ok_rows,
                        key=lambda r: (r.stability_pct, 1 if r.dpi_64kb_ok else 0, -(r.jitter_ms or 9999.0), r.score),
                    )
                    if ok_rows
                    else None
                )
                lowest_ping = (
                    min(ok_rows, key=lambda r: (r.ping_median_ms if r.ping_median_ms is not None else 99999.0, -r.score))
                    if ok_rows
                    else None
                )

                report: dict[str, Any] = {
                    "ok": True,
                    "generated_at": utc_now_iso(),
                    "stopped_early": self._stop_event.is_set(),
                    "mode": mode,
                    "rounds": eff_rounds,
                    "download_bytes": eff_dl,
                    "timeout_sec": eff_to,
                    "core_control": core_ctrl,
                    "tuner_final": controller.snapshot(),
                    "elapsed_sec": round(time.perf_counter() - t_start, 2),
                    "total_planned": len(variants),
                    "tested_count": len(results_acc),
                    "passed_count": len(ok_rows),
                    "failed_count": len(results_acc) - len(ok_rows),
                    "proxy": caps["proxy"],
                    "baseline": base_row.to_dict() if base_row else None,
                    "best_overall": best_overall.to_dict() if best_overall else None,
                    "fastest_speed": fastest.to_dict() if fastest else None,
                    "most_stable": most_stable.to_dict() if most_stable else None,
                    "lowest_ping": lowest_ping.to_dict() if lowest_ping else None,
                    "dimension_impact": dim_impact,
                    "recommendations_fa": recs_fa,
                    "results": [r.to_dict() for r in results_acc],
                }
                self._last_report = report
                self._live_results = list(results_acc)

                lab_dir = output_dir / "obfs_lab"
                lab_dir.mkdir(parents=True, exist_ok=True)
                atomic_write_bytes(lab_dir / "obfs_report.json", orjson.dumps(report, option=orjson.OPT_INDENT_2), fsync=False)
                atomic_write_bytes(lab_dir / "obfs_report.md", render_obfs_report_markdown(report).encode("utf-8"), fsync=False)
                atomic_write_bytes(lab_dir / "obfs_report.csv", render_obfs_report_csv(report), fsync=False)
                if best_overall is not None:
                    win_cfg = self.export_variant_config(best_overall.variant_id, iran_direct=True)
                    if win_cfg is not None:
                        atomic_write_bytes(
                            lab_dir / "winner_config.json",
                            orjson.dumps(win_cfg, option=orjson.OPT_INDENT_2),
                            fsync=False,
                        )

                if self._on_done is not None:
                    self._on_done(report)
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                _LOG.error("ObfsBenchmarkManager failed: %s", exc)
                if self._on_error is not None:
                    self._on_error(str(exc))
            finally:
                if tuner_task is not None and not tuner_task.done():
                    tuner_task.cancel()
                    await asyncio.gather(tuner_task, return_exceptions=True)
                self._running = False

        self._task = asyncio.create_task(_worker())
        return {
            "ok": True,
            "started": True,
            "total_planned": len(variants),
            "mode": mode,
            "core_control": core_ctrl,
            "proxy": caps["proxy"],
            "variants_preview": [v.to_dict() for v in variants[:20]],
        }

    async def stop(self) -> dict[str, Any]:
        async with self._lock:
            self._stop_event.set()
            task = self._task
            if task is not None and not task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(task), timeout=15.0)
                except asyncio.TimeoutError:
                    await cancel_and_drain([task])
                except asyncio.CancelledError:
                    await cancel_and_drain([task])
                    raise
                except Exception:
                    pass
            self._running = False
            return self.status()
