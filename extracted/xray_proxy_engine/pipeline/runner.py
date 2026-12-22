from __future__ import annotations

import asyncio
import os
import signal
from typing import Any

from pipeline.context import PipelineDeps, ScanContext
from pipeline.events import ScanEventBus
from pipeline.stages import (
    DnsAndScannerInitStage,
    FinalizeStage,
    IranFunnelBranchStage,
    ParseAndSubStage,
    PipelineStage,
    PostCheckStage,
    PreflightStage,
    ResourceCleanupStage,
    ResumeInitStage,
    UpstreamOnlyBranchStage,
)
from storage.checkpoint import CheckpointManager, compute_input_signature
from storage.sqlite_manager import SQLiteManager
from utils.auto_tuner import AutoTuner
from utils.net_socket import install_windows_proactor_exception_filter
from utils.platform_env import detect_platform


class PipelineOrchestrator:
    """
    ارکستراتور شی‌ءگرای پایپ‌لاین اسکن (v46 — اجرای مرحله‌به‌مرحله با کلاس‌های PipelineStage):
    - جداسازی شفاف چرخه حیات اجرا: آماده‌سازی سیستم‌عامل -> اعتبارسنجی ورودی/هسته -> اجرای لیست مراحل OOP -> پاک‌سازی.
    - انتشار تله‌متری زنده ۲ ثانیه‌ای روی ScanEventBus هم هنگام روشن بودن و هم هنگام خاموش بودن AutoTuner.
    """

    def __init__(
        self,
        args: Any,
        deps: PipelineDeps,
        *,
        event_bus: ScanEventBus | None = None,
    ) -> None:
        self._args = args
        self._deps = deps
        self._event_bus = event_bus
        self._registered_sigs: list[int] = []
        self._loop: asyncio.AbstractEventLoop | None = None

    def _emit(self, event_type: str, **payload: Any) -> None:
        if self._event_bus is not None:
            self._event_bus.emit(event_type, **payload)

    def _setup_os_runtime(self) -> None:
        loop = asyncio.get_running_loop()
        self._loop = loop
        install_windows_proactor_exception_filter(loop)
        if os.name != "nt":
            cur_task = asyncio.current_task()
            if cur_task is not None:
                for sig_name in ("SIGTERM", "SIGHUP"):
                    sig_val = getattr(signal, sig_name, None)
                    if sig_val is None:
                        continue
                    try:
                        loop.add_signal_handler(sig_val, cur_task.cancel)
                        self._registered_sigs.append(int(sig_val))
                    except (NotImplementedError, RuntimeError, ValueError, OSError):
                        pass

    def _teardown_os_signals(self) -> None:
        if self._loop is None:
            return
        for sig_val in self._registered_sigs:
            try:
                self._loop.remove_signal_handler(sig_val)
            except Exception:
                pass
        self._registered_sigs.clear()

    @staticmethod
    def _serialize_autotune_event(ev: Any, auto_tuner: AutoTuner) -> dict[str, Any]:
        summary = auto_tuner.get_telemetry_summary()
        snap = getattr(ev, "snapshot", None)
        if snap is not None:
            summary["net_kbps"] = snap.net_kbps
            summary["net_link_mbps"] = snap.net_link_mbps
            summary["ram_total_mb"] = snap.ram_total_mb
            summary["cpu_cores"] = snap.cpu_cores
        summary["max_xray"] = auto_tuner.max_xray_instances
        summary["max_singbox"] = auto_tuner.max_singbox_instances
        summary["max_tcp"] = auto_tuner.max_tcp_concurrency
        summary["local_errors"] = int(getattr(ev, "local_errors", 0) or 0)
        return summary

    def _build_telemetry_callback(self, auto_tuner_ref: list[AutoTuner | None]) -> Any:
        def _on_telem(ev: Any) -> None:
            at_obj = auto_tuner_ref[0]
            if self._event_bus is not None and at_obj is not None:
                self._event_bus.emit("autotune", **self._serialize_autotune_event(ev, at_obj))

        return _on_telem

    def _build_stages(self, *, reset_cp: bool, upstream_only: bool) -> list[PipelineStage]:
        branch_stage: PipelineStage = UpstreamOnlyBranchStage() if upstream_only else IranFunnelBranchStage()
        return [
            ResumeInitStage(reset_cp=reset_cp),
            ParseAndSubStage(),
            PreflightStage(),
            DnsAndScannerInitStage(),
            branch_stage,
            PostCheckStage(),
            FinalizeStage(),
        ]

    async def run(self) -> int:
        self._setup_os_runtime()
        dashboard = self._deps.dashboard_cls()
        try:
            config, upstream = self._deps.build_config(self._args)
        except ValueError as exc:
            dashboard.console.print(f"[bold red]Invalid --upstream argument:[/] {exc}")
            self._emit("error", message=f"Invalid --upstream argument: {exc}")
            self._teardown_os_signals()
            return 1

        rescan_scope = str(getattr(config, "rescan_last_run", "") or "").strip().lower()
        is_last_run_rescan = rescan_scope in {"healthy", "failed", "both"}
        if is_last_run_rescan:
            config.read_proxy_input_file = False
            config.sub_file = None
            config.resume_from_db = False

        if config.read_proxy_input_file and not config.input_file.exists():
            msg = f"Input file not found: {config.input_file} (provide -i proxies.txt or --sub sub.txt)"
            dashboard.console.print(f"[bold red]Error:[/] {msg}")
            self._emit("error", message=msg)
            self._teardown_os_signals()
            return 1
        if config.sub_file is not None and not config.sub_file.exists():
            msg = f"Subscription file not found: {config.sub_file}"
            dashboard.console.print(f"[bold red]Error:[/] {msg}")
            self._emit("error", message=msg)
            self._teardown_os_signals()
            return 1

        if is_last_run_rescan:
            rid_lbl = f"#{int(config.rescan_run_id)}" if int(getattr(config, "rescan_run_id", 0) or 0) > 0 else "#latest"
            stg_lbl = f" [{config.rescan_failure_stages}]" if str(getattr(config, "rescan_failure_stages", "") or "").strip() else ""
            input_source_label = f"rescan-last-run({rid_lbl}:{rescan_scope}{stg_lbl})"
        elif config.sub_file is not None and config.read_proxy_input_file:
            input_source_label = f"{config.input_file} + sub:{config.sub_file}"
        elif config.sub_file is not None:
            input_source_label = f"sub:{config.sub_file}"
        else:
            input_source_label = str(config.input_file)

        xray_ver, sb_ver = self._deps.detect_core_versions(config)
        upstream_label = (
            f"{upstream.display_label()} (mode={config.upstream_mode}, max_c={config.upstream_concurrency})"
            if upstream is not None
            else "Disabled (Iran Direct Only)"
        )

        at_ref: list[AutoTuner | None] = [None]
        telem_cb = self._build_telemetry_callback(at_ref) if self._event_bus is not None else None
        auto_tuner = AutoTuner(
            config,
            enabled=config.enable_auto_tune,
            interval_sec=config.auto_tune_interval_sec,
            on_event=dashboard.print_autotune_event if config.enable_auto_tune else None,
            on_telemetry=telem_cb,
        )
        at_ref[0] = auto_tuner
        if self._event_bus is not None:
            init_tel = auto_tuner.get_telemetry_summary()
            init_tel["max_xray"] = auto_tuner.max_xray_instances
            init_tel["max_singbox"] = auto_tuner.max_singbox_instances
            init_tel["max_tcp"] = auto_tuner.max_tcp_concurrency
            self._event_bus.emit("autotune", **init_tel)

        plat_info = detect_platform("android" if config.is_android else (config.platform_name or "auto"))
        plat_label = plat_info.display_label + (" [Auto Mobile Profile]" if config.is_android else "")

        dashboard.print_banner(
            input_source_label,
            str(config.single_json_path),
            str(config.db_path),
            xray_ver,
            sb_ver,
            dns_mode=config.dns_mode,
            upstream_label=upstream_label,
            auto_tune_label=auto_tuner.format_detailed_status(),
            live_json_dir=str(config.live_json_dir),
            platform_label=plat_label,
        )

        if self._args.stage == "all" and upstream is not None and upstream.scheme in {"http", "https"}:
            dashboard.console.print(
                "[yellow]Note:[/] --upstream uses HTTP CONNECT (TCP-only); UDP protocols (WireGuard/Hysteria2/TUIC) "
                "require a SOCKS5 upstream with UDP Associate support."
            )

        if self._args.stage == "all" and not config.xray_bin.exists():
            if config.is_android:
                hint = "Install via Termux ('pkg install xray sing-box') or place Android ARM64 'xray' inside bin/."
            elif plat_info.is_windows:
                hint = "Place xray.exe (v26.11.9+) and sing-box.exe inside bin/."
            else:
                hint = "Install 'xray' in PATH or place Linux/macOS 'xray' binary inside bin/."
            msg = f"Xray binary not found at {config.xray_bin}. {hint}"
            dashboard.console.print(f"[bold red]Error:[/] {msg}")
            self._emit("error", message=msg)
            self._teardown_os_signals()
            return 1

        if self._args.stage == "all" and config.enable_dual_core and not config.singbox_bin.exists():
            dashboard.console.print(
                f"[yellow]Warning:[/] sing-box binary not found at {config.singbox_bin}. "
                "Continuing with Xray-core + SHA-256 cert pinning fallback (TUIC/AnyTLS/Naive will be skipped)."
            )

        db = SQLiteManager(config)
        await db.initialize()

        checkpoint_mgr = CheckpointManager(config.checkpoint_file)
        reset_cp = bool(getattr(self._args, "reset_checkpoint", False))
        if reset_cp:
            checkpoint_mgr.clear()

        input_sig = compute_input_signature(
            input_file=config.input_file,
            read_proxy_input_file=config.read_proxy_input_file,
            sub_file=config.sub_file,
            stage=self._args.stage,
            upstream_mode=config.upstream_mode,
            has_upstream=(upstream is not None),
            enable_dual_core=config.enable_dual_core,
            enable_anti_dpi_cut_check=config.enable_anti_dpi_cut_check,
            enable_tcp_precheck=config.enable_tcp_precheck,
            enable_clean_cf_revival=config.enable_clean_cf_revival,
            enable_finalmask_rescue=config.enable_finalmask_rescue,
            speedtest_top_n=config.speedtest_top_n,
            upstream_target=upstream.display_label() if upstream is not None else "",
            dns_mode=config.dns_mode,
            enable_warm_ping=config.enable_warm_ping,
            strict_anti_leak=config.strict_anti_leak,
            require_verified_exit_ip=config.require_verified_exit_ip,
            primary_probe_timeout_sec=config.primary_probe_timeout_sec,
            upstream_probe_timeout_sec=config.upstream_probe_timeout_sec,
            xray_version=xray_ver,
            singbox_version=sb_ver,
        )

        ctx = ScanContext(
            args=self._args,
            config=config,
            upstream=upstream,
            dashboard=dashboard,
            deps=self._deps,
            db=db,
            checkpoint_mgr=checkpoint_mgr,
            auto_tuner=auto_tuner,
            input_source_label=input_source_label,
            xray_ver=xray_ver,
            sb_ver=sb_ver,
            input_sig=input_sig,
            event_bus=self._event_bus,
        )

        stages = self._build_stages(
            reset_cp=reset_cp,
            upstream_only=(upstream is not None and config.upstream_mode == "only"),
        )
        cleanup_stage = ResourceCleanupStage()
        try:
            final_rc = 0
            for stage in stages:
                rc = await stage.execute(ctx)
                if rc is not None:
                    final_rc = rc
                    break
            self._emit("finished", exit_code=final_rc)
            return final_rc
        except asyncio.CancelledError:
            self._emit("stopped", reason="cancelled")
            raise
        except Exception as exc:
            self._emit("error", message=str(exc))
            raise
        finally:
            self._teardown_os_signals()
            await cleanup_stage.execute(ctx)


async def execute_pipeline(
    args: Any,
    deps: PipelineDeps,
    *,
    event_bus: ScanEventBus | None = None,
) -> int:
    """نقطه ورود استاندارد اجرای پایپ‌لاین از طریق کلاس OOP PipelineOrchestrator."""
    orchestrator = PipelineOrchestrator(args, deps, event_bus=event_bus)
    return await orchestrator.run()
