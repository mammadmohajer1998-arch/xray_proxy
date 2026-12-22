from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

from config import AppConfig
from cores.base_runner import (
    CoreConfigError,
    CoreInstanceHandle,
    CoreRunnerBase,
    CoreStartupTimeoutError,
    build_go_runtime_env,
    launch_core_process,
    run_core_validation_cmd,
    start_stderr_drainer,
    stop_core_process,
    stop_stderr_drainer,
    terminate_process_cleanly,
    wait_local_port_ready,
)
from cores.batch_builder import build_singbox_batch_config
from models.schemas import CoreEngine, ProxyRecord
from utils.platform_env import is_android_shared_storage
from utils.upstream import UpstreamProxy
from utils.win_job import build_subprocess_creationflags, cleanup_stale_runtime_dir, get_windows_job_guard


class SingBoxRunner(CoreRunnerBase):
    engine = CoreEngine.SINGBOX

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._env = build_go_runtime_env(config)
        self._creationflags = build_subprocess_creationflags(config.below_normal_core_priority)
        self._job_guard = get_windows_job_guard()
        # پوشه موقت یکتای run_<pid>_<uuid> برای هر نمونه Runner + پاک‌سازی mtime-گیت‌شده بقایای کرش‌کرده قبلی
        if config.is_android and is_android_shared_storage(config.output_dir):
            t_dir = os.environ.get("TMPDIR", "").strip()
            base_rt = Path(t_dir) if (t_dir and not is_android_shared_storage(Path(t_dir))) else (Path.home() / ".cache" / "xray_proxy_engine")
            self._runtime_root: Path = base_rt / ".runtime_sb"
        else:
            self._runtime_root = config.output_dir / ".runtime_sb"
        self._tmp_dir: Path = self._runtime_root / f"run_{os.getpid()}_{uuid.uuid4().hex[:8]}"
        if self._runtime_root.exists():
            cleanup_stale_runtime_dir(self._runtime_root)
        self._stdin_supported: bool = bool(getattr(config, "singbox_use_stdin", True))

    def is_available(self) -> bool:
        return self._config.enable_dual_core and self._config.singbox_bin.exists()

    def cleanup(self) -> None:
        """حذف فوری و اختصاصی پوشه موقت همین نمونه SingBoxRunner بدون تماس با سایر اجراها."""
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def _write_temp_config(self, config_bytes: bytes, prefix: str) -> Path:
        self._tmp_dir.mkdir(parents=True, exist_ok=True)
        path = self._tmp_dir / f"{prefix}_{uuid.uuid4().hex[:10]}.json"
        path.write_bytes(config_bytes)
        return path

    @staticmethod
    def _safe_unlink(path: Path | None) -> None:
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except Exception:
                pass

    async def validate_config_bytes(self, config_bytes: bytes) -> tuple[bool, str]:
        tmp_path = self._write_temp_config(config_bytes, "chk")
        try:
            return await run_core_validation_cmd(
                [str(self._config.singbox_bin), "check", "-c", str(tmp_path)],
                env=self._env,
                creationflags=self._creationflags,
                job_guard=self._job_guard,
                timeout_label="singbox_check_timeout",
                exit_prefix="singbox_check_exit",
                stdin_bytes=None,
                terminate_fn=terminate_process_cleanly,
            )
        finally:
            self._safe_unlink(tmp_path)

    async def _start_with_mode(
        self,
        cfg_bytes: bytes,
        port: int,
        auth_password: str,
        *,
        use_stdin: bool,
        socks_port: int | None = None,
    ) -> CoreInstanceHandle:
        tmp_path: Path | None = None if use_stdin else self._write_temp_config(cfg_bytes, f"run_{port}")
        cfg_arg = "stdin" if use_stdin else str(tmp_path)
        return await launch_core_process(
            [str(self._config.singbox_bin), "run", "-c", cfg_arg],
            engine=CoreEngine.SINGBOX,
            port=port,
            auth_password=auth_password,
            env=self._env,
            creationflags=self._creationflags,
            job_guard=self._job_guard,
            startup_timeout_sec=self._config.core_startup_timeout_sec,
            timeout_label="singbox_startup_timeout",
            bin_label=self._config.singbox_bin.name,
            stdin_bytes=(cfg_bytes if use_stdin else None),
            temp_config_path=tmp_path,
            socks_port=socks_port,
            on_cleanup_temp=self._safe_unlink,
            wait_ready_fn=wait_local_port_ready,
            terminate_fn=terminate_process_cleanly,
            start_drainer_fn=start_stderr_drainer,
            stop_drainer_fn=stop_stderr_drainer,
        )

    async def start_batch(
        self,
        items: list[tuple[ProxyRecord, dict]],
        port: int,
        auth_password: str,
        has_udp: bool,
        upstream: UpstreamProxy | None = None,
        doh_servers: tuple[str, ...] = (),
        socks_port: int | None = None,
    ) -> CoreInstanceHandle:
        cfg_bytes = build_singbox_batch_config(
            items, port, auth_password, upstream=upstream, doh_servers=doh_servers, socks_port=socks_port
        )
        if self._stdin_supported:
            try:
                return await self._start_with_mode(
                    cfg_bytes, port, auth_password, use_stdin=True, socks_port=socks_port
                )
            except CoreConfigError as exc:
                low_e = str(exc).lower()
                if "stdin" in low_e and ("no such file" in low_e or "cannot find" in low_e or "open stdin" in low_e):
                    self._stdin_supported = False
                else:
                    raise
        return await self._start_with_mode(
            cfg_bytes, port, auth_password, use_stdin=False, socks_port=socks_port
        )

    async def stop_instance(self, handle: CoreInstanceHandle) -> None:
        await stop_core_process(
            handle,
            job_guard=self._job_guard,
            on_cleanup_temp=self._safe_unlink,
            terminate_fn=terminate_process_cleanly,
            stop_drainer_fn=stop_stderr_drainer,
        )
