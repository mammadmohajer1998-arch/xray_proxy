from __future__ import annotations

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
from cores.batch_builder import build_xray_batch_config, build_xray_batch_config_raw_spliced
from models.schemas import CoreEngine, ProxyRecord
from utils.upstream import UpstreamProxy
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard


class XrayRunner(CoreRunnerBase):
    engine = CoreEngine.XRAY

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._env = build_go_runtime_env(config)
        self._creationflags = build_subprocess_creationflags(config.below_normal_core_priority)
        self._job_guard = get_windows_job_guard()

    def is_available(self) -> bool:
        return self._config.xray_bin.exists()

    async def validate_config_bytes(self, config_bytes: bytes) -> tuple[bool, str]:
        return await run_core_validation_cmd(
            [str(self._config.xray_bin), "run", "-test", "-c", "stdin:"],
            env=self._env,
            creationflags=self._creationflags,
            job_guard=self._job_guard,
            timeout_label="xray_test_timeout",
            exit_prefix="xray_test_exit",
            stdin_bytes=config_bytes,
            terminate_fn=terminate_process_cleanly,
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
        handshake_timeout_sec: int | None = None,
    ) -> CoreInstanceHandle:
        cfg_bytes = build_xray_batch_config(
            items,
            port,
            auth_password,
            self._config,
            has_udp=has_udp,
            upstream=upstream,
            doh_servers=doh_servers,
            socks_port=socks_port,
            handshake_timeout_sec=handshake_timeout_sec,
        )
        return await self._start_from_cfg_bytes(cfg_bytes, port, auth_password, socks_port=socks_port)

    async def start_batch_raw(
        self,
        raw_items: list[tuple[ProxyRecord, bytes]],
        port: int,
        auth_password: str,
        has_udp: bool,
        upstream: UpstreamProxy | None = None,
        doh_servers: tuple[str, ...] = (),
        socks_port: int | None = None,
        handshake_timeout_sec: int | None = None,
    ) -> CoreInstanceHandle:
        """مسیر فوق‌سریع Zero-Parse Raw-Byte Splicing بدون orjson.loads/dumps روی Outboundها (v81)."""
        cfg_bytes = build_xray_batch_config_raw_spliced(
            raw_items,
            port,
            auth_password,
            self._config,
            has_udp=has_udp,
            upstream=upstream,
            doh_servers=doh_servers,
            socks_port=socks_port,
            handshake_timeout_sec=handshake_timeout_sec,
        )
        return await self._start_from_cfg_bytes(cfg_bytes, port, auth_password, socks_port=socks_port)

    async def start_from_config_bytes(
        self,
        cfg_bytes: bytes,
        port: int,
        auth_password: str,
        *,
        socks_port: int | None = None,
    ) -> CoreInstanceHandle:
        return await self._start_from_cfg_bytes(cfg_bytes, port, auth_password, socks_port=socks_port)

    async def _start_from_cfg_bytes(
        self,
        cfg_bytes: bytes,
        port: int,
        auth_password: str,
        *,
        socks_port: int | None = None,
    ) -> CoreInstanceHandle:
        return await launch_core_process(
            [str(self._config.xray_bin), "run", "-c", "stdin:"],
            engine=CoreEngine.XRAY,
            port=port,
            auth_password=auth_password,
            env=self._env,
            creationflags=self._creationflags,
            job_guard=self._job_guard,
            startup_timeout_sec=self._config.core_startup_timeout_sec,
            timeout_label="xray_startup_timeout",
            bin_label=self._config.xray_bin.name,
            stdin_bytes=cfg_bytes,
            socks_port=socks_port,
            wait_ready_fn=wait_local_port_ready,
            terminate_fn=terminate_process_cleanly,
            start_drainer_fn=start_stderr_drainer,
            stop_drainer_fn=stop_stderr_drainer,
        )

    async def stop_instance(self, handle: CoreInstanceHandle) -> None:
        await stop_core_process(
            handle,
            job_guard=self._job_guard,
            terminate_fn=terminate_process_cleanly,
            stop_drainer_fn=stop_stderr_drainer,
        )
