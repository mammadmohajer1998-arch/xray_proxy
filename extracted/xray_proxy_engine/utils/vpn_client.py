"""Device VPN Client Lifecycle Manager (Xray / sing-box / TUN / Multi-Node / Elastic / Aether Direct).

Configuration models, SystemProxyController, and Xray/sing-box JSON builders live in
utils/vpn_client_configs.py and are re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from config import AppConfig
from cores.base_runner import build_go_runtime_env
from models.schemas import CoreEngine, HealthyProxyRecord
from parsers.registry import parse_uri
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
)
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines, get_logger, utc_now_iso
from utils.net_socket import fast_close_writer
from utils.platform_env import (
    PlatformInfo,
    detect_platform,
    prepare_executable_binary,
    resolve_core_binary,
)
from utils.upstream import parse_upstream_url, probe_upstream_proxy
from utils.vpn_client_configs import (
    VALID_CLIENT_MODES,
    VALID_CLIENT_ROUTING,
    VALID_CLIENT_SETTING_KEYS,
    VALID_TUN_STACKS,
    _WIN_LOCAL_BYPASS,
    SystemProxyController,
    VpnClientConfig,
    build_aether_ad_block_route_csv,
    build_aether_iran_direct_route_csv,
    build_singbox_client_config,
    build_singbox_multinode_client_config,
    build_singbox_tun_bridge_config,
    build_xray_client_config,
    build_xray_multinode_client_config,
    export_tun_admin_scripts,
    get_device_capabilities,
    healthy_record_to_client_node,
    is_elevated_privileges,
)
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

_LOG = get_logger("utils.vpn_client")


class DeviceVpnClientManager:
    """
    مدیر کامل کلاینت VPN و پراکسی کل دستگاه (مشابه v2rayNG / v2rayN):
    - محافظت کامل با `asyncio.Lock` علیه Race Condition در کلیک‌های پیاپی connect/disconnect.
    - انتقال آماده‌سازی باینری‌ها و کانفیگ‌ها به `asyncio.to_thread()` (بدون مسدودسازی Event Loop روی اندروید ۱۶).
    - اعمال و بازیابی تضمینی پراکسی سیستم‌عامل ویندوز ۱۱ و تایید واقعی باز شدن پورت محلی پیش از گزارش اتصال.
    """

    def __init__(
        self,
        *,
        project_root: Path,
        on_log: Callable[[str, str], None] | None = None,
        on_status: Callable[[dict[str, Any]], None] | None = None,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._root = project_root.resolve()
        self._on_log = on_log
        self._on_status = on_status
        self._on_alert = on_alert
        self._lock = asyncio.Lock()
        self._sys_proxy = SystemProxyController()
        self._procs: list[tuple[str, asyncio.subprocess.Process]] = []
        self._reader_tasks: list[asyncio.Task[None]] = []
        self._active_cfg: VpnClientConfig = VpnClientConfig()
        self._active_node: dict[str, Any] | None = None
        self._active_engine: str = ""
        self._started_at: float = 0.0
        self._logs: deque[dict[str, str]] = deque(maxlen=250)
        self._last_test: dict[str, Any] | None = None
        self._last_error: str = ""
        self._last_tun_scripts: dict[str, str] = {}
        self._ip_watchdog_task: asyncio.Task[None] | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._fallback_pool: list[dict[str, Any]] = []
        self._failover_count: int = 0
        self._consecutive_drops: int = 0
        self._multi_node_active: bool = False
        self._multi_node_tags: list[str] = []
        self._elastic_info: dict[str, Any] | None = None
        self._regional_batch_info: dict[str, Any] | None = None
        self._aether_direct_mgr: Any | None = None
        self._aether_direct_info: dict[str, Any] | None = None
        self._last_output_dir: Path = self._root / "output"
        self._last_xray_path: Path | None = None
        self._last_singbox_path: Path | None = None
        self._last_warp_config: Any | None = None
        self._last_aether_socks: str = "127.0.0.1:1819"
        self._telemetry_history: deque[dict[str, Any]] = deque(maxlen=60)
        self._ip_lock: dict[str, Any] = {
            "active": False,
            "locked_ip": "",
            "locked_country": "",
            "checks_passed": 0,
            "drift_detected": False,
            "alert_message": "",
        }

    @property
    def connected(self) -> bool:
        if self._aether_direct_mgr is not None:
            ae_ok = bool(getattr(self._aether_direct_mgr, "running", False))
            if not ae_ok:
                return False
            return all(p.returncode is None for _, p in self._procs)
        return bool(self._procs) and all(p.returncode is None for _, p in self._procs)

    def _push_log(self, level: str, message: str) -> None:
        clean = (message or "").strip()
        if not clean:
            return
        self._logs.append({"ts": utc_now_iso(), "level": level, "message": clean})
        if self._on_log is not None:
            try:
                self._on_log(level, clean)
            except Exception:
                pass

    def _emit_status(self) -> None:
        if self._on_status is not None:
            try:
                self._on_status(self.status())
            except Exception:
                pass

    def status(self, *, cfg: VpnClientConfig | None = None) -> dict[str, Any]:
        eff = self._active_cfg if self.connected else (cfg or self._active_cfg)
        is_conn = self.connected
        return {
            "connected": is_conn,
            "mode": eff.mode,
            "engine": self._active_engine if is_conn else "",
            "pids": [p.pid for _, p in self._procs if p.returncode is None],
            "uptime_sec": round(time.time() - self._started_at, 1) if (is_conn and self._started_at > 0) else 0.0,
            "system_proxy_active": self._sys_proxy.active,
            "system_proxy_desc": self._sys_proxy.applied_description,
            "socks5_url": eff.socks5_url(),
            "http_url": eff.http_url(),
            "listen_host": eff.listen_host,
            "socks_port": eff.socks_port,
            "http_port": eff.http_port,
            "routing_mode": "global" if eff.banking_shield else eff.routing_mode,
            "banking_shield": bool(eff.banking_shield),
            "block_ipv6": bool(eff.block_ipv6 or eff.banking_shield),
            "kill_switch": bool(eff.kill_switch),
            "warp_after": bool(eff.warp_after),
            "warp_mode": eff.warp_mode,
            "warp_before": bool(eff.warp_before),
            "warp_before_mode": eff.warp_before_mode,
            "warp_before_fragment": bool(eff.warp_before_fragment),
            "warp_active_direction": ("before" if eff.warp_before else ("after" if eff.warp_after else "none")),
            "auto_failover": bool(eff.auto_failover),
            "sticky_bank_lock": bool(eff.sticky_bank_lock),
            "multi_node_active": bool(self._multi_node_active and is_conn),
            "multi_node_count": len(self._multi_node_tags) if (self._multi_node_active and is_conn) else 0,
            "elastic_tunnel": dict(self._elastic_info) if (self._elastic_info and is_conn) else None,
            "regional_batch": dict(self._regional_batch_info) if (self._regional_batch_info and is_conn) else None,
            "aether_direct": (
                {
                    **dict(self._aether_direct_info),
                    "live_stats": dict(self._aether_direct_mgr.status().get("live_stats") or {}),
                    "connected_peer": str(self._aether_direct_mgr.status().get("connected_peer") or ""),
                }
                if (self._aether_direct_info and self._aether_direct_mgr is not None and is_conn)
                else None
            ),
            "failover_count": self._failover_count,
            "fallback_pool_size": len(self._fallback_pool),
            "telemetry_sparkline": list(self._telemetry_history)[-30:],
            "ip_lock": dict(self._ip_lock),
            "active_node": self._active_node if is_conn else None,
            "capabilities": get_device_capabilities(),
            "tun_scripts": dict(self._last_tun_scripts),
            "last_test": self._last_test,
            "last_error": self._last_error,
            "logs": list(self._logs)[-80:],
        }

    def _resolve_binaries(
        self,
        *,
        xray_path: Path | None = None,
        singbox_path: Path | None = None,
    ) -> tuple[Path, Path, PlatformInfo]:
        info = detect_platform("auto")
        xr = prepare_executable_binary(
            resolve_core_binary("xray", xray_path, platform_info=info, project_root=self._root),
            platform_info=info,
        )
        sb = prepare_executable_binary(
            resolve_core_binary("sing-box", singbox_path, platform_info=info, project_root=self._root),
            platform_info=info,
        )
        return xr, sb, info

    async def _spawn_process(
        self,
        label: str,
        argv: list[str],
        env: dict[str, str],
    ) -> asyncio.subprocess.Process:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(self._root),
            env=env,
            creationflags=build_subprocess_creationflags(False),
        )
        get_windows_job_guard().assign_pid(proc.pid)
        self._procs.append((label, proc))

        async def _drain(stream: asyncio.StreamReader | None, is_err: bool) -> None:
            if stream is None:
                return
            try:
                while True:
                    line = await stream.readline()
                    if not line:
                        break
                    txt = line.decode("utf-8", errors="replace").rstrip()
                    if not txt:
                        continue
                    low = txt.lower()
                    lvl = "error" if ("error" in low or "fatal" in low or "failed" in low) else ("warn" if is_err else "info")
                    self._push_log(lvl, f"[{label}] {txt}")
            except asyncio.CancelledError:
                return

        async def _watch() -> None:
            rc = await proc.wait()
            get_windows_job_guard().unassign_pid(proc.pid)
            if not any(p is proc for _, p in self._procs):
                return
            self._push_log("warn" if rc != 0 else "info", f"[{label}] exited (code={rc})")
            if not self.connected and self._sys_proxy.active:
                self._sys_proxy.restore()
                self._push_log("warn", "پراکسی سیستم به‌طور خودکار پس از توقف هسته بازیابی شد.")
            self._emit_status()

        self._reader_tasks.extend(
            [
                asyncio.create_task(_drain(proc.stdout, False)),
                asyncio.create_task(_drain(proc.stderr, True)),
                asyncio.create_task(_watch()),
            ]
        )
        return proc

    def _prepare_configs_for_uri(
        self,
        uri: str,
        cfg: VpnClientConfig,
        *,
        output_dir: Path,
        xray_bin: Path,
        singbox_bin: Path,
        warp_config: Any | None = None,
        aether_socks: str = "127.0.0.1:1819",
    ) -> dict[str, Any]:
        """پارس URI و ساخت فایل‌های کانفیگ آماده اجرا برای حالت Proxy / System Proxy / Full-Device TUN."""
        client_dir = output_dir / "client"
        client_dir.mkdir(parents=True, exist_ok=True)
        has_sb = singbox_bin.is_file()
        has_xr = xray_bin.is_file()

        rec = None
        ob: dict[str, Any] = {}
        engine_plan = ""

        force_xray_for_warp = bool(
            has_xr
            and (
                (cfg.warp_before and (cfg.warp_before_mode == "aether" or warp_config is not None))
                or (cfg.warp_after and warp_config is not None)
            )
        )
        if cfg.mode == "tun":
            if not force_xray_for_warp:
                try:
                    rec_sb, ob_sb = parse_uri(uri, json_filename="client", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                    if rec_sb.core_engine == CoreEngine.SINGBOX:
                        rec, ob, engine_plan = rec_sb, ob_sb, "singbox_tun"
                except Exception:
                    pass
            if not engine_plan:
                rec_xr, ob_xr = parse_uri(uri, json_filename="client", enable_dual_core=False, force_core=CoreEngine.XRAY)
                rec, ob, engine_plan = rec_xr, ob_xr, "xray_plus_singbox_tun"
        else:
            if force_xray_for_warp:
                rec, ob = parse_uri(uri, json_filename="client", enable_dual_core=False, force_core=CoreEngine.XRAY)
                engine_plan = "xray"
            else:
                rec_auto, ob_auto = parse_uri(uri, json_filename="client", enable_dual_core=has_sb)
                if rec_auto.core_engine == CoreEngine.SINGBOX and not has_sb and has_xr:
                    rec_auto, ob_auto = parse_uri(uri, json_filename="client", enable_dual_core=False, force_core=CoreEngine.XRAY)
                rec, ob = rec_auto, ob_auto
                engine_plan = "singbox" if rec.core_engine == CoreEngine.SINGBOX else "xray"

        if rec is None:
            raise ValueError("پارس لینک پراکسی برای کلاینت ناموفق بود.")
        out_info: dict[str, Any] = {
            "record": rec,
            "engine_plan": engine_plan,
            "xray_cfg_path": None,
            "singbox_cfg_path": None,
        }

        if engine_plan == "xray":
            xr_cfg = build_xray_client_config(ob, cfg, warp_config=warp_config, record=rec, aether_socks=aether_socks)
            p_xr = client_dir / "active_client_config.json"
            atomic_write_bytes(p_xr, orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=True)
            out_info["xray_cfg_path"] = p_xr
        elif engine_plan == "singbox":
            sb_cfg = build_singbox_client_config(ob, cfg, enable_tun=False)
            p_sb = client_dir / "active_client_config.json"
            atomic_write_bytes(p_sb, orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=True)
            out_info["singbox_cfg_path"] = p_sb
        elif engine_plan == "singbox_tun":
            sb_cfg = build_singbox_client_config(ob, cfg, enable_tun=True)
            p_sb = client_dir / "active_tun_singbox.json"
            atomic_write_bytes(p_sb, orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=True)
            atomic_write_bytes(client_dir / "active_client_config.json", orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=False)
            out_info["singbox_cfg_path"] = p_sb
        else:  # xray_plus_singbox_tun
            xr_cfg = build_xray_client_config(ob, cfg, warp_config=warp_config, record=rec, aether_socks=aether_socks)
            p_xr = client_dir / "active_tun_xray_backend.json"
            atomic_write_bytes(p_xr, orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=True)
            sb_bridge = build_singbox_tun_bridge_config(
                cfg.socks_port,
                cfg,
                server_bypass_host=rec.server_host,
            )
            p_sb = client_dir / "active_tun_singbox.json"
            atomic_write_bytes(p_sb, orjson.dumps(sb_bridge, option=orjson.OPT_INDENT_2), fsync=True)
            atomic_write_bytes(client_dir / "active_client_config.json", orjson.dumps(sb_bridge, option=orjson.OPT_INDENT_2), fsync=False)
            out_info["xray_cfg_path"] = p_xr
            out_info["singbox_cfg_path"] = p_sb

        return out_info

    async def connect(
        self,
        uri: str,
        cfg: VpnClientConfig,
        *,
        output_dir: Path,
        node_meta: dict[str, Any] | None = None,
        xray_path: Path | None = None,
        singbox_path: Path | None = None,
        wait_ready_sec: float = 4.0,
        warp_config: Any | None = None,
        aether_socks: str = "127.0.0.1:1819",
    ) -> dict[str, Any]:
        """اتصال ایمن و سریال‌شده به پراکسی انتخابی در حالت Proxy محلی، System Proxy ویندوز ۱۱ یا Full-Device VPN (TUN)."""
        async with self._lock:
            clean_uri = (uri or "").strip()
            if not clean_uri:
                raise ValueError("لینک پراکسی برای اتصال انتخاب نشده است.")

            xr_bin, sb_bin, info = await asyncio.to_thread(
                self._resolve_binaries, xray_path=xray_path, singbox_path=singbox_path
            )
            caps = get_device_capabilities(platform_info=info)

            if cfg.mode == "tun":
                if info.is_android and not caps["elevated"]:
                    raise PermissionError(
                        "در اندروید ۱۶ بدون روت، Termux اجازه ساخت اینترفیس VPN TUN ندارد. "
                        "از حالت «پراکسی محلی» استفاده کنید یا روی دکمه «📱 باز کردن در v2rayNG» بزنید تا کل گوشی VPN شود."
                    )
                if not sb_bin.is_file():
                    raise FileNotFoundError(
                        "برای حالت تونل کل دستگاه (VPN / TUN) باینری sing-box لازم است. "
                        "در تب «⚙️ تنظیمات ← فایل‌ها و هسته‌ها» روی «⬇ دانلود خودکار sing-box» بزنید یا حالت «پراکسی سیستم» را انتخاب کنید."
                    )

            plan = await asyncio.to_thread(
                self._prepare_configs_for_uri,
                clean_uri,
                cfg,
                output_dir=output_dir,
                xray_bin=xr_bin,
                singbox_bin=sb_bin,
                warp_config=warp_config,
                aether_socks=aether_socks,
            )
            engine_plan = plan["engine_plan"]
            rec = plan["record"]

            if cfg.mode == "tun" and not caps["elevated"]:
                self._last_tun_scripts = await asyncio.to_thread(
                    export_tun_admin_scripts,
                    project_root=self._root,
                    output_dir=output_dir,
                    cfg=cfg,
                    singbox_bin=sb_bin,
                    singbox_cfg_path=plan["singbox_cfg_path"],
                    xray_bin=(xr_bin if plan["xray_cfg_path"] is not None else None),
                    xray_cfg_path=plan["xray_cfg_path"],
                )
                raise PermissionError(
                    "حالت تونل کل دستگاه (VPN / TUN) نیاز به دسترسی Administrator دارد. "
                    "اسکریپت آماده «output/client/run_vpn_tun_admin.bat» ساخته شد (یا سرور وب را با Run as Administrator اجرا کنید؛ "
                    "یا از حالت «پراکسی سیستم» استفاده کنید که بدون Admin کل مرورگرها را VPN می‌کند)."
                )

            if engine_plan in {"xray", "xray_plus_singbox_tun"} and not xr_bin.is_file():
                raise FileNotFoundError(f"باینری Xray-core یافت نشد: {xr_bin}")
            if engine_plan in {"singbox", "singbox_tun", "xray_plus_singbox_tun"} and not sb_bin.is_file():
                raise FileNotFoundError(f"باینری sing-box یافت نشد: {sb_bin}")

            if self._procs or self._sys_proxy.active or self._aether_direct_mgr is not None:
                await self._disconnect_unlocked()

            app_cfg = AppConfig()
            app_cfg.is_android = info.is_android
            go_env = build_go_runtime_env(app_cfg)

            self._last_output_dir = output_dir
            self._last_xray_path = xray_path
            self._last_singbox_path = singbox_path
            self._last_warp_config = warp_config
            self._last_aether_socks = aether_socks
            self._multi_node_active = False
            self._multi_node_tags = []
            self._elastic_info = None
            self._regional_batch_info = None
            self._aether_direct_info = None
            self._consecutive_drops = 0
            self._active_cfg = cfg
            self._active_engine = engine_plan
            self._last_error = ""
            self._last_test = None
            self._active_node = {
                "uri": clean_uri,
                "protocol": rec.protocol,
                "server": f"{rec.server_host}:{rec.server_port}",
                "remark": (node_meta or {}).get("remark") or rec.remark or f"{rec.protocol}@{rec.server_host}",
                "country_code": (node_meta or {}).get("country_code") or "--",
                "exit_ipv4": (node_meta or {}).get("exit_ipv4") or "",
                "ping_ms": (node_meta or {}).get("ping_ms"),
                "clean_score": (node_meta or {}).get("clean_score"),
                "kyc_grade": (node_meta or {}).get("kyc_grade") or "",
                "canonical_hash": (node_meta or {}).get("canonical_hash") or rec.canonical_hash,
            }
            self._started_at = time.time()
            self._push_log(
                "info",
                f"Connecting ({cfg.mode} / {engine_plan}) -> {rec.protocol}://{rec.server_host}:{rec.server_port}",
            )

            try:
                if plan["xray_cfg_path"] is not None:
                    await self._spawn_process("xray", [str(xr_bin), "run", "-c", str(plan["xray_cfg_path"])], go_env)
                if plan["singbox_cfg_path"] is not None:
                    if engine_plan == "xray_plus_singbox_tun":
                        await self._wait_tcp_port("127.0.0.1", cfg.socks_port, timeout_sec=wait_ready_sec)
                    await self._spawn_process("sing-box", [str(sb_bin), "run", "-c", str(plan["singbox_cfg_path"])], go_env)

                # تایید واقعی باز شدن پورت محلی SOCKS5 (در تمام حالت‌ها Xray یا sing-box این پورت را باز می‌کند)
                await self._wait_tcp_port("127.0.0.1", cfg.socks_port, timeout_sec=wait_ready_sec)

                if not self.connected:
                    tail = " | ".join(x["message"] for x in list(self._logs)[-4:])
                    raise RuntimeError(f"هسته کلاینت حین راه‌اندازی متوقف شد: {tail}")

                if cfg.mode == "system_proxy":
                    ok_sp, msg_sp = await asyncio.to_thread(
                        self._sys_proxy.enable,
                        http_port=cfg.http_port,
                        socks_port=cfg.socks_port,
                        bypass_iran=(not cfg.banking_shield and cfg.routing_mode == "iran-smart"),
                        platform_info=info,
                    )
                    self._push_log("ok" if ok_sp else "warn", msg_sp)
                elif cfg.mode == "tun":
                    self._last_tun_scripts = await asyncio.to_thread(
                        export_tun_admin_scripts,
                        project_root=self._root,
                        output_dir=output_dir,
                        cfg=cfg,
                        singbox_bin=sb_bin,
                        singbox_cfg_path=plan["singbox_cfg_path"],
                        xray_bin=(xr_bin if plan["xray_cfg_path"] is not None else None),
                        xray_cfg_path=plan["xray_cfg_path"],
                    )
                    self._push_log("ok", f"تونل کامل دستگاه (TUN: {cfg.tun_interface}) فعال شد!")
                else:
                    self._push_log("ok", f"پراکسی محلی فعال شد -> SOCKS5: {cfg.socks5_url()} | HTTP: {cfg.http_url()}")

            except Exception as exc:
                self._last_error = str(exc)
                await self._disconnect_unlocked()
                raise

            if cfg.banking_shield or cfg.kill_switch or (cfg.auto_failover and self._fallback_pool):
                init_ip = str((self._active_node or {}).get("exit_ipv4") or "")
                init_cc = str((self._active_node or {}).get("country_code") or "")
                self._ip_lock = {
                    "active": bool(cfg.banking_shield or cfg.kill_switch),
                    "locked_ip": init_ip,
                    "locked_country": init_cc,
                    "checks_passed": 0,
                    "drift_detected": False,
                    "alert_message": "",
                }
                self._start_ip_watchdog(interval_sec=25.0)
            self._record_telemetry_point(ping_ms=float((self._active_node or {}).get("ping_ms") or 0.0))
            st = self.status()
            self._emit_status()
            return st

    async def _wait_tcp_port(self, host: str, port: int, *, timeout_sec: float = 4.0) -> None:
        """انتظار دقیق تا باز شدن پورت محلی یا کرش پروسه؛ در صورت تایم‌اوت خطای شفاف پرتاب می‌کند."""
        deadline = time.monotonic() + max(0.3, timeout_sec)
        while time.monotonic() < deadline:
            if any(p.returncode is not None for _, p in self._procs):
                tail = " | ".join(x["message"] for x in list(self._logs)[-5:])
                raise RuntimeError(f"پروسه هسته بلافاصله خارج شد: {tail}")
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=0.25)
                fast_close_writer(w, linger_zero=True)
                return
            except Exception:
                await asyncio.sleep(0.12)
        tail = " | ".join(x["message"] for x in list(self._logs)[-4:])
        raise RuntimeError(
            f"پورت محلی کلاینت ({host}:{port}) ظرف {timeout_sec:.1f} ثانیه آماده نشد"
            + (f": {tail}" if tail else "")
        )

    def _emit_alert(self, payload: dict[str, Any]) -> None:
        if self._on_alert is not None:
            try:
                self._on_alert(payload)
            except Exception:
                pass

    def set_fallback_pool(self, nodes: list[dict[str, Any]]) -> int:
        """تنظیم استخر نودهای پشتیبان برای Auto-Failover خودکار کلاینت (v86)."""
        clean_pool = [dict(n) for n in (nodes or []) if isinstance(n, dict) and str(n.get("uri") or "").strip()]
        self._fallback_pool = clean_pool[:25]
        return len(self._fallback_pool)

    def _record_telemetry_point(self, *, ping_ms: float | None = None, rx_kbps: float = 0.0, tx_kbps: float = 0.0) -> dict[str, Any]:
        pt = {
            "ts": utc_now_iso(),
            "ping_ms": round(float(ping_ms), 1) if (ping_ms is not None and ping_ms > 0) else None,
            "rx_kbps": round(max(0.0, float(rx_kbps)), 1),
            "tx_kbps": round(max(0.0, float(tx_kbps)), 1),
        }
        self._telemetry_history.append(pt)
        return pt

    async def trigger_failover_once(self) -> tuple[bool, str]:
        """جابه‌جایی خودکار به سریع‌ترین نود پشتیبان (با احترام کامل به قفل بانکی Sticky Bank Lock — v86)."""
        if self._active_cfg.banking_shield and self._active_cfg.sticky_bank_lock:
            return False, "sticky_bank_lock_active"
        if not self._fallback_pool:
            return False, "empty_fallback_pool"
        cur_uri = str((self._active_node or {}).get("uri") or "").strip()
        next_cand = next((n for n in self._fallback_pool if str(n.get("uri") or "").strip() != cur_uri), None)
        if next_cand is None:
            return False, "no_alternate_node"
        # انتقال نود فعلی به انتهای استخر پشتیبان
        self._fallback_pool = [n for n in self._fallback_pool if str(n.get("uri") or "").strip() != cur_uri]
        if self._active_node:
            self._fallback_pool.append(dict(self._active_node))
        self._failover_count += 1
        self._push_log("warn", f"[Auto-Failover #{self._failover_count}] سوییچ خودکار به نود پشتیبان: {next_cand.get('remark') or next_cand.get('server')}")
        try:
            await self.connect(
                str(next_cand["uri"]),
                self._active_cfg,
                output_dir=self._last_output_dir,
                node_meta=next_cand,
                xray_path=self._last_xray_path,
                singbox_path=self._last_singbox_path,
                warp_config=self._last_warp_config,
                aether_socks=self._last_aether_socks,
            )
            return True, f"switched_to:{next_cand.get('remark') or next_cand.get('country_code') or 'backup'}"
        except Exception as exc:
            return False, str(exc)

    async def connect_multi_node(
        self,
        nodes: list[dict[str, Any]],
        cfg: VpnClientConfig,
        *,
        output_dir: Path,
        xray_path: Path | None = None,
        singbox_path: Path | None = None,
        wait_ready_sec: float = 4.0,
    ) -> dict[str, Any]:
        """اتصال هم‌زمان ۳ تا ۵ نود برتر در یک هسته با Observatory leastPing (Xray) یا urltest (sing-box) (v86)."""
        async with self._lock:
            if cfg.banking_shield and cfg.sticky_bank_lock:
                raise ValueError("در حالت سپر بانکی (Sticky Bank Lock) اتصال چندنودی غیرفعال است تا IP بانکی هرگز تغییر نکند.")
            max_n = max(2, min(6, int(cfg.multi_node_count or 4)))
            xr_bin, sb_bin, info = await asyncio.to_thread(
                self._resolve_binaries, xray_path=xray_path, singbox_path=singbox_path
            )
            xr_obs: list[dict[str, Any]] = []
            sb_obs: list[dict[str, Any]] = []
            chosen_meta: list[dict[str, Any]] = []
            for nd in nodes:
                if len(chosen_meta) >= max_n:
                    break
                u = str(nd.get("uri") or "").strip()
                if not u:
                    continue
                try:
                    _, xob = parse_uri(u, json_filename="client_mn", enable_dual_core=False, force_core=CoreEngine.XRAY)
                    xr_obs.append(xob)
                    chosen_meta.append(nd)
                except Exception:
                    try:
                        _, sob = parse_uri(u, json_filename="client_mn", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                        sb_obs.append(sob)
                        chosen_meta.append(nd)
                    except Exception:
                        continue
            if len(xr_obs) < 2 and len(sb_obs) < 2:
                raise ValueError("برای اتصال Multi-Node حداقل ۲ نود سازگار با یک هسته لازم است.")
            use_xray = len(xr_obs) >= len(sb_obs) and xr_bin.is_file()
            if not use_xray and not sb_bin.is_file():
                raise FileNotFoundError(f"باینری هسته برای حالت Multi-Node یافت نشد: {xr_bin}")

            client_dir = output_dir / "client"
            client_dir.mkdir(parents=True, exist_ok=True)
            if self._procs or self._sys_proxy.active:
                await self._disconnect_unlocked()

            app_cfg = AppConfig()
            app_cfg.is_android = info.is_android
            go_env = build_go_runtime_env(app_cfg)
            self._active_cfg = cfg
            self._last_output_dir = output_dir
            self._last_xray_path = xray_path
            self._last_singbox_path = singbox_path
            self._active_engine = "xray_multinode" if use_xray else "singbox_multinode"
            self._multi_node_active = True
            used_list = xr_obs if use_xray else sb_obs
            self._multi_node_tags = [f"mn-node-{i:02d}" for i in range(1, len(used_list) + 1)]
            first_nd = chosen_meta[0]
            self._active_node = {
                "uri": str(first_nd.get("uri") or ""),
                "protocol": "multi-node",
                "server": f"{len(used_list)} nodes (Observatory)",
                "remark": f"Multi-Node Auto ({len(used_list)}x leastPing)",
                "country_code": str(first_nd.get("country_code") or "AUTO"),
                "exit_ipv4": str(first_nd.get("exit_ipv4") or ""),
                "ping_ms": first_nd.get("ping_ms"),
            }
            self._started_at = time.time()
            cfg_path = client_dir / ("active_multinode_xray.json" if use_xray else "active_multinode_singbox.json")
            doc = build_xray_multinode_client_config(xr_obs, cfg) if use_xray else build_singbox_multinode_client_config(sb_obs, cfg)
            await asyncio.to_thread(atomic_write_bytes, cfg_path, orjson.dumps(doc, option=orjson.OPT_INDENT_2), fsync=True)
            try:
                if use_xray:
                    await self._spawn_process("xray-mn", [str(xr_bin), "run", "-c", str(cfg_path)], go_env)
                else:
                    await self._spawn_process("sing-box-mn", [str(sb_bin), "run", "-c", str(cfg_path)], go_env)
                await self._wait_tcp_port("127.0.0.1", cfg.socks_port, timeout_sec=wait_ready_sec)
                if cfg.mode == "system_proxy":
                    ok_sp, msg_sp = await asyncio.to_thread(
                        self._sys_proxy.enable,
                        http_port=cfg.http_port,
                        socks_port=cfg.socks_port,
                        bypass_iran=(cfg.routing_mode == "iran-smart"),
                        platform_info=info,
                    )
                    self._push_log("ok" if ok_sp else "warn", msg_sp)
                self._push_log("ok", f"اتصال چندنودی خودترمیم فعال شد ({len(used_list)} نود با leastPing)")
            except Exception as exc:
                self._last_error = str(exc)
                await self._disconnect_unlocked()
                raise
            self._record_telemetry_point(ping_ms=float(first_nd.get("ping_ms") or 0.0))
            st = self.status()
            self._emit_status()
            return st

    async def connect_elastic_frozen(
        self,
        nodes: list[dict[str, Any]],
        cfg: VpnClientConfig,
        *,
        output_dir: Path,
        exit_uri: str = "",
        entry_country: str = "",
        entry_count: int = 5,
        xray_path: Path | None = None,
        singbox_path: Path | None = None,
        wait_ready_sec: float = 4.5,
    ) -> dict[str, Any]:
        """اتصال زنده تونل خروجی منجمد + ۵ ورودی کشسان از یک کشور واحد (سازگار با سپر بانکی — v87)."""
        from utils.elastic_tunnel import (
            build_singbox_elastic_entry_config,
            build_xray_elastic_entry_config,
            select_same_country_elastic_plan,
        )
        async with self._lock:
            plan = select_same_country_elastic_plan(
                nodes,
                exit_uri=exit_uri,
                entry_country=entry_country,
                entry_count=max(2, min(5, int(entry_count or 5))),
            )
            xr_bin, sb_bin, info = await asyncio.to_thread(
                self._resolve_binaries, xray_path=xray_path, singbox_path=singbox_path
            )
            xr_entries: list[dict[str, Any]] = []
            sb_entries: list[dict[str, Any]] = []
            for nd in plan.entry_nodes:
                try:
                    _, xob = parse_uri(nd["uri"], json_filename="elastic_e", enable_dual_core=False, force_core=CoreEngine.XRAY)
                    xr_entries.append(xob)
                except Exception:
                    pass
                try:
                    _, sob = parse_uri(nd["uri"], json_filename="elastic_e", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                    sb_entries.append(sob)
                except Exception:
                    pass

            xr_exit: dict[str, Any] | None = None
            sb_exit: dict[str, Any] | None = None
            try:
                _, xr_exit = parse_uri(plan.exit_node["uri"], json_filename="elastic_x", enable_dual_core=False, force_core=CoreEngine.XRAY)
            except Exception:
                pass
            try:
                _, sb_exit = parse_uri(plan.exit_node["uri"], json_filename="elastic_x", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
            except Exception:
                pass

            use_xray = bool(xr_exit is not None and xr_entries and xr_bin.is_file())
            use_sb = (not use_xray) and bool(sb_exit is not None and sb_entries and sb_bin.is_file())
            if not use_xray and not use_sb:
                raise FileNotFoundError("باینری Xray یا sing-box سازگار با نود خروجی و ورودی‌های هم‌کشور یافت نشد.")

            client_dir = output_dir / "client"
            client_dir.mkdir(parents=True, exist_ok=True)
            if self._procs or self._sys_proxy.active:
                await self._disconnect_unlocked()

            app_cfg = AppConfig()
            app_cfg.is_android = info.is_android
            go_env = build_go_runtime_env(app_cfg)
            self._active_cfg = cfg
            self._last_output_dir = output_dir
            self._last_xray_path = xray_path
            self._last_singbox_path = singbox_path
            self._active_engine = "xray_elastic_frozen" if use_xray else "singbox_elastic_frozen"
            self._multi_node_active = True
            used_entries = xr_entries if use_xray else sb_entries
            self._multi_node_tags = [f"entry-{i:02d}" for i in range(1, len(used_entries) + 1)]
            self._elastic_info = {
                "active": True,
                "entry_country": plan.entry_country,
                "entry_country_name": plan.entry_country_name,
                "entry_country_flag": plan.entry_country_flag,
                "entry_count": len(used_entries),
                "exit_country": plan.exit_country,
                "exit_ip": plan.exit_node.get("exit_ipv4") or "",
                "same_country_enforced": True,
                "entries": [{"remark": e.get("remark", ""), "country_code": e.get("country_code", ""), "ping_ms": e.get("ping_ms", 0)} for e in plan.entry_nodes[:len(used_entries)]],
            }
            self._active_node = {
                "uri": plan.exit_node["uri"],
                "protocol": f"elastic->{plan.exit_node.get('protocol', 'exit')}",
                "server": f"{len(used_entries)}x {plan.entry_country} -> {plan.exit_node.get('server', '')}",
                "remark": f"🧊 Frozen-Exit ({plan.exit_country}) ← {len(used_entries)}x {plan.entry_country_flag} {plan.entry_country}",
                "country_code": plan.exit_country,
                "exit_ipv4": plan.exit_node.get("exit_ipv4") or "",
                "ping_ms": plan.exit_node.get("ping_ms"),
                "clean_score": plan.exit_node.get("clean_score"),
                "kyc_grade": plan.exit_node.get("kyc_grade") or "",
            }
            self._started_at = time.time()
            cfg_path = client_dir / ("active_elastic_xray.json" if use_xray else "active_elastic_singbox.json")
            doc = (
                build_xray_elastic_entry_config(xr_entries, xr_exit, cfg)  # type: ignore[arg-type]
                if use_xray
                else build_singbox_elastic_entry_config(sb_entries, sb_exit, cfg)  # type: ignore[arg-type]
            )
            await asyncio.to_thread(atomic_write_bytes, cfg_path, orjson.dumps(doc, option=orjson.OPT_INDENT_2), fsync=True)
            try:
                if use_xray:
                    await self._spawn_process("xray-elastic", [str(xr_bin), "run", "-c", str(cfg_path)], go_env)
                else:
                    await self._spawn_process("sing-box-elastic", [str(sb_bin), "run", "-c", str(cfg_path)], go_env)
                await self._wait_tcp_port("127.0.0.1", cfg.socks_port, timeout_sec=wait_ready_sec)
                if cfg.mode == "system_proxy":
                    ok_sp, msg_sp = await asyncio.to_thread(
                        self._sys_proxy.enable,
                        http_port=cfg.http_port,
                        socks_port=cfg.socks_port,
                        bypass_iran=(not cfg.banking_shield and cfg.routing_mode == "iran-smart"),
                        platform_info=info,
                    )
                    self._push_log("ok" if ok_sp else "warn", msg_sp)
                self._push_log("ok", f"تونل خروجی منجمد فعال شد: {len(used_entries)} ورودی هم‌کشور ({plan.entry_country}) -> خروجی ثابت ({plan.exit_country}/{plan.exit_node.get('exit_ipv4', '--')})")
            except Exception as exc:
                self._last_error = str(exc)
                await self._disconnect_unlocked()
                raise
            if cfg.banking_shield or cfg.kill_switch:
                self._ip_lock = {
                    "active": True,
                    "locked_ip": str(plan.exit_node.get("exit_ipv4") or ""),
                    "locked_country": plan.exit_country,
                    "checks_passed": 0,
                    "drift_detected": False,
                    "alert_message": "",
                }
                self._start_ip_watchdog(interval_sec=25.0)
            st = self.status()
            self._emit_status()
            return st

    async def connect_regional_batch(
        self,
        nodes: list[dict[str, Any]],
        cfg: VpnClientConfig,
        *,
        output_dir: Path,
        db_path: Path | None = None,
        country_code: str = "",
        preferred_region: str = "",
        batch_size: int = 5,
        strategy: str = "leastPing",
        direct_iran_only: bool = False,
        clean_only: bool = False,
        xray_path: Path | None = None,
        singbox_path: Path | None = None,
        wait_ready_sec: float = 4.5,
    ) -> dict[str, Any]:
        """اتصال زنده به یک Batch ۵تایی هم‌کشور و ترجیحاً هم‌منطقه با Failover خودکار (v89)."""
        from utils.regional_batch import (
            build_regional_batch_singbox_config,
            build_regional_batch_xray_config,
            build_regional_failover_batches,
            load_ip_geo_lookup_from_sqlite,
        )
        async with self._lock:
            ip_geo = await asyncio.to_thread(load_ip_geo_lookup_from_sqlite, db_path)
            batches = build_regional_failover_batches(
                nodes,
                batch_size=max(2, min(50, int(batch_size or 5))),
                min_nodes=2,
                max_batches=1,
                country_code=country_code,
                preferred_region=preferred_region,
                strategy=strategy,
                direct_iran_only=direct_iran_only,
                clean_only=clean_only,
                ip_geo_map=ip_geo,
            )
            if not batches:
                raise ValueError("هیچ دسته هم‌کشور با حداقل ۲ پراکسی سالم یافت نشد؛ فیلتر کشور/منطقه را بررسی کنید.")
            batch = batches[0]

            xr_bin, sb_bin, info = await asyncio.to_thread(
                self._resolve_binaries, xray_path=xray_path, singbox_path=singbox_path
            )
            xr_doc: dict[str, Any] | None = None
            sb_doc: dict[str, Any] | None = None
            try:
                xr_doc = build_regional_batch_xray_config(batch, cfg)
            except Exception:
                pass
            try:
                sb_doc = build_regional_batch_singbox_config(batch, cfg)
            except Exception:
                pass

            use_xray = bool(xr_doc is not None and xr_bin.is_file())
            use_sb = (not use_xray) and bool(sb_doc is not None and sb_bin.is_file())
            if not use_xray and not use_sb:
                raise FileNotFoundError(f"باینری هسته Xray یا sing-box برای اجرای Batch منطقه‌ای یافت نشد: {xr_bin}")

            client_dir = output_dir / "client"
            client_dir.mkdir(parents=True, exist_ok=True)
            if self._procs or self._sys_proxy.active:
                await self._disconnect_unlocked()

            app_cfg = AppConfig()
            app_cfg.is_android = info.is_android
            go_env = build_go_runtime_env(app_cfg)
            self._active_cfg = cfg
            self._last_output_dir = output_dir
            self._last_xray_path = xray_path
            self._last_singbox_path = singbox_path
            self._active_engine = "xray_region_batch" if use_xray else "singbox_region_batch"
            self._multi_node_active = True
            self._multi_node_tags = [f"rb-node-{i:02d}" for i in range(1, batch.total_nodes + 1)]
            self._regional_batch_info = {
                "active": True,
                "batch_id": batch.batch_id,
                "country_code": batch.country_code,
                "country_name": batch.country_name,
                "country_flag": batch.country_flag,
                "primary_region_label": batch.primary_region_label,
                "region_match_mode": batch.region_match_mode,
                "same_region_count": batch.same_region_count,
                "total_nodes": batch.total_nodes,
                "unique_servers": batch.unique_servers,
                "independence_score": batch.independence_score,
                "avg_ping_ms": batch.avg_ping_ms,
                "strategy": batch.strategy,
                "nodes": [
                    {
                        "remark": n.get("remark", ""),
                        "region_label": n.get("region_label", ""),
                        "ping_ms": n.get("ping_ms", 0),
                        "exit_ipv4": n.get("exit_ipv4", ""),
                    }
                    for n in batch.nodes
                ],
            }
            first_nd = batch.nodes[0]
            self._active_node = {
                "uri": str(first_nd.get("uri") or ""),
                "protocol": f"region-batch-{batch.total_nodes}x",
                "server": f"{batch.total_nodes}x {batch.country_code} · {batch.primary_region_label}",
                "remark": f"📦 Batch {batch.total_nodes}x {batch.country_flag} {batch.country_code} ({batch.primary_region_label})",
                "country_code": batch.country_code,
                "exit_ipv4": str(first_nd.get("exit_ipv4") or ""),
                "ping_ms": batch.fastest_ping_ms,
                "clean_score": first_nd.get("clean_score"),
                "kyc_grade": str(first_nd.get("kyc_grade") or ""),
            }
            self._started_at = time.time()
            cfg_path = client_dir / ("active_region_batch_xray.json" if use_xray else "active_region_batch_singbox.json")
            doc = xr_doc if use_xray else sb_doc
            await asyncio.to_thread(atomic_write_bytes, cfg_path, orjson.dumps(doc, option=orjson.OPT_INDENT_2), fsync=True)
            try:
                if use_xray:
                    await self._spawn_process("xray-rb", [str(xr_bin), "run", "-c", str(cfg_path)], go_env)
                else:
                    await self._spawn_process("sing-box-rb", [str(sb_bin), "run", "-c", str(cfg_path)], go_env)
                await self._wait_tcp_port("127.0.0.1", cfg.socks_port, timeout_sec=wait_ready_sec)
                if cfg.mode == "system_proxy":
                    ok_sp, msg_sp = await asyncio.to_thread(
                        self._sys_proxy.enable,
                        http_port=cfg.http_port,
                        socks_port=cfg.socks_port,
                        bypass_iran=(cfg.routing_mode == "iran-smart"),
                        platform_info=info,
                    )
                    self._push_log("ok" if ok_sp else "warn", msg_sp)
                self._push_log(
                    "ok",
                    f"دسته Failover منطقه‌ای فعال شد: {batch.total_nodes} پراکسی از {batch.country_flag} {batch.country_code} "
                    f"({batch.primary_region_label} | استقلال {batch.independence_score}%)",
                )
            except Exception as exc:
                self._last_error = str(exc)
                await self._disconnect_unlocked()
                raise
            self._record_telemetry_point(ping_ms=float(batch.fastest_ping_ms or 0.0))
            st = self.status()
            self._emit_status()
            return st

    async def connect_aether_direct(
        self,
        cfg: VpnClientConfig,
        aether_cfg: Any,
        *,
        output_dir: Path,
        aether_manager: Any | None = None,
        singbox_path: Path | None = None,
        explicit_aether_bin: Path | None = None,
        wait_ready_sec: float = 4.5,
    ) -> dict[str, Any]:
        """
        حالت کلاینت VPN مستقل بدون نیاز به هیچ پراکسی اسکن‌شده (مستقیماً با هسته Aether + دایرکت ایران + آمار زنده):
        - به‌طور خودکار `--route-direct` (دایرکت `.ir` و سایت‌های ایرانی + `private`)، `--route-block` (تبلیغات + `port:25`)،
          `--exit-loc` (قفل کشور خروجی) و `--stats` (آمار زنده ترافیک و آپتایم) را روی Aether تنظیم می‌کند.
        - از هر ۳ حالت `proxy`، `system_proxy` (ویندوز ۱۱ بدون Admin) و `tun` (پل sing-box TUN) پشتیبانی می‌کند.
        """
        from utils.aether_core import (
            AetherConfig,
            AetherProcessManager,
            detect_aether_binary,
            normalize_aether_exit_loc,
            parse_host_port,
        )

        async with self._lock:
            _, sb_bin, info = await asyncio.to_thread(self._resolve_binaries, singbox_path=singbox_path)
            caps = get_device_capabilities(platform_info=info)
            ae_info = await asyncio.to_thread(detect_aether_binary, self._root, explicit_aether_bin)
            if not ae_info.get("found"):
                raise FileNotFoundError("باینری هسته Aether یافت نشد؛ ابتدا آن را در تب «کلادفلر Aether» دانلود یا ایمپورت کنید.")

            if cfg.mode == "tun":
                if info.is_android and not caps["elevated"]:
                    raise PermissionError(
                        "در اندروید ۱۶ بدون روت، Termux اجازه ساخت اینترفیس TUN ندارد؛ از حالت «پراکسی محلی» در حالت Aether مستقل استفاده کنید."
                    )
                if not sb_bin.is_file():
                    raise FileNotFoundError("برای حالت TUN همراه با Aether مستقل، باینری sing-box لازم است.")

            base_ae = aether_cfg if isinstance(aether_cfg, AetherConfig) else AetherConfig.from_settings(aether_cfg)
            strict_bank = bool(cfg.banking_shield)
            iran_direct_on = (not strict_bank) and (cfg.routing_mode == "iran-smart")
            eff_route_direct = build_aether_iran_direct_route_csv(base_ae.route_direct) if iran_direct_on else base_ae.route_direct
            eff_route_block = build_aether_ad_block_route_csv(base_ae.route_block) if cfg.block_ads else base_ae.route_block
            eff_exit_loc = normalize_aether_exit_loc(base_ae.exit_loc)

            direct_ae_cfg = AetherConfig(
                protocol=base_ae.protocol,
                masque_carrier=base_ae.masque_carrier,
                masque_sni=base_ae.masque_sni,
                quic_v2=base_ae.quic_v2,
                fragment=base_ae.fragment,
                fragment_size=base_ae.fragment_size,
                fragment_delay=base_ae.fragment_delay,
                noize=base_ae.noize,
                scan_mode=base_ae.scan_mode,
                ip_family=base_ae.ip_family,
                bind_socks=f"{cfg.listen_host}:{cfg.socks_port}",
                http_proxy=f"{cfg.listen_host}:{cfg.http_port}",
                peer=base_ae.peer,
                gool_peer=base_ae.gool_peer,
                wiw_outer=base_ae.wiw_outer,
                wiw_inner=base_ae.wiw_inner,
                keepalive=base_ae.keepalive,
                perf=base_ae.perf,
                quick_reconnect=base_ae.quick_reconnect,
                no_data_check=base_ae.no_data_check,
                no_profile_retry=base_ae.no_profile_retry,
                tls_verify=base_ae.tls_verify,
                ech_mode=base_ae.ech_mode,
                ech_dns=base_ae.ech_dns,
                ech_domain=base_ae.ech_domain,
                tls_groups=base_ae.tls_groups,
                tls_key_shares=base_ae.tls_key_shares,
                tls_ciphers=base_ae.tls_ciphers,
                tls13_ciphers=base_ae.tls13_ciphers,
                tls_sigalgs=base_ae.tls_sigalgs,
                tls_cert_compression=base_ae.tls_cert_compression,
                tls_alps=base_ae.tls_alps,
                tls_server_padding=base_ae.tls_server_padding,
                disable_grease=base_ae.disable_grease,
                enable_grease_sigalgs=base_ae.enable_grease_sigalgs,
                api_host=base_ae.api_host,
                api_sni=base_ae.api_sni,
                api_address=base_ae.api_address,
                route_direct=eff_route_direct,
                route_block=eff_route_block,
                aether_upstream=base_ae.aether_upstream,
                config_path=base_ae.config_path,
                use_as_upstream_proto="socks5",
                exit_loc=eff_exit_loc,
                enable_stats=True,
            )

            if cfg.mode == "tun" and not caps["elevated"]:
                raise PermissionError(
                    "حالت تونل کل دستگاه (TUN) با Aether نیاز به دسترسی Administrator دارد؛ "
                    "از حالت «پراکسی سیستم» استفاده کنید که بدون Admin بلافاصله کل مرورگرها را با دایرکت ایران وصل می‌کند."
                )

            if self._procs or self._sys_proxy.active or self._aether_direct_mgr is not None:
                await self._disconnect_unlocked()

            mgr = aether_manager or AetherProcessManager(
                project_root=self._root,
                on_log=(lambda lvl, msg: self._push_log(lvl, f"[aether-direct] {msg}")),
            )
            self._active_cfg = cfg
            self._last_output_dir = output_dir
            self._active_engine = "aether_direct_tun" if cfg.mode == "tun" else "aether_direct"
            self._multi_node_active = False
            self._multi_node_tags = []
            self._elastic_info = None
            self._regional_batch_info = None
            self._last_error = ""
            self._last_test = None
            self._started_at = time.time()
            self._aether_direct_info = {
                "active": True,
                "protocol": direct_ae_cfg.protocol,
                "masque_carrier": direct_ae_cfg.masque_carrier,
                "exit_loc": eff_exit_loc or "auto",
                "iran_direct": iran_direct_on,
                "ad_block": bool(cfg.block_ads),
                "stats_enabled": True,
                "peer": direct_ae_cfg.peer or "auto-scan",
            }
            self._active_node = {
                "uri": "",
                "protocol": f"aether-{direct_ae_cfg.protocol}",
                "server": direct_ae_cfg.peer or "Cloudflare Aether Auto",
                "remark": f"🌌 Aether مستقل ({direct_ae_cfg.protocol.upper()}{'/' + direct_ae_cfg.masque_carrier.upper() if direct_ae_cfg.protocol in {'masque','gool','mim'} else ''}{' · ' + eff_exit_loc if eff_exit_loc else ''})",
                "country_code": eff_exit_loc[:2] if (eff_exit_loc and not eff_exit_loc.startswith("!")) else "CF",
                "exit_ipv4": "",
                "ping_ms": None,
            }
            self._push_log(
                "info",
                f"Connecting Standalone Aether VPN ({cfg.mode} | {direct_ae_cfg.protocol}/{direct_ae_cfg.masque_carrier} | iran_direct={iran_direct_on} | exit_loc={eff_exit_loc or 'auto'})",
            )

            try:
                await mgr.start(direct_ae_cfg, explicit_bin=explicit_aether_bin, wait_ready_sec=wait_ready_sec)
                self._aether_direct_mgr = mgr

                if cfg.mode == "tun":
                    client_dir = output_dir / "client"
                    client_dir.mkdir(parents=True, exist_ok=True)
                    hp_peer = parse_host_port(direct_ae_cfg.peer) if direct_ae_cfg.peer else None
                    sb_bridge = build_singbox_tun_bridge_config(
                        cfg.socks_port,
                        cfg,
                        server_bypass_host=(hp_peer[0] if hp_peer else ""),
                    )
                    p_sb = client_dir / "active_aether_direct_tun.json"
                    await asyncio.to_thread(atomic_write_bytes, p_sb, orjson.dumps(sb_bridge, option=orjson.OPT_INDENT_2), fsync=True)
                    app_cfg = AppConfig()
                    app_cfg.is_android = info.is_android
                    await self._spawn_process("sing-box-ae-tun", [str(sb_bin), "run", "-c", str(p_sb)], build_go_runtime_env(app_cfg))
                    self._push_log("ok", f"تونل کامل دستگاه (TUN: {cfg.tun_interface}) روی Aether مستقل فعال شد!")
                elif cfg.mode == "system_proxy":
                    ok_sp, msg_sp = await asyncio.to_thread(
                        self._sys_proxy.enable,
                        http_port=cfg.http_port,
                        socks_port=cfg.socks_port,
                        bypass_iran=iran_direct_on,
                        platform_info=info,
                    )
                    self._push_log("ok" if ok_sp else "warn", msg_sp)
                else:
                    self._push_log("ok", f"کلاینت مستقل Aether فعال شد -> SOCKS5: {cfg.socks5_url()} | HTTP: {cfg.http_url()}")
            except Exception as exc:
                self._last_error = str(exc)
                await self._disconnect_unlocked()
                raise

            st = self.status()
            self._emit_status()
            return st

    def _start_ip_watchdog(self, *, interval_sec: float = 25.0) -> None:
        if self._ip_watchdog_task is not None and not self._ip_watchdog_task.done():
            self._ip_watchdog_task.cancel()

        async def _watchdog_loop() -> None:
            while self.connected and (self._active_cfg.banking_shield or self._active_cfg.kill_switch or self._active_cfg.auto_failover):
                try:
                    await asyncio.sleep(max(5.0, float(interval_sec)))
                except asyncio.CancelledError:
                    return
                if not self.connected:
                    return
                try:
                    res = await self.test_active_connection(timeout=6.0)
                except asyncio.CancelledError:
                    return
                except Exception as exc:
                    res = {"ok": False, "error": str(exc)}

                if not res.get("ok") or not res.get("exit_ip"):
                    self._consecutive_drops += 1
                    msg = f"هشدار Watchdog کلاینت: تونل VPN پاسخ نداد ({res.get('error') or 'timeout'}) [drop={self._consecutive_drops}]"
                    self._ip_lock["drift_detected"] = True
                    self._ip_lock["alert_message"] = msg
                    self._push_log("error", msg)
                    self._emit_alert({"kind": "tunnel_drop", "message": msg, "kill_switch": self._active_cfg.kill_switch})
                    if self._active_cfg.kill_switch:
                        self._spawn_bg_task(self.disconnect())
                        return
                    if (
                        self._active_cfg.auto_failover
                        and not (self._active_cfg.banking_shield and self._active_cfg.sticky_bank_lock)
                        and self._consecutive_drops >= 2
                        and self._fallback_pool
                    ):
                        self._consecutive_drops = 0
                        self._spawn_bg_task(self.trigger_failover_once())
                        return
                    self._emit_status()
                    continue
                self._consecutive_drops = 0

                cur_ip = str(res.get("exit_ip") or "")
                cur_cc = str(res.get("country_code") or "")
                locked = str(self._ip_lock.get("locked_ip") or "")
                if not locked:
                    self._ip_lock["locked_ip"] = cur_ip
                    self._ip_lock["locked_country"] = cur_cc
                    self._ip_lock["checks_passed"] = int(self._ip_lock.get("checks_passed", 0)) + 1
                    self._emit_status()
                elif cur_ip != locked:
                    msg = f"خطر تغییر IP خروجی حین نشست بانکی! ({locked} -> {cur_ip})"
                    self._ip_lock["drift_detected"] = True
                    self._ip_lock["alert_message"] = msg
                    self._push_log("error", msg)
                    self._emit_alert({"kind": "ip_drift", "old_ip": locked, "new_ip": cur_ip, "message": msg, "kill_switch": self._active_cfg.kill_switch})
                    if self._active_cfg.kill_switch:
                        self._spawn_bg_task(self.disconnect())
                        return
                    self._emit_status()
                else:
                    self._ip_lock["checks_passed"] = int(self._ip_lock.get("checks_passed", 0)) + 1
                    self._emit_status()

        self._ip_watchdog_task = asyncio.create_task(_watchdog_loop())

    def _spawn_bg_task(self, coro: Any) -> asyncio.Task[Any]:
        task: asyncio.Task[Any] = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def _disconnect_unlocked(self) -> dict[str, Any]:
        if self._ip_watchdog_task is not None:
            if not self._ip_watchdog_task.done():
                self._ip_watchdog_task.cancel()
                await asyncio.gather(self._ip_watchdog_task, return_exceptions=True)
            self._ip_watchdog_task = None

        # لغو و تخلیه تسک‌های پس‌زمینه معلق (مثل failover در صف) به‌جز خود تسک جاری جهت جلوگیری از reconnect ناخواسته
        cur_t = asyncio.current_task()
        pending_bg = [t for t in list(self._bg_tasks) if t is not cur_t and not t.done()]
        for bt in pending_bg:
            bt.cancel()
        if pending_bg:
            await asyncio.gather(*pending_bg, return_exceptions=True)
            for bt in pending_bg:
                self._bg_tasks.discard(bt)

        self._ip_lock = {
            "active": False,
            "locked_ip": "",
            "locked_country": "",
            "checks_passed": 0,
            "drift_detected": False,
            "alert_message": "",
        }
        if self._sys_proxy.active:
            ok_r, msg_r = await asyncio.to_thread(self._sys_proxy.restore)
            self._push_log("info" if ok_r else "warn", msg_r)

        procs = list(self._procs)
        self._procs.clear()
        jg = get_windows_job_guard()

        async def _stop_proc(label: str, proc: asyncio.subprocess.Process) -> None:
            try:
                if proc.returncode is None:
                    try:
                        proc.terminate()
                        await asyncio.wait_for(proc.wait(), timeout=3.0)
                    except asyncio.TimeoutError:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                        await proc.wait()
                    except asyncio.CancelledError:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                        raise
                    except ProcessLookupError:
                        pass
                    self._push_log("info", f"[{label}] stopped.")
            finally:
                jg.unassign_pid(proc.pid)
                tr = getattr(proc, "_transport", None)
                if tr is not None:
                    try:
                        tr.close()
                    except Exception:
                        pass

        if procs:
            await asyncio.gather(*(_stop_proc(lbl, pr) for lbl, pr in procs), return_exceptions=True)

        for t in self._reader_tasks:
            if not t.done():
                t.cancel()
        if self._reader_tasks:
            await asyncio.gather(*self._reader_tasks, return_exceptions=True)
        self._reader_tasks.clear()

        self._active_node = None
        self._active_engine = ""
        self._multi_node_active = False
        self._multi_node_tags = []
        if self._aether_direct_mgr is not None:
            try:
                await self._aether_direct_mgr.stop()
            except Exception:
                pass
            self._aether_direct_mgr = None
        self._elastic_info = None
        self._regional_batch_info = None
        self._aether_direct_info = None
        self._started_at = 0.0
        st = self.status()
        self._emit_status()
        return st

    async def disconnect(self) -> dict[str, Any]:
        """قطع اتصال ایمن و سریال‌شده، بستن هسته‌ها و بازیابی تضمینی پراکسی سیستم‌عامل."""
        async with self._lock:
            return await self._disconnect_unlocked()

    async def test_active_connection(self, *, timeout: float = 8.0) -> dict[str, Any]:
        """تست واقعی اتصال کلاینت فعال از طریق پورت SOCKS5 محلی (بررسی IP خروجی، کشور، Colo و پینگ)."""
        if not self.connected:
            return {"ok": False, "error": "کلاینت در حال حاضر متصل نیست."}
        up_url = self._active_cfg.socks5_url()
        up_obj = parse_upstream_url(up_url)
        if up_obj is None:
            return {"ok": False, "error": f"آدرس پراکسی محلی نامعتبر است: {up_url}"}
        probe = await probe_upstream_proxy(up_obj, timeout=timeout)
        res = probe.to_dict()
        res["proxy_url"] = up_url
        self._last_test = res
        if res.get("ok"):
            self._record_telemetry_point(ping_ms=res.get("ping_ms"))
        return res

    def export_tun_bundle(
        self,
        uri: str,
        cfg: VpnClientConfig,
        *,
        output_dir: Path,
        xray_path: Path | None = None,
        singbox_path: Path | None = None,
        warp_config: Any | None = None,
        aether_socks: str = "127.0.0.1:1819",
    ) -> dict[str, str]:
        """تولید آفلاین کانفیگ TUN و اسکریپت‌های Elevated (.bat / .sh) برای یک نود انتخابی (+ WARP اختیاری)."""
        xr_bin, sb_bin, _ = self._resolve_binaries(xray_path=xray_path, singbox_path=singbox_path)
        tun_cfg = VpnClientConfig(**{**cfg.to_dict(), "mode": "tun"})
        plan = self._prepare_configs_for_uri(
            uri,
            tun_cfg,
            output_dir=output_dir,
            xray_bin=xr_bin,
            singbox_bin=sb_bin,
            warp_config=warp_config,
            aether_socks=aether_socks,
        )
        scripts = export_tun_admin_scripts(
            project_root=self._root,
            output_dir=output_dir,
            cfg=tun_cfg,
            singbox_bin=sb_bin,
            singbox_cfg_path=plan["singbox_cfg_path"],
            xray_bin=(xr_bin if plan["xray_cfg_path"] is not None else None),
            xray_cfg_path=plan["xray_cfg_path"],
        )
        self._last_tun_scripts = scripts
        return {
            **scripts,
            "singbox_config": str(plan["singbox_cfg_path"]),
            "xray_config": str(plan["xray_cfg_path"] or ""),
        }
