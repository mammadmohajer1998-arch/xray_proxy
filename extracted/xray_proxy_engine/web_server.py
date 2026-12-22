from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import contextvars
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from config import ENGINE_VERSION
from pipeline.events import ScanEventBus
from utils import json_compat as orjson
from utils.aether_core import AetherConfig, AetherProcessManager, export_aether_launch_bundle, scan_aether_clean_endpoints
from utils.aether_matrix_engine import AetherMatrixManager
from utils.aether_pool import AetherMultiInstancePool, ReverseProxyAetherCleaner
from utils.autopilot import AutoPilotCallbacks, AutoPilotConfig, AutoPilotDaemon
from utils.hardware_monitor import HardwareMonitor
from utils.io_helpers import ensure_utf8_console, get_logger
from utils.local_gateway import GatewayRoutingConfig, generate_pac_script
from utils.net_socket import install_windows_proactor_exception_filter
from utils.notifier import PublishSummary, build_summary_from_output_dir, publish_all_channels
from utils.obfs_benchmark_engine import ObfsBenchmarkManager
from utils.platform_env import detect_platform, probe_network_and_compute_defaults
from utils.settings_store import SettingsStore
from utils.sub_composer import CustomSubProfile, CustomSubStore, render_custom_subscription
from utils.upstream import parse_upstream_url
from utils.vpn_client import (
    VALID_CLIENT_SETTING_KEYS,
    DeviceVpnClientManager,
    VpnClientConfig,
    healthy_record_to_client_node,
)
from utils.web_security import (
    build_security_headers,
    is_request_authorized,
    prepare_web_settings_update,
    resolve_web_auth_token,
    sanitize_settings_for_browser,
)
from web_routes import (
    StaticAssetServer,
    WebDashboardAdapter,
    handle_aether_routes,
    handle_autopilot_and_hub_routes,
    handle_core_and_scan_routes,
    handle_ecosystem_studios_routes,
    handle_gateway_and_tools_routes,
    handle_sub_discovery_and_cores_routes,
    handle_subs_and_discover_routes,
    handle_v86_routes,
    handle_v87_routes,
    handle_v89_routes,
    handle_v97_routes,
    handle_v99_routes,
    handle_v108_routes,
    handle_v110_routes,
    handle_vpn_client_routes,
    handle_warp_and_security_routes,
    maybe_gzip_payload,
    resolve_client_warp_context,
)
from web_routes.http_helpers import (
    _BadRequestError,
    _WebConsoleProxy,
    _WebProgressProxy,
    _extract_web_advanced_overrides,
    _get_web_advanced_config_schema,
    _parse_json_dict,
    _safe_float,
    _safe_int,
    _settings_to_cli_namespace,  # maps web settings -> CLI flags (incl. no_parallel_dns)
)

_LOG = get_logger("web_server")
_CURRENT_ORIGIN: contextvars.ContextVar[str] = contextvars.ContextVar("_CURRENT_ORIGIN", default="")
_CURRENT_ACCEPT_ENCODING: contextvars.ContextVar[str] = contextvars.ContextVar("_CURRENT_ACCEPT_ENCODING", default="")
# رجیستری مسیرهای ماژولار هسته، اسکن، گیت‌وی، WARP، Aether و کلاینت VPN
# (پیاده‌سازی در web_routes/{core_scan,gateway_tools,tunnel_security}_routes.py)
_CORE_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/aether/export-config",
    "/api/aether/register",
    "/api/aether/scan-ips",
    "/api/aether/start",
    "/api/aether/status",
    "/api/aether/stop",
    "/api/aether/test",
    "/api/aether/use-as-upstream",
    "/api/antidetect/export",
    "/api/autopilot/run-now",
    "/api/autopilot/start",
    "/api/autopilot/status",
    "/api/autopilot/stop",
    "/api/bootstrap",
    "/api/client/banking-audit",
    "/api/client/banking-browser",
    "/api/client/connect",
    "/api/client/disconnect",
    "/api/client/export-tun",
    "/api/client/firewall-jail",
    "/api/client/nodes",
    "/api/client/status",
    "/api/client/test",
    "/api/custom-subs",
    "/api/custom-subs/delete",
    "/api/custom-subs/preview",
    "/api/custom-subs/save",
    "/api/defaults",
    "/api/doctor",
    "/api/download",
    "/api/dpi-grid-scan",
    "/api/gateway/pin",
    "/api/gateway/prelogin-guard",
    "/api/gateway/rotate",
    "/api/gateway/rules",
    "/api/gateway/start",
    "/api/gateway/status",
    "/api/gateway/stop",
    "/api/gateway/strategy",
    "/api/gateway/unpin",
    "/api/gateway/watchdog-now",
    "/api/hardware/live",
    "/api/import-binary",
    "/api/install-core",
    "/api/isp-profile",
    "/api/keys/test",
    "/api/kyc-audit",
    "/api/mtproto/check",
    "/api/node-reliability",
    "/api/publish/test",
    "/api/qr",
    "/api/quick-test",
    "/api/recheck-healthy",
    "/api/rules/sync",
    "/api/runs-history",
    "/api/scan/last-run-pool",
    "/api/scan/rescan-last",
    "/api/scan/start",
    "/api/scan/stop",
    "/api/security-audit",
    "/api/settings",
    "/api/settings/reset",
    "/api/smart-chain/build",
    "/api/state",
    "/api/sub-discover/apply",
    "/api/sub-discover/start",
    "/api/sub-discover/status",
    "/api/sub-discover/stop",
    "/api/sub-leaderboard",
    "/api/sub-prune",
    "/api/tools/balancer/build",
    "/api/tools/cf-multi-edge/build",
    "/api/tools/qos-matrix",
    "/api/tools/reality-scan",
    "/api/tools/surgeon/clone-cdn",
    "/api/tools/surgeon/inspect",
    "/api/tools/surgeon/mutate",
    "/api/upstream/test",
    "/api/warp/amneziawg",
    "/api/warp/register",
    "/api/warp/scan-endpoints",
)
# رجیستری مسیرهای ماژولار نسخه v86 (پیاده‌سازی در web_routes/v86_routes.py)
_V86_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/tools/multi-cdn/scan",
    "/api/tools/ech-lookup",
    "/api/tools/fragment-bundle/build",
    "/api/isp-profiles",
    "/api/client/connect-multinode",
    "/api/client/failover",
    "/api/client/telemetry",
    "/api/sub-quarantine/clear",
)
# رجیستری مسیرهای ماژولار نسخه v87 (پیاده‌سازی در web_routes/v87_routes.py)
_V87_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/v87/elastic/countries",
    "/api/v87/elastic/plan",
    "/api/client/connect-elastic",
    "/api/tools/dpi-genome/evolve",
    "/api/tools/dpi-genome/decode",
    "/api/tools/honeypot-audit",
    "/api/v87/circadian-radar",
    "/api/v87/vault",
    "/api/v87/vault/save",
    "/api/v87/vault/delete",
    "/api/v87/vault/check-node",
    "/api/v87/sub-optimize",
    "/api/v87/sub-optimize/prune",
    "/api/v87/harvested-edges",
)
# رجیستری مسیرهای ماژولار نسخه v89 (پیاده‌سازی در web_routes/v89_routes.py)
_V89_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/v89/region-batch/catalog",
    "/api/v89/region-batch/build",
    "/api/client/connect-region-batch",
    "/api/export/single-proxy",
    "/api/export/iran-direct-rules",
    "/api/warp/ensure-keys",
    "/api/warp/status",
    "/api/warp/clear-keys",
)
# رجیستری مسیرهای ماژولار نسخه v97 (پیاده‌سازی در web_routes/v97_routes.py)
_V97_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/aether/pool/status",
    "/api/aether/pool/start",
    "/api/aether/pool/stop",
    "/api/aether/pool/use-as-upstream",
    "/api/aether/reverse/status",
    "/api/aether/reverse/start",
    "/api/aether/reverse/stop",
    "/api/aether/reverse/test",
    "/api/client/connect-aether-direct",
    "/api/warp/register-via-aether",
    "/api/aether/ironclad-verify",
)
# رجیستری مسیرهای ماژولار نسخه v99 (پیاده‌سازی در web_routes/v99_routes.py)
_V99_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/obfs-lab/catalog",
    "/api/obfs-lab/preview",
    "/api/obfs-lab/status",
    "/api/obfs-lab/start",
    "/api/obfs-lab/stop",
    "/api/obfs-lab/export-variant",
    "/api/scan-modes",
    "/api/scan-modes/apply",
)
# رجیستری مسیرهای ماژولار نسخه v108 (پیاده‌سازی در web_routes/v108_routes.py)
_V108_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/iran-bypass/state",
    "/api/iran-bypass/scan-device",
    "/api/iran-bypass/crawl",
    "/api/iran-bypass/custom",
    "/api/iran-bypass/build-dat",
    "/api/iran-bypass/verify-candidates",
    "/api/analytics/failures",
    "/api/analytics/run-diff",
    "/api/reports/export",
    "/api/gold-pool",
    "/api/gold-pool/add",
    "/api/gold-pool/remove",
    "/api/gold-pool/test",
    "/api/tools/node-arena",
    "/api/client/simulate-route",
    "/api/client/connections",
    "/api/storage/stats",
    "/api/storage/maintain",
    "/api/files/explorer",
    "/api/files/preview",
    "/api/files/raw",
    "/api/files/export-zip",
    "/api/backup/export",
    "/api/backup/import",
    "/api/backup/diff",
)
# رجیستری مسیرهای ماژولار نسخه v110 (پیاده‌سازی در web_routes/v110_routes.py)
_V110_DECLARED_ROUTES: tuple[str, ...] = (
    "/api/aether/matrix/catalog",
    "/api/aether/matrix/status",
    "/api/aether/matrix/preview",
    "/api/aether/matrix/discover-ips",
    "/api/aether/matrix/start",
    "/api/aether/matrix/stop",
    "/api/aether/matrix/apply",
)
_RICH_TAG_RE = re.compile(r"\[/?[a-zA-Z0-9_ #=]+\]")
_MAX_UPLOAD_BYTES = 128 * 1024 * 1024  # 128 MiB سقف ایمن برای ایمپورت باینری xray / sing-box



class WebDashboardServer:
    """
    سرور محلی سبک و بدون وابستگی خارجی (Pure Asyncio HTTP/1.1 + SSE) برای داشبورد تحت وب Xray Proxy Engine v87:
    - ۱۰۰٪ سازگار با Windows 11 (Python 3.11–3.14+) و Android 16 بدون روت (Termux).
    - ارائه `web/index.html`، ذخیره ماندگار تنظیمات، ایمپورت مستقیم باینری `xray` و `sing-box`،
      تشخیص سلامت محیط (Doctor)، کنترل شروع/توقف اسکن و استریم لحظه‌ای SSE.
    """

    _DOWNLOAD_MAP: dict[str, str] = {
        "verified": "verified.txt",
        "clean_residential": "clean_residential.txt",
        "unverified_64kb": "unverified_64kb.txt",
        "dpi_cut": "dpi_cut.txt",
        "sub_fetched": "sub_fetched_proxies.txt",
        "all_proxies": "all_proxies.json",
        "finalmask_ready": "finalmask_ready.json",
        "cdn_summary": "exports/cdn_summary.json",
        "xray_balanced_chocolate4u": "exports/xray_balanced_chocolate4u.json",
        "cf_multi_edge_xray": "exports/cf_multi_edge_xray.json",
        "cf_multi_edge_xray_chocolate4u": "exports/cf_multi_edge_xray_chocolate4u.json",
        "cf_multi_edge_singbox": "exports/cf_multi_edge_singbox.json",
        "cf_multi_edge_clash": "exports/cf_multi_edge_clash.yaml",
        "cf_multi_edge_uris": "exports/cf_multi_edge_uris.txt",
        "multi_cdn_xray": "exports/multi_cdn_failover_xray.json",
        "multi_cdn_xray_chocolate4u": "exports/multi_cdn_failover_xray_chocolate4u.json",
        "multi_cdn_singbox": "exports/multi_cdn_failover_singbox.json",
        "multi_cdn_clash": "exports/multi_cdn_failover_clash.yaml",
        "multi_cdn_uris": "exports/multi_cdn_failover_uris.txt",
        "fragment_v2rayng": "exports/fragment_v2rayng.json",
        "fragment_v2rayng_chocolate4u": "exports/fragment_v2rayng_chocolate4u.json",
        "fragment_singbox": "exports/fragment_singbox.json",
        "fragment_uris": "exports/fragment_uris.txt",
        "elastic_xray": "exports/elastic_frozen_xray.json",
        "elastic_singbox": "exports/elastic_frozen_singbox.json",
        "region_batch_xray": "exports/region_batch_xray.json",
        "region_batch_xray_chocolate4u": "exports/region_batch_xray_chocolate4u.json",
        "region_batch_singbox": "exports/region_batch_singbox.json",
        "region_batch_clash": "exports/region_batch_clash.yaml",
        "region_batch_uris": "exports/region_batch_uris.txt",
        "region_batch_base64": "exports/region_batch_base64.txt",
        "regional_batches_manifest": "exports/regional_batches_manifest.json",
        "best_iran_direct_chocolate4u": "exports/best_proxy_iran_direct_chocolate4u.json",
        "best_iran_direct_xray": "exports/best_proxy_iran_direct_xray.json",
        "best_iran_direct_singbox": "exports/best_proxy_iran_direct_singbox.json",
        "best_iran_direct_clash": "exports/best_proxy_iran_direct_clash.yaml",
        "iran_direct_rules_chocolate4u": "exports/iran_direct_rules_chocolate4u.json",
        "iran_direct_rules_xray": "exports/iran_direct_rules_xray.json",
        "iran_direct_rules_singbox": "exports/iran_direct_rules_singbox.json",
        "iran_direct_rules_clash": "exports/iran_direct_rules_clash.yaml",
        "iran_direct_rules_txt": "exports/iran_direct_rules.txt",
        "circadian_radar": "circadian_radar.json",
        "sub_optimization": "sub_optimization_report.json",
        "dpi_dna_latest": "dpi_dna_latest.json",
        "isp_survival_profile": "isp_survival_profile.json",
        "warp_xray": "exports/warp_chained_xray.json",
        "warp_xray_chocolate4u": "exports/warp_chained_xray_chocolate4u.json",
        "warp_singbox": "exports/warp_chained_singbox.json",
        "warp_all_xray_chocolate4u": "exports/warp_all_xray_chocolate4u.json",
        "warp_all_xray": "exports/warp_all_xray.json",
        "warp_all_xray_masque": "exports/warp_all_xray_masque.json",
        "warp_all_xray_wg": "exports/warp_all_xray_wg.json",
        "warp_all_singbox": "exports/warp_all_singbox.json",
        "warp_all_clash": "exports/warp_all_clash.yaml",
        "warp_before_xray_chocolate4u": "exports/warp_before_xray_chocolate4u.json",
        "warp_before_xray_masque": "exports/warp_before_xray_masque.json",
        "warp_before_xray_wg": "exports/warp_before_xray_wg.json",
        "warp_before_xray_aether": "exports/warp_before_xray_aether.json",
        "kyc_bank_ready": "kyc_bank_ready.txt",
        "kyc_audit_report": "kyc_audit_report.json",
        "discovered_subs": "discovered_subs.json",
        "discovered_direct": "discovered_direct_proxies.txt",
        "warp_amneziawg_conf": "warp_amneziawg.conf",
        "warp_in_warp": "warp_in_warp_singbox.json",
        "warp_endpoints": "warp_endpoints.txt",
        "warp_masque_endpoints": "warp_masque_endpoints.txt",
        "antidetect_dolphin": "exports/antidetect_dolphin.csv",
        "antidetect_adspower": "exports/antidetect_adspower.csv",
        "antidetect_gologin": "exports/antidetect_gologin.json",
        "antidetect_profiles": "exports/antidetect_profiles.json",
        "smart_chain_xray": "exports/smart_chain_xray.json",
        "smart_chain_xray_chocolate4u": "exports/smart_chain_xray_chocolate4u.json",
        "smart_chain_singbox": "exports/smart_chain_singbox.json",
        "smart_chain_clash": "exports/smart_chain_clash.yaml",
        "shadowrocket": "exports/shadowrocket.txt",
        "surge": "exports/surge.conf",
        "quanx": "exports/quanx.txt",
        "aether_clean_ips": "aether_clean_ips.txt",
        "aether_clean_ips_json": "aether_clean_ips.json",
        "obfs_report_json": "obfs_lab/obfs_report.json",
        "iran_geosite_dat": "iran_bypass/geosite.dat",
        "iran_geoip_dat": "iran_bypass/geoip.dat",
        "iran_android_pkgs": "iran_bypass/iran_bypass_android_packages.txt",
        "iran_windows_procs": "iran_bypass/iran_bypass_windows_processes.txt",
        "iran_v2rayng_routing": "iran_bypass/iran_bypass_v2rayng_routing.json",
        "iran_singbox_rules": "iran_bypass/iran_bypass_singbox_rules.json",
        "iran_clash_rules": "iran_bypass/iran_bypass_clash_rules.yaml",
        "iran_bypass_bundle_zip": "iran_bypass/iran_bypass_bundle.zip",
        "obfs_report_md": "obfs_lab/obfs_report.md",
        "obfs_report_csv": "obfs_lab/obfs_report.csv",
        "obfs_winner_config": "obfs_lab/winner_config.json",
        "aether_profile": "aether/aether_profile.json",
        "aether_run_bat": "aether/aether_run.bat",
        "aether_run_sh": "aether/aether_run.sh",
        "aether_matrix_json": "aether_matrix/aether_matrix_report.json",
        "aether_matrix_md": "aether_matrix/aether_matrix_report.md",
        "aether_matrix_csv": "aether_matrix/aether_matrix_report.csv",
        "aether_discovered_ips_txt": "aether_matrix/discovered_cf_gateways.txt",
        "aether_discovered_ips_json": "aether_matrix/discovered_cf_gateways.json",
        "client_config": "client/active_client_config.json",
        "client_tun_bat": "client/run_vpn_tun_admin.bat",
        "client_tun_sh": "client/run_vpn_tun_root.sh",
        "reality_targets": "reality_targets.json",
        "reality_snis": "reality_snis.txt",
        "xray_balancer": "exports/xray_observatory_balancer.json",
        "xray_balancer_chocolate4u": "exports/xray_observatory_chocolate4u.json",
        "mihomo_balancer": "exports/mihomo_smart_balancer.yaml",
        "singbox_balancer": "exports/singbox_urltest_balancer.json",
        "banking_browser_bat": "banking_shield/launch_banking_browser.bat",
        "banking_browser_sh": "banking_shield/launch_banking_browser.sh",
        "banking_firefox_js": "banking_shield/firefox_user.js",
        "banking_blueprint": "banking_shield/banking_blueprint.json",
        "banking_fw_enable": "banking_shield/firewall_jail_enable.bat",
        "banking_fw_disable": "banking_shield/firewall_jail_disable.bat",
        "banking_tz_sync": "banking_shield/sync_win_timezone.bat",
        "banking_tz_restore": "banking_shield/restore_win_timezone.bat",
    }

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        project_root: Path | None = None,
        web_dir: Path | None = None,
        settings_store: SettingsStore | None = None,
        auth_token: str = "",
        allow_origins: tuple[str, ...] = (),
    ) -> None:
        self._host = host
        self._port = int(port)
        self._root = (project_root or Path(__file__).resolve().parent).resolve()
        self._web_dir = (web_dir or (self._root / "web")).resolve()
        self._assets = StaticAssetServer(self._web_dir)
        self._store = settings_store or SettingsStore(project_root=self._root)
        self._auth_token = (auth_token or "").strip()
        self._allow_origins = tuple(o.strip() for o in allow_origins if o and o.strip())
        self._bus = ScanEventBus()
        self._scan_task: asyncio.Task[int] | None = None
        self._scan_lock = asyncio.Lock()
        self._http_tasks: set[asyncio.Task[Any]] = set()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._sse_tasks: set[asyncio.Task[Any]] = set()
        self._sse_queues: set[asyncio.Queue[Any]] = set()
        self._discover_task: asyncio.Task[None] | None = None
        self._discover_state: dict[str, Any] = {
            "running": False,
            "phase": "idle",
            "message": "آماده کشف خودکار ساب از گیت‌هاب و منابع اینترنتی",
            "done": 0,
            "total": 0,
            "result": None,
            "error": "",
        }
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = self._port
        self._gateway: Any = None
        self._autopilot = self._build_autopilot_daemon()
        self._custom_subs = CustomSubStore(self._root / 'output' / 'custom_subs.json')
        self._aether = AetherProcessManager(
            project_root=self._root,
            on_log=lambda lvl, msg: self._bus.emit('aether_log', level=lvl, message=msg),
            on_status=lambda st: self._bus.emit('aether_status', **st),
        )
        self._aether_pool = AetherMultiInstancePool(
            project_root=self._root,
            on_log=lambda lvl, msg: self._bus.emit('aether_log', level=lvl, message=msg),
        )
        self._reverse_aether = ReverseProxyAetherCleaner(
            project_root=self._root,
            on_log=lambda lvl, msg: self._bus.emit('aether_log', level=lvl, message=msg),
        )
        self._vpn_client = DeviceVpnClientManager(
            project_root=self._root,
            on_log=lambda lvl, msg: self._bus.emit('vpn_client_log', level=lvl, message=msg),
            on_status=lambda st: self._bus.emit('vpn_client_status', **st),
            on_alert=lambda al: self._bus.emit('banking_shield_alert', **al),
        )
        self._obfs_lab = ObfsBenchmarkManager(
            project_root=self._root,
            on_progress=lambda p: self._bus.emit("obfs_lab_progress", **p),
            on_result=lambda r: self._bus.emit("obfs_lab_result", **r),
            on_done=lambda rep: self._bus.emit("obfs_lab_done", report=rep),
            on_error=lambda err: self._bus.emit("obfs_lab_error", error=err),
        )
        self._aether_matrix = AetherMatrixManager(
            project_root=self._root,
            on_progress=lambda p: self._bus.emit("aether_matrix_progress", **p),
            on_result=lambda r: self._bus.emit("aether_matrix_result", **r),
            on_done=lambda rep: self._bus.emit("aether_matrix_done", report=rep),
            on_error=lambda err: self._bus.emit("aether_matrix_error", error=err),
        )
        self._hw_monitor = HardwareMonitor(
            disk_path=self._root,
            interval_sec=1.5,
            on_snapshot=lambda hw: self._bus.emit("hardware_telemetry", **hw),
            has_listeners=lambda: self._bus.subscriber_count > 0,
        )

    def _spawn_bg_task(self, coro: Any) -> asyncio.Task[Any]:
        task: asyncio.Task[Any] = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    @property
    def bound_port(self) -> int:
        return self._bound_port

    @property
    def event_bus(self) -> ScanEventBus:
        return self._bus

    @property
    def settings_store(self) -> SettingsStore:
        return self._store

    @property
    def auth_required(self) -> bool:
        return bool(self._auth_token)

    @property
    def autopilot(self) -> AutoPilotDaemon:
        return self._autopilot

    @property
    def custom_sub_store(self) -> CustomSubStore:
        return self._custom_subs

    def _resolve_path(self, raw: Any, default_rel: str = "") -> Path | None:
        s = str(raw if raw is not None else default_rel).strip() or default_rel
        if not s:
            return None
        p = Path(s)
        return p if p.is_absolute() else (self._root / p)

    def _resolve_output_dir(self, settings: dict[str, Any]) -> Path:
        return self._resolve_path(settings.get("output_dir"), "output") or (self._root / "output")

    def _resolve_core_paths(self, settings: dict[str, Any]) -> tuple[Path | None, Path | None, Path | None]:
        return (
            self._resolve_path(settings.get("xray_path")),
            self._resolve_path(settings.get("singbox_path")),
            self._resolve_path(settings.get("aether_path")),
        )

    def _build_app_config(self, settings: dict[str, Any]) -> tuple[Any, Any]:
        import main as main_mod
        ns = _settings_to_cli_namespace(settings, self._root)
        return main_mod._build_config(ns)

    async def _load_settings(self) -> dict[str, Any]:
        return await asyncio.to_thread(self._store.load)

    @staticmethod
    def _parse_json_body(body: bytes, *, strict_object: bool = False) -> dict[str, Any]:
        return _parse_json_dict(body, strict_object=strict_object)

    @asynccontextmanager
    async def _open_db(self, cfg_or_db_path: Any):
        from config import AppConfig
        from storage.sqlite_manager import SQLiteManager
        if isinstance(cfg_or_db_path, Path):
            cfg_db = AppConfig()
            cfg_db.db_path = cfg_or_db_path
        else:
            cfg_db = cfg_or_db_path
        db = SQLiteManager(cfg_db)
        await db.initialize()
        try:
            yield db
        finally:
            await db.close()

    @staticmethod
    def _resolve_upstream(settings: dict[str, Any], override: str | None = None) -> Any:
        raw = str(override if override is not None else (settings.get("upstream") or "")).strip()
        if not raw:
            return None
        try:
            return parse_upstream_url(raw)
        except ValueError:
            return None

    @staticmethod
    def _build_gateway_routing(settings: dict[str, Any]) -> GatewayRoutingConfig:
        return GatewayRoutingConfig.from_dict(
            {
                'enable_split_routing': bool(settings.get('gateway_split_routing', True)),
                'bypass_iran_direct': bool(settings.get('gateway_bypass_iran', True)),
                'watchdog_interval_sec': float(settings.get('gateway_watchdog_sec', 60) or 0),
                'custom_rules': settings.get('gateway_custom_rules') or '',
            }
        )

    async def _load_healthy_pool_for_composer(self, settings: dict[str, Any]) -> list[Any]:
        from utils.keepalive_recheck import load_existing_healthy_pool
        cfg_c, _ = self._build_app_config(settings)
        recs, _ = await load_existing_healthy_pool(cfg_c, max_nodes=2000)
        return recs

    async def _collect_client_nodes(self, settings: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
        """جمع‌آوری یکپارچه تمام پراکسی‌های سالم برای تب کلاینت VPN (از آخرین اسکن SQLite / verified.txt + اسنپ‌شات زنده)."""
        nodes_by_key: dict[str, dict[str, Any]] = {}
        source_lbl = "empty"

        try:
            pool_recs = await self._load_healthy_pool_for_composer(settings)
            if pool_recs:
                source_lbl = "sqlite/verified"
                for rec in pool_recs:
                    item = healthy_record_to_client_node(rec)
                    k = item.get("canonical_hash") or item.get("uri")
                    if k:
                        nodes_by_key[k] = item
        except Exception as exc:
            _LOG.warning("Client node pool load from disk failed: %s", exc)

        # بازیابی فوری نتایج زنده ذخیره‌شده حین اسکن نیمه‌تمام (candidates-live.jsonl / candidates-live.txt)
        try:
            out_dir = self._resolve_output_dir(settings)
            live_jsonl_p = out_dir / "candidates-live.jsonl"
            if live_jsonl_p.is_file():
                raw_lines = (await asyncio.to_thread(live_jsonl_p.read_text, "utf-8", "replace")).splitlines()
                for ln in raw_lines:
                    ln_s = ln.strip()
                    if not ln_s:
                        continue
                    try:
                        obj = orjson.loads(ln_s)
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    u = str(obj.get("working_uri") or obj.get("revived_uri") or obj.get("raw_uri") or obj.get("uri") or "").strip()
                    if not u:
                        continue
                    k = str(obj.get("canonical_hash") or u)
                    if k not in nodes_by_key:
                        source_lbl = "sqlite+live_file" if nodes_by_key else "live_file"
                        nodes_by_key[k] = {
                            "canonical_hash": k,
                            "uri": u,
                            "protocol": str(obj.get("protocol") or ""),
                            "remark": str(obj.get("remark") or f"{obj.get('country_code','--')}-{obj.get('protocol','proxy')}"),
                            "server": str(obj.get("server_host") or obj.get("server") or ""),
                            "exit_ipv4": str(obj.get("exit_ipv4") or ""),
                            "country_code": str(obj.get("country_code") or "--").upper(),
                            "country_name": str(obj.get("country_name") or ""),
                            "colo": str(obj.get("colo") or ""),
                            "kyc_timezone": str(obj.get("kyc_timezone") or ""),
                            "scan_route": str(obj.get("scan_route") or "Iran"),
                            "core_engine": str(obj.get("core_engine") or "xray"),
                            "ping_ms": round(float(obj.get("ping_ms") or 0.0), 1),
                            "speed_kbps": obj.get("real_speed_kbps") if obj.get("real_speed_kbps") is not None else obj.get("speed_kbps"),
                            "clean_score": obj.get("clean_score"),
                            "clean_grade": str(obj.get("clean_grade") or ""),
                            "is_clean_residential": bool(obj.get("is_clean_residential", False)),
                            "kyc_score": obj.get("kyc_score"),
                            "kyc_grade": str(obj.get("kyc_grade") or ""),
                            "site_unlocks": str(obj.get("site_unlocks") or ""),
                            "nat_type": str(obj.get("nat_type") or ""),
                            "uptime_pct": obj.get("uptime_pct"),
                        }
            live_txt_p = out_dir / "candidates-live.txt"
            if live_txt_p.is_file() and not nodes_by_key:
                from parsers.registry import parse_uri
                txt_lines = (await asyncio.to_thread(live_txt_p.read_text, "utf-8", "replace")).splitlines()
                for ln in dict.fromkeys(x.strip() for x in txt_lines if x.strip() and not x.strip().startswith("#")):
                    try:
                        rec_p, _ = parse_uri(ln, json_filename="live", enable_dual_core=True)
                        k = rec_p.canonical_hash or ln
                        if k not in nodes_by_key:
                            source_lbl = "live_txt"
                            nodes_by_key[k] = {
                                "canonical_hash": k,
                                "uri": ln,
                                "protocol": rec_p.protocol,
                                "remark": rec_p.remark or f"{rec_p.protocol}@{rec_p.server_host}",
                                "server": f"{rec_p.server_host}:{rec_p.server_port}",
                                "exit_ipv4": "",
                                "country_code": "--",
                                "country_name": "",
                                "scan_route": "Iran",
                                "core_engine": rec_p.core_engine.value,
                                "ping_ms": 0.0,
                                "speed_kbps": None,
                                "clean_score": None,
                                "clean_grade": "",
                                "is_clean_residential": False,
                                "kyc_score": None,
                                "kyc_grade": "",
                                "site_unlocks": "",
                                "nat_type": "",
                                "uptime_pct": None,
                            }
                    except Exception:
                        continue
        except Exception as exc:
            _LOG.warning("Client node harvest from candidates-live failed: %s", exc)

        # ادغام با نتایج زنده همین نشست (در صورتی که اسکن تازه تمام شده یا در حال اجرا باشد)
        snap = self._bus.get_snapshot()
        live_list = snap.get("healthy_proxies") or []
        if live_list:
            source_lbl = "live+disk" if nodes_by_key else "live"
            for h in live_list:
                if not isinstance(h, dict):
                    continue
                u = str(h.get("uri") or h.get("working_uri") or h.get("raw_uri") or "").strip()
                if not u:
                    continue
                k = str(h.get("canonical_hash") or u)
                prev = nodes_by_key.get(k, {})
                merged = {
                    "canonical_hash": k,
                    "uri": u,
                    "protocol": str(h.get("protocol") or prev.get("protocol") or ""),
                    "remark": str(h.get("remark") or prev.get("remark") or f"{h.get('country_code','--')}-{h.get('protocol','proxy')}"),
                    "server": str(h.get("server") or prev.get("server") or ""),
                    "exit_ipv4": str(h.get("exit_ipv4") or prev.get("exit_ipv4") or ""),
                    "country_code": str(h.get("country_code") or prev.get("country_code") or "--").upper(),
                    "country_name": str(h.get("country_name") or prev.get("country_name") or ""),
                    "scan_route": str(h.get("scan_route") or prev.get("scan_route") or "Iran"),
                    "is_cdn": bool(h.get("is_cdn") if h.get("is_cdn") is not None else prev.get("is_cdn", False)),
                    "cdn_type": str(h.get("cdn_type") or prev.get("cdn_type") or "Direct"),
                    "core_engine": str(h.get("core_engine") or prev.get("core_engine") or "xray"),
                    "ping_ms": round(float(h.get("ping_ms") if h.get("ping_ms") is not None else (prev.get("ping_ms") or 0.0)), 1),
                    "speed_kbps": h.get("real_speed_kbps") if h.get("real_speed_kbps") is not None else (h.get("speed_kbps") if h.get("speed_kbps") is not None else prev.get("speed_kbps")),
                    "clean_score": h.get("clean_score") if h.get("clean_score") is not None else prev.get("clean_score"),
                    "clean_grade": str(h.get("clean_grade") or prev.get("clean_grade") or ""),
                    "is_clean_residential": bool(h.get("is_clean_residential") if h.get("is_clean_residential") is not None else prev.get("is_clean_residential", False)),
                    "kyc_score": h.get("kyc_score") if h.get("kyc_score") is not None else prev.get("kyc_score"),
                    "kyc_grade": str(h.get("kyc_grade") or prev.get("kyc_grade") or ""),
                    "site_unlocks": str(h.get("site_unlocks") or prev.get("site_unlocks") or ""),
                    "nat_type": str(h.get("nat_type") or prev.get("nat_type") or ""),
                    "uptime_pct": h.get("uptime_pct") if h.get("uptime_pct") is not None else prev.get("uptime_pct"),
                }
                nodes_by_key[k] = merged

        # مرتب‌سازی هوشمند پیش‌فرض: اول مسیرهای مستقیم ایران، سپس Bank-Ready/Clean، سپس کمترین پینگ
        route_rank = {"Iran": 0, "Iran-CleanCF": 1, "Iran-Fragment": 2, "Iran-Noise": 3, "Proxy": 4}
        ordered = sorted(
            nodes_by_key.values(),
            key=lambda x: (
                route_rank.get(str(x.get("scan_route") or "Iran"), 5),
                0 if x.get("kyc_grade") == "Bank-Ready" else 1,
                0 if x.get("is_clean_residential") else 1,
                float(x.get("ping_ms") or 9999.0) if float(x.get("ping_ms") or 0.0) > 0 else 9999.0,
            ),
        )
        return ordered, source_lbl

    def _build_autopilot_daemon(self) -> AutoPilotDaemon:
        async def _save_patch(patch: dict[str, Any]) -> None:
            await asyncio.to_thread(self._store.save, patch)

        def _is_busy() -> bool:
            return self._scan_task is not None and not self._scan_task.done()

        def _resolve_out_dir(s: dict[str, Any]) -> Path:
            od = Path(str(s.get('output_dir') or 'output'))
            return od if od.is_absolute() else (self._root / od)

        def _resolve_up(s: dict[str, Any]) -> Any:
            raw = str(s.get('upstream') or '').strip()
            try:
                return parse_upstream_url(raw) if raw else None
            except ValueError:
                return None

        async def _cb_discover(s: dict[str, Any]) -> int:
            from utils.sub_discoverer import DEFAULT_GITHUB_KEYWORDS, DiscoverOptions, run_sub_discovery
            kw_raw = str(s.get('discover_keywords') or '').strip()
            kws = [k.strip() for k in re.split(r'[,\r\n]+', kw_raw) if k.strip()] if kw_raw else list(DEFAULT_GITHUB_KEYWORDS)
            custom_raw = str(s.get('discover_custom_sources') or '')
            custom_s = [ln.strip() for ln in custom_raw.splitlines() if ln.strip() and not ln.strip().startswith('#')]
            sub_p = Path(str(s.get('sub_file') or 'sub.txt'))
            if not sub_p.is_absolute():
                sub_p = self._root / sub_p
            opts = DiscoverOptions(
                use_github_search=bool(s.get('discover_use_github_search', True)),
                use_curated_repos=bool(s.get('discover_use_curated', True)),
                keywords=kws,
                custom_sources=custom_s,
                github_token=str(s.get('github_token') or '').strip(),
                max_repos=max(1, min(60, int(s.get('discover_max_repos') or 15))),
                max_files_per_repo=max(1, min(25, int(s.get('discover_max_files_per_repo') or 6))),
                min_proxies_per_sub=max(1, min(500, int(s.get('discover_min_proxies') or 3))),
                auto_save_sub=True,
                save_mode=str(s.get('discover_save_mode') or 'merge'),
            )
            d_res = await run_sub_discovery(
                opts, sub_file_path=sub_p, output_dir=_resolve_out_dir(s),
                upstream=_resolve_up(s) if bool(s.get('discover_use_upstream', True)) else None,
            )
            return d_res.verified_count

        async def _cb_recheck(s: dict[str, Any]) -> dict[str, Any]:
            from utils.keepalive_recheck import run_keepalive_recheck
            cfg_r, up_r = self._build_app_config(s)
            rep = await run_keepalive_recheck(
                cfg_r, max_nodes=max(10, int(s.get('recheck_max_nodes') or 500)), upstream=up_r
            )
            return rep.to_dict()

        async def _cb_full_scan(s: dict[str, Any]) -> dict[str, Any]:
            ok, msg = await self._start_scan_task(s)
            if not ok:
                raise RuntimeError(msg)
            if self._scan_task is not None:
                await self._scan_task
            out_d = _resolve_out_dir(s)
            bs = build_summary_from_output_dir(out_d, mode='autopilot')
            snap = self._bus.get_snapshot()
            top_n = [
                {'country': h.get('country_code', '--'), 'protocol': h.get('protocol', ''), 'ping_ms': h.get('ping_ms', 0), 'clean_score': h.get('clean_score')}
                for h in sorted(snap.get('healthy_proxies') or [], key=lambda x: float(x.get('ping_ms') or 9999))[:5]
            ]
            return {
                'healthy_count': bs.healthy_count,
                'clean_count': bs.clean_count,
                'kyc_ready_count': bs.kyc_ready_count,
                'failed_count': int((snap.get('progress') or {}).get('failed') or 0),
                'fastest_ms': (top_n[0]['ping_ms'] if top_n else None),
                'top_nodes': top_n,
            }

        async def _cb_prune(s: dict[str, Any]) -> int:
            ns = _settings_to_cli_namespace(s, self._root)
            from config import AppConfig
            from storage.sqlite_manager import SQLiteManager
            cfg_lb = AppConfig()
            cfg_lb.db_path = ns.db or (ns.output_dir / 'proxy_scanner.db')
            if not cfg_lb.db_path.is_file():
                return 0
            db_lb = SQLiteManager(cfg_lb)
            await db_lb.initialize()
            try:
                lb_items = await db_lb.get_sub_leaderboard(limit=300)
            finally:
                await db_lb.close()
            dead = {str(it['url']).strip() for it in lb_items if it.get('last_status') != 'ok' or int(it.get('extracted_count') or 0) == 0}
            if not dead:
                return 0
            sub_p = Path(str(s.get('sub_file') or 'sub.txt'))
            if not sub_p.is_absolute():
                sub_p = self._root / sub_p
            if not sub_p.is_file():
                return 0
            orig = (await asyncio.to_thread(sub_p.read_text, 'utf-8', 'replace')).splitlines()
            kept = [ln for ln in orig if ln.strip() not in dead]
            removed = len(orig) - len(kept)
            if removed > 0:
                from utils.io_helpers import atomic_write_lines
                await asyncio.to_thread(atomic_write_lines, sub_p, kept, preserve_nonempty_if_empty=False)
            return removed

        async def _cb_reload_gw(s: dict[str, Any]) -> bool:
            if self._gateway is None or not self._gateway.running:
                return False
            from utils.keepalive_recheck import load_existing_healthy_pool
            cfg_gw, _ = self._build_app_config(s)
            recs, _ = await load_existing_healthy_pool(cfg_gw, max_nodes=25)
            if not recs:
                return False
            await self._gateway.start_from_healthy_records(recs, max_nodes=20, strategy=self._gateway.strategy)
            return True

        async def _cb_publish(s: dict[str, Any], summary: PublishSummary) -> dict[str, Any]:
            return await publish_all_channels(
                settings=s, output_dir=_resolve_out_dir(s), summary=summary, upstream=_resolve_up(s)
            )

        cbs = AutoPilotCallbacks(
            load_settings=self._store.load,
            save_settings_patch=_save_patch,
            is_scan_busy=_is_busy,
            run_discover=_cb_discover,
            run_recheck=_cb_recheck,
            run_full_scan=_cb_full_scan,
            prune_dead_subs=_cb_prune,
            reload_gateway=_cb_reload_gw,
            publish_summary=_cb_publish,
            emit_event=lambda ev_t, d: self._bus.emit(ev_t, **d),
        )
        return AutoPilotDaemon(cbs, history_path=self._root / 'output' / 'autopilot_history.json')

    async def start(self) -> None:
        install_windows_proactor_exception_filter()
        self._server = await asyncio.start_server(self._on_client_accept, self._host, self._port)
        if self._server.sockets:
            self._bound_port = int(self._server.sockets[0].getsockname()[1])
        await self._hw_monitor.start()

    async def stop(self) -> None:
        await self._hw_monitor.stop()
        await self._autopilot.stop()
        for bg_t in list(self._bg_tasks):
            if not bg_t.done():
                bg_t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
            self._bg_tasks.clear()
        if self._scan_task is not None and not self._scan_task.done():
            self._scan_task.cancel()
            await asyncio.gather(self._scan_task, return_exceptions=True)
            self._scan_task = None
        if self._discover_task is not None and not self._discover_task.done():
            self._discover_task.cancel()
            await asyncio.gather(self._discover_task, return_exceptions=True)
            self._discover_task = None
            self._discover_state["running"] = False
        try:
            await self._aether.stop()
        except Exception:
            pass
        try:
            await self._aether_pool.stop()
        except Exception:
            pass
        try:
            await self._obfs_lab.stop()
        except Exception:
            pass
        try:
            await self._aether_matrix.stop()
        except Exception:
            pass
        try:
            await self._reverse_aether.stop()
        except Exception:
            pass
        try:
            await self._vpn_client.disconnect()
        except Exception:
            pass
        if self._gateway is not None:
            try:
                await self._gateway.stop()
            except Exception:
                pass
            self._gateway = None
        # پایان فوری اتصال‌های باز SSE پیش از wait_closed تا stop() هرگز روی کلاینت‌های باز قفل نکند
        for sse_q in list(self._sse_queues):
            try:
                sse_q.put_nowait(None)
            except Exception:
                pass
        for sse_t in list(self._sse_tasks):
            if not sse_t.done():
                sse_t.cancel()
        if self._sse_tasks:
            await asyncio.gather(*list(self._sse_tasks), return_exceptions=True)
            self._sse_tasks.clear()
        self._sse_queues.clear()
        for ht in list(self._http_tasks):
            if not ht.done():
                ht.cancel()
        if self._http_tasks:
            await asyncio.gather(*list(self._http_tasks), return_exceptions=True)
            self._http_tasks.clear()
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=3.0)
            except Exception:
                pass
            self._server = None

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
        origin_header: str = "",
    ) -> None:
        eff_origin = origin_header or _CURRENT_ORIGIN.get("")
        sec_hdrs = build_security_headers(
            eff_origin,
            server_host=self._host,
            bound_port=self._bound_port,
            allow_origins=self._allow_origins,
        )
        extra_map = dict(extra_headers or {})
        has_ce = any(k.lower() == "content-encoding" for k in extra_map)
        has_cc = any(k.lower() == "cache-control" for k in extra_map)
        if status == 200 and not has_ce:
            body, did_gz = maybe_gzip_payload(
                body, content_type=content_type, accept_encoding=_CURRENT_ACCEPT_ENCODING.get("")
            )
            if did_gz:
                extra_map["Content-Encoding"] = "gzip"
                extra_map.setdefault("Vary", "Accept-Encoding")
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            *([] if has_cc else ["Cache-Control: no-store"]),
            *sec_hdrs,
            "Connection: close",
        ]
        for k, v in extra_map.items():
            clean_k = str(k).replace("\r", "").replace("\n", "").strip()
            clean_v = str(v).replace("\r", "").replace("\n", "").strip()
            if clean_k:
                hdrs.append(f"{clean_k}: {clean_v}")
        writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1", errors="replace") + body)
        await asyncio.wait_for(writer.drain(), timeout=15.0)

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        obj: Any,
        *,
        status: int = 200,
        reason: str = "OK",
        origin_header: str = "",
    ) -> None:
        await self._send_response(writer, status, reason, orjson.dumps(obj), origin_header=origin_header)

    async def _handle_sse(self, writer: asyncio.StreamWriter, *, origin_header: str = "") -> None:
        eff_origin = origin_header or _CURRENT_ORIGIN.get("")
        sec_hdrs = build_security_headers(
            eff_origin,
            server_host=self._host,
            bound_port=self._bound_port,
            allow_origins=self._allow_origins,
        )
        hdr_lines = [
            "HTTP/1.1 200 OK",
            "Content-Type: text/event-stream; charset=utf-8",
            "Cache-Control: no-cache",
            "Connection: keep-alive",
            *sec_hdrs,
        ]
        writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=10.0)

        q = self._bus.subscribe()
        cur_task = asyncio.current_task()
        self._sse_queues.add(q)
        if cur_task is not None:
            self._sse_tasks.add(cur_task)
        try:
            snap_bytes = orjson.dumps({"type": "snapshot", **self._bus.get_snapshot()})
            writer.write(b"event: snapshot\ndata: " + snap_bytes + b"\n\n")
            await asyncio.wait_for(writer.drain(), timeout=10.0)

            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    writer.write(b": keepalive\n\n")
                    await asyncio.wait_for(writer.drain(), timeout=10.0)
                    continue
                if ev is None:
                    return
                data_b = orjson.dumps(ev.to_dict())
                ev_name = ev.event_type.replace("\r", "").replace("\n", "").encode("ascii", errors="ignore") or b"message"
                writer.write(b"event: " + ev_name + b"\ndata: " + data_b + b"\n\n")
                await asyncio.wait_for(writer.drain(), timeout=10.0)
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, asyncio.TimeoutError, OSError):
            return
        finally:
            self._sse_queues.discard(q)
            if cur_task is not None:
                self._sse_tasks.discard(cur_task)
            self._bus.unsubscribe(q)

    async def _get_last_run_rescan_pool(
        self,
        settings: dict[str, Any],
        *,
        run_id: int = 0,
    ) -> dict[str, Any]:
        """خواندن خلاصه آماری آخرین تست از SQLite (به‌همراه شمارش fallback فایل verified.txt) جهت بازاسکن هدفمند."""
        out_dir = self._resolve_output_dir(settings)
        raw_db = str(settings.get("db_path") or "").strip()
        db_p = self._resolve_path(raw_db) if raw_db else (out_dir / "proxy_scanner.db")
        ver_p = out_dir / "verified.txt"

        def _count_verified_txt() -> int:
            if not ver_p.is_file():
                return 0
            try:
                return sum(
                    1
                    for ln in ver_p.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                )
            except OSError:
                return 0

        ver_txt_cnt = await asyncio.to_thread(_count_verified_txt)
        if db_p is not None and db_p.is_file():
            try:
                async with self._open_db(db_p) as db:
                    summary = await db.get_last_run_rescan_summary(run_id=(run_id if run_id > 0 else None))
                summary["verified_txt_count"] = ver_txt_cnt
                if not summary.get("has_run") and ver_txt_cnt > 0 and run_id <= 0:
                    summary["healthy_count"] = ver_txt_cnt
                    summary["both_count"] = ver_txt_cnt
                return summary
            except Exception as exc:
                _LOG.warning("Failed reading last-run rescan summary from SQLite: %s", exc)
        return {
            "has_run": False,
            "run_id": 0,
            "started_at": "",
            "finished_at": "",
            "input_file": "",
            "healthy_count": ver_txt_cnt if run_id <= 0 else 0,
            "failed_count": 0,
            "retryable_failed_count": 0,
            "both_count": ver_txt_cnt if run_id <= 0 else 0,
            "failure_stages": {},
            "recent_runs": [],
            "verified_txt_count": ver_txt_cnt,
        }

    async def _start_scan_task(
        self,
        settings: dict[str, Any],
        *,
        ephemeral_overrides: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        async with self._scan_lock:
            return await self._start_scan_task_locked(settings, ephemeral_overrides=ephemeral_overrides)

    async def _start_scan_task_locked(
        self,
        settings: dict[str, Any],
        *,
        ephemeral_overrides: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        if self._scan_task is not None and not self._scan_task.done():
            return False, "اسکن در حال اجرا است؛ ابتدا اسکن فعلی را متوقف کنید."

        cur_s = await self._load_settings()
        safe_updates = prepare_web_settings_update(settings, cur_s)
        # جلوگیری از ماندگار شدن تصادفی حالت بازاسکن آخرین تست در web_settings.json پس از یک بار استفاده
        if ephemeral_overrides:
            for rk in ("rescan_last_run", "rescan_run_id", "rescan_failure_stages"):
                safe_updates.pop(rk, None)
        saved = await asyncio.to_thread(self._store.save, safe_updates) if safe_updates else cur_s
        effective_settings = {**saved, **(ephemeral_overrides or {})}
        self._bus.reset()
        self._bus.emit("stage", stage="stage1_parse", label="شروع پایپ‌لاین اسکن...")

        ns = _settings_to_cli_namespace(effective_settings, self._root)

        async def _runner() -> int:
            import main as main_mod
            from pipeline.context import PipelineDeps
            from pipeline.runner import execute_pipeline

            bus = self._bus
            deps = PipelineDeps(
                build_config=main_mod._build_config,
                dashboard_cls=lambda: WebDashboardAdapter(bus),
                xray_runner_cls=main_mod.XrayRunner,
                singbox_runner_cls=main_mod.SingBoxRunner,
                rescue_engine_cls=main_mod.RescueEngine,
                detect_core_versions=main_mod.detect_core_versions,
                detect_host_public_ips=main_mod.detect_host_public_ips,
                parse_and_export_single_json=main_mod.parse_and_export_single_json,
                run_isp_preflight=main_mod.run_isp_preflight,
                find_clean_cloudflare_ips=main_mod.find_clean_cloudflare_ips,
                run_dns_precheck=main_mod.run_dns_precheck,
            )
            end_reason = "finished"
            try:
                rc = await execute_pipeline(ns, deps, event_bus=bus)
                return rc
            except asyncio.CancelledError:
                end_reason = "stopped"
                return 130
            except Exception as exc:
                end_reason = "error"
                _LOG.warning("Web-triggered scan failed: %s", exc)
                bus.emit("error", message=str(exc))
                return 1
            finally:
                try:
                    c_nodes, c_src = await self._collect_client_nodes(saved)
                    bus.emit("client_nodes_updated", count=len(c_nodes), source=c_src, reason=end_reason)
                except Exception:
                    pass

        self._scan_task = asyncio.create_task(_runner())
        return True, "started"

    async def _stop_scan_task(self) -> bool:
        async with self._scan_lock:
            if self._scan_task is None or self._scan_task.done():
                return False
            self._scan_task.cancel()
            await asyncio.gather(self._scan_task, return_exceptions=True)
            self._scan_task = None
            return True

    def _on_client_accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        t = asyncio.create_task(self._handle_client(reader, writer))
        self._http_tasks.add(t)
        t.add_done_callback(self._http_tasks.discard)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tok_origin: contextvars.Token[str] | None = None
        tok_ae: contextvars.Token[str] | None = None
        try:
            try:
                hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            except Exception:
                return
            lines = hdr_raw[:-4].split(b"\r\n")
            if not lines:
                return
            req_parts = lines[0].decode("ascii", errors="ignore").split(" ")
            if len(req_parts) < 2:
                return
            method = req_parts[0].upper()
            raw_target = req_parts[1]
            parsed = urlsplit(raw_target)
            path = parsed.path or "/"
            query = parse_qs(parsed.query)

            headers: dict[str, str] = {}
            for hl in lines[1:]:
                k, sep, v = hl.partition(b":")
                if sep:
                    headers[k.strip().lower().decode("ascii", errors="ignore")] = v.strip().decode("latin-1", errors="ignore")

            origin_hdr = headers.get("origin", "")
            tok_origin = _CURRENT_ORIGIN.set(origin_hdr)
            tok_ae = _CURRENT_ACCEPT_ENCODING.set(headers.get("accept-encoding", ""))
            if method == "OPTIONS":
                await self._send_response(writer, 204, "No Content", b"", origin_header=origin_hdr)
                return

            if method == "GET" and path == "/api/auth/check":
                is_auth = is_request_authorized(self._auth_token, headers=headers, query=query)
                await self._send_json(
                    writer,
                    {"ok": True, "auth_required": bool(self._auth_token), "authorized": is_auth},
                    origin_header=origin_hdr,
                )
                return

            if self._auth_token and (path.startswith("/api/") or path.startswith("/sub/")):
                if not is_request_authorized(self._auth_token, headers=headers, query=query):
                    await self._send_json(
                        writer,
                        {"ok": False, "auth_required": True, "error": "توکن احراز هویت معتبر لازم است (X-Auth-Token یا ?token=)"},
                        status=401,
                        reason="Unauthorized",
                        origin_header=origin_hdr,
                    )
                    return

            if method == "GET" and path == "/api/events":
                await self._handle_sse(writer, origin_header=origin_hdr)
                return

            content_len = 0
            if "content-length" in headers:
                cl_raw = headers["content-length"].strip()
                if not cl_raw.isdigit():
                    raise _BadRequestError(f"Invalid Content-Length header: {cl_raw!r}")
                content_len = int(cl_raw)
            if content_len > _MAX_UPLOAD_BYTES:
                await self._send_json(
                    writer,
                    {"ok": False, "error": "Payload exceeds 128MB limit"},
                    status=413,
                    reason="Payload Too Large",
                    origin_header=origin_hdr,
                )
                return

            body = b""
            if content_len > 0:
                try:
                    body = await asyncio.wait_for(reader.readexactly(content_len), timeout=60.0)
                except asyncio.IncompleteReadError as inc_exc:
                    raise _BadRequestError("Incomplete HTTP request body") from inc_exc
                except asyncio.TimeoutError:
                    await self._send_json(
                        writer,
                        {"ok": False, "error": "Request body read timeout"},
                        status=408,
                        reason="Request Timeout",
                        origin_header=origin_hdr,
                    )
                    return

            await self._dispatch(method, path, query, headers, body, writer)
        except _BadRequestError as exc:
            try:
                await self._send_json(
                    writer,
                    {"ok": False, "error": str(exc)},
                    status=400,
                    reason="Bad Request",
                    origin_header=headers.get("origin", "") if "headers" in locals() else "",
                )
            except Exception:
                pass
        except Exception as exc:
            try:
                await self._send_json(
                    writer,
                    {"ok": False, "error": str(exc)},
                    status=500,
                    reason="Internal Server Error",
                    origin_header=headers.get("origin", "") if "headers" in locals() else "",
                )
            except Exception:
                pass
        finally:
            if tok_origin is not None:
                _CURRENT_ORIGIN.reset(tok_origin)
            if tok_ae is not None:
                _CURRENT_ACCEPT_ENCODING.reset(tok_ae)
            try:
                writer.close()
            except Exception:
                pass

    async def _dispatch(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> None:
        """مسیریاب ماژولار درخواست‌های HTTP (تفکیک‌شده به ۶ گروه منسجم + پاسخ یکپارچه 404)."""
        for handler in (
            self._route_core_and_scan,
            self._route_subs_and_discover,
            self._route_sub_discovery_and_cores,
            self._route_gateway_and_tools,
            self._route_autopilot_and_hub,
            self._route_warp_and_security,
            self._route_aether,
            self._route_vpn_client,
            self._route_ecosystem_studios,
            self._route_v86_modular,
            self._route_v87_modular,
            self._route_v89_modular,
            self._route_v97_modular,
            self._route_v99_modular,
            self._route_v108_modular,
            self._route_v110_modular,
        ):
            if await handler(method, path, query, headers, body, writer):
                return
        await self._send_json(writer, {"ok": False, "error": f"Route not found: {method} {path}"}, status=404, reason="Not Found")


    async def _route_core_and_scan(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_core_and_scan_routes(self, method, path, query, headers, body, writer)

    async def _route_subs_and_discover(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_subs_and_discover_routes(self, method, path, query, headers, body, writer)

    async def _route_sub_discovery_and_cores(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_sub_discovery_and_cores_routes(self, method, path, query, headers, body, writer)

    async def _route_gateway_and_tools(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_gateway_and_tools_routes(self, method, path, query, headers, body, writer)

    async def _route_autopilot_and_hub(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_autopilot_and_hub_routes(self, method, path, query, headers, body, writer)

    async def _route_warp_and_security(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_warp_and_security_routes(self, method, path, query, headers, body, writer)

    async def _route_aether(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_aether_routes(self, method, path, query, headers, body, writer)

    async def _resolve_client_warp_context(
        self,
        cur_s: dict[str, Any],
        c_cfg: VpnClientConfig,
        out_dir: Path,
        *,
        auto_start_aether: bool = True,
    ) -> tuple[Any | None, str, str]:
        return await resolve_client_warp_context(
            self, cur_s, c_cfg, out_dir, auto_start_aether=auto_start_aether
        )

    async def _route_vpn_client(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_vpn_client_routes(self, method, path, query, headers, body, writer)

    async def _route_ecosystem_studios(
        self, method: str, path: str, query: dict[str, list[str]], headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> bool:
        return await handle_ecosystem_studios_routes(self, method, path, query, headers, body, writer)

    async def _route_v86_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v86_routes(self, method, path, query, headers, body, writer)

    async def _route_v87_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v87_routes(self, method, path, query, headers, body, writer)

    async def _route_v89_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v89_routes(self, method, path, query, headers, body, writer)

    async def _route_v97_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v97_routes(self, method, path, query, headers, body, writer)

    async def _route_v99_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v99_routes(self, method, path, query, headers, body, writer)

    async def _route_v108_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v108_routes(self, method, path, query, headers, body, writer)

    async def _route_v110_modular(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> bool:
        return await handle_v110_routes(self, method, path, query, headers, body, writer)

async def run_web_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    project_root: Path | None = None,
    auth_token: str = "",
) -> None:
    eff_token, was_auto = resolve_web_auth_token(auth_token)
    srv = WebDashboardServer(host=host, port=port, project_root=project_root, auth_token=eff_token)
    await srv.start()
    print(f"\n[OK] Xray Proxy Engine {ENGINE_VERSION} Web Dashboard running at: http://{host}:{srv.bound_port}/")
    if eff_token:
        tag = " (auto-generated)" if was_auto else ""
        print(f"     [SECURITY] Auth Token Active{tag}: {eff_token}")
    elif host not in {"127.0.0.1", "localhost", "::1"}:
        print("     [WARN] Bound to non-loopback host without --web-token! Consider passing --web-token auto")
    print("     Press Ctrl+C to stop cleanly.\n")
    try:
        while True:
            await asyncio.sleep(3600)
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        await srv.stop()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=f"Xray Proxy Engine {ENGINE_VERSION} — Live Web Dashboard Server (Windows 11 & Android 16 Termux)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="HTTP port (default: 8765)")
    parser.add_argument("--web-token", type=str, default="", help="Optional auth token (or 'auto', or WEB_AUTH_TOKEN env)")
    return parser.parse_args()


def main() -> None:
    ensure_utf8_console()
    args = _parse_args()
    try:
        asyncio.run(run_web_server(host=args.host, port=args.port, auth_token=args.web_token))
    except KeyboardInterrupt:
        print("\nWeb Dashboard stopped cleanly.")


if __name__ == "__main__":
    main()
