from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from cores.base_runner import detect_core_versions
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, load_dotenv_file
from utils.platform_env import (
    compute_recommended_defaults,
    detect_platform,
    prepare_executable_binary,
    resolve_core_binary,
)

_API_KEY_ENV_MAP: tuple[tuple[str, str], ...] = (
    ("ip2location_key", "IP2LOCATION_API_KEY"),
    ("proxycheck_key", "PROXYCHECK_API_KEY"),
    ("ipapi_key", "IPAPI_IS_API_KEY"),
    ("abuseipdb_key", "ABUSEIPDB_API_KEY"),
    ("ipqs_key", "IPQS_API_KEY"),
    ("scamalytics_username", "SCAMALYTICS_USERNAME"),
    ("scamalytics_key", "SCAMALYTICS_API_KEY"),
    ("github_token", "GITHUB_TOKEN"),
    ("telegram_bot_token", "TELEGRAM_BOT_TOKEN"),
    ("telegram_chat_id", "TELEGRAM_CHAT_ID"),
    ("github_gist_id", "GITHUB_GIST_ID"),
    ("webhook_url", "PUBLISH_WEBHOOK_URL"),
)

_ALLOWED_CORE_NAMES = frozenset({"xray", "singbox", "aether"})
_MAX_EDITABLE_TEXT_BYTES = 2 * 1024 * 1024
_PREVIEW_TRUNCATE_BYTES = 256 * 1024


class SettingsStore:
    """
    مدیریت شی‌ءگرا و ماندگار تنظیمات داشبورد، فایل‌های ورودی (proxies.txt / sub.txt / clean_cf_ips.txt)
    و ایمپورت باینری‌های هسته (xray / sing-box) برای Windows 11 و Android 16 بدون روت:
    - ذخیره‌سازی اتمیک در output/web_settings.json تا تنظیمات در اجراهای بعدی هرگز پاک نشوند.
    - محافظت کامل در برابر بازنویسی ناخواسته فایل‌های بزرگ (>2MB) هنگام ذخیره تنظیمات از مرورگر.
    - همگام‌سازی کامل افزودن و پاک کردن کلیدهای ۴ سرویس API با .env و os.environ.
    """

    def __init__(self, project_root: Path | None = None, settings_path: Path | None = None) -> None:
        self._root = (project_root or Path.cwd()).resolve()
        self._settings_path = settings_path or (self._root / "output" / "web_settings.json")
        self._bin_dir = self._root / "bin"

    @property
    def project_root(self) -> Path:
        return self._root

    @property
    def settings_path(self) -> Path:
        return self._settings_path

    def default_settings(self) -> dict[str, Any]:
        """تولید تنظیمات پیش‌فرض هوشمند بر اساس سیستم‌عامل و منابع دستگاه جاری + .env."""
        load_dotenv_file(self._root / ".env")
        from utils.advanced_config_registry import get_advanced_config_defaults

        info = detect_platform("auto")
        rec = compute_recommended_defaults(info)
        data: dict[str, Any] = get_advanced_config_defaults()
        data.update(rec.values)
        data.update(
            {
                "scan_speed_mode": "balanced",
                "auto_tune_profile": "balanced",
                "input_file": "proxies.txt",
                "sub_file": "sub.txt",
                "clean_cf_file": "clean_cf_ips.txt",
                "stage": "all",
                "enable_parallel_dns": True,
                "output_dir": "output",
                "db_path": "",
                "json_out": "",
                "live_json_dir": "",
                "upstream": "",
                "upstream_mode": "dual",
                "fetch_subs": False,
                "use_sub_file": (self._root / "sub.txt").is_file() and not (self._root / "proxies.txt").is_file(),
                "use_proxies_file": True,
                "speed_url": "",
                "resume": False,
                "reset_checkpoint": False,
                "rescan_last_run": "",
                "rescan_run_id": 0,
                "rescan_failure_stages": "",
                "show_live_healthy": False,
                "ip_check_keyless": False,
                "accept_basic_clean": False,
                "xray_path": "",
                "singbox_path": "",
                "aether_path": "",
                "aether_protocol": "masque",
                "aether_masque_carrier": "h3",
                "aether_masque_sni": "www.cloudflare.com",
                "aether_quic_v2": True,
                "aether_opener": "auto",
                "aether_nat64": "auto",
                "aether_fragment": False,
                "aether_fragment_size": "",
                "aether_fragment_delay": "",
                "aether_noize": "balanced",
                "aether_scan_mode": "balanced",
                "aether_ip_family": "v4",
                "aether_bind_socks": "127.0.0.1:1819",
                "aether_http_proxy": "127.0.0.1:1820",
                "aether_peer": "",
                "aether_gool_peer": "",
                "aether_wiw_outer": "",
                "aether_wiw_inner": "",
                "aether_keepalive": 5,
                "aether_perf": "auto",
                "aether_quick_reconnect": True,
                "aether_no_data_check": False,
                "aether_no_profile_retry": False,
                "aether_tls_verify": False,
                "aether_ech_mode": "off",
                "aether_ech_dns": "",
                "aether_ech_domain": "",
                "aether_tls_groups": "",
                "aether_tls_key_shares": "",
                "aether_tls_ciphers": "",
                "aether_tls13_ciphers": "",
                "aether_tls_sigalgs": "",
                "aether_tls_cert_compression": "",
                "aether_tls_alps": "",
                "aether_tls_server_padding": "",
                "aether_disable_grease": False,
                "aether_enable_grease_sigalgs": False,
                "aether_enable_ech_grease": False,
                "aether_disable_extension_permutation": False,
                "aether_tls_trust_anchors": "",
                "aether_disable_ocsp_stapling": False,
                "aether_disable_sct": False,
                "aether_disable_session_ticket": False,
                "aether_h2_peer": "",
                "aether_handshake_via": "",
                "aether_psiphon_chain": "",
                "aether_psiphon_mode": "",
                "aether_psiphon_region": "",
                "aether_tor_chain": "",
                "aether_tor_pt": "",
                "aether_tor_bridge": "",
                "aether_validate_secs": "",
                "aether_startup_secs": "",
                "aether_reconnect_secs": "",
                "aether_wg_endpoint_cooldown_secs": "",
                "aether_api_host": "",
                "aether_api_sni": "",
                "aether_api_address": "",
                "aether_route_direct": "",
                "aether_route_block": "",
                "aether_aether_upstream": "",
                "aether_config_path": "output/aether/aether.toml",
                "aether_use_as_upstream_proto": "socks5",
                "aether_exit_loc": "",
                "aether_enable_stats": True,
                "aether_pool_count": 3,
                "aether_pool_base_port": 1821,
                "aether_pool_balancer_port": 1830,
                "aether_reverse_protocol": "masque",
                "aether_reverse_socks_port": 1842,
                "aether_reverse_http_port": 1843,
                "aether_reverse_exit_loc": "",
                "client_mode": "system_proxy",
                "client_socks_port": 10818,
                "client_http_port": 10819,
                "client_allow_lan": False,
                "client_routing_mode": "iran-smart",
                "client_block_ads": True,
                "client_tun_interface": "xray-tun",
                "client_tun_address": "172.19.0.1/30",
                "client_tun_mtu": 9000,
                "client_tun_stack": "system",
                "client_strict_route": True,
                "client_auto_refresh_after_scan": True,
                "client_banking_shield": False,
                "client_block_ipv6": False,
                "client_kill_switch": False,
                "client_warp_after": False,
                "client_warp_mode": "auto",
                "client_warp_before": False,
                "client_warp_before_mode": "masque",
                "client_warp_before_fragment": False,
                "client_auto_failover": True,
                "client_multi_node": False,
                "client_multi_node_count": 4,
                "client_sticky_bank_lock": True,
                "ip2location_key": os.environ.get("IP2LOCATION_API_KEY", "").strip(),
                "proxycheck_key": os.environ.get("PROXYCHECK_API_KEY", "").strip(),
                "ipapi_key": os.environ.get("IPAPI_IS_API_KEY", "").strip(),
                "abuseipdb_key": os.environ.get("ABUSEIPDB_API_KEY", "").strip(),
                "target_healthy": 0,
                "target_clean": 0,
                "cf_mode": "normal",
                "scan_all_cf_with_clean_ip": True,
                "tag_cdn_in_remark": True,
                "serial_benchmark_top": 0,
                "serial_benchmark_bytes": 1048576,
                "enable_upload_check": True,
                "site_check": "",
                "enable_multi_export": True,
                "export_routing_mode": "iran-smart",
                "export_block_ads": True,
                "enable_utls_rotate": False,
                "failed_retry_passes": 2,
                "failed_retry_cooldown_sec": 2.0,
                "failed_retry_rotate_ip": True,
                "failed_retry_rotate_utls": True,
                "enable_tiered_funnel": True,
                "tiered_funnel_mode": "cascade",
                "enable_regional_batches": True,
                "regional_batch_size": 5,
                "regional_batch_max_batches": 12,
                "regional_batch_country": "",
                "regional_batch_region": "",
                "regional_batch_strategy": "leastPing",
                "regional_batch_direct_iran_only": False,
                "regional_batch_clean_only": False,
                "tier1_probe_timeout_sec": 2.2,
                "tier1_xray_instances": 24,
                "tier1_batch_size": 32,
                "tier1_aimd_max": 340,
                "tier2_probe_timeout_sec": 4.5,
                "tier2_xray_instances": 14,
                "tier2_batch_size": 16,
                "tier2_aimd_max": 180,
                "tier3_probe_timeout_sec": 9.5,
                "tier3_xray_instances": 8,
                "tier3_batch_size": 10,
                "tier3_aimd_max": 75,
                "tier3_max_candidates": 800,
                "tier3_max_duration_sec": 120.0,
                "enable_antidetect_export": False,
                "enable_smart_chain": False,
                "enable_security_audit": False,
                "enable_resident_pool": False,
                "gateway_port": 10888,
                "gateway_strategy": "lowest-ping",
                "gateway_split_routing": True,
                "gateway_bypass_iran": True,
                "gateway_watchdog_sec": 60,
                "gateway_custom_rules": "",
                "strict_security": False,
                "enable_udp_nat_check": False,
                "enable_dpi_grid_scan": False,
                "enable_warp_chain": False,
                "warp_auto_register": True,
                "warp_aether_register_fallback": True,
                "warp_use_aether_clean_ip": True,
                "warp_aether_use_binary": True,
                "warp_before_failover_enabled": True,
                "warp_before_failover_count": 4,
                "warp_before_failover_strategy": "leastPing",
                "warp_before_failover_probe_interval": "30s",
                "warp_private_key": "",
                "warp_endpoint": "162.159.192.1:2408",
                "warp_reserved": "",
                "warp_mtu": 1280,
                "warp_masque_endpoint": "162.159.198.2:443",
                "warp_masque_sni": "consumer-masque.cloudflareclient.com",
                "warp_masque_network": "h2",
                "warp_noise_enabled": True,
                "warp_noise_rand": "10-50",
                "warp_noise_delay": "5-15",
                "warp_before_fragment": False,
                "warp_default_country": "",
                "warp_sub_max_nodes": 80,
                "warp_after_default_mode": "auto",
                "warp_before_default_mode": "masque",
                "enable_kyc_audit": False,
                "kyc_audit_top": 10,
                "enable_shodan_idb": True,
                "ipqs_key": os.environ.get("IPQS_API_KEY", "").strip(),
                "scamalytics_username": os.environ.get("SCAMALYTICS_USERNAME", "").strip(),
                "scamalytics_key": os.environ.get("SCAMALYTICS_API_KEY", "").strip(),
                "github_token": os.environ.get("GITHUB_TOKEN", "").strip(),
                "discover_use_github_search": True,
                "discover_use_curated": True,
                "discover_keywords": "v2ray-configs, v2ray-subscription, free-v2ray, clash-subscription, sing-box-config, xray-config, vless-reality",
                "discover_custom_sources": "",
                "discover_max_repos": 15,
                "discover_max_files_per_repo": 6,
                "discover_pushed_days": 60,
                "discover_min_proxies": 3,
                "discover_max_valid_subs": 100,
                "discover_concurrency": 10,
                "discover_dedup_content": True,
                "discover_auto_save": True,
                "discover_save_mode": "merge",
                "discover_use_upstream": True,
                "autopilot_interval_min": 180,
                "autopilot_mode": "smart",
                "autopilot_discover_before_full": True,
                "autopilot_prune_dead_subs": True,
                "autopilot_reload_gateway": True,
                "autopilot_publish_after_cycle": True,
                "autopilot_min_alive": 15,
                "autopilot_full_every_n": 4,
                "recheck_max_nodes": 500,
                "publish_telegram_enabled": False,
                "publish_telegram_files": True,
                "telegram_bot_token": os.environ.get("TELEGRAM_BOT_TOKEN", "").strip(),
                "telegram_chat_id": os.environ.get("TELEGRAM_CHAT_ID", "").strip(),
                "publish_gist_enabled": False,
                "github_gist_id": os.environ.get("GITHUB_GIST_ID", "").strip(),
                "publish_webhook_enabled": False,
                "webhook_url": os.environ.get("PUBLISH_WEBHOOK_URL", "").strip(),
            }
        )
        return data

    def load(self) -> dict[str, Any]:
        """بارگذاری تنظیمات ذخیره‌شده و ادغام ایمن با پیش‌فرض‌های هوشمند نسخه فعلی."""
        merged = self.default_settings()
        if self._settings_path.is_file():
            try:
                saved = orjson.loads(self._settings_path.read_bytes())
                if isinstance(saved, dict):
                    for k, v in saved.items():
                        if v is not None:
                            merged[k] = v
            except Exception:
                pass
        return merged

    def save(self, updates: dict[str, Any], *, sync_dotenv: bool = True) -> dict[str, Any]:
        """ذخیره ماندگار و اتمیک تنظیمات در دیسک (+ همگام‌سازی افزودن/حذف کلیدهای API با فایل .env)."""
        cur = self.load()
        for k, v in updates.items():
            if k in {"proxies_content", "sub_content", "clean_cf_content"}:
                continue
            cur[k] = v

        atomic_write_bytes(self._settings_path, orjson.dumps(cur, option=orjson.OPT_INDENT_2), fsync=True)

        # فقط فایل‌هایی که واقعاً توسط کاربر ویرایش و ارسال شده‌اند نوشته می‌شوند
        for content_k, cfg_k, def_name in (
            ("proxies_content", "input_file", "proxies.txt"),
            ("sub_content", "sub_file", "sub.txt"),
            ("clean_cf_content", "clean_cf_file", "clean_cf_ips.txt"),
        ):
            raw_txt = updates.get(content_k)
            if isinstance(raw_txt, str):
                target_p = self._resolve_under_root(str(cur.get(cfg_k) or def_name), def_name)
                atomic_write_bytes(target_p, raw_txt.encode("utf-8"), fsync=True)

        if sync_dotenv:
            self._sync_api_keys_to_dotenv(cur, explicit_keys=set(updates.keys()))
        return cur

    def reset_to_defaults(self, *, preserve_secrets: bool = True) -> dict[str, Any]:
        """بازگردانی ایمن تمام تنظیمات به پیش‌فرض‌های بهینه دستگاه (با حفظ کلیدهای محرمانه در حالت preserve_secrets=True)."""
        cur = self.load()
        fresh = self.default_settings()
        if preserve_secrets:
            secret_keys = {k for k, _ in _API_KEY_ENV_MAP} | {"warp_private_key"}
            for sk in secret_keys:
                if cur.get(sk):
                    fresh[sk] = cur[sk]
        atomic_write_bytes(self._settings_path, orjson.dumps(fresh, option=orjson.OPT_INDENT_2), fsync=True)
        return fresh

    def _resolve_under_root(self, raw_rel: str, fallback: str) -> Path:
        cleaned = (raw_rel or fallback).strip() or fallback
        p = Path(cleaned)
        return p if p.is_absolute() else (self._root / p)

    def read_input_files_with_meta(
        self, settings: dict[str, Any] | None = None
    ) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
        """خواندن فایل‌های ورودی همراه با متادیتا (اندازه، تعداد خط و پرچم truncated جهت جلوگیری از بازنویسی فایل‌های >2MB)."""
        cfg = settings or self.load()
        files: dict[str, str] = {}
        meta: dict[str, dict[str, Any]] = {}
        for key, cfg_k, default_name in (
            ("proxies_content", "input_file", "proxies.txt"),
            ("sub_content", "sub_file", "sub.txt"),
            ("clean_cf_content", "clean_cf_file", "clean_cf_ips.txt"),
        ):
            p = self._resolve_under_root(str(cfg.get(cfg_k) or default_name), default_name)
            if p.is_file():
                try:
                    raw = p.read_bytes()
                    size_b = len(raw)
                    truncated = size_b > _MAX_EDITABLE_TEXT_BYTES
                    line_cnt = raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)
                    view_raw = raw[:_PREVIEW_TRUNCATE_BYTES] if truncated else raw
                    files[key] = view_raw.decode("utf-8-sig", errors="replace")
                    meta[key] = {
                        "exists": True,
                        "size_bytes": size_b,
                        "line_count": line_cnt,
                        "truncated": truncated,
                        "path": str(p),
                    }
                except OSError:
                    files[key] = ""
                    meta[key] = {"exists": False, "size_bytes": 0, "line_count": 0, "truncated": False, "path": str(p)}
            else:
                files[key] = ""
                meta[key] = {"exists": False, "size_bytes": 0, "line_count": 0, "truncated": False, "path": str(p)}
        return files, meta

    def _sync_api_keys_to_dotenv(
        self,
        settings: dict[str, Any],
        *,
        explicit_keys: set[str] | None = None,
    ) -> None:
        """ذخیره یا حذف امن کلیدهای API در .env و os.environ بدون پاک کردن سایر متغیرها."""
        env_path = self._root / ".env"
        existing_lines: list[str] = []
        if env_path.is_file():
            try:
                existing_lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                existing_lines = []

        kv_set: dict[str, str] = {}
        kv_delete: set[str] = set()
        for ui_k, env_k in _API_KEY_ENV_MAP:
            val = str(settings.get(ui_k) or "").replace("\r", "").replace("\n", "").strip()
            if val:
                kv_set[env_k] = val
                os.environ[env_k] = val
            elif explicit_keys is not None and ui_k in explicit_keys:
                kv_delete.add(env_k)
                os.environ.pop(env_k, None)

        if not kv_set and not kv_delete:
            return

        out_lines: list[str] = []
        seen: set[str] = set()
        for ln in existing_lines:
            stripped = ln.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k = stripped.split("=", 1)[0].strip()
                if k in kv_delete:
                    continue
                if k in kv_set:
                    out_lines.append(f"{k}={kv_set[k]}")
                    seen.add(k)
                    continue
            out_lines.append(ln)
        for k, v in kv_set.items():
            if k not in seen:
                out_lines.append(f"{k}={v}")
        if out_lines or env_path.is_file():
            payload = ("\n".join(out_lines) + "\n") if out_lines else ""
            atomic_write_bytes(env_path, payload.encode("utf-8"), fsync=True)

    def import_binary(self, core_kind: str, filename: str, raw_bytes: bytes) -> dict[str, Any]:
        """
        ایمپورت امن باینری xray یا sing-box از رابط وب به پوشه bin/:
        - تنظیم خودکار نام استاندارد متناسب با سیستم‌عامل (xray.exe / sing-box.exe روی ویندوز؛ xray / sing-box روی اندروید)
        - اعمال chmod +x و staging خودکار در صورت اجرای اندروید روی حافظه noexec
        - ذخیره ماندگار مسیر باینری در web_settings.json و تشخیص نسخه آنی هسته
        """
        kind = (core_kind or "").strip().lower()
        if kind not in _ALLOWED_CORE_NAMES:
            raise ValueError(f"Unsupported core_kind: {core_kind!r} (expected 'xray' or 'singbox')")
        if not raw_bytes or len(raw_bytes) < 16:
            raise ValueError("Uploaded binary payload is empty or too small")

        info = detect_platform("auto")
        self._bin_dir.mkdir(parents=True, exist_ok=True)
        base_name = "xray" if kind == "xray" else ("aether" if kind == "aether" else "sing-box")
        target_name = f"{base_name}.exe" if info.is_windows else base_name
        dst_path = self._bin_dir / target_name

        atomic_write_bytes(dst_path, raw_bytes, fsync=True)
        if not info.is_windows:
            try:
                os.chmod(dst_path, 0o755)
            except OSError:
                pass
        prepared = prepare_executable_binary(dst_path, platform_info=info)

        setting_key = "xray_path" if kind == "xray" else ("aether_path" if kind == "aether" else "singbox_path")
        rel_or_abs = str(dst_path.relative_to(self._root)) if str(dst_path).startswith(str(self._root)) else str(dst_path)
        self.save({setting_key: rel_or_abs}, sync_dotenv=False)

        if kind == "aether":
            from utils.aether_core import detect_aether_binary
            ver_str = str(detect_aether_binary(self._root, prepared, platform_info=info).get("version") or "installed")
        else:
            from config import AppConfig
            tmp_cfg = AppConfig()
            if kind == "xray":
                tmp_cfg.xray_bin = prepared
            else:
                tmp_cfg.singbox_bin = prepared
            xr_ver, sb_ver = detect_core_versions(tmp_cfg)
            ver_str = xr_ver if kind == "xray" else sb_ver
        exec_ok = True if info.is_windows else os.access(prepared, os.X_OK)
        return {
            "core": kind,
            "original_filename": Path(filename or target_name).name,
            "saved_path": str(dst_path),
            "prepared_path": str(prepared),
            "size_bytes": len(raw_bytes),
            "executable": exec_ok,
            "version": ver_str,
        }

    def get_binaries_status(self, settings: dict[str, Any] | None = None) -> dict[str, Any]:
        """وضعیت لحظه‌ای باینری‌های xray و sing-box (وجود، مسیر و نسخه تشخیص‌داده‌شده)."""
        cfg_map = settings or self.load()
        info = detect_platform("auto")
        xr_exp = Path(cfg_map["xray_path"]) if str(cfg_map.get("xray_path") or "").strip() else None
        sb_exp = Path(cfg_map["singbox_path"]) if str(cfg_map.get("singbox_path") or "").strip() else None
        if xr_exp is not None and not xr_exp.is_absolute():
            xr_exp = self._root / xr_exp
        if sb_exp is not None and not sb_exp.is_absolute():
            sb_exp = self._root / sb_exp

        xr_res = resolve_core_binary("xray", xr_exp, platform_info=info, project_root=self._root)
        sb_res = resolve_core_binary("sing-box", sb_exp, platform_info=info, project_root=self._root)
        from config import AppConfig
        tmp_cfg = AppConfig()
        tmp_cfg.xray_bin = prepare_executable_binary(xr_res, platform_info=info)
        tmp_cfg.singbox_bin = prepare_executable_binary(sb_res, platform_info=info)
        xr_ver, sb_ver = detect_core_versions(tmp_cfg)
        ae_exp = Path(cfg_map["aether_path"]) if str(cfg_map.get("aether_path") or "").strip() else None
        if ae_exp is not None and not ae_exp.is_absolute():
            ae_exp = self._root / ae_exp
        from utils.aether_core import detect_aether_binary
        ae_info = detect_aether_binary(self._root, ae_exp, platform_info=info)
        return {
            "xray": {
                "found": tmp_cfg.xray_bin.is_file(),
                "path": str(tmp_cfg.xray_bin),
                "version": xr_ver,
                "executable": True if info.is_windows else (tmp_cfg.xray_bin.is_file() and os.access(tmp_cfg.xray_bin, os.X_OK)),
            },
            "singbox": {
                "found": tmp_cfg.singbox_bin.is_file(),
                "path": str(tmp_cfg.singbox_bin),
                "version": sb_ver,
                "executable": True if info.is_windows else (tmp_cfg.singbox_bin.is_file() and os.access(tmp_cfg.singbox_bin, os.X_OK)),
            },
            "aether": ae_info,
        }
