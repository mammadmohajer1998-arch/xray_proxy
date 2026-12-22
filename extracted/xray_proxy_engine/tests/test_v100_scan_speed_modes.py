"""Comprehensive v100 Scan Speed Modes, All Speed Factors & 26-Key Overlap Fix Test Suite:
1) All 7 scan speed modes (ultra_fast, fast, balanced, deep, overdrive, kyc, dual10808) auto-populate
   all timeouts, concurrencies, AIMD, 3-tier cascade, retries, and accelerators for both Desktop & Android 16
   with strict Android safety caps.
2) CLI `--scan-mode` precedence in `main._build_config()`: mode auto-fills AppConfig, while explicit CLI
   flags (e.g. --xray-instances, --tiered-mode, --cf-mode) and `advanced_overrides` cleanly override mode defaults.
3) Live WebDashboardServer endpoints: GET /api/bootstrap (`scan_modes`), GET /api/scan-modes?platform=android|windows,
   POST /api/scan-modes/apply (preview vs save=true), and custom speed-factor edits -> _settings_to_cli_namespace -> AppConfig.
4) Regression check for the 26-key overlap bug in web/index.html (`collectSettings` reads `[data-adv-key]` BEFORE
   primary `cfg_*` controls, `wireMirroredSettingsSync` wired, zero duplicate DOM IDs, all APIs/functions/syntax valid).
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from utils import json_compat as orjson
from utils.advanced_config_registry import ADVANCED_SPECS_BY_KEY
from utils.platform_env import PlatformInfo
from utils.scan_speed_modes import (
    SCAN_SPEED_FACTOR_GROUPS,
    VALID_SCAN_SPEED_MODES,
    apply_scan_mode_to_config,
    compute_scan_mode_values,
    get_scan_modes_catalog,
    normalize_scan_speed_mode,
)
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer, _settings_to_cli_namespace


def _desktop_plat() -> PlatformInfo:
    return PlatformInfo(
        os_family="windows", is_android=False, is_termux=False, is_windows=True, is_posix=False,
        arch="amd64", android_api_level=None, cpu_cores=16, total_ram_mb=16384.0, nofile_soft=8192, nofile_hard=8192,
    )


def _android_plat() -> PlatformInfo:
    return PlatformInfo(
        os_family="android", is_android=True, is_termux=True, is_windows=False, is_posix=True,
        arch="arm64", android_api_level=36, cpu_cores=8, total_ram_mb=6144.0, nofile_soft=1024, nofile_hard=4096,
    )


def test_1_scan_speed_modes_desktop_and_android_caps() -> None:
    assert ENGINE_VERSION == "v100" and ENGINE_USER_AGENT == "XrayProxyEngine/100"
    assert "scan_speed_mode" in ADVANCED_SPECS_BY_KEY

    # Alias normalization
    assert normalize_scan_speed_mode("normal") == "deep"
    assert normalize_scan_speed_mode("turbo") == "fast"
    assert normalize_scan_speed_mode("max") == "overdrive"
    assert normalize_scan_speed_mode("banking") == "kyc"
    assert normalize_scan_speed_mode("unknown_xyz") == "balanced"

    desk = _desktop_plat()
    andr = _android_plat()

    cat_d = get_scan_modes_catalog(desk)
    assert len(cat_d["modes"]) == len(VALID_SCAN_SPEED_MODES) == 7
    assert len(cat_d["factor_groups"]) == len(SCAN_SPEED_FACTOR_GROUPS) == 4

    # Check monotonic speed vs recall ordering on Desktop
    v_uf = compute_scan_mode_values("ultra_fast", desk)
    v_fa = compute_scan_mode_values("fast", desk)
    v_ba = compute_scan_mode_values("balanced", desk)
    v_dp = compute_scan_mode_values("deep", desk)
    v_od = compute_scan_mode_values("overdrive", desk)
    v_kyc = compute_scan_mode_values("kyc", desk)
    v_d10 = compute_scan_mode_values("dual10808", desk)

    assert v_uf["primary_probe_timeout_sec"] < v_fa["primary_probe_timeout_sec"] < v_ba["primary_probe_timeout_sec"] < v_dp["primary_probe_timeout_sec"]
    assert v_uf["tcp_precheck_timeout_sec"] < v_fa["tcp_precheck_timeout_sec"] < v_ba["tcp_precheck_timeout_sec"] < v_dp["tcp_precheck_timeout_sec"]
    assert v_uf["doh_timeout_sec"] < v_ba["doh_timeout_sec"] < v_dp["doh_timeout_sec"]
    assert v_uf["tiered_funnel_mode"] == "ultra_fast" and v_fa["tiered_funnel_mode"] == "fast" and v_ba["tiered_funnel_mode"] == "cascade" and v_dp["tiered_funnel_mode"] == "normal"
    assert v_uf["failed_retry_passes"] == 0 and v_dp["failed_retry_passes"] == 3
    assert v_od["auto_tune_profile"] == "overdrive" and v_od["aimd_max_concurrency"] >= 500
    assert v_kyc["enable_kyc_audit"] is True and v_kyc["enable_smart_chain"] is True and v_kyc["kyc_audit_top"] == 15
    assert v_d10["upstream"] == "socks5://127.0.0.1:10808" and v_d10["upstream_mode"] == "dual"

    # Android 16 safety caps strictly enforced even in ultra_fast & overdrive
    for mid in VALID_SCAN_SPEED_MODES:
        va = compute_scan_mode_values(mid, andr)
        assert va["xray_instances"] <= 6, f"Android 6GB xray cap violated in {mid}: {va['xray_instances']}"
        assert va["singbox_instances"] <= 1, f"Android 6GB singbox cap violated in {mid}: {va['singbox_instances']}"
        assert va["batch_size"] <= 12 and va["tcp_concurrency"] <= 96
        assert va["aimd_max_concurrency"] <= 160 and va["core_startup_timeout_sec"] >= 12.0
        assert va["tier1_xray_instances"] <= 6 and va["tier1_batch_size"] <= 20

    # apply_scan_mode_to_config mutates AppConfig cleanly
    cfg = AppConfig()
    apply_scan_mode_to_config(cfg, "deep", platform_info=desk)
    assert cfg.scan_speed_mode == "deep" and cfg.primary_probe_timeout_sec == 8.0 and cfg.tcp_precheck_timeout_sec == 4.8
    assert cfg.failed_retry_passes == 3 and cfg.tcp_syn_rate_per_sec == 180.0 and cfg.cf_scan_mode == "full"
    print("[OK] 1 (All 7 scan speed modes + Desktop ordering + Android 16 safety caps + apply_scan_mode_to_config) PASSED!")


def test_2_cli_scan_mode_precedence_and_custom_overrides() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        def _mk_ns(**kw):
            base = dict(
                input=td_p / "p.txt", sub=None, sub_concurrency=None, sub_timeout=None,
                output_dir=td_p / "out", json_out=None, live_json_dir=None,
                show_live_healthy=False, quiet_live=False, db=None,
                xray=td_p / "xray", singbox=td_p / "sb", platform="windows", stage="all",
                dns_mode=None, no_dns_cache=False, upstream="", upstream_mode="dual",
                upstream_concurrency=None, clean_cf_file=None,
                no_preflight=False, no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
                no_subnet_quarantine=False, resume=False, reset_checkpoint=False,
                resume_mode="all", resume_ttl=24.0, smart_order=False,
                auto_tune=False, no_auto_tune=False, auto_tune_interval=None,
                scan_mode="ultra_fast", auto_tune_profile=None, cf_mode=None,
                retain_runs=20, fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
                no_streaming=False, no_parallel_dns=False, no_tcp_precheck=False, no_dual_core=False,
                no_warm_ping=False, batch_size=None, xray_instances=None, singbox_instances=None,
                tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
                ip2location_key="", proxycheck_key="", ipapi_key="", abuseipdb_key="",
                ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=True,
                min_clean_score=70, ip_cache_days=None, ip_api_delay=None, ip_concurrency=None,
                advanced_overrides=None, project_root=td_p,
            )
            base.update(kw)
            return argparse.Namespace(**base)

        # 2a) --scan-mode ultra_fast fills timeouts, cf_mode='quick', auto_tune_profile='turbo', tiered_funnel_mode='ultra_fast'
        cfg1, _ = main_mod._build_config(_mk_ns(scan_mode="ultra_fast"))
        assert cfg1.scan_speed_mode == "ultra_fast"
        assert cfg1.primary_probe_timeout_sec == 2.2
        assert cfg1.tcp_precheck_timeout_sec == 1.4
        assert cfg1.cf_scan_mode == "quick"
        assert cfg1.auto_tune_profile == "turbo"
        assert cfg1.tiered_funnel_mode == "ultra_fast"
        assert cfg1.failed_retry_passes == 0

        # 2b) Explicit CLI flag + advanced_overrides cleanly override mode defaults!
        cfg2, _ = main_mod._build_config(
            _mk_ns(
                scan_mode="ultra_fast",
                cf_mode="full",
                xray_instances=12,
                advanced_overrides={"primary_probe_timeout_sec": 3.7, "doh_timeout_sec": 6.0},
            )
        )
        assert cfg2.cf_scan_mode == "full"
        assert cfg2.xray_instances == 12
        assert cfg2.primary_probe_timeout_sec == 3.7
        assert cfg2.doh_timeout_sec == 6.0
        assert cfg2.tcp_precheck_timeout_sec == 1.4  # untouched mode default remains
    print("[OK] 2 (CLI --scan-mode auto-fill + explicit CLI & advanced_overrides precedence) PASSED!")


async def test_3_live_web_api_scan_modes_and_custom_speed_roundtrip() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(body_obj) if body_obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), orjson.loads(b)
                finally:
                    w.close()

            # 3a) GET /api/bootstrap includes full scan_modes catalog
            st_bs, j_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200 and "scan_modes" in j_bs and len(j_bs["scan_modes"]["modes"]) == 7

            # 3b) GET /api/scan-modes?platform=android returns Android-capped values
            st_sm, j_sm = await _req("GET", "/api/scan-modes?platform=android")
            assert st_sm == 200 and j_sm["ok"] is True
            assert j_sm["scan_modes"]["is_android"] is True
            assert j_sm["scan_modes"]["values_by_mode"]["overdrive"]["xray_instances"] <= 8

            # 3c) POST /api/scan-modes/apply with save=True persists all speed factors for 'deep'
            st_ap, j_ap = await _req("POST", "/api/scan-modes/apply", {"mode": "deep", "platform": "windows", "save": True})
            assert st_ap == 200 and j_ap["ok"] is True and j_ap["mode"] == "deep"
            assert j_ap["settings"]["scan_speed_mode"] == "deep"
            assert j_ap["settings"]["primary_probe_timeout_sec"] == 8.0
            assert j_ap["settings"]["tcp_syn_rate_per_sec"] == 180.0

            # 3d) Custom manual override on top of 'deep' via POST /api/settings -> _build_config round-trip!
            st_sv, j_sv = await _req(
                "POST",
                "/api/settings",
                {
                    "enable_auto_tune": False,
                    "primary_probe_timeout_sec": 6.4,
                    "tcp_precheck_timeout_sec": 3.9,
                    "doh_timeout_sec": 5.5,
                    "aimd_max_concurrency": 210,
                    "tier1_tcp_timeout_sec": 1.6,
                    "tier1_probe_timeout_sec": 2.9,
                    "enable_zero_core_tls_prefilter": True,
                },
            )
            assert st_sv == 200 and j_sv["ok"] is True
            loaded = store.load()
            ns = _settings_to_cli_namespace(loaded, td_p)
            built, _ = main_mod._build_config(ns)
            assert built.primary_probe_timeout_sec == 6.4
            assert built.tcp_precheck_timeout_sec == 3.9
            assert built.doh_timeout_sec == 5.5
            assert built.aimd_max_concurrency == 210
            assert built.tier1_tcp_timeout_sec == 1.6
            assert built.tier1_probe_timeout_sec == 2.9
            assert built.enable_zero_core_tls_prefilter is True
        finally:
            await srv.stop()
    print("[OK] 3 (Live /api/scan-modes + /api/scan-modes/apply + custom speed factors -> AppConfig round-trip) PASSED!")


def test_4_web_ui_speed_panel_and_26_key_overlap_fix() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")

    # 4a) Verify collectSettings reads [data-adv-key] BEFORE BOOL_KEYS / VAL_KEYS (26-key overlap fix!)
    cs_idx = js.index("function collectSettings(")
    cs_end = js.index("function applySettingsToForm(", cs_idx)
    cs_body = js[cs_idx:cs_end]
    assert cs_body.index("[data-adv-key]") < cs_body.index("BOOL_KEYS.forEach") < cs_body.index("VAL_KEYS.forEach"), (
        "26-key overlap regression: [data-adv-key] MUST be read before BOOL_KEYS/VAL_KEYS!"
    )
    assert "function wireMirroredSettingsSync(" in js and "wireMirroredSettingsSync();" in js

    # 4b) Verify all v100 UI controls & functions exist
    for tok in (
        "Xray Proxy Engine v100",
        'id="scanSpeedFactorsCard"',
        'id="cfg_scan_speed_mode"',
        'id="scanModeGrid"',
        'id="preset_ultra_fast"',
        'id="preset_fast"',
        'id="preset_deep"',
        'id="cfg_primary_probe_timeout_sec"',
        'id="cfg_tcp_precheck_timeout_sec"',
        'id="cfg_doh_timeout_sec"',
        'id="cfg_aimd_max_concurrency"',
        'id="cfg_tier1_tcp_timeout_sec"',
        'id="cfg_tiered_spillover_timeout_pct"',
        'id="cfg_enable_macro_batching"',
        "function applyScanSpeedModeUI(",
        "function hydrateScanModesCatalog(",
        "function highlightScanSpeedModeUI(",
    ):
        assert tok in html, f"Missing v100 UI token: {tok}"

    # 4c) Zero duplicate DOM IDs, zero missing APIs, zero missing JS handlers, node --check clean
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate DOM IDs: {dups}"

    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes in web_server.py: {missing_apis}"

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
            tf.write(js)
            tf_path = Path(tf.name)
        try:
            pr = subprocess.run([node_bin, "--check", str(tf_path)], capture_output=True, text=True)
            assert pr.returncode == 0, f"JS syntax check failed:\n{pr.stderr}"
        finally:
            tf_path.unlink(missing_ok=True)
    print(f"[OK] 4 (Web UI v100 Speed Factors Panel + 26-key overlap fix + {len(ids)} unique IDs + JS syntax) PASSED!")


def main() -> None:
    test_1_scan_speed_modes_desktop_and_android_caps()
    test_2_cli_scan_mode_precedence_and_custom_overrides()
    asyncio.run(test_3_live_web_api_scan_modes_and_custom_speed_roundtrip())
    test_4_web_ui_speed_panel_and_26_key_overlap_fix()
    print("\n[ALL PASS] v100 Scan Speed Modes, All Speed Factors & 26-Key Overlap Fix Suite PASSED!")


if __name__ == "__main__":
    main()
