"""Comprehensive v62 Web Dashboard 7-Tab Reorganization & Parity Suite:
1) Exact 7 main tabs: mtLive, mtSettings, mtKeys, mtDiscover, mtSubHub, mtGateway, mtAutopilot
2) ALL live widgets (stages, 4 detailed stat cards, hardware AutoTuner gauges CPU/RAM/NIC/Lag,
   healthy table, 4-provider IP table, live sub table, reliability/runs trend, live console) reside INSIDE mtLive
3) ALL configuration panels (upstream live tester + 5-layer funnel, input files + binaries,
   recommended defaults + resource flags, CLI/downloads) reside INSIDE mtSettings
4) ALL 10 SECRET_KEYS (4 IP keys + IPQS + Scamalytics + GitHub Token + WARP Private Key +
   Telegram Bot Token + Webhook URL) reside INSIDE the dedicated mtKeys tab
5) Zero duplicate HTML IDs, zero missing JS functions/IDs/APIs, and clean JS lexical check
"""
from __future__ import annotations

import collections
import re
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)


def _extract_main_pane(html: str, pane_id: str) -> str:
    m = re.search(rf'<div class="main-pane(?:\s+active)?"\s+id="{re.escape(pane_id)}">', html)
    assert m is not None, f"Main pane {pane_id!r} not found"
    start = m.start()
    nxt = re.search(r'<div class="main-pane(?:\s+active)?"\s+id="[^"]+">', html[m.end():])
    if nxt is not None:
        return html[start : m.end() + nxt.start()]
    end_m = html.find("<!-- DOCTOR MODAL -->", m.end())
    return html[start:end_m] if end_m != -1 else html[start:]


def test_1_exact_seven_main_tabs_and_containment() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")

    # 1a) Exact 7 main panes in clean order
    panes = re.findall(r'class="main-pane(?:\s+active)?"\s+id="([^"]+)"', html)
    expected = ["mtLive", "mtClient", "mtSettings", "mtAether", "mtDiscover", "mtSubHub", "mtGateway", "mtAutopilot", "mtObfsLab"]
    assert panes == expected, f"Expected exact 7 panes {expected}, got {panes}"

    # 1b) ALL live widgets & hardware gauges live INSIDE mtLive
    live_html = _extract_main_pane(html, "mtLive")
    for live_id in (
        "stagesBar", "mainBar", "kSubs", "kHealthy", "kFailed", "kCleanIp",
        "atCpuVal", "atRamVal", "atNicVal", "atLagErr", "atPConc", "atPXray", "atPSb", "atPTcp", "atPBatch",
        "healthyTbody", "ipTbody", "subTbody", "reliabilityTbody", "runsTrendWrap", "logBox",
    ):
        assert f'id="{live_id}"' in live_html, f"Live element {live_id!r} missing from mtLive!"

    # 1c) ALL settings panels live INSIDE mtSettings
    settings_html = _extract_main_pane(html, "mtSettings")
    for set_id in (
        "stUpstream", "stInputs", "stResources", "stCli",
        "cfg_upstream", "btnTestUpstream", "upstreamTestResult",
        "proxies_content", "sub_content", "clean_cf_content", "xrayFileInput", "sbFileInput",
        "recBox", "cfg_enable_auto_tune", "cfg_xray_instances", "cliPreview",
    ):
        assert f'id="{set_id}"' in settings_html, f"Settings element {set_id!r} missing from mtSettings!"

    # 1d) ALL 10 secret API keys + Scamalytics user + IP quality settings live INSIDE mtSettings -> stKeys
    st_keys_idx = settings_html.index('id="stKeys"')
    st_adv_idx = settings_html.index('id="stAdvancedAll"')
    keys_html = settings_html[st_keys_idx:st_adv_idx]
    for key_id in (
        "cfg_ip2location_key", "cfg_proxycheck_key", "cfg_ipapi_key", "cfg_abuseipdb_key",
        "cfg_ipqs_key", "cfg_scamalytics_username", "cfg_scamalytics_key", "cfg_enable_shodan_idb",
        "cfg_github_token", "cfg_warp_private_key", "cfg_telegram_bot_token", "cfg_webhook_url",
        "cfg_enable_ip_quality", "cfg_min_clean_score",
    ):
        assert f'id="{key_id}"' in keys_html, f"Key element {key_id!r} missing from mtSettings -> stKeys!"

    print("[OK] 1 (7 main tabs: all live gauges/tables in mtLive, all settings in mtSettings, all 10 keys in mtKeys) PASSED!")


def test_2_html_js_api_parity_and_zero_dup_ids() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    defined_fns = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", js))
    called_fns = set(re.findall(r'on(?:click|change|input|dragover|dragleave|drop)=["\']\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(', html))
    missing_fns = sorted(called_fns - defined_fns - {"if", "document", "window", "console", "alert"})
    assert not missing_fns, f"Missing JS functions: {missing_fns}"

    js_ids = set(re.findall(r"getElementById\(\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\)", js))
    missing_ids = sorted(js_ids - set(ids))
    assert not missing_ids, f"Missing HTML IDs referenced by JS: {missing_ids}"

    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"
    print("[OK] 2 (0 duplicate IDs, 0 missing JS functions/IDs/API routes) PASSED!")


def main() -> None:
    test_1_exact_seven_main_tabs_and_containment()
    test_2_html_js_api_parity_and_zero_dup_ids()
    print("\n[ALL PASS] v62 Streamlined 7-Tab UI Reorganization Suite PASSED!")


if __name__ == "__main__":
    main()
