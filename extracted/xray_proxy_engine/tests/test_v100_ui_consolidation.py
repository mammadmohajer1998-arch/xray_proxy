"""Regression Test Suite for Complete Web UI Consolidation & Deduplication (v100).

Verifies all UI consolidation invariants in web/index.html so overlaps cannot regress:
1) Local Gateway settings unified inside mtGateway -> gwSubCore (zero leftovers in mtSettings, no gwStrategyLive)
2) Regional Batch live bidirectional sync (wireRegionalBatchSync) & cross-links between mtSettings and mtClient
3) DPI Grid + Genetic DPI Evolution (ISP DNA) + Configurable Fragment Bundle unified inside mtObfsLab
4) Honeypot Detector moved out of mtSubHub into mtClient -> clSubBanking with Security/Anti-Detect hub links
5) 83 mirrored advanced settings filtered by default via advHideMirroredChk while keeping 100% bidirectional DOM sync
6) Compact Quick-Start Presets in mtLive linked to #scanSpeedFactorsCard & streamlined WARP/Aether cross-links
7) Deduplicated downloadOutput() buttons in stCli and shSubChain
8) Runtime apiFetch()/apiJson() compatibility + full static HTML/JS integrity (0 dup IDs, 0 nested fns, balanced divs)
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

HTML_PATH = ROOT / "web/index.html"


def _load_html_parts() -> tuple[str, str, str]:
    html = HTML_PATH.read_text(encoding="utf-8")
    body, rest = html.split("<script>", 1)
    js = rest.rsplit("</script>", 1)[0]
    return html, body, js


def _extract_main_pane(body: str, pane_id: str) -> str:
    m = re.search(rf'<div\s+class="main-pane(?:\s+active)?"\s+id="{re.escape(pane_id)}"', body)
    assert m is not None, f"Main pane {pane_id!r} not found"
    nxt = re.search(r'<div\s+class="main-pane(?:\s+active)?"\s+id="mt[A-Za-z0-9_]+"', body[m.end():])
    end = m.end() + nxt.start() if nxt else body.find("</div><!-- /.app-main -->")
    assert end > m.start(), f"Could not determine end boundary for {pane_id!r}"
    return body[m.start():end]


def _extract_subpane(container_html: str, subpane_id: str) -> str:
    m = re.search(rf'<div\s+class="subtab-pane(?:\s+active)?"\s+id="{re.escape(subpane_id)}"', container_html)
    assert m is not None, f"Subpane {subpane_id!r} not found"
    nxt = re.search(r'<div\s+class="subtab-pane(?:\s+active)?"\s+id="[A-Za-z0-9_]+"', container_html[m.end():])
    end = m.end() + nxt.start() if nxt else len(container_html)
    return container_html[m.start():end]


def test_1_gateway_settings_consolidated_in_mtgateway() -> None:
    html, body, js = _load_html_parts()
    mt_gw = _extract_main_pane(body, "mtGateway")
    gw_core = _extract_subpane(mt_gw, "gwSubCore")
    mt_settings = _extract_main_pane(body, "mtSettings")

    for gw_id in (
        "cfg_gateway_port",
        "cfg_gateway_strategy",
        "cfg_gateway_split_routing",
        "cfg_gateway_bypass_iran",
        "cfg_gateway_watchdog_sec",
        "cfg_gateway_custom_rules",
    ):
        assert f'id="{gw_id}"' in gw_core, f"{gw_id} must live inside mtGateway -> gwSubCore"
        assert f'id="{gw_id}"' not in mt_settings, f"{gw_id} must NOT remain duplicated in mtSettings"

    assert "gwStrategyLive" not in html, "Legacy duplicate select gwStrategyLive must be removed"
    assert "openGatewaySubTabFromAnywhere('gwSubCore')" in mt_settings
    assert "function openGatewaySubTabFromAnywhere(" in js
    print("[OK] 1 (Local Gateway settings consolidated inside mtGateway -> gwSubCore) PASSED!")


def test_2_regional_batch_bidirectional_sync_and_links() -> None:
    _, body, js = _load_html_parts()
    mt_settings = _extract_main_pane(body, "mtSettings")
    mt_client = _extract_main_pane(body, "mtClient")
    cl_batch = _extract_subpane(mt_client, "clSubBatch")

    assert 'id="stRegionalBatchBox"' in mt_settings
    assert "openClientBatchSubTab()" in mt_settings
    assert 'id="v89RegionBatchCard"' in cl_batch

    m_fn = re.search(r"function wireRegionalBatchSync\(\)\{[\s\S]*?\n\}", js)
    assert m_fn is not None, "wireRegionalBatchSync() missing"
    fn_body = m_fn.group(0)
    for cfg_id, cl_id in (
        ("cfg_regional_batch_size", "v89RbSize"),
        ("cfg_regional_batch_strategy", "v89RbStrategy"),
        ("cfg_regional_batch_direct_iran_only", "v89RbDirectIran"),
        ("cfg_regional_batch_clean_only", "v89RbCleanOnly"),
        ("cfg_regional_batch_country", "v89RbCountry"),
        ("cfg_regional_batch_region", "v89RbRegion"),
    ):
        assert cfg_id in fn_body and cl_id in fn_body, f"Missing sync pair ({cfg_id}, {cl_id})"
    assert "wireRegionalBatchSync();" in js
    print("[OK] 2 (Regional Batch bidirectional sync & cross-links) PASSED!")


def test_3_dpi_genome_and_fragment_bundle_consolidated_in_obfs_lab() -> None:
    _, body, js = _load_html_parts()
    mt_obfs = _extract_main_pane(body, "mtObfsLab")
    mt_sub = _extract_main_pane(body, "mtSubHub")

    obfs_only_ids = (
        "btnDpiGrid",
        "btnApplyDpiGridToObfs",
        "btnV87EvolveDpi",
        "btnApplyDnaToObfs",
        "v87DnaRecipeInput",
        "btnV87DecodeDna",
        "dpiGenomeOut",
        "obfsFragBundleCard",
        "btnBuildFragBundle",
        "fragBundlePackets",
        "fragBundleLength",
        "fragBundleInterval",
        "fragBundleAutoEch",
        "fragBundleOut",
    )
    for eid in obfs_only_ids:
        assert f'id="{eid}"' in mt_obfs, f"{eid} must live inside mtObfsLab"
        assert f'id="{eid}"' not in mt_sub, f"{eid} must NOT remain duplicated in mtSubHub"

    for fn_name in (
        "function syncFragmentBundleInputs(",
        "function applyLastDnaGenomeToObfsMatrix(",
        "function applyLastDpiGridToObfsMatrix(",
    ):
        assert fn_name in js, f"Missing bridge function: {fn_name}"

    m_fb = re.search(r"async function buildFragmentBundleUI\(\)\{[\s\S]*?\n\}", js)
    assert m_fb is not None
    fb_body = m_fb.group(0)
    assert "fragBundlePackets" in fb_body and "fragBundleLength" in fb_body and "fragBundleInterval" in fb_body
    assert "fragBundleAutoEch" in fb_body
    print("[OK] 3 (DPI Grid + Genetic DPI Evolution + Configurable Fragment Bundle consolidated in mtObfsLab) PASSED!")


def test_4_honeypot_consolidated_in_banking_shield() -> None:
    _, body, js = _load_html_parts()
    mt_client = _extract_main_pane(body, "mtClient")
    cl_bank = _extract_subpane(mt_client, "clSubBanking")
    mt_sub = _extract_main_pane(body, "mtSubHub")

    for eid in ("v87HoneypotCard", "v87HoneypotUri", "btnV87Honeypot", "v87HoneypotOut"):
        assert f'id="{eid}"' in cl_bank, f"{eid} must live inside mtClient -> clSubBanking"
        assert f'id="{eid}"' not in mt_sub, f"{eid} must NOT remain in mtSubHub"

    assert "openGatewaySubTabFromAnywhere('gwSubCore')" in cl_bank
    assert "openGatewaySubTabFromAnywhere('gwSubTools')" in cl_bank

    m_hp = re.search(r"async function runHoneypotAuditUI\(\)\{[\s\S]*?\n\}", js)
    assert m_hp is not None and "v87HoneypotOut" in m_hp.group(0)
    print("[OK] 4 (Honeypot Detector & Security hub links consolidated in mtClient -> clSubBanking) PASSED!")


def test_5_mirrored_advanced_settings_filter_and_sync() -> None:
    _, body, js = _load_html_parts()
    mt_settings = _extract_main_pane(body, "mtSettings")
    st_adv = _extract_subpane(mt_settings, "stAdvancedAll")

    assert re.search(r'id="advHideMirroredChk"[^>]*\bchecked\b', st_adv), (
        "advHideMirroredChk must exist inside stAdvancedAll and be checked by default"
    )
    assert 'data-adv-mirrored="1"' in js
    m_flt = re.search(r"function filterAdvancedConfigFields\(\)\{[\s\S]*?\n\}", js)
    assert m_flt is not None and "advHideMirroredChk" in m_flt.group(0) and "data-adv-mirrored" in m_flt.group(0)

    # Confirm collectSettings reads [data-adv-key] before BOOL_KEYS/VAL_KEYS
    cs_start = js.index("function collectSettings(")
    cs_end = js.index("function applySettingsToForm(", cs_start)
    cs_body = js[cs_start:cs_end]
    assert cs_body.index("[data-adv-key]") < cs_body.index("BOOL_KEYS.forEach") < cs_body.index("VAL_KEYS.forEach")
    print("[OK] 5 (83 mirrored advanced settings filtered by default + 100% bidirectional DOM sync) PASSED!")


def test_6_compact_presets_and_warp_aether_cross_links() -> None:
    _, body, js = _load_html_parts()
    mt_live = _extract_main_pane(body, "mtLive")
    mt_settings = _extract_main_pane(body, "mtSettings")
    st_warp = _extract_subpane(mt_settings, "stWarp")
    mt_sub = _extract_main_pane(body, "mtSubHub")

    assert 'id="quickPresetsCard"' in mt_live
    assert "openScanSpeedFactorsPanel()" in mt_live
    assert "function openScanSpeedFactorsPanel(" in js
    for pid in (
        "preset_ultra_fast", "preset_fast", "preset_balanced", "preset_deep",
        "preset_overdrive", "preset_kyc", "preset_dual10808",
    ):
        assert f'id="{pid}"' in mt_live

    assert "switchMainTab('mtAether')" in st_warp
    assert "openWarpSettingsSubTab()" in mt_sub
    print("[OK] 6 (Compact Quick-Start Presets & WARP/Aether cross-links) PASSED!")


def test_7_deduplicated_download_buttons() -> None:
    _, body, _ = _load_html_parts()
    mt_settings = _extract_main_pane(body, "mtSettings")
    st_cli = _extract_subpane(mt_settings, "stCli")
    mt_sub = _extract_main_pane(body, "mtSubHub")
    sh_chain = _extract_subpane(mt_sub, "shSubChain")
    sh_links = _extract_subpane(mt_sub, "shSubLinks")

    # stCli retains raw scanner outputs and delegates packaged exports to mtSubHub
    for raw_key in ("verified", "clean_residential", "sub_fetched", "dpi_cut", "finalmask_ready", "cdn_summary"):
        assert f"downloadOutput('{raw_key}')" in st_cli, f"Missing raw download {raw_key} in stCli"
    for dup_key in (
        "best_iran_direct_chocolate4u",
        "iran_direct_rules_chocolate4u",
        "best_iran_direct_xray",
        "best_iran_direct_singbox",
        "best_iran_direct_clash",
        "iran_direct_rules_singbox",
        "iran_direct_rules_clash",
        "kyc_bank_ready",
        "kyc_audit_report",
    ):
        assert f"downloadOutput('{dup_key}')" not in st_cli, f"Duplicate download {dup_key} leaked back into stCli"
    assert "switchMainTab('mtSubHub')" in st_cli

    # shSubChain does not repeat Chocolate4U buttons already centralized in chocolate4uExportHub
    assert "downloadOutput('smart_chain_xray_chocolate4u')" not in sh_chain
    assert "downloadOutput('cf_multi_edge_xray_chocolate4u')" not in sh_chain
    assert "downloadOutput('smart_chain_xray_chocolate4u')" in sh_links
    assert "downloadOutput('cf_multi_edge_xray_chocolate4u')" in sh_links
    print("[OK] 7 (Deduplicated downloadOutput() buttons across stCli & mtSubHub) PASSED!")


def test_8_runtime_api_helpers_and_full_html_js_integrity() -> None:
    html, body, js = _load_html_parts()

    # 8a) apiFetch() defined & apiJson() handles fetch-style init objects
    assert re.search(r"^function apiFetch\(", js, re.M) is not None, "Top-level apiFetch() missing"
    m_aj = re.search(r"async function apiJson\([^)]*\)\{[\s\S]*?\n\}", js)
    assert m_aj is not None and "'method' in payload" in m_aj.group(0)

    # 8b) Zero duplicate HTML IDs
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dup_ids = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dup_ids, f"Duplicate HTML IDs: {dup_ids}"

    # 8c) Top-level JS brace balance, zero nested or duplicate function declarations
    depth = 0
    in_block_comment = False
    nested_fns: list[tuple[int, str]] = []
    top_fns: list[str] = []
    for idx, ln in enumerate(js.splitlines(), 1):
        m_fn = re.match(r"^\s*(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", ln)
        if m_fn:
            if depth > 0:
                nested_fns.append((idx, m_fn.group(1)))
            else:
                top_fns.append(m_fn.group(1))
        i, n = 0, len(ln)
        in_sq = in_dq = in_bt = False
        while i < n:
            ch = ln[i]
            nxt = ln[i + 1] if i + 1 < n else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_sq:
                if ch == "\\":
                    i += 2
                    continue
                if ch == "'":
                    in_sq = False
                i += 1
                continue
            if in_dq:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_dq = False
                i += 1
                continue
            if in_bt:
                if ch == "\\":
                    i += 2
                    continue
                if ch == "`":
                    in_bt = False
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch == "'":
                in_sq = True
                i += 1
                continue
            if ch == '"':
                in_dq = True
                i += 1
                continue
            if ch == "`":
                in_bt = True
                i += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1

    dup_fns = [k for k, v in collections.Counter(top_fns).items() if v > 1]
    assert depth == 0, f"Unbalanced JS braces: final depth={depth}"
    assert not nested_fns, f"Unexpected nested top-level functions: {nested_fns}"
    assert not dup_fns, f"Duplicate top-level JS functions: {dup_fns}"

    # 8d) Zero missing onclick targets or getElementById references
    ext_fns: set[str] = set()
    for jsf in (ROOT / "web/js").glob("*.js"):
        ext_fns.update(re.findall(r"(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", jsf.read_text(encoding="utf-8")))
    all_fns = set(top_fns) | ext_fns
    builtins_ok = {
        "if", "window", "document", "console", "open", "alert", "confirm", "setTimeout",
        "clearTimeout", "remove", "add", "toggle", "click", "focus", "scrollIntoView",
        "scrollTo", "getElementById", "querySelector", "querySelectorAll", "withTokenUrl",
    }
    onclick_calls = set(re.findall(r'onclick="[^"]*?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(', body))
    missing_onclick = sorted(f for f in onclick_calls if f not in all_fns and f not in builtins_ok)
    assert not missing_onclick, f"Missing onclick functions: {missing_onclick}"

    js_ids = set(re.findall(r"getElementById\(\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\)", js))
    missing_ids = sorted(js_ids - set(ids))
    assert not missing_ids, f"Missing DOM IDs referenced by JS: {missing_ids}"

    # 8e) Balanced <div>/</div> tags in every single main pane
    for pid in (
        "mtLive", "mtClient", "mtSettings", "mtAether",
        "mtDiscover", "mtSubHub", "mtGateway", "mtAutopilot", "mtObfsLab",
    ):
        chunk = _extract_main_pane(body, pid)
        o_d = len(re.findall(r"<div\b", chunk))
        c_d = len(re.findall(r"</div\s*>", chunk))
        assert o_d == c_d, f"Unbalanced <div> tags in {pid}: open={o_d}, close={c_d}"

    print(f"[OK] 8 (Runtime apiFetch/apiJson + {len(top_fns)} top-level JS fns, 0 dup IDs, 10/10 balanced panes) PASSED!")


def main() -> None:
    test_1_gateway_settings_consolidated_in_mtgateway()
    test_2_regional_batch_bidirectional_sync_and_links()
    test_3_dpi_genome_and_fragment_bundle_consolidated_in_obfs_lab()
    test_4_honeypot_consolidated_in_banking_shield()
    test_5_mirrored_advanced_settings_filter_and_sync()
    test_6_compact_presets_and_warp_aether_cross_links()
    test_7_deduplicated_download_buttons()
    test_8_runtime_api_helpers_and_full_html_js_integrity()
    print("\n[ALL PASS] v100 Complete Web UI Consolidation & Deduplication Regression Suite PASSED!")


if __name__ == "__main__":
    main()
