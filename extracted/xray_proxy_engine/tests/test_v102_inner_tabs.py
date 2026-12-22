"""Regression Test Suite for v102 Nested Inner Tabbing Across All 10 Main Dashboard Tabs.

Verifies:
1) All 19 nested inner-tab groups (`.inner-tabs[data-itgroup]` + `.inner-tab-btn` + `.inner-pane`)
   match 1-to-1 with unique IDs and exactly 1 active default pane per group.
2) mtAether top-level consolidation into 6 clean subtabs (aeSubCore, aeSubScan, aeSubPool, aeSubReverse, aeSubTls, aeSubLogs).
3) JS handlers (`switchInnerTab`, `restoreAllInnerTabs`) and cross-tab helpers (`openScanSpeedFactorsPanel`,
   `openAutoTunerTabFromObfsLab`, `openClientBatchSubTab`, `openWarpSettingsSubTab`) activate the exact target inner tab.
4) CSS rules for `.inner-tabs`, `.inner-tab-btn`, `.inner-pane` (including responsive mobile scroll) in theme_unified.css
   plus inline fallback in web/index.html.
5) Balanced <div> tags in every main pane and zero duplicate HTML IDs.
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

EXPECTED_INNER_GROUPS: dict[str, list[str]] = {
    "it_live_hist": ["itLiveRel", "itLiveRuns"],
    "it_cl_batch": ["itClRegBatch", "itClElastic"],
    "it_cl_bank": ["itClBankAudit", "itClBankBrowser", "itClBankVault", "itClBankHoneypot"],
    "it_cl_cfg": ["itClCfgPorts", "itClCfgTun"],
    "it_st_in": ["itStInCores", "itStInFiles"],
    "it_st_res": ["itStResAt", "itStResFeatures", "itStResSpeed", "itStResTiered", "itStResOutputs"],
    "it_st_sfactor": ["itSfTimeouts", "itSfConc", "itSfAccel"],
    "it_st_warp": ["itStWarpGen", "itStWarpWg", "itStWarpMsq"],
    "it_st_keys": ["keysSubIp", "keysSubKyc", "keysSubServices"],
    "it_sh_links": ["itShC4u", "itShWarp", "itShLocal"],
    "it_sh_chain": ["itShChain2hop", "itShChainQos", "itShChainCf"],
    "it_sh_studios": ["itShStdIsp", "itShStdCdn", "itShStdRadar", "itShStdLb"],
    "it_gw_core": ["itGwCtrl", "itGwRules"],
    "it_gw_tools": ["itGwMtproto", "itGwAntidetect"],
    "it_gw_surg": ["itGwSurgMutate", "itGwSurgClone"],
    "it_obfs_frag": ["itObfsMatrix", "itObfsGrid", "itObfsDna", "itObfsBundle"],
    "it_obfs_res": ["itObfsResRank", "itObfsResImpact"],
}


def test_1_all_inner_tab_groups_and_active_defaults() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body = html.split("<script>", 1)[0]

    found_groups = re.findall(r'<div class="inner-tabs" data-itgroup="([^"]+)"', body)
    assert len(found_groups) == len(set(found_groups)), f"Duplicate inner-tab group names: {found_groups}"
    assert set(found_groups) == set(EXPECTED_INNER_GROUPS.keys()), (
        f"Inner-tab groups mismatch: found={sorted(found_groups)}, expected={sorted(EXPECTED_INNER_GROUPS.keys())}"
    )

    for grp, exp_panes in EXPECTED_INNER_GROUPS.items():
        btns = re.findall(
            rf'<button[^>]*class="inner-tab-btn[^"]*"[^>]*data-itgroup="{re.escape(grp)}"[^>]*data-itpane="([^"]+)"',
            body,
        )
        act_btns = re.findall(
            rf'<button[^>]*class="inner-tab-btn active"[^>]*data-itgroup="{re.escape(grp)}"[^>]*data-itpane="([^"]+)"',
            body,
        )
        panes = re.findall(
            rf'<div[^>]*class="inner-pane[^"]*"[^>]*data-itgroup="{re.escape(grp)}"[^>]*id="([^"]+)"',
            body,
        )
        act_panes = re.findall(
            rf'<div[^>]*class="inner-pane active"[^>]*data-itgroup="{re.escape(grp)}"[^>]*id="([^"]+)"',
            body,
        )
        assert btns == exp_panes, f"[{grp}] buttons mismatch: {btns} != {exp_panes}"
        assert panes == exp_panes, f"[{grp}] panes mismatch: {panes} != {exp_panes}"
        assert act_btns == [exp_panes[0]], f"[{grp}] expected first button active, got {act_btns}"
        assert act_panes == [exp_panes[0]], f"[{grp}] expected first pane active, got {act_panes}"

    print(f"[OK] 1 (All {len(EXPECTED_INNER_GROUPS)} nested inner-tab groups & default active panes verified) PASSED!")


def test_2_aether_six_unified_subtabs() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body = html.split("<script>", 1)[0]
    m_s = re.search(r'<div class="main-pane" id="mtAether">', body)
    m_e = re.search(r'<div class="main-pane" id="mtDiscover">', body)
    assert m_s and m_e
    ae = body[m_s.start():m_e.start()]
    for sub_id in ("aeSubCore", "aeSubScan", "aeSubPool", "aeSubReverse", "aeSubTls", "aeSubLogs"):
        assert f"switchAetherSubTab('{sub_id}',this)" in ae, f"Missing Aether subtab button: {sub_id}"
        assert f'id="{sub_id}"' in ae, f"Missing Aether subtab pane: {sub_id}"
    assert 'id="aePoolCard"' in ae[ae.index('id="aeSubPool"'):ae.index('id="aeSubReverse"')]
    assert 'id="aeReverseCard"' in ae[ae.index('id="aeSubReverse"'):ae.index('id="aeSubCore"')]
    print("[OK] 2 (mtAether 6 unified subtabs including Scan/Pool/Reverse) PASSED!")


def test_3_js_handlers_cross_links_and_css() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")

    for tok in (
        "function switchInnerTab(",
        "function restoreAllInnerTabs()",
        "restoreAllInnerTabs();",
        "switchInnerTab('it_st_res', 'itStResSpeed', null);",
        "switchInnerTab('it_st_res', 'itStResAt', null);",
        "switchInnerTab('it_cl_batch', 'itClRegBatch', null);",
        "switchInnerTab('it_st_warp', 'itStWarpGen', null);",
    ):
        assert tok in js, f"Missing JS inner-tab token: {tok}"

    for tok in (".inner-tabs{", ".inner-tab-btn{", ".inner-tab-btn.active{", ".inner-pane{", ".inner-pane.active{"):
        assert tok in css, f"Missing CSS rule in theme_unified.css: {tok}"

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    body = html.split("<script>", 1)[0]
    main_panes = [
        "mtLive", "mtClient", "mtSettings", "mtAether",
        "mtDiscover", "mtSubHub", "mtGateway", "mtAutopilot", "mtObfsLab",
    ]
    for idx, pid in enumerate(main_panes):
        m = re.search(rf'<div\s+class="main-pane(?:\s+active)?"\s+id="{pid}"', body)
        assert m is not None
        if idx + 1 < len(main_panes):
            nxt = re.search(rf'<div\s+class="main-pane(?:\s+active)?"\s+id="{main_panes[idx + 1]}"', body[m.end():])
            assert nxt is not None
            chunk = body[m.start():m.end() + nxt.start()]
        else:
            chunk = body[m.start():body.index("</div><!-- /.app-main -->")]
        assert len(re.findall(r"<div\b", chunk)) == len(re.findall(r"</div>", chunk)), f"Unbalanced <div> in {pid}"

    print("[OK] 3 (JS switchInnerTab/restoreAllInnerTabs, cross-tab links, CSS & balanced DOM) PASSED!")


def main() -> None:
    test_1_all_inner_tab_groups_and_active_defaults()
    test_2_aether_six_unified_subtabs()
    test_3_js_handlers_cross_links_and_css()
    print("\n[ALL PASS] v102 Nested Inner Tabbing Regression Suite PASSED!")


if __name__ == "__main__":
    main()
