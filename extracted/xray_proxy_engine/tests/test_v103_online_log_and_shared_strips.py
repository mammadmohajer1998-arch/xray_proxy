"""Regression Test Suite for v103 Global Online Live Log Panel & Shared Bottom Strips Architecture.

Verifies:
1) Global always-accessible Online Live Log panel (`#onlineLogPanel`, `#onlineLogBox`, level filters, copy/clear/collapse)
   placed outside all 10 main tabs and wired into addLog / addClientLog / addAetherLog / SSE events.
2) mtDiscover: `#discLiveProgressCard` sits OUTSIDE and BELOW `discSubSetup` & `discSubList`;
   `cfg_discover_custom_sources` merged directly into `discSubSetup`; single-tab `it_disc_setup` removed.
3) Shared sections moved OUTSIDE and BELOW tabs across all other modules:
   - mtObfsLab: `#obfsLiveProgressCard` below `obfsSubResults`; `it_obfs_dims` removed (`obfsPermMode` in `obfsSubDims`)
   - mtAether: `#aeSharedControlBox` below `aeSubLogs`
   - mtClient: `#vpnHeroBox` below `clSubLogs`
   - mtSettings -> stWarp: `#warpStatusCard` below `it_st_warp`; AmneziaWG merged into `itStWarpWg`
   - mtSettings -> stUpstream: `it_st_up` removed (`cfg_upstream` + `cfg_upstream_mode` directly in `stUpstream`)
   - mtGateway -> gwSubCore: `#gwSharedControlBar` below `it_gw_core`
   - mtGateway -> gwSubSurgeon: `#surgeonSharedUriBox` (`surgeonUriInput`) below `it_gw_surg`
4) Zero single-tab inner wrappers anywhere in the entire HTML (every `.inner-tabs` & `.subtabs` has >= 2 tabs).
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


def _extract_main_pane(body: str, pane_id: str) -> str:
    main_panes = [
        "mtLive", "mtClient", "mtSettings", "mtAether",
        "mtDiscover", "mtSubHub", "mtGateway", "mtAutopilot", "mtObfsLab",
    ]
    idx = main_panes.index(pane_id)
    m = re.search(rf'<div\s+class="main-pane(?:\s+active)?"\s+id="{pane_id}"', body)
    assert m is not None
    if idx + 1 < len(main_panes):
        nxt = re.search(rf'<div\s+class="main-pane(?:\s+active)?"\s+id="{main_panes[idx + 1]}"', body[m.end():])
        assert nxt is not None
        return body[m.start():m.end() + nxt.start()]
    return body[m.start():body.index("<!-- GLOBAL ALWAYS-ACCESSIBLE ONLINE LIVE LOG CONSOLE")]


def test_1_global_online_live_log_panel() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")

    # Panel must sit AFTER mtObfsLab and BEFORE </div><!-- /.app-main -->
    p_obfs = body.index('id="mtObfsLab"')
    p_olog = body.index('id="onlineLogPanel"')
    p_end = body.index("</div><!-- /.app-main -->")
    assert p_obfs < p_olog < p_end

    for tok in (
        'id="onlineLogPanel"',
        'id="onlineLogBox"',
        'id="onlineLogCount"',
        'id="onlineLogPreview"',
        'id="btnToggleOnlineLog"',
        "setOnlineLogFilter('all',this)",
        "setOnlineLogFilter('ok',this)",
        "setOnlineLogFilter('warn',this)",
        "setOnlineLogFilter('error',this)",
        "copyOnlineLogs()",
        "clearOnlineLogs()",
        "toggleOnlineLogPanel()",
    ):
        assert tok in body[p_olog:p_end], f"Missing online log UI token: {tok}"

    for js_tok in (
        "function appendOnlineLog(",
        "function setOnlineLogFilter(",
        "function clearOnlineLogs(",
        "function copyOnlineLogs(",
        "function toggleOnlineLogPanel(",
        "appendOnlineLog(level, msg, 'اسکن')",
        "appendOnlineLog(level, msg, 'کلاینت')",
        "appendOnlineLog(level, msg, 'Aether')",
        "appendOnlineLog('info', d.message, 'کشف ساب')",
        "appendOnlineLog('info', d.message, 'آزمایشگاه')",
    ):
        assert js_tok in js, f"Missing online log JS wiring: {js_tok}"

    assert ".online-log-card{" in css and ".shared-bottom-strip{" in css
    print("[OK] 1 (Global Online Live Log Panel UI + multi-module JS mirroring + CSS) PASSED!")


def test_2_discover_shared_progress_below_tabs_and_merged_sources() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body = html.split("<script>", 1)[0]
    disc = _extract_main_pane(body, "mtDiscover")

    assert "it_disc_setup" not in disc, "Single-tab wrapper it_disc_setup must be removed"
    assert "itDiscParams" not in disc and "itDiscSources" not in disc
    assert disc.index('id="discSubSetup"') < disc.index('id="cfg_discover_custom_sources"') < disc.index('id="discSubList"')
    assert disc.index('id="discSubList"') < disc.index('id="discSharedProgressWrap"') < disc.index('id="discLiveProgressCard"')
    assert disc.index('id="discLiveProgressCard"') < disc.index('id="discBar"')
    assert disc.index('id="discLiveProgressCard"') < disc.index('id="btnDiscStart"')
    print("[OK] 2 (mtDiscover shared live progress below tabs + custom sources merged + 0 single-tab wrapper) PASSED!")


def test_3_all_other_tabs_shared_strips_below_and_no_thin_tabs() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body = html.split("<script>", 1)[0]

    # mtObfsLab: shared progress bar below obfsSubResults + it_obfs_dims removed
    obfs = _extract_main_pane(body, "mtObfsLab")
    assert "it_obfs_dims" not in obfs
    assert obfs.index('id="obfsSubDims"') < obfs.index('id="obfsPermMode"') < obfs.index('id="obfsSubResults"')
    assert obfs.index('id="obfsSubResults"') < obfs.index('id="obfsSharedProgressWrap"') < obfs.index('id="obfsLiveProgressCard"')

    # mtAether: shared control box below aeSubLogs
    ae = _extract_main_pane(body, "mtAether")
    assert ae.index('id="aeSubLogs"') < ae.index('id="aeSharedControlWrap"') < ae.index('id="aeSharedControlBox"')

    # mtClient: shared vpnHeroBox below clSubLogs
    cl = _extract_main_pane(body, "mtClient")
    assert cl.index('id="clSubLogs"') < cl.index('id="clSharedHeroWrap"') < cl.index('id="vpnHeroBox"')

    # mtSettings -> stUpstream (no it_st_up) & stWarp (warpStatusCard below inner panes, AWG merged into WG)
    st = _extract_main_pane(body, "mtSettings")
    assert "it_st_up" not in st
    assert "itStWarpAwg" not in st
    st_up = st[st.index('id="stUpstream"'):st.index('id="stInputs"')]
    assert 'id="cfg_upstream"' in st_up and 'id="cfg_upstream_mode"' in st_up
    st_warp = st[st.index('id="stWarp"'):st.index('id="stAdvancedAll"')]
    assert st_warp.index('id="itStWarpWg"') < st_warp.index('id="btnAwgGen"') < st_warp.index('id="itStWarpMsq"')
    assert st_warp.index('id="itStWarpMsq"') < st_warp.index('id="warpSharedStatusWrap"') < st_warp.index('id="warpStatusCard"')

    # mtGateway -> gwSubCore (#gwSharedControlBar below it_gw_core) & gwSubSurgeon (#surgeonSharedUriBox below it_gw_surg)
    gw = _extract_main_pane(body, "mtGateway")
    gw_core = gw[gw.index('id="gwSubCore"'):gw.index('id="gwSubTools"')]
    assert gw_core.index('id="itGwRules"') < gw_core.index('id="gwSharedControlWrap"') < gw_core.index('id="gwSharedControlBar"')
    gw_surg = gw[gw.index('id="gwSubSurgeon"'):]
    assert gw_surg.index('id="itGwSurgClone"') < gw_surg.index('id="surgeonSharedUriWrap"') < gw_surg.index('id="surgeonUriInput"')

    # Global invariant: EVERY .subtabs bar and EVERY .inner-tabs bar has >= 2 tabs (zero single-tab wrappers!)
    for m in re.finditer(r'<div class="inner-tabs" data-itgroup="([^"]+)"[^>]*>(.*?)</div>', body, re.S):
        cnt = len(re.findall(r'class="inner-tab-btn', m.group(2)))
        assert cnt >= 2, f"Single-tab inner wrapper found: {m.group(1)} ({cnt} tabs)"
    for m in re.finditer(r'<div class="subtabs"[^>]*>(.*?)</div>', body, re.S):
        cnt = len(re.findall(r'class="subtab-btn', m.group(1)))
        assert cnt >= 2, f"Single-tab subtabs bar found ({cnt} tabs)"

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    print("[OK] 3 (Shared strips below tabs in ObfsLab/Aether/Client/WARP/Gateway + 0 single-tab wrappers) PASSED!")




def test_4_online_log_live_search_and_module_source_filter() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")

    p_olog = body.index('id="onlineLogPanel"')
    p_end = body.index("</div><!-- /.app-main -->")
    olog_html = body[p_olog:p_end]

    for tok in (
        'id="onlineLogToolbar"',
        'id="onlineLogSearch"',
        'oninput="setOnlineLogSearch(this.value)"',
        'id="onlineLogSourceFilter"',
        'onchange="setOnlineLogSource(this.value)"',
        'value="all"',
        'value="اسکن"',
        'value="کشف ساب"',
        'value="کلاینت"',
        'value="Aether"',
        'value="آزمایشگاه"',
        'value="سیستم"',
        'id="btnResetOnlineLogFilters"',
        'onclick="resetOnlineLogFilters()"',
    ):
        assert tok in olog_html, f"Missing online log search/source token: {tok}"

    for js_tok in (
        "let onlineLogSource = 'all';",
        "let onlineLogSearch = '';",
        "function matchesOnlineLogItem(",
        "function getFilteredOnlineLogs(",
        "function updateOnlineLogCountBadge(",
        "function setOnlineLogSource(",
        "function setOnlineLogSearch(",
        "function resetOnlineLogFilters()",
        "xray_ui_olog_source",
    ):
        assert js_tok in js, f"Missing online log search/source JS function: {js_tok}"

    for css_tok in (".online-log-toolbar{", ".olog-search{", ".olog-source-sel{"):
        assert css_tok in css, f"Missing online log toolbar CSS: {css_tok}"

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    assert len(re.findall(r"<div\b", olog_html)) == len(re.findall(r"</div>", olog_html)), "Unbalanced <div> in onlineLogPanel"
    assert "<span>🖥️ لاگ آنلاین زنده</span>" in olog_html, "Online log title must stay concise without trailing parenthetical list"
    print("[OK] 4 (Online Live Log text search + module source filter + reset + CSS + balanced DOM) PASSED!")


def main() -> None:
    test_1_global_online_live_log_panel()
    test_2_discover_shared_progress_below_tabs_and_merged_sources()
    test_3_all_other_tabs_shared_strips_below_and_no_thin_tabs()
    test_4_online_log_live_search_and_module_source_filter()
    print("\n[ALL PASS] v103/v104 Global Online Live Log (Search + Source Filter) & Shared Strips Suite PASSED!")


if __name__ == "__main__":
    main()
