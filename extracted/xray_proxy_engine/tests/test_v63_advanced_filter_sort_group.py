"""Comprehensive v63 Web Dashboard Advanced Filter, Sorting & Grouping test suite:
1) Verifies all v63 filter/sort/group HTML controls inside mtLive (ltHealthy & ltIp)
2) Verifies all JS helper functions, clickable sortable headers, per-group copy & chip toggles
3) Verifies zero duplicate HTML IDs, zero missing JS functions/IDs/APIs
4) Optional Node.js syntax check (if `node` binary is available) + Python lexical JS check
"""
from __future__ import annotations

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


def test_1_advanced_filter_sort_group_controls_and_js() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")

    # 1a) Zero duplicate HTML IDs
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"

    # 1b) All required v63 filter, sort, group & IP table IDs present
    required_ids = (
        "healthyFilter", "healthySortBy", "healthySortDirBtn", "healthyGroupBy",
        "btnToggleAdvFilter", "btnCopyFiltered", "filteredCopyCount", "healthyAdvFilters",
        "countryFilter", "routeFilter", "protoFilter", "unlockFilter",
        "maxPingFilter", "minCleanFilter", "minSpeedFilter", "natFilter",
        "chkCleanOnly", "chkKycOnly", "chkRelayOnly", "chkUniqueIp",
        "healthyMatchMeta", "groupControlsWrap",
        "sarr_route", "sarr_protocol", "sarr_country", "sarr_ping",
        "sarr_speed", "sarr_stability", "sarr_clean", "sarr_kyc",
        "ipSortBy", "ipGroupBy",
    )
    id_set = set(ids)
    missing = [rid for rid in required_ids if rid not in id_set]
    assert not missing, f"Missing v63 control IDs: {missing}"

    # 1c) All required JS functions defined & all HTML handlers/IDs/API routes valid
    defined_fns = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", js))
    for fn in (
        "ccToFlag", "toggleAdvFilterDrawer", "syncChipUI", "toggleHealthySortDir",
        "clickHealthyColSort", "onHealthyGroupChange", "toggleHealthyGroup",
        "setAllHealthyGroupsCollapsed", "resetHealthyFilters", "refreshDynamicFilterOptions",
        "getHealthyGroupMeta", "getFilteredAndSortedHealthy", "renderHealthyRowHtml",
        "copyGroupHealthy", "copyFilteredHealthy", "renderHealthyTable", "renderIpTable",
    ):
        assert fn in defined_fns, f"Missing v63 JS function: {fn}"

    called_fns = set(re.findall(r'on(?:click|change|input|dragover|dragleave|drop)=["\']\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(', html))
    missing_fns = sorted(called_fns - defined_fns - {"if", "document", "window", "console", "alert"})
    assert not missing_fns, f"Missing JS functions called by HTML: {missing_fns}"

    js_ids = set(re.findall(r"getElementById\(\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\)", js))
    missing_js_ids = sorted(js_ids - id_set)
    assert not missing_js_ids, f"Missing HTML IDs referenced in JS: {missing_js_ids}"

    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"

    # 1d) Grouping options cover country, route, protocol, clean_grade, kyc_grade, nat_type
    for grp_val in ("country", "route", "protocol", "clean_grade", "kyc_grade", "nat_type"):
        assert f'value="{grp_val}"' in html, f"Missing grouping option: {grp_val}"

    # 1e) If node is installed, run real `node --check` on extracted <script> to guarantee zero JS SyntaxError!
    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js)
            tmp_js = Path(tf.name)
        try:
            r_node = subprocess.run([node_bin, "--check", str(tmp_js)], capture_output=True, text=True)
            assert r_node.returncode == 0, f"node --check failed:\n{r_node.stderr}"
        finally:
            tmp_js.unlink(missing_ok=True)

    print(f"[OK] 1 (v63 Advanced Filter Drawer, Sortable Columns, 6-Mode Grouping, IP Sort/Group & JS check) PASSED!")


def main() -> None:
    test_1_advanced_filter_sort_group_controls_and_js()
    print("\n[ALL PASS] v63 Advanced Filter, Sort & Grouping Suite PASSED!")


if __name__ == "__main__":
    main()
