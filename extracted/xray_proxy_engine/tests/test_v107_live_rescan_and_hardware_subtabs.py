"""Regression Test Suite for v107 Live Tab Inner Subtabs (Last-Run Rescan & System Resources/AutoTuner).

Verifies:
1) Inside `mtLive -> #liveResultsCard`, `#ltRescan` (containing `#wLastRunRescan` & `#lastRunRescanCard`)
   and `#ltHardware` (containing `#wHardware` & `#liveHardwareCard`) are dedicated inner subtabs
   in `#liveResultsSubtabs` alongside `ltHealthy`, `ltIp`, `ltSubs`, `ltHistory`, and `ltLog`.
2) Outer `#liveViewBar` no longer duplicates `data-lview="rescan"` or `data-lview="hardware"`.
3) Backward-compatible `switchLiveView('rescan')` / `switchLiveView('hardware')` redirect cleanly
   to `'results'` + `switchLiveSubTab('ltRescan' | 'ltHardware')`, and `startLastRunRescan()` switches
   to `ltHealthy` after launching rescan.
4) CSS ensures `#wLastRunRescan` and `#wHardware` display properly inside `#ltRescan` / `#ltHardware`,
   with ZERO duplicate HTML IDs and 100% balanced DOM inside `mtLive`.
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


def test_1_rescan_and_hardware_inside_mtLive_inner_subtabs() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")

    mt_live = body[body.index('id="mtLive"'):body.index('id="mtClient"')]
    live_bar = mt_live[mt_live.index('id="liveViewBar"'):mt_live.index('id="wPresets"')]
    live_res = mt_live[mt_live.index('id="liveResultsCard"'):]

    # Outer #liveViewBar must NOT duplicate rescan or hardware pills
    assert 'data-lview="rescan"' not in live_bar, "Duplicate rescan pill still in #liveViewBar"
    assert 'data-lview="hardware"' not in live_bar, "Duplicate hardware pill still in #liveViewBar"
    for outer_v in ("results", "stages", "stats", "presets"):
        assert f'data-lview="{outer_v}"' in live_bar, f"Missing live view pill: {outer_v}"

    # All 7 inner subtab buttons & panes exist inside #liveResultsCard
    expected_subtabs = ("ltHealthy", "ltIp", "ltSubs", "ltHistory", "ltRescan", "ltHardware", "ltLog")
    for sid in expected_subtabs:
        assert f'data-live-subtab="{sid}"' in live_res, f"Missing live subtab button: {sid}"
        assert f"switchLiveSubTab('{sid}',this)" in live_res, f"Missing switchLiveSubTab call: {sid}"
        assert f'id="{sid}"' in live_res, f"Missing live subtab pane: {sid}"

    # Rescan pane contains full #wLastRunRescan & #lastRunRescanCard
    rescan_pane = live_res[live_res.index('id="ltRescan"'):live_res.index('id="ltHardware"')]
    for eid in (
        "wLastRunRescan", "lastRunRescanCard", "lrrRunSelect",
        "lrrScope_both", "lrrScope_healthy", "lrrScope_failed",
        "lrrStageChecks", "btnStartRescanLast",
    ):
        assert f'id="{eid}"' in rescan_pane, f"Missing rescan element {eid!r} inside #ltRescan"

    # Hardware pane contains full #wHardware & #liveHardwareCard
    hw_pane = live_res[live_res.index('id="ltHardware"'):live_res.index('id="ltLog"')]
    for eid in (
        "wHardware", "liveHardwareCard", "atCpuVal", "atRamVal", "atNicVal",
        "hwDiskVal", "hwProcVal", "atLagErr", "atPConc", "atPXray", "atPSb",
        "atPTcp", "atPBatch", "atRollbacks",
    ):
        assert f'id="{eid}"' in hw_pane, f"Missing system resource element {eid!r} inside #ltHardware"

    # CSS visibility rules
    assert "#mtLive.lv-focused #ltRescan #wLastRunRescan," in css
    assert "#mtLive.lv-focused #ltHardware #wHardware{" in css

    # JS handlers & backward-compatibility redirects
    assert "const subRedirect = (viewKey === 'rescan') ? 'ltRescan' : ((viewKey === 'hardware') ? 'ltHardware' : '');" in js
    assert "if(subRedirect) switchLiveSubTab(subRedirect);" in js
    assert "if(id === 'ltRescan'){" in js and "refreshLastRunPool();" in js
    assert "}else if(id === 'ltHardware'){" in js and "refreshHardwareLive();" in js
    assert "switchLiveSubTab('ltHealthy');" in js

    # Zero duplicate HTML IDs & balanced tags in mtLive
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    assert len(re.findall(r"<div\b", mt_live)) == len(re.findall(r"</div>", mt_live))
    assert len(re.findall(r"<details\b", mt_live)) == len(re.findall(r"</details>", mt_live))
    assert len(re.findall(r"<section\b", mt_live)) == len(re.findall(r"</section>", mt_live))

    print("[OK] 1 (Rescan #ltRescan & System Resources #ltHardware inside mtLive inner subtabs, 0 dup IDs, balanced DOM) PASSED!")


def main() -> None:
    test_1_rescan_and_hardware_inside_mtLive_inner_subtabs()
    print("\n[ALL PASS] v107 Live Tab Inner Rescan & System Resources Subtabs Suite PASSED!")


if __name__ == "__main__":
    main()
