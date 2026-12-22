"""Regression Test Suite for v105 API Keys Consolidation Inside Settings Tab (Zero-Loss Verification).

Verifies:
1) Standalone main tab `mtKeys` is consolidated into `mtSettings -> stKeys` (`btnSubTabKeys`).
2) Inside `stKeys`, all 3 inner tabs (`it_st_keys`: `keysSubIp`, `keysSubKyc`, `keysSubServices`)
   are properly structured as `.inner-tabs` / `.inner-pane`, with the shared security notice
   (`keysSharedNoteWrap`) placed outside and below the inner tabs.
3) ZERO-LOSS GUARANTEE: All 23 original API Keys panel IDs (all 10 secret keys, IP quality settings,
   Shodan/IPQS/Scamalytics, subtab containers) exist intact inside `mtSettings -> stKeys`.
4) Cross-tab links (`openKeysSettingsSubTab('keysSubServices')`) and backward-compatible
   `switchMainTab('mtKeys')` redirect work cleanly without missing JS functions or duplicate IDs.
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

ALL_API_KEY_PANEL_IDS: tuple[str, ...] = (
    "keysSubtabs",
    "keysSubIp",
    "keysSubKyc",
    "keysSubServices",
    "cfg_enable_ip_quality",
    "cfg_ip_check_keyless",
    "cfg_accept_basic_clean",
    "cfg_ip2location_key",
    "cfg_proxycheck_key",
    "cfg_ipapi_key",
    "cfg_abuseipdb_key",
    "cfg_min_clean_score",
    "cfg_ip_cache_days",
    "cfg_ip_api_delay",
    "cfg_ip_concurrency",
    "cfg_enable_shodan_idb",
    "cfg_ipqs_key",
    "cfg_scamalytics_username",
    "cfg_scamalytics_key",
    "cfg_github_token",
    "cfg_warp_private_key",
    "cfg_telegram_bot_token",
    "cfg_webhook_url",
)


def test_1_api_keys_inside_mtSettings_stKeys_with_zero_loss() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)

    # No overlapping API Keys tile inside Mobile "More" sheet (already inside mtSettings -> stKeys)
    m_more = re.search(r'id="mobileMoreSheet".*?<div class="toast"', body, re.S)
    assert m_more, "Missing #mobileMoreSheet block"
    assert "🔑 کلیدهای API" not in m_more.group(0), "Redundant API Keys tile must not appear in #mobileMoreSheet"
    assert "openKeysSettingsSubTab(" not in m_more.group(0), "Redundant openKeysSettingsSubTab tile must not appear in #mobileMoreSheet"

    # No standalone mtKeys main pane
    assert 'id="mtKeys"' not in body, "Standalone main-pane #mtKeys must be moved into mtSettings -> stKeys"

    # Extract mtSettings pane
    m_st = re.search(r'<div class="main-pane" id="mtSettings">', body)
    m_ae = re.search(r'<div class="main-pane" id="mtAether">', body)
    assert m_st and m_ae
    mt_settings = body[m_st.start():m_ae.start()]

    # Subtab button & pane inside mtSettings
    assert 'id="btnSubTabKeys"' in mt_settings
    assert "switchSettingsSubTab('stKeys',this)" in mt_settings
    assert 'id="stKeys"' in mt_settings

    st_keys = mt_settings[mt_settings.index('id="stKeys"'):mt_settings.index('id="stAdvancedAll"')]

    # All 23 original API key controls must be present intact inside stKeys
    for eid in ALL_API_KEY_PANEL_IDS:
        assert f'id="{eid}"' in st_keys, f"Panel element {eid!r} was lost or misplaced outside stKeys!"

    # Inner tabs structure + shared security notice below
    assert 'class="inner-tabs" data-itgroup="it_st_keys" id="keysSubtabs"' in st_keys
    assert st_keys.index('id="keysSubIp"') < st_keys.index('id="keysSubKyc"') < st_keys.index('id="keysSubServices"')
    assert st_keys.index('id="keysSubServices"') < st_keys.index('id="keysSharedNoteWrap"')

    # JS helper & backward-compatibility redirect
    assert "function openKeysSettingsSubTab(" in js
    assert "if(id === 'mtKeys'){" in js and "openKeysSettingsSubTab();" in js
    assert "openKeysSettingsSubTab('keysSubServices')" in body

    # Zero duplicate HTML IDs & balanced <div> inside mtSettings
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    assert len(re.findall(r"<div\b", mt_settings)) == len(re.findall(r"</div>", mt_settings))

    print(f"[OK] 1 (All {len(ALL_API_KEY_PANEL_IDS)} API Key panel controls consolidated into mtSettings -> stKeys with 0% loss) PASSED!")


def main() -> None:
    test_1_api_keys_inside_mtSettings_stKeys_with_zero_loss()
    print("\n[ALL PASS] v105 API Keys Inside Settings Tab Suite PASSED!")


if __name__ == "__main__":
    main()
