"""Regression Test Suite for v109 Responsive UI/Tables & Pro Iran Bypass Crawler.

Covers:
1) Persian language detection (HTML lang=fa, Content-Language, unique Persian letters) vs English
2) Direct unfiltered verification:
   - Bank Melli (bmi.ir) / Persian direct unfiltered -> Bypass (True)
   - BBC Persian (bbc.com, bbcpersian.com, iranintl.com) -> Never Bypass (False, filtered_denylist)
   - Unknown Persian site with Peyvandha blockpage / DNS poison 10.10.34.x / timeout -> Never Bypass
   - Iran IPv4/IPv6 ranges & domains hosted in Iran IP ranges -> Bypass (True, iran_ip_range)
   - Foreign English sites / foreign IPs (8.8.8.8) -> VPN (False)
3) Pro 14-source GitHub crawler + GitHub repo auto-discovery + sing-box/Clash/v2fly/Plain parsing
   + filtered guard stripping blocked sites from crawled results and final geosite.dat/geoip.dat
4) Route Simulator (`simulate_client_route`) enforcing filtered_force_proxy (bbc.com -> PROXY) & Iran IP bypass
5) Live WebDashboardServer `/api/iran-bypass/verify-candidates` & `/api/iran-bypass/state`
6) Global responsive CSS (`min-width: 0`, `minmax(0, 1fr)`, `.tbl-wrap` horizontal scroll, `.cell-wrap`)
   & balanced responsive HTML in `#shSubIranBypass` with zero duplicate IDs
"""
from __future__ import annotations

import asyncio
import collections
import re
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from utils import json_compat as orjson
from utils.dashboard_extras import simulate_client_route
from utils.iran_bypass_dat import (
    BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS,
    DEFAULT_IRAN_CRAWL_SOURCES,
    IranIpRangeIndex,
    build_iran_bypass_dat_bundle,
    build_iran_ip_index,
    crawl_iran_bypass_sources,
    decode_geoip_dat,
    decode_geosite_dat,
    detect_persian_language_html,
    discover_github_iran_bypass_sources,
    is_domain_blocked_in_iran,
    is_iran_block_page,
    is_iran_dns_poison_ip,
    verify_domain_or_ip_for_iran_bypass,
)
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_persian_detector_blockpage_and_iran_ip_index() -> None:
    fa_html = '<html lang="fa" dir="rtl"><head><title>بانک ملی ایران</title></head><body>به سامانه اینترنتی بانک ملی ایران خوش آمدید. پرداخت قبض و کارت به کارت.</body></html>'
    is_fa, sigs = detect_persian_language_html(fa_html, {"Content-Language": "fa-IR"})
    assert is_fa is True and any("lang=fa" in s for s in sigs) and any("persian_text" in s for s in sigs)

    en_html = '<html lang="en"><body><h1>Welcome to Example Global News</h1><p>Breaking international headlines.</p></body></html>'
    is_en_fa, _ = detect_persian_language_html(en_html, {"Content-Language": "en-US"})
    assert is_en_fa is False

    assert is_iran_dns_poison_ip("10.10.34.35") is True
    assert is_iran_dns_poison_ip("5.160.10.2") is False
    assert is_iran_block_page(302, {"Location": "http://10.10.34.35/?url=bbc.com"}, "") is True
    assert is_iran_block_page(200, {}, "<html>دسترسی به این سایت امکان پذیر نمی باشد - پیوندها</html>") is True
    assert is_iran_block_page(200, {}, fa_html) is False

    assert is_domain_blocked_in_iran("bbc.com") is True
    assert is_domain_blocked_in_iran("www.bbc.com") is True
    assert is_domain_blocked_in_iran("bbcpersian.com") is True
    assert is_domain_blocked_in_iran("iranintl.com") is True
    assert is_domain_blocked_in_iran("bmi.ir") is False

    idx = IranIpRangeIndex(["5.160.0.0/16", "185.143.232.0/22", "2a00:1a48::/32"])
    assert idx.contains_ip("5.160.10.2") is True
    assert idx.match_ip("185.143.233.50") == "185.143.232.0/22"
    assert idx.contains_ip("2a00:1a48::1234") is True
    assert idx.contains_ip("8.8.8.8") is False
    assert idx.contains_cidr("5.160.10.0/24") is True
    assert idx.contains_cidr("8.8.8.0/24") is False
    print("[OK] 1 (Persian language detector, blockpage/DNS poison & O(log N) IranIpRangeIndex) PASSED!")


async def test_2_verify_bank_melli_vs_bbc_persian_and_iran_ip() -> None:
    iran_idx = build_iran_ip_index(None, extra_cidrs=["2a00:1a48::/32"])

    async def _mock_resolve(dom: str, _to: float) -> list[str]:
        return {
            "bmi.ir": ["5.160.12.34"],
            "farsi-direct-shop.com": ["104.21.10.5"],
            "iran-hosted-en.org": ["5.160.99.9"],
            "poisoned-news.org": ["10.10.34.35"],
            "blockpage-farsi.org": ["93.184.216.34"],
            "timeout-farsi.org": ["93.184.216.35"],
            "foreign-en.com": ["93.184.216.34"],
        }.get(dom, [])

    async def _mock_fetch(method: str, url: str, **_kw):
        assert _kw.get("upstream") is None, "Direct unfiltered probe MUST NOT use upstream proxy!"
        if "bmi.ir" in url:
            body = '<html lang="fa" dir="rtl"><body>بانک ملی ایران - خدمات الکترونیک و سامانه بام ملی</body></html>'.encode("utf-8")
            return 200, {"content-language": "fa"}, body, ""
        if "farsi-direct-shop.com" in url:
            body = '<html lang="fa" dir="rtl"><body>فروشگاه آنلاین فارسی با ارسال سریع در سراسر ایران و پرداخت شاپرک</body></html>'.encode("utf-8")
            return 200, {}, body, ""
        if "iran-hosted-en.org" in url:
            return 200, {}, b"<html><body>Server hosted in Tehran DC</body></html>", ""
        if "blockpage-farsi.org" in url:
            return 302, {"location": "http://peyvandha.ir/blocked"}, b"", ""
        if "timeout-farsi.org" in url:
            return 0, {}, b"", "timeout"
        if "foreign-en.com" in url:
            return 200, {"content-language": "en"}, b"<html lang='en'><body>Global English Portal</body></html>", ""
        return 0, {}, b"", "unreachable"

    r_bmi = await verify_domain_or_ip_for_iran_bypass("bmi.ir", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_bmi["should_bypass"] is True and r_bmi["in_iran_ip_range"] is True and r_bmi["is_persian"] is True

    r_farsi = await verify_domain_or_ip_for_iran_bypass("farsi-direct-shop.com", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_farsi["should_bypass"] is True and r_farsi["reason"] == "persian_direct_unfiltered"

    for bbc_d in ("bbc.com", "https://www.bbc.com/persian", "bbcpersian.com", "iranintl.com"):
        r_bbc = await verify_domain_or_ip_for_iran_bypass(bbc_d, iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
        assert r_bbc["should_bypass"] is False and r_bbc["reason"] == "filtered_denylist", f"{bbc_d} MUST NOT bypass: {r_bbc}"

    r_pois = await verify_domain_or_ip_for_iran_bypass("poisoned-news.org", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_pois["should_bypass"] is False and r_pois["reason"] == "filtered_dns_poison"

    r_blk = await verify_domain_or_ip_for_iran_bypass("blockpage-farsi.org", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_blk["should_bypass"] is False and r_blk["reason"] == "filtered_blockpage"

    r_to = await verify_domain_or_ip_for_iran_bypass("timeout-farsi.org", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_to["should_bypass"] is False and r_to["reason"] == "filtered_direct_unreachable"

    r_ih = await verify_domain_or_ip_for_iran_bypass("iran-hosted-en.org", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_ih["should_bypass"] is True and r_ih["reason"] == "iran_ip_range"

    r_ip4 = await verify_domain_or_ip_for_iran_bypass("5.160.10.2", iran_ip_index=iran_idx)
    assert r_ip4["should_bypass"] is True and r_ip4["reason"] == "iran_ip_range"

    r_ip6 = await verify_domain_or_ip_for_iran_bypass("2a00:1a48::42", iran_ip_index=iran_idx)
    assert r_ip6["should_bypass"] is True and r_ip6["reason"] == "iran_ip_range"

    r_ip_out = await verify_domain_or_ip_for_iran_bypass("8.8.8.8", iran_ip_index=iran_idx)
    assert r_ip_out["should_bypass"] is False and r_ip_out["reason"] == "non_iran_ip"

    r_en = await verify_domain_or_ip_for_iran_bypass("foreign-en.com", iran_ip_index=iran_idx, resolve_fn=_mock_resolve, direct_fetch_fn=_mock_fetch)
    assert r_en["should_bypass"] is False and r_en["reason"] == "non_persian_foreign"
    print("[OK] 2 (Direct verification: Bank Melli & Persian unfiltered=Bypass, BBC/blockpage/DNS-poison=VPN, Iran IP=Bypass) PASSED!")


async def test_3_pro_github_crawler_discovery_dat_guard_and_route_sim() -> None:
    assert len(DEFAULT_IRAN_CRAWL_SOURCES) >= 14
    ids_set = {s["id"] for s in DEFAULT_IRAN_CRAWL_SOURCES}
    for req_id in ("chocolate4u_direct", "bootmortis_ir_hosted", "samadipour_ir_hosted", "v2fly_bank_ir", "herrbischoff_ir_v4", "chocolate4u_proxy_blocked"):
        assert req_id in ids_set, f"Missing pro crawl source: {req_id}"
    assert "bbc.com" in BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS

    async def _mock_crawl_fetch(method: str, url: str, **_kw):
        if "api.github.com/search/repositories" in url:
            body = orjson.dumps({"items": [{"full_name": "iran-community/iran-domains-pro", "default_branch": "main"}]})
            return 200, {}, body, ""
        if "api.github.com/repos/iran-community/iran-domains-pro/git/trees/main" in url:
            body = orjson.dumps({
                "tree": [
                    {"type": "blob", "path": "README.md"},
                    {"type": "blob", "path": "iran-domains.json"},
                    {"type": "blob", "path": "iran-ipv4.cidr"},
                    {"type": "blob", "path": "blocked-proxy.txt"},
                ]
            })
            return 200, {}, body, ""
        if url.endswith("iran-domains.json"):
            sb_json = orjson.dumps({"version": 2, "rules": [{"domain_suffix": ["myiranportal.ir", "bbc.com", "customblocked.news"]}]})
            return 200, {}, sb_json, ""
        if url.endswith("iran-ipv4.cidr"):
            return 200, {}, b"5.200.0.0/16\n185.143.232.0/22\n", ""
        if "custom-proxy.txt" in url:
            return 200, {}, b"bbc.com\ncustomblocked.news\n", ""
        if "ipv4" in url or "ir.cidr" in url:
            return 200, {}, b"5.160.0.0/16\n", ""
        if "ipv6" in url:
            return 200, {}, b"2a00:1a48::/32\n", ""
        return 200, {}, b"bmi.ir\nbankmellat.ir\nbbc.com\ncustomblocked.news\nDOMAIN-SUFFIX,digikala.com\n", ""

    async def _mock_resolve(dom: str, _to: float) -> list[str]:
        return ["5.160.1.1"] if dom == "bmi.ir" else ["93.184.216.34"]

    async def _mock_direct(method: str, url: str, **_kw):
        if "bmi.ir" in url or "farsi-ok.org" in url:
            return 200, {"content-language": "fa"}, '<html lang="fa"><body>بانک ملی ایران پرداخت مستقیم فارسی</body></html>'.encode("utf-8"), ""
        return 0, {}, b"", "timeout"

    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td) / "output"
        gh_srcs = await discover_github_iran_bypass_sources(fetch_fn=_mock_crawl_fetch)
        gh_urls = [s["url"] for s in gh_srcs]
        assert any(u.endswith("iran-domains.json") for u in gh_urls)
        assert any(u.endswith("iran-ipv4.cidr") for u in gh_urls)
        assert not any("blocked-proxy.txt" in u or "README.md" in u for u in gh_urls)

        c_res = await crawl_iran_bypass_sources(
            output_dir=out_dir,
            fetch_fn=_mock_crawl_fetch,
            discover_github_repos=True,
            verify_direct_persian=True,
            candidate_domains=["bmi.ir", "farsi-ok.org", "bbc.com"],
            resolve_fn=_mock_resolve,
            direct_fetch_fn=_mock_direct,
        )
        assert c_res["ok"] is True
        assert c_res["github_discovered_count"] == 2
        assert c_res["filtered_out_count"] >= 2
        assert c_res["verify_summary"]["approved_count"] == 2
        assert "bbc.com" in c_res["verify_summary"]["rejected_filtered_domains"]

        b_res = build_iran_bypass_dat_bundle(out_dir, project_root=Path(td), install_to_bin=True)
        assert b_res["ok"] is True
        dec_gs = decode_geosite_dat((out_dir / "iran_bypass/geosite.dat").read_bytes())
        dec_gi = decode_geoip_dat((out_dir / "iran_bypass/geoip.dat").read_bytes())
        ir_doms = {v for _, v in dec_gs["IR"]}
        assert "bmi.ir" in ir_doms and "myiranportal.ir" in ir_doms and "farsi-ok.org" in ir_doms
        assert "bbc.com" not in ir_doms and "customblocked.news" not in ir_doms, "Blocked sites leaked into geosite.dat!"
        assert "IRAN-VERIFIED-DIRECT" in dec_gs
        assert "2a00:1a48::/32" in dec_gi["IR"]

        sim_bbc = simulate_client_route("https://www.bbc.com/persian", settings={"client_routing_mode": "iran-smart"}, output_dir=out_dir)
        assert sim_bbc["action"] == "PROXY" and "filtered" in sim_bbc["matched_rule"]
        sim_bmi = simulate_client_route("bmi.ir", settings={"client_routing_mode": "iran-smart"}, output_dir=out_dir)
        assert sim_bmi["action"] == "DIRECT"
        sim_fa = simulate_client_route("farsi-ok.org", settings={"client_routing_mode": "iran-smart"}, output_dir=out_dir)
        assert sim_fa["action"] == "DIRECT"
        sim_ip = simulate_client_route("5.160.10.2", settings={"client_routing_mode": "iran-smart"}, output_dir=out_dir)
        assert sim_ip["action"] == "DIRECT" and "geoip:ir" in sim_ip["matched_rule"]
    print("[OK] 3 (Pro 14+ source GitHub crawler + auto repo discovery + geosite/geoip guard + route simulator) PASSED!")


async def test_4_live_web_verify_candidates_route() -> None:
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

            st1, j1 = await _req("POST", "/api/iran-bypass/verify-candidates", {"targets": ["bbc.com", "5.160.10.2", "8.8.8.8"], "save": True})
            assert st1 == 200 and j1["ok"] is True
            by_t = {x["target"]: x for x in j1["items"]}
            assert by_t["bbc.com"]["should_bypass"] is False and by_t["bbc.com"]["reason"] == "filtered_denylist"
            assert by_t["5.160.10.2"]["should_bypass"] is True and by_t["5.160.10.2"]["reason"] == "iran_ip_range"
            assert by_t["8.8.8.8"]["should_bypass"] is False

            st2, j2 = await _req("GET", "/api/iran-bypass/state")
            assert st2 == 200 and j2["ok"] is True
            assert j2["seed_stats"]["blocked_guard_domains"] >= len(BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS)
            assert len(j2["store"]["verified_probe_log"]) == 3
        finally:
            await srv.stop()
    print("[OK] 4 (Live WebDashboardServer /api/iran-bypass/verify-candidates & /state) PASSED!")


def test_5_global_responsive_css_scroll_and_ui_audit() -> None:
    css = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)

    for css_tok in (
        "12. v109 GLOBAL RESPONSIVE OVERFLOW",
        "min-width: 0 !important;",
        "overflow-x: auto !important;",
        "-webkit-overflow-scrolling: touch;",
        "overflow-wrap: anywhere;",
        "grid-template-columns: minmax(0, 1fr) !important;",
        ".tbl-wrap td.cell-wrap",
        ".ib-card-head{",
        ".ib-action-bar{",
        ".ib-verify-row{",
    ):
        assert css_tok in css, f"Missing v109 responsive CSS token: {css_tok}"

    p_ib = body.index('id="shSubIranBypass"')
    p_fl = body.index('id="shSubFiles"')
    ib_html = body[p_ib:p_fl]
    for tok in (
        'class="ib-card-head"',
        'class="ib-card-title"',
        'class="ib-action-bar"',
        'id="ibDiscoverGhChk"',
        'id="ibVerifyDirectChk"',
        'id="ibBlockedGuardPill"',
        'id="ibVerifyTargetsInput"',
        'id="btnIbVerifyDirect"',
        'id="ibVerifiedTbody"',
        "verifyIranBypassCandidatesUI()",
    ):
        assert tok in ib_html, f"Missing v109 Iran Bypass HTML token: {tok}"
    assert len(re.findall(r"<div\b", ib_html)) == len(re.findall(r"</div>", ib_html)), "Unbalanced <div> in #shSubIranBypass"

    for js_tok in (
        "function renderIranVerifiedTable(",
        "async function verifyIranBypassCandidatesUI(",
        "/api/iran-bypass/verify-candidates",
        "discover_github_repos:",
        "verify_direct_persian:",
        'class="cell-wrap"',
    ):
        assert js_tok in js, f"Missing v109 JS token: {js_tok}"

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    print("[OK] 5 (Global responsive CSS, scrollable tables, cell wrapping, balanced DOM & 0 duplicate IDs) PASSED!")


def main() -> None:
    test_1_persian_detector_blockpage_and_iran_ip_index()
    asyncio.run(test_2_verify_bank_melli_vs_bbc_persian_and_iran_ip())
    asyncio.run(test_3_pro_github_crawler_discovery_dat_guard_and_route_sim())
    asyncio.run(test_4_live_web_verify_candidates_route())
    test_5_global_responsive_css_scroll_and_ui_audit()
    print("\n[ALL PASS] v109 Responsive UI/Tables & Pro Iran Bypass Crawler Suite PASSED!")


if __name__ == "__main__":
    main()
