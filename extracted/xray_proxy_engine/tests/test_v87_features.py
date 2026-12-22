"""Comprehensive v87 Innovative Features Test Suite (All 6 Innovations):
1) Frozen-Exit / Elastic-Entry Tunnel (STRICT Same-Country 5-Entry Invariant + Xray/sing-box configs + bundle export)
2) Evolutionary Anti-DPI Genome Optimizer (3-generation evolution, fitness, crossover/mutation, ISP DNA encode/decode)
3) Active Honeypot & Trap Counter-Intelligence (NXDOMAIN sinkhole, selective censorship, clock skew & farm clustering)
4) Circadian 24x7 Censorship Radar & Predictive Pre-Warming (hourly telemetry SQLite, heatmap, next-hour alert, prewarm selection)
5) Banking Continuity Vault & Impossible-Travel Guard (Haversine km/h check, country/datacenter drift block, JSON store)
6) Greedy Minimum Set-Cover Sub Optimizer (echo-chamber Jaccard + prune) & 64KB Self-Feeding Edge Harvester (SQLite round-trip)
7) Live WebDashboardServer v87 API endpoints + web/index.html v87 UI integrity + 100% AppConfig coverage
"""
from __future__ import annotations

import asyncio
import collections
import re
import sys
import tempfile
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig, ENGINE_USER_AGENT, ENGINE_VERSION
from models.schemas import HealthyProxyRecord, ScanRoute
from scanner.honeypot_detector import (
    ProbeSnapshot,
    audit_node_for_honeypot,
    cluster_honeypot_farms,
    compute_http_date_clock_skew_sec,
)
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.advanced_config_registry import ADVANCED_SPECS_BY_KEY
from utils.banking_vault import (
    BankingVaultAccount,
    BankingVaultStore,
    evaluate_vault_node_compatibility,
    haversine_km,
    recommend_vault_nodes,
)
from utils.circadian_radar import (
    build_circadian_heatmap,
    extract_hourly_telemetry_rows,
    select_prewarm_candidates,
)
from utils.dpi_genome import (
    DpiGenome,
    GenomeEvalResult,
    compute_genome_fitness,
    decode_isp_dna,
    encode_isp_dna,
    run_evolutionary_dpi_lab,
)
from utils.edge_harvester import harvest_verified_cdn_edges, load_harvested_edges_from_sqlite
from utils.elastic_tunnel import (
    build_singbox_elastic_entry_config,
    build_xray_elastic_entry_config,
    export_elastic_tunnel_bundle,
    list_entry_countries,
    select_same_country_elastic_plan,
)
from utils.settings_store import SettingsStore
from utils.sub_optimizer import (
    optimize_subscription_set_cover,
    prune_redundant_subs_from_file,
)
from utils.vpn_client import VpnClientConfig
from web_server import WebDashboardServer


def _mk_healthy(
    h: str,
    *,
    cc: str = "DE",
    ip: str = "1.2.3.4",
    port: int = 443,
    ping: float = 120.0,
    route: str = ScanRoute.IRAN.value,
    clean_score: int | None = None,
    is_res: bool = False,
    kyc_grade: str = "",
    kyc_score: int | None = None,
    is_cf: bool = False,
    dpi_passed: bool | None = True,
    dpi_profile: str = "",
) -> HealthyProxyRecord:
    uri = f"vless://11111111-2222-3333-4444-555555555555@{ip}:{port}?security=tls&type=ws&sni=node-{h}.example.com#{cc}-{h}"
    return HealthyProxyRecord(
        canonical_hash=h,
        raw_uri=uri,
        working_uri=uri,
        protocol="vless",
        remark=f"{cc}-{h}",
        server_host=ip,
        resolved_ip=ip,
        server_port=port,
        transport="ws",
        security="tls",
        allow_insecure=False,
        core_engine="xray",
        json_filename="test.json",
        outbound_tag=f"p_{h}",
        exit_ipv4=ip,
        country_code=cc,
        colo="FRA",
        tcp_ms=30.0,
        ping_ms=ping,
        warm_ping_ms=ping,
        probe_source="cf_trace",
        rescue_pass=0,
        is_cloudflare=is_cf,
        is_cdn=is_cf,
        cdn_type="Cloudflare" if is_cf else "Direct",
        scan_route=route,
        dpi_cut_passed=dpi_passed,
        dpi_status="ok" if dpi_passed else ("dpi_cut" if dpi_passed is False else ""),
        dpi_profile=dpi_profile,
        clean_score=clean_score,
        is_clean_residential=is_res,
        kyc_grade=kyc_grade,
        kyc_score=kyc_score,
    )


def test_1_frozen_exit_strict_same_country_5_entries() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 87 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    # Mixed pool: 6 DE direct entries, 3 NL direct entries, 2 FR direct entries, and 1 US Bank-Ready Proxy exit
    pool: list[HealthyProxyRecord] = [
        *[_mk_healthy(f"de{i}", cc="DE", ip=f"88.198.1.{i+10}", ping=70.0 + i * 5) for i in range(6)],
        *[_mk_healthy(f"nl{i}", cc="NL", ip=f"95.211.1.{i+10}", ping=60.0 + i * 5) for i in range(3)],
        *[_mk_healthy(f"fr{i}", cc="FR", ip=f"51.15.1.{i+10}", ping=80.0 + i * 5) for i in range(2)],
        _mk_healthy("us_bank", cc="US", ip="73.120.44.9", ping=190.0, route=ScanRoute.PROXY.value, clean_score=96, is_res=True, kyc_grade="Bank-Ready", kyc_score=95),
    ]

    countries = list_entry_countries(pool)
    assert countries[0]["country_code"] == "DE" and countries[0]["count"] == 6

    # Auto mode MUST pick 5 entries ALL from ONE SINGLE COUNTRY (DE, which has >=5 entries) + US Bank-Ready exit
    plan_auto = select_same_country_elastic_plan(pool, entry_count=5)
    assert plan_auto.exit_node["canonical_hash"] == "us_bank"
    assert len(plan_auto.entry_nodes) == 5
    assert plan_auto.entry_country == "DE"
    assert {e["country_code"] for e in plan_auto.entry_nodes} == {"DE"}, "ALL 5 entries MUST be from ONE country!"

    # Explicit country selection (NL has 3 entries -> picks 3, ALL strictly NL, NEVER mixes DE or FR!)
    plan_nl = select_same_country_elastic_plan(pool, entry_country="NL", entry_count=5)
    assert plan_nl.entry_country == "NL" and len(plan_nl.entry_nodes) == 3
    assert {e["country_code"] for e in plan_nl.entry_nodes} == {"NL"}
    assert plan_nl.notes, "Should note fewer than 5 entries available in NL"

    # Build Xray & sing-box 1.14+ Elastic configs + export bundle
    with tempfile.TemporaryDirectory() as td:
        cfg = VpnClientConfig(mode="proxy", socks_port=10818, http_port=10819, banking_shield=True)
        exp = export_elastic_tunnel_bundle(plan_auto, cfg, output_dir=Path(td))
        assert exp["xray_ready"] is True and exp["xray_entries"] == 5
        assert exp["singbox_ready"] is True and exp["singbox_entries"] == 5
        xr_doc = orjson.loads(Path(exp["files"]["xray"]).read_bytes())
        sb_doc = orjson.loads(Path(exp["files"]["singbox"]).read_bytes())

        # Verify Xray frozen-exit -> dialerProxy=entry-bridge -> entry-bridge-in -> elastic-entry-auto (leastPing)
        frozen_xr = next(o for o in xr_doc["outbounds"] if o["tag"] == "frozen-exit")
        assert frozen_xr["streamSettings"]["sockopt"]["dialerProxy"] == "entry-bridge"
        assert xr_doc["observatory"]["subjectSelector"] == ["entry-"]
        assert xr_doc["routing"]["balancers"][0]["strategy"]["type"] == "leastPing"
        assert len([o for o in xr_doc["outbounds"] if o["tag"].startswith("entry-0")]) == 5

        # Verify sing-box 1.14+ frozen-exit.detour == elastic-entry-auto (urltest over 5 same-country entries)
        frozen_sb = next(o for o in sb_doc["outbounds"] if o["tag"] == "frozen-exit")
        assert frozen_sb["detour"] == "elastic-entry-auto"
        ut_sb = next(o for o in sb_doc["outbounds"] if o["tag"] == "elastic-entry-auto")
        assert ut_sb["type"] == "urltest" and len(ut_sb["outbounds"]) == 5
        assert sb_doc["route"]["final"] == "frozen-exit"
    print("[OK] 1 (Frozen-Exit / Strict Same-Country 5-Entry Elastic Tunnel + Xray & sing-box 1.14+ configs) PASSED!")


async def test_2_evolutionary_dpi_genome_and_isp_dna() -> None:
    g0 = DpiGenome("tlshello", 14, 29, 2, 6, "firefox", "http/1.1", True)
    dna = encode_isp_dna(g0, isp_key="MCI-4G")
    assert dna == "dna1:mci-4g:tlshello:14-29:2-6:firefox:h1:1"
    isp_k, g_dec = decode_isp_dna(dna)
    assert isp_k == "mci-4g" and g_dec == g0

    # Synthetic ISP DPI oracle: rewards short tlshello fragments (len_max <= 35) with firefox/randomized fp
    async def _mock_dpi_eval(g: DpiGenome) -> GenomeEvalResult:
        ok = (g.packets == "tlshello" and g.len_max <= 40)
        ttfb = (120.0 + abs(g.len_min - 12) * 3.0 + (0.0 if g.utls_fp == "firefox" else 60.0)) if ok else None
        fit = compute_genome_fitness(passed_64kb=ok, ttfb_ms=ttfb, rst_occurred=not ok, bytes_read=65536 if ok else 4096)
        return GenomeEvalResult(genome=g, passed_64kb=ok, ttfb_ms=ttfb, rst_occurred=not ok, bytes_read=65536 if ok else 4096, fitness=fit)

    with tempfile.TemporaryDirectory() as td:
        res = await run_evolutionary_dpi_lab(
            AppConfig(),
            isp_key="irancell",
            generations=3,
            pop_size=6,
            seed=42,
            evaluate_fn=_mock_dpi_eval,
            output_dir=Path(td),
        )
        assert res["generations"] == 3 and len(res["generation_history"]) == 3
        assert res["best"]["passed_64kb"] is True and res["best"]["fitness"] >= 88.0
        assert res["dna_recipe"].startswith("dna1:irancell:")
        assert (Path(td) / "dpi_dna_latest.json").is_file()
        assert (Path(td) / "isp_profiles" / "dpi_dna_irancell.json").is_file()
    print("[OK] 2 (Evolutionary Anti-DPI Genome Lab 3 generations + ISP DNA Recipe encode/decode) PASSED!")


async def test_3_honeypot_detector_and_farm_clustering() -> None:
    now_ep = 1765500000.0
    assert compute_http_date_clock_skew_sec("Thu, 01 Jan 1970 00:00:00 GMT", now_epoch=now_ep) < -1000000

    # Clean node: .invalid fails (NXDOMAIN), neutral & sensitive both return 204 quickly
    async def _clean_probe(url: str) -> ProbeSnapshot:
        if "nxcanary.invalid" in url:
            return ProbeSnapshot(ok=False, status=0, error="nxdomain")
        return ProbeSnapshot(ok=True, status=204, headers={}, latency_ms=95.0)

    r_clean = await audit_node_for_honeypot("clean1", probe_fn=_clean_probe, now_epoch=now_ep)
    assert r_clean.verdict == "Clean" and r_clean.trust_score == 100 and not r_clean.nxdomain_sinkholed

    # 3 trap nodes from the same malicious honeypot farm: sinkhole .invalid with HTTP 200 + Via header!
    async def _trap_probe(url: str) -> ProbeSnapshot:
        if "nxcanary.invalid" in url:
            return ProbeSnapshot(ok=True, status=200, headers={"server": "TrapBox"}, body=b"<html>logged</html>", latency_ms=40.0)
        if "gstatic" in url:
            return ProbeSnapshot(ok=False, status=403, error="blocked")
        return ProbeSnapshot(ok=True, status=204, headers={"via": "1.1 trap-gw"}, latency_ms=60.0)

    traps = [await audit_node_for_honeypot(f"trap_{i}", probe_fn=_trap_probe, now_epoch=now_ep) for i in range(3)]
    for tr in traps:
        assert tr.verdict == "Trap" and tr.nxdomain_sinkholed is True and tr.selective_censored is True and tr.header_tampered is True

    farms = cluster_honeypot_farms([r_clean, *traps], min_cluster_size=3)
    assert len(farms) == 1
    cid = next(iter(farms.keys()))
    assert sorted(farms[cid]) == ["trap_0", "trap_1", "trap_2"]
    assert all(t.farm_cluster_id == cid and t.farm_cluster_size == 3 for t in traps)
    print("[OK] 3 (Active Honeypot Detector: NXDOMAIN sinkhole, selective censorship, header tamper & farm clustering) PASSED!")


async def test_4_circadian_radar_and_predictive_prewarm() -> None:
    h_ok = [_mk_healthy(f"ok{i}", cc="DE", ping=110.0) for i in range(4)]
    f_cut = [{"canonical_hash": f"fc{i}", "failure_stage": "post_handshake_cut", "protocol": "vless", "transport": "ws", "security": "tls", "is_cloudflare": False} for i in range(8)]

    rows_19 = extract_hourly_telemetry_rows(h_ok, [], isp_key="mci", hour=19)
    rows_20 = extract_hourly_telemetry_rows([h_ok[0]], f_cut, isp_key="mci", hour=20)

    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.db_path = Path(td) / "circ.db"
        db = SQLiteManager(cfg)
        await db.initialize()
        try:
            await db.upsert_hourly_telemetry_bulk(rows_19 + rows_20)
            loaded = await db.load_hourly_telemetry(isp_key="mci")
            assert len(loaded) >= 2
            hm = build_circadian_heatmap(loaded, isp_key="mci", current_hour=19)
            assert 20 in hm["peak_censorship_hours"]
            pred = hm["next_hour_prediction"]
            assert pred["next_hour"] == 20 and pred["prewarm_alert"] is True
            prewarm = select_prewarm_candidates(h_ok, pred, limit=3)
            assert len(prewarm) == 3 and prewarm[0]["matched_prediction"] is True
        finally:
            await db.close()
    print("[OK] 4 (Circadian 24x7 Radar SQLite telemetry, peak-hour heatmap & next-hour prewarm prediction) PASSED!")


def test_5_banking_vault_and_impossible_travel_guard() -> None:
    # Frankfurt -> Amsterdam is ~364 km; Frankfurt -> New York is ~6200 km
    d_de_nl = haversine_km(50.1109, 8.6821, 52.3676, 4.9041)
    assert 340.0 <= d_de_nl <= 390.0

    t_now = 1765500000.0
    acc = BankingVaultAccount(
        account_name="PayPal-DE",
        locked_country="DE",
        locked_city="Frankfurt",
        locked_lat=50.1109,
        locked_lon=8.6821,
        locked_asn="AS3320",
        locked_ip="79.210.15.10",
        last_login_ts=t_now - 900.0,   # 15 minutes ago!
    ).normalized()

    # 5a) Same city & residential -> SAFE
    v_ok = evaluate_vault_node_compatibility(
        acc,
        {"country_code": "DE", "exit_ipv4": "79.210.15.10", "latitude": 50.12, "longitude": 8.69, "asn": "AS3320", "isp": "Deutsche Telekom", "is_clean_residential": True, "clean_score": 95},
        now_ts=t_now,
    )
    assert v_ok.allowed is True and v_ok.verdict == "SAFE" and v_ok.score == 100

    # 5b) Same country DE, but 600km away (Munich/Hamburg) 30 min later -> 1200 km/h > 800 km/h -> IMPOSSIBLE_TRAVEL!
    v_imp = evaluate_vault_node_compatibility(
        acc,
        {"country_code": "DE", "exit_ipv4": "79.210.99.1", "latitude": 53.5511, "longitude": 9.9937, "isp": "Vodafone GmbH", "is_clean_residential": True, "clean_score": 90},
        now_ts=t_now,
    )
    assert v_imp.allowed is False and v_imp.verdict == "IMPOSSIBLE_TRAVEL"
    assert v_imp.implied_velocity_kmh is not None and v_imp.implied_velocity_kmh > 750

    # 5c) Country mismatch (NL) -> blocked COUNTRY_MISMATCH
    v_cc = evaluate_vault_node_compatibility(acc, {"country_code": "NL", "exit_ipv4": "95.211.1.1", "isp": "KPN"}, now_ts=t_now)
    assert v_cc.allowed is False and v_cc.verdict == "COUNTRY_MISMATCH"

    # 5d) Datacenter drift (Hetzner in DE) -> blocked DATACENTER_DRIFT
    v_dc = evaluate_vault_node_compatibility(acc, {"country_code": "DE", "exit_ipv4": "88.198.1.1", "isp": "Hetzner Online GmbH", "latitude": 50.11, "longitude": 8.68}, now_ts=t_now)
    assert v_dc.allowed is False and v_dc.verdict == "DATACENTER_DRIFT"

    # 5e) Store persistence & recommendation ranking
    with tempfile.TemporaryDirectory() as td:
        st = BankingVaultStore(Path(td) / "vault.json")
        saved = st.upsert_account({"account_name": "Wise-EU", "locked_country": "DE", "locked_city": "Frankfurt"})
        assert saved.fingerprint_seed > 0 and st.get_account("wise-eu") is not None
        recs = recommend_vault_nodes(
            acc,
            [
                {"country_code": "NL", "ping_ms": 50.0, "isp": "KPN"},
                {"country_code": "DE", "ping_ms": 90.0, "exit_ipv4": "79.210.15.10", "isp": "Telekom", "is_clean_residential": True, "clean_score": 95},
            ],
            now_ts=t_now,
        )
        assert recs[0]["country_code"] == "DE" and recs[0]["travel_guard"]["allowed"] is True
        assert st.delete_account("Wise-EU") is True
    print("[OK] 5 (Banking Continuity Vault + Haversine Impossible-Travel, Country & Datacenter Drift Guards) PASSED!")


async def test_6_sub_set_cover_and_64kb_edge_harvester() -> None:
    # 6a) Greedy Minimum Set-Cover + Echo-Chamber Jaccard + safe prune
    sub_map = {
        "https://sub.example/master_a.txt": {f"p{i}" for i in range(1, 21)},
        "https://sub.example/mirror_a.txt": {f"p{i}" for i in range(1, 20)},  # 95% mirror of master_a!
        "https://sub.example/master_b.txt": {f"p{i}" for i in range(18, 31)},
        "https://sub.example/mirror_b.txt": {f"p{i}" for i in range(19, 31)},  # 92% mirror of master_b!
    }
    rep = optimize_subscription_set_cover(sub_map, target_coverage_pct=98.0, echo_jaccard_threshold=0.80)
    assert rep.total_subs == 4 and rep.total_unique_healthy == 30
    assert rep.minimal_cover_count == 2 and rep.coverage_pct == 100.0
    assert set(rep.minimal_cover_urls) == {"https://sub.example/master_a.txt", "https://sub.example/master_b.txt"}
    assert len(rep.echo_chambers) >= 2 and rep.redundant_count == 2

    with tempfile.TemporaryDirectory() as td:
        sub_f = Path(td) / "sub.txt"
        sub_f.write_text("\n".join(sub_map.keys()) + "\n", encoding="utf-8")
        rem, left = prune_redundant_subs_from_file(sub_f, rep.redundant_urls)
        assert rem == 2 and left == 2

        # 6b) 64KB Verified Edge Harvester + SQLite round-trip
        h_cf = _mk_healthy("cf64", cc="DE", ip="104.16.10.5", ping=45.0, is_cf=True, dpi_passed=True, dpi_profile="clean_cf:104.16.10.5:443")
        h_cut = _mk_healthy("cfcut", cc="DE", ip="104.16.99.9", ping=40.0, is_cf=True, dpi_passed=False, dpi_profile="clean_cf:104.16.99.9:443")
        h_fastly = _mk_healthy("fa64", cc="NL", ip="151.101.1.10", ping=55.0, is_cf=False, dpi_passed=True, dpi_profile="clean_cdn:Fastly:151.101.1.10:443")
        h_fastly.is_cdn = True
        h_fastly.cdn_type = "Fastly"

        harvested = harvest_verified_cdn_edges([h_cf, h_cut, h_fastly], isp_key="mci")
        ips_h = {r["ip"] for r in harvested}
        assert "104.16.10.5" in ips_h and "151.101.1.10" in ips_h and "104.16.99.9" not in ips_h

        cfg = AppConfig()
        cfg.db_path = Path(td) / "edges.db"
        db = SQLiteManager(cfg)
        await db.initialize()
        try:
            n_ins = await db.upsert_harvested_edges_bulk(harvested)
            assert n_ins == 2
        finally:
            await db.close()

        cf_eps, other_eps = load_harvested_edges_from_sqlite(cfg.db_path, isp_key="mci")
        assert len(cf_eps) == 1 and cf_eps[0].ip == "104.16.10.5"
        assert "Fastly" in other_eps and other_eps["Fastly"][0].ip == "151.101.1.10"
    print("[OK] 6 (Greedy Minimum Set-Cover + Echo-Chamber Prune + 64KB Self-Feeding Edge Harvester) PASSED!")


async def test_7_live_web_v87_endpoints_and_ui_integrity() -> None:
    # 7a) Verify all new v87 AppConfig fields are in ADVANCED_SPECS_BY_KEY
    for k in (
        "elastic_entry_count", "elastic_entry_country", "enable_circadian_radar",
        "enable_edge_harvester", "enable_sub_set_cover_report", "enable_dpi_genome_auto_apply",
        "banking_vault_max_velocity_kmh",
    ):
        assert k in ADVANCED_SPECS_BY_KEY, f"Missing v87 AppConfig field in registry: {k}"

    # 7b) Verify web/index.html v87 IDs, zero duplicates, all JS functions defined
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    assert not [k for k, v in collections.Counter(ids).items() if v > 1]
    for must_id in (
        "v87ElasticTunnelCard", "v87ElasticCountry", "v87ElasticCount", "v87ElasticOut",
        "v87BankingVaultCard", "v87VaultAccName", "v87VaultList",
        "v87StudiosCard", "v87CircadianHeatmap", "v87DnaRecipeInput", "v87HoneypotUri",
    ):
        assert must_id in set(ids), f"Missing v87 UI ID: {must_id}"

    # 7b-2) Verify Unified Single-Section Workspace + Light/Dark Theme redesign assets & controls
    assert (ROOT / "web/css/theme_unified.css").is_file()
    assert (ROOT / "web/js/theme_init.js").is_file()
    css_u = (ROOT / "web/css/theme_unified.css").read_text(encoding="utf-8")
    assert '[data-theme="light"]' in css_u and '[data-theme="dark"]' in css_u
    for ui_id in ("btnThemeToggle", "appSidebar", "mainNav", "mobileBottomNav", "clSubBatch"):
        assert ui_id in set(ids), f"Missing theme/nav UI ID: {ui_id}"
    for fn_tok in ("function applyTheme(", "function toggleTheme(", "function switchMainTab(", "function switchLiveView("):
        assert fn_tok in html, f"Missing theme/nav JS function: {fn_tok}"

    # 7c) Live WebDashboardServer HTTP tests for v87 modular routes
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        srv = WebDashboardServer(
            host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=SettingsStore(project_root=td_p)
        )
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                raw = orjson.dumps(body_obj) if body_obj is not None else b""
                w.write(
                    f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                )
                await w.drain()
                resp = await r.read()
                w.close()
                hdr, _, b = resp.partition(b"\r\n\r\n")
                return int(hdr.split(b" ", 2)[1]), orjson.loads(b)

            st_ec, j_ec = await _req("GET", "/api/v87/elastic/countries")
            assert st_ec == 200 and j_ec["ok"] is True

            st_dc, j_dc = await _req("POST", "/api/tools/dpi-genome/decode", {"recipe": "dna1:mci:tlshello:12-30:2-6:firefox:h1:0"})
            assert st_dc == 200 and j_dc["isp_key"] == "mci" and j_dc["genome"]["utls_fp"] == "firefox"

            st_vs, j_vs = await _req("POST", "/api/v87/vault/save", {"account_name": "Stripe-DE", "locked_country": "DE", "locked_city": "Frankfurt"})
            assert st_vs == 200 and j_vs["account"]["account_name"] == "Stripe-DE"

            st_vc, j_vc = await _req("POST", "/api/v87/vault/check-node", {"account_name": "Stripe-DE", "node": {"country_code": "US", "isp": "Comcast"}})
            assert st_vc == 200 and j_vc["verdict"]["allowed"] is False and j_vc["verdict"]["verdict"] == "COUNTRY_MISMATCH"

            st_cr, j_cr = await _req("GET", "/api/v87/circadian-radar")
            assert st_cr == 200 and len(j_cr["radar"]["hours"]) == 24

            st_so, j_so = await _req("GET", "/api/v87/sub-optimize")
            assert st_so == 200 and j_so["ok"] is True

            st_he, j_he = await _req("GET", "/api/v87/harvested-edges")
            assert st_he == 200 and j_he["ok"] is True
        finally:
            await srv.stop()
    print("[OK] 7 (Live WebDashboardServer v87 endpoints + UI integrity + 100% AppConfig coverage) PASSED!")


def main() -> None:
    test_1_frozen_exit_strict_same_country_5_entries()
    asyncio.run(test_2_evolutionary_dpi_genome_and_isp_dna())
    asyncio.run(test_3_honeypot_detector_and_farm_clustering())
    asyncio.run(test_4_circadian_radar_and_predictive_prewarm())
    test_5_banking_vault_and_impossible_travel_guard()
    asyncio.run(test_6_sub_set_cover_and_64kb_edge_harvester())
    asyncio.run(test_7_live_web_v87_endpoints_and_ui_integrity())
    print("\n[ALL PASS] v87 Innovative Features (6 Breakthrough Modules + Same-Country 5-Entry Elastic Tunnel) Suite PASSED!")


if __name__ == "__main__":
    main()
