"""Comprehensive v88 Three-Tier Cascade Funnel (Ultra-Fast -> Fast -> Normal) Test Suite:
1) build_three_tier_plan(): desktop vs Android 16 caps, explicit CLI bounds, mode slicing & handshake lock
2) classify_tier_outcome(): 3-Way Triage Router (ALIVE / HARD_DROP / ESCALATE)
3) SpilloverGuard: soft-timeout spillover & router/NAT saturation circuit-breaker
4) prioritize_escalation_candidates(): TCP<=250ms, alt DNS IP & ISP survival profiler ranking
5) TieredCascadeEngine.run_cascade(): full 3-tier cascade, zero re-scan of HARD_DROP, DNS/CF/uTLS/ALPN/Fragment
   overrides, async Side-Lane 64KB verify, SpilloverGuard unstarted forwarding & target_healthy early-stop
6) HealthScanner handshake_timeout_sec_override + CLI/SettingsStore/WebDashboardServer/Registry/UI integrity
"""
from __future__ import annotations

import argparse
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

from config import AppConfig, ENGINE_USER_AGENT, ENGINE_VERSION
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
    build_failure_record,
)
from scanner.health_scanner import BatchScanOutput, HealthScanner, SpeedCheckResult
from scanner.tiered_funnel import (
    ScanTierSpec,
    SpilloverGuard,
    TieredCascadeEngine,
    build_three_tier_plan,
    classify_tier_outcome,
    normalize_tier_mode,
    prioritize_escalation_candidates,
)
from utils.advanced_config_registry import ADVANCED_CONFIG_GROUPS, ADVANCED_SPECS_BY_KEY
from utils.cf_cleaner import CleanCfEndpoint
from utils.isp_tuner import DEFAULT_DPI_PROFILES
from utils.settings_store import SettingsStore


def _mk_rec(
    h: str,
    *,
    host: str = "node.example.com",
    ip: str = "88.198.1.10",
    ips: tuple[str, ...] = (),
    port: int = 443,
    tcp_ms: float | None = 120.0,
    is_cf: bool = False,
    protocol: str = "vless",
    transport: str = "ws",
    security: str = "tls",
) -> ProxyRecord:
    uri = f"{protocol}://11111111-2222-3333-4444-555555555555@{host}:{port}?security={security}&type={transport}&sni={host}#n-{h}"
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=uri,
        protocol=protocol,
        remark=f"n-{h}",
        server_host=host,
        server_port=port,
        transport=transport,
        security=security,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="all_proxies.json",
        resolved_ip=ip,
        resolved_ips=ips or (ip,),
        tcp_ms=tcp_ms,
        is_cloudflare=is_cf,
        is_cdn=is_cf,
        cdn_type="Cloudflare" if is_cf else "Direct",
        sni=host,
    )


def _mk_healthy_from_rec(rec: ProxyRecord, ping: float = 110.0) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=rec.canonical_hash,
        raw_uri=rec.raw_uri,
        working_uri=rec.revived_uri or rec.raw_uri,
        protocol=rec.protocol,
        remark=rec.remark,
        server_host=rec.server_host,
        resolved_ip=rec.resolved_ip,
        server_port=rec.server_port,
        transport=rec.transport,
        security=rec.security,
        allow_insecure=rec.allow_insecure,
        core_engine=rec.core_engine.value,
        json_filename=rec.json_filename,
        outbound_tag=rec.outbound_tag,
        exit_ipv4=rec.resolved_ip or "1.2.3.4",
        country_code="DE",
        colo="FRA",
        tcp_ms=rec.tcp_ms,
        ping_ms=ping,
        warm_ping_ms=None,
        probe_source="cf_trace",
        rescue_pass=0,
        is_cloudflare=rec.is_cloudflare,
        is_cdn=rec.is_cdn,
        cdn_type=rec.cdn_type,
        scan_route=ScanRoute.IRAN.value,
    )


def test_1_tier_plan_matrix_desktop_android_and_bounds() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 88 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    assert normalize_tier_mode("FAST") == "fast"
    assert normalize_tier_mode("invalid_xyz") == "cascade"

    cfg = AppConfig()
    plan_desk = build_three_tier_plan(cfg, is_android=False, selected_mode="cascade")
    assert len(plan_desk) == 3
    t1, t2, t3 = plan_desk
    assert (t1.name, t2.name, t3.name) == ("ultra_fast", "fast", "normal")
    # Monotonic timeouts UP, cores & batch & AIMD DOWN
    assert t1.probe_timeout_sec < t2.probe_timeout_sec < t3.probe_timeout_sec
    assert t1.tcp_timeout_sec < t2.tcp_timeout_sec < t3.tcp_timeout_sec
    assert t1.xray_instances > t2.xray_instances > t3.xray_instances
    assert t1.batch_size > t2.batch_size > t3.batch_size
    assert t1.aimd_max > t2.aimd_max > t3.aimd_max
    # Xray handshake locked to ceil(probe_timeout_sec)
    assert t1.xray_handshake_sec == 3 and t2.xray_handshake_sec == 5 and t3.xray_handshake_sec == 10
    # Tier 1 & 2 avoid in-batch 64KB stall; Tier 3 enables uTLS/Fragment/in-batch post-check
    assert not t1.run_in_batch_post_check and not t2.run_in_batch_post_check and t3.run_in_batch_post_check
    assert not t1.rotate_dns_ip and t2.rotate_dns_ip and t3.rotate_dns_ip
    assert not t1.rotate_utls and not t2.rotate_utls and t3.rotate_utls and not t3.enable_fragment

    # Android 16 caps
    plan_and = build_three_tier_plan(cfg, is_android=True, selected_mode="cascade")
    assert plan_and[0].xray_instances <= 8 and plan_and[0].batch_size <= 20 and plan_and[0].aimd_max <= 160
    assert plan_and[2].xray_instances <= 4 and plan_and[2].singbox_instances <= 1 and plan_and[2].max_candidates <= 400

    # Explicit CLI bounds (set[str] as used in main.py)
    cfg_cap = AppConfig()
    cfg_cap.xray_instances = 6
    cfg_cap.singbox_instances = 1
    cfg_cap.explicit_resource_bounds = {"xray_instances", "singbox_instances"}
    plan_cap = build_three_tier_plan(cfg_cap, is_android=False, selected_mode="cascade")
    assert all(t.xray_instances <= 6 and t.singbox_instances <= 1 for t in plan_cap)

    # Mode slicing
    assert [t.name for t in build_three_tier_plan(cfg, selected_mode="ultra_fast")] == ["ultra_fast"]
    assert [t.name for t in build_three_tier_plan(cfg, selected_mode="fast")] == ["ultra_fast", "fast"]
    assert [t.name for t in build_three_tier_plan(cfg, selected_mode="normal")] == ["normal"]
    print("[OK] 1 (build_three_tier_plan: Desktop/Android16 caps, CLI bounds, handshake lock & mode slicing) PASSED!")


def test_2_three_way_triage_and_spillover_guard() -> None:
    rec = _mk_rec("triage1")
    assert classify_tier_outcome(rec, None, is_alive=True) == "ALIVE"

    f_poison = build_failure_record(rec, failure_stage=FailureStage.POISON_CONFIG.value, triage_reason="bad_cfg", attempts=1, last_error="invalid")
    f_leak = build_failure_record(rec, failure_stage=FailureStage.TRIAGE_HARD.value, triage_reason="host_ip_leak", attempts=1, last_error="host_ip_leak")
    f_refused = build_failure_record(rec, failure_stage=FailureStage.TCP_PRECHECK.value, triage_reason="connection_refused", attempts=1, last_error="connection_refused")
    f_soft = build_failure_record(rec, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=1, last_error="timeout")

    assert classify_tier_outcome(rec, f_poison, is_alive=False) == "HARD_DROP"
    assert classify_tier_outcome(rec, f_leak, is_alive=False) == "HARD_DROP"
    assert classify_tier_outcome(rec, f_refused, is_alive=False) == "HARD_DROP"
    assert classify_tier_outcome(rec, f_soft, is_alive=False) == "ESCALATE"

    # SpilloverGuard: healthy alive rate must NOT trip
    sg_ok = SpilloverGuard(min_samples=50, max_soft_timeout_pct=90.0, min_alive_rescue_pct=1.5)
    assert sg_ok.record(alive=10, soft_timeout=40) is False
    assert sg_ok.tripped is False

    # SpilloverGuard: >=90% soft timeouts and <1.5% alive MUST trip
    sg_bad = SpilloverGuard(min_samples=50, max_soft_timeout_pct=90.0, min_alive_rescue_pct=1.5)
    assert sg_bad.record(alive=0, soft_timeout=48, hard_drop=2) is True
    assert sg_bad.tripped is True and "high_soft_timeout_spillover" in sg_bad.trip_reason

    # SpilloverGuard: router/NAT saturation trips early
    sg_sat = SpilloverGuard(min_samples=200)
    assert sg_sat.record(alive=1, soft_timeout=55, saturated=True) is True
    assert sg_sat.trip_reason == "router_nat_saturation"
    print("[OK] 2 (3-Way Triage Router + SpilloverGuard soft-timeout & saturation circuit-breaker) PASSED!")


def test_3_prioritize_escalation_candidates() -> None:
    r_slow = _mk_rec("slow", tcp_ms=950.0, ips=("1.1.1.1",))
    r_fast_tcp = _mk_rec("fast_tcp", tcp_ms=90.0, ips=("2.2.2.2",))
    r_alt_ip = _mk_rec("alt_ip", tcp_ms=140.0, ips=("3.3.3.3", "3.3.3.4"))
    r_isp_win = _mk_rec("isp_win", tcp_ms=110.0, protocol="trojan", transport="grpc", security="tls", ips=("4.4.4.4", "4.4.4.5"))

    isp_prof = {
        "top_combos": [
            {"key": "trojan+grpc+tls|Direct", "score": 95.0},
            {"key": "vless+ws+tls|Direct", "score": 40.0},
        ]
    }
    ranked_t3 = prioritize_escalation_candidates([r_slow, r_fast_tcp, r_alt_ip, r_isp_win], isp_profile=isp_prof, tier_name="normal")
    assert ranked_t3[0].canonical_hash == "isp_win"
    assert ranked_t3[-1].canonical_hash == "slow"

    ranked_t2 = prioritize_escalation_candidates([r_slow, r_fast_tcp, r_alt_ip], tier_name="fast")
    assert ranked_t2[0].canonical_hash == "alt_ip"
    print("[OK] 3 (Escalation Candidate Prioritization by TCP latency, Alt-DNS IP & ISP Profile) PASSED!")


async def test_4_cascade_engine_full_flow_sidelane_and_spillover() -> None:
    cfg = AppConfig()
    cfg.tier1_cooldown_sec = 0.0
    cfg.tier2_cooldown_sec = 0.0
    cfg.enable_anti_dpi_cut_check = True
    cfg.enable_warm_ping = True
    cfg.enable_finalmask_rescue = True

    r_fast = _mk_rec("fast1", ip="10.0.0.1", tcp_ms=60.0)
    r_poison = _mk_rec("poison1", ip="10.0.0.2", tcp_ms=80.0)
    r_t2_alt = _mk_rec("t2_alt", ip="10.0.0.3", ips=("10.0.0.3", "10.0.0.33"), tcp_ms=120.0)
    r_t2_cf = _mk_rec("t2_cf", ip="104.16.1.1", is_cf=True, tcp_ms=110.0)
    r_t3_dpi = _mk_rec("t3_dpi", ip="10.0.0.5", tcp_ms=130.0)
    r_dead_all = _mk_rec("dead_all", ip="10.0.0.6", tcp_ms=400.0)

    calls: list[dict] = []
    side_lane_verified: list[str] = []

    class _FakeScanner:
        async def scan_records(self, records, **kw):
            calls.append({"hashes": [r.canonical_hash for r in records], "kw": kw})
            out = BatchScanOutput()
            rp = kw.get("rescue_pass", 0)
            addr_ov = kw.get("address_overrides") or {}
            utls_ov = kw.get("utls_fp_overrides") or {}
            alpn_ov = kw.get("alpn_overrides") or {}
            fm_tcp = kw.get("finalmask_tcp")
            for rec in records:
                h = rec.canonical_hash
                if rp == 0:
                    if h == "fast1":
                        out.healthy_records.append(_mk_healthy_from_rec(rec, 85.0))
                        out.healthy_source_proxies.append(rec)
                    elif h == "poison1":
                        f = build_failure_record(rec, failure_stage=FailureStage.POISON_CONFIG.value, triage_reason="bad_cfg", attempts=1, last_error="poison")
                        out.hard_failures.append(f)
                        out.failed_source_proxies.append(rec)
                    else:
                        out.rescue_timeout_queue.append(rec)
                elif rp == 1:
                    if h == "t2_alt" and addr_ov.get(h) == ("10.0.0.33", None):
                        out.healthy_records.append(_mk_healthy_from_rec(rec, 140.0))
                        out.healthy_source_proxies.append(rec)
                    elif h == "t2_cf" and h in addr_ov:
                        out.healthy_records.append(_mk_healthy_from_rec(rec, 150.0))
                        out.healthy_source_proxies.append(rec)
                    else:
                        out.failed_source_proxies.append(rec)
                        out.hard_failures.append(build_failure_record(rec, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=2, last_error="timeout"))
                elif rp == 2:
                    if h == "t3_dpi" and h in utls_ov and alpn_ov.get(h) == "http/1.1" and fm_tcp is None:
                        out.healthy_records.append(_mk_healthy_from_rec(rec, 210.0))
                        out.healthy_source_proxies.append(rec)
                        out.post_checked_hashes.add(h)
                        out.post_check_result.passed_hashes.add(h)
                    else:
                        out.failed_source_proxies.append(rec)
                        out.hard_failures.append(build_failure_record(rec, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=3, last_error="timeout"))
            cb = kw.get("progress_callback")
            if cb:
                cb(len(records), len(records), len(out.healthy_records), len(out.rescue_timeout_queue), 50)
            return out

        async def measure_post_checks(self, healthy_proxies, *, upstream=None):
            res = SpeedCheckResult()
            for r in healthy_proxies:
                side_lane_verified.append(r.canonical_hash)
                res.passed_hashes.add(r.canonical_hash)
            return res

    engine = TieredCascadeEngine(cfg, _FakeScanner())  # type: ignore[arg-type]
    cf_eps = [CleanCfEndpoint(ip="104.16.1.1", port=443, latency_ms=40.0), CleanCfEndpoint(ip="104.16.2.2", port=443, latency_ms=45.0)]
    summary = await engine.run_cascade(
        [r_fast, r_poison, r_t2_alt, r_t2_cf, r_t3_dpi, r_dead_all],
        selected_dpi_profile=DEFAULT_DPI_PROFILES[0],
        clean_cf_endpoints=cf_eps,
        side_lane_post_check=True,
    )

    assert len(calls) == 3
    # poison1 MUST be HARD_DROPped in Tier 1 and NEVER re-scanned in Tier 2 or Tier 3
    assert "poison1" in calls[0]["hashes"]
    assert "poison1" not in calls[1]["hashes"] and "poison1" not in calls[2]["hashes"]
    # fast1 rescued in Tier 1 -> never in Tier 2/3
    assert "fast1" not in calls[1]["hashes"] and "fast1" not in calls[2]["hashes"]
    # Verify per-tier distinct parameters were passed to scan_records
    assert calls[0]["kw"]["timeout_sec"] < calls[1]["kw"]["timeout_sec"] < calls[2]["kw"]["timeout_sec"]
    assert calls[0]["kw"]["batch_size_override"] > calls[1]["kw"]["batch_size_override"] > calls[2]["kw"]["batch_size_override"]
    assert calls[0]["kw"]["xray_instances_override"] > calls[1]["kw"]["xray_instances_override"] > calls[2]["kw"]["xray_instances_override"]
    assert calls[0]["kw"]["handshake_timeout_sec_override"] < calls[1]["kw"]["handshake_timeout_sec_override"] < calls[2]["kw"]["handshake_timeout_sec_override"]
    # Side-lane verified fast1 (Tier 1) + t2_alt & t2_cf (Tier 2); t3_dpi was verified in-batch
    assert set(side_lane_verified) == {"fast1", "t2_alt", "t2_cf"}
    assert {h.canonical_hash for h in summary.healthy_records} == {"fast1", "t2_alt", "t2_cf", "t3_dpi"}
    assert {h for h in summary.post_checked_hashes} == {"fast1", "t2_alt", "t2_cf", "t3_dpi"}
    assert [r.canonical_hash for r in summary.remaining_failed_sources] == ["dead_all"]

    # 4b) Test SpilloverGuard abort forwarding unstarted_records from Tier 1 to Tier 2
    cfg_sp = AppConfig()
    cfg_sp.tier1_cooldown_sec = 0.0
    cfg_sp.tier2_cooldown_sec = 0.0
    cfg_sp.tiered_spillover_min_samples = 20
    cfg_sp.tiered_spillover_timeout_pct = 90.0
    recs_30 = [_mk_rec(f"sp{i}", ip=f"10.1.0.{i+1}") for i in range(30)]
    sp_calls: list[list[str]] = []

    class _SpillScanner:
        async def scan_records(self, records, **kw):
            sp_calls.append([r.canonical_hash for r in records])
            out = BatchScanOutput()
            cb = kw.get("progress_callback")
            stop_fn = kw.get("extra_stop_check")
            if kw.get("rescue_pass", 0) == 0:
                # Scan first 20 as timeouts, trigger SpilloverGuard, leave last 10 unstarted
                for idx, rec in enumerate(records):
                    if idx < 20:
                        out.rescue_timeout_queue.append(rec)
                        if cb:
                            cb(idx + 1, len(records), 0, idx + 1, 100)
                    else:
                        assert stop_fn is not None and stop_fn() is True, "SpilloverGuard should have tripped!"
                        out.unstarted_records.extend(records[idx:])
                        break
            else:
                # Tier 2 revives all 30!
                for rec in records:
                    out.healthy_records.append(_mk_healthy_from_rec(rec, 180.0))
                    out.healthy_source_proxies.append(rec)
            return out

    sp_engine = TieredCascadeEngine(cfg_sp, _SpillScanner())  # type: ignore[arg-type]
    sp_sum = await sp_engine.run_cascade(recs_30, side_lane_post_check=False)
    assert len(sp_sum.tier_reports) == 2
    assert sp_sum.tier_reports[0].spillover_tripped is True
    assert sp_sum.tier_reports[0].unstarted_spillover_count == 10
    assert len(sp_calls[1]) == 30, "All 20 timed-out + 10 unstarted spillover nodes MUST reach Tier 2!"
    assert len(sp_sum.healthy_records) == 30

    # 4c) Test Early-Stop target_healthy_check skips Tier 2 and Tier 3
    es_calls = 0

    class _EarlyStopScanner:
        async def scan_records(self, records, **kw):
            nonlocal es_calls
            es_calls += 1
            out = BatchScanOutput()
            out.healthy_records.append(_mk_healthy_from_rec(records[0], 50.0))
            out.healthy_source_proxies.append(records[0])
            out.rescue_timeout_queue.extend(records[1:])
            return out

    es_engine = TieredCascadeEngine(cfg, _EarlyStopScanner())  # type: ignore[arg-type]
    es_sum = await es_engine.run_cascade(
        [_mk_rec("e1"), _mk_rec("e2")],
        side_lane_post_check=False,
        target_healthy_check=lambda alive_cnt: alive_cnt >= 1,
    )
    assert es_calls == 1 and es_sum.tier_reports[-1].skipped_reason == "target_healthy_reached"
    print("[OK] 4 (TieredCascadeEngine: full 3-tier flow, zero HARD_DROP rescan, Side-Lane 64KB, Spillover & Early-Stop) PASSED!")


def test_5_handshake_override_cli_settings_registry_and_web_ui() -> None:
    # 5a) HealthScanner._compute_xray_handshake_sec honors explicit override
    hs_dummy = object.__new__(HealthScanner)
    hs_dummy._config = AppConfig()
    assert hs_dummy._compute_xray_handshake_sec(
        timeout_sec=2.2, rescue_pass=0, upstream=None, finalmask_tcp=None, finalmask_udp=None, handshake_timeout_sec_override=2
    ) == 2
    assert hs_dummy._compute_xray_handshake_sec(
        timeout_sec=9.5, rescue_pass=2, upstream=None, finalmask_tcp=None, finalmask_udp=None, handshake_timeout_sec_override=10
    ) == 10

    # 5b) All 26 v88 fields registered in valid groups in ADVANCED_SPECS_BY_KEY
    valid_groups = {gid for gid, _ in ADVANCED_CONFIG_GROUPS}
    v88_keys = (
        "enable_tiered_funnel", "tiered_funnel_mode",
        "tiered_spillover_min_samples", "tiered_spillover_timeout_pct",
        "tier1_tcp_timeout_sec", "tier1_probe_timeout_sec", "tier1_xray_instances", "tier1_singbox_instances", "tier1_batch_size", "tier1_aimd_max", "tier1_cooldown_sec",
        "tier2_tcp_timeout_sec", "tier2_probe_timeout_sec", "tier2_xray_instances", "tier2_singbox_instances", "tier2_batch_size", "tier2_aimd_max", "tier2_cooldown_sec",
        "tier3_tcp_timeout_sec", "tier3_probe_timeout_sec", "tier3_xray_instances", "tier3_singbox_instances", "tier3_batch_size", "tier3_aimd_max", "tier3_max_candidates", "tier3_max_duration_sec",
    )
    for k in v88_keys:
        assert k in ADVANCED_SPECS_BY_KEY, f"Missing v88 field in registry: {k}"
        assert ADVANCED_SPECS_BY_KEY[k].group in valid_groups, f"Invalid group for {k}: {ADVANCED_SPECS_BY_KEY[k].group}"

    # 5c) SettingsStore + web_server._settings_to_cli_namespace + main._build_config round-trip
    import main as main_mod
    from web_server import _settings_to_cli_namespace

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        st = SettingsStore(project_root=td_p)
        saved = st.save({
            "enable_tiered_funnel": True,
            "tiered_funnel_mode": "fast",
            "tier1_probe_timeout_sec": 2.0,
            "tier1_batch_size": 28,
            "tier2_xray_instances": 12,
            "tier3_max_candidates": 500,
        }, sync_dotenv=False)
        ns = _settings_to_cli_namespace(saved, td_p)
        assert ns.no_tiered_funnel is False and ns.tiered_mode == "fast"
        cfg_built, _ = main_mod._build_config(ns)
        assert cfg_built.enable_tiered_funnel is True
        assert cfg_built.tiered_funnel_mode == "fast"
        assert cfg_built.tier1_probe_timeout_sec == 2.0
        assert cfg_built.tier1_batch_size == 28
        assert cfg_built.tier2_xray_instances == 12
        assert cfg_built.tier3_max_candidates == 500

        # --no-tiered-funnel disables it cleanly
        ns.no_tiered_funnel = True
        cfg_off, _ = main_mod._build_config(ns)
        assert cfg_off.enable_tiered_funnel is False

    # 5d) web/index.html v88 UI IDs & live parallel tracks & zero duplicate IDs
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for must_id in (
        "cfg_enable_tiered_funnel", "cfg_tiered_funnel_mode",
        "cfg_tier1_probe_timeout_sec", "cfg_tier1_xray_instances", "cfg_tier1_batch_size", "cfg_tier1_aimd_max",
        "cfg_tier2_probe_timeout_sec", "cfg_tier2_xray_instances", "cfg_tier2_batch_size", "cfg_tier2_aimd_max",
        "cfg_tier3_probe_timeout_sec", "cfg_tier3_xray_instances", "cfg_tier3_batch_size", "cfg_tier3_aimd_max",
        "cfg_tier3_max_candidates", "cfg_tier3_max_duration_sec",
    ):
        assert must_id in set(ids), f"Missing v88 UI ID: {must_id}"
    for trk in ("tier1_ultrafast", "tier2_fast", "tier3_normal"):
        assert trk in html, f"Missing live parallel track {trk} in web/index.html"
    print("[OK] 5 (Handshake override, 26 registry specs, SettingsStore/CLI/Web round-trip & UI integrity) PASSED!")


def main() -> None:
    test_1_tier_plan_matrix_desktop_android_and_bounds()
    test_2_three_way_triage_and_spillover_guard()
    test_3_prioritize_escalation_candidates()
    asyncio.run(test_4_cascade_engine_full_flow_sidelane_and_spillover())
    test_5_handshake_override_cli_settings_registry_and_web_ui()
    print("\n[ALL PASS] v88 Three-Tier Cascade Funnel (Ultra-Fast -> Fast -> Normal) Test Suite PASSED!")


if __name__ == "__main__":
    main()
