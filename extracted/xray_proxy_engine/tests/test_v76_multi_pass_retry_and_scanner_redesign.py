"""Comprehensive v76 Multi-Pass Failed-Proxy Retry & First-Pass Target Failover Test Suite:
1) is_failure_retryable() smart permanent vs transient filter + build_retry_wave_plan() progressive backoff
2) MultiPassRetryEngine.run_waves(): multi-wave recovery, DNS resolved_ips rotation, uTLS rotation on Wave 2+, permanent-fail skipping, early-stop
3) IpProber.probe_proxy() Pass-1 target failover on transient connection_reset/eof (eliminates single-target false negatives)
4) End-to-end run_branch_iran_funnel() integration: stage_failed_retry revives failed proxy, removes stale scan_failures row, updates stats & ScanEventBus
5) Web UI & CLI settings round-trip (POST /api/settings -> _settings_to_cli_namespace -> _build_config) + web/index.html v76 controls
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanRoute,
    ScanRunStats,
    TransportLayer,
    TriageClass,
    build_failure_record,
)
from pipeline.context import PipelineDeps, ScanContext
from pipeline.events import ScanEventBus
from pipeline.stages import run_branch_iran_funnel
from scanner.health_scanner import BatchScanOutput
from scanner.ip_prober import IpProber
from scanner.multi_pass_retry import (
    MultiPassRetryEngine,
    build_retry_wave_plan,
    is_failure_retryable,
)
from storage.checkpoint import CheckpointManager, CheckpointState
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.auto_tuner import AutoTuner
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer, _settings_to_cli_namespace


def _mk_rec(
    h: str,
    *,
    host: str = "node.example.com",
    ip: str = "8.8.8.8",
    ips: tuple[str, ...] = ("8.8.8.8", "8.8.4.4", "1.1.1.1"),
    security: str = "tls",
    tcp_ms: float | None = 35.0,
) -> ProxyRecord:
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=f"vless://11111111-2222-3333-4444-555555555555@{host}:443?security={security}&sni={host}#{h}",
        protocol="vless",
        remark=h,
        server_host=host,
        server_port=443,
        transport="tcp",
        security=security,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="all.json",
        resolved_ip=ip,
        resolved_ips=ips,
        tcp_ms=tcp_ms,
    )


def _mk_healthy(rec: ProxyRecord, *, rescue_pass: int = 11, ping_ms: float = 88.0) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=rec.canonical_hash,
        raw_uri=rec.raw_uri,
        working_uri=rec.raw_uri,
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
        exit_ipv4="93.184.216.34",
        country_code="DE",
        colo="FRA",
        tcp_ms=rec.tcp_ms,
        ping_ms=ping_ms,
        warm_ping_ms=None,
        probe_source="http://t1.local/cdn-cgi/trace",
        rescue_pass=rescue_pass,
        scan_route=ScanRoute.IRAN.value,
    )


def test_1_retryability_filter_and_wave_plan() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 76
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    r = _mk_rec("r1")
    # Permanent failures -> False
    for st, tr, err in (
        (FailureStage.POISON_CONFIG.value, "xray_rejected", "bad config"),
        (FailureStage.PARSE.value, "invalid_port", "bad port"),
        (FailureStage.DNS.value, "nxdomain", "no such host"),
        (FailureStage.TRIAGE_HARD.value, "host_ip_leak", "host_ip_leak"),
        (FailureStage.TRIAGE_HARD.value, "http_407", "proxy_auth_failed"),
        (FailureStage.TCP_PRECHECK.value, "tcp_refused", "connection_refused"),
    ):
        f = build_failure_record(r, failure_stage=st, triage_reason=tr, attempts=1, last_error=err)
        assert is_failure_retryable(f, r) is False, f"Permanent failure wrongly marked retryable: {st}/{tr}"

    # Transient failures -> True
    for st, tr, err in (
        (FailureStage.RESCUE_TIMEOUT.value, "ambiguous_timeout", "timeout"),
        (FailureStage.TRIAGE_HARD.value, "hard_protocol_or_auth_fail", "core_http_502"),
        (FailureStage.CERT_ERROR.value, "cert_rescue_failed", "eof"),
        (FailureStage.UPSTREAM_FAILED.value, "ambiguous_timeout", "connection_reset"),
        (FailureStage.TCP_PRECHECK.value, "tcp_timeout", "timeout"),
    ):
        f = build_failure_record(r, failure_stage=st, triage_reason=tr, attempts=1, last_error=err)
        assert is_failure_retryable(f, r) is True, f"Transient failure wrongly skipped: {st}/{tr}"
    assert is_failure_retryable(None, r) is True

    # Wave plan progression: cooldown & timeout grow, max_concurrency shrinks, uTLS rotates on Wave 2+
    cfg = AppConfig()
    cfg.failed_retry_cooldown_sec = 2.0
    p1 = build_retry_wave_plan(1, 3, cfg)
    p2 = build_retry_wave_plan(2, 3, cfg)
    p3 = build_retry_wave_plan(3, 3, cfg)
    assert p1.cooldown_sec < p2.cooldown_sec < p3.cooldown_sec
    assert p1.timeout_sec < p2.timeout_sec <= p3.timeout_sec
    assert p1.max_concurrency > p2.max_concurrency >= p3.max_concurrency
    assert p1.rotate_dns_ip is True and p1.rotate_utls is False and p2.rotate_utls is True and p3.rotate_utls is True
    print("[OK] 1 (is_failure_retryable smart filter + build_retry_wave_plan progression) PASSED!")


async def test_2_multi_pass_retry_waves_ip_and_utls_rotation() -> None:
    cfg = AppConfig()
    cfg.failed_retry_passes = 3
    cfg.failed_retry_cooldown_sec = 0.0
    cfg.failed_retry_rotate_ip = True
    cfg.failed_retry_rotate_utls = True

    r_w1 = _mk_rec("rec_w1", ips=("8.8.8.8", "8.8.4.4"), tcp_ms=20.0)
    r_w2 = _mk_rec("rec_w2", ips=("9.9.9.9", "9.9.9.10", "9.9.9.11"), tcp_ms=40.0)
    r_dead = _mk_rec("rec_dead", ips=("1.1.1.1",), tcp_ms=60.0)
    r_poison = _mk_rec("rec_poison", tcp_ms=10.0)
    r_leak = _mk_rec("rec_leak", tcp_ms=12.0)

    failures_map = {
        "rec_w1": build_failure_record(r_w1, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=2, last_error="timeout"),
        "rec_w2": build_failure_record(r_w2, failure_stage=FailureStage.TRIAGE_HARD.value, triage_reason="hard_protocol_or_auth_fail", attempts=1, last_error="core_http_502"),
        "rec_dead": build_failure_record(r_dead, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=2, last_error="eof"),
        "rec_poison": build_failure_record(r_poison, failure_stage=FailureStage.POISON_CONFIG.value, triage_reason="xray_rejected", attempts=1, last_error="poison"),
        "rec_leak": build_failure_record(r_leak, failure_stage=FailureStage.TRIAGE_HARD.value, triage_reason="host_ip_leak", attempts=1, last_error="host_ip_leak"),
    }

    calls: list[dict] = []

    class _SpyScanner:
        async def scan_records(self, records, **kw):
            w_idx = kw["rescue_pass"] - 10
            addr_ov = kw.get("address_overrides") or {}
            utls_ov = kw.get("utls_fp_overrides") or {}
            calls.append({
                "wave": w_idx,
                "hashes": [r.canonical_hash for r in records],
                "addr_ov": dict(addr_ov),
                "utls_ov": dict(utls_ov),
                "timeout": kw["timeout_sec"],
            })
            out = BatchScanOutput()
            for r in records:
                # rec_w1 revives on Wave 1 when rotated to 8.8.4.4
                if r.canonical_hash == "rec_w1" and w_idx == 1 and addr_ov.get("rec_w1") == ("8.8.4.4", None):
                    out.healthy_records.append(_mk_healthy(r, rescue_pass=11))
                    out.healthy_source_proxies.append(r)
                # rec_w2 revives on Wave 2 when rotated to 9.9.9.11 + uTLS fingerprint rotated
                elif r.canonical_hash == "rec_w2" and w_idx == 2 and addr_ov.get("rec_w2") == ("9.9.9.11", None) and "rec_w2" in utls_ov:
                    out.healthy_records.append(_mk_healthy(r, rescue_pass=12))
                    out.healthy_source_proxies.append(r)
                else:
                    out.failed_source_proxies.append(r)
                    out.hard_failures.append(
                        build_failure_record(r, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=w_idx + 2, last_error="timeout")
                    )
            return out

    eng = MultiPassRetryEngine(cfg, _SpyScanner())  # type: ignore[arg-type]
    summary = await eng.run_waves(
        [r_dead, r_w2, r_w1, r_poison, r_leak],
        failures_by_hash=failures_map,
        scan_route=ScanRoute.IRAN.value,
    )

    assert summary.skipped_permanent_count == 2
    assert summary.total_candidates_in == 3
    assert summary.waves_executed == 3
    assert {h.canonical_hash for h in summary.rescued_healthy} == {"rec_w1", "rec_w2"}
    assert [r.canonical_hash for r in summary.remaining_failed_sources] == ["rec_dead"]
    # Permanent failures never scanned
    for c in calls:
        assert "rec_poison" not in c["hashes"] and "rec_leak" not in c["hashes"]
    # Wave 1 ordered by tcp_ms (rec_w1=20 < rec_w2=40 < rec_dead=60)
    assert calls[0]["hashes"] == ["rec_w1", "rec_w2", "rec_dead"]
    assert isinstance(calls[0]["utls_ov"], dict)  # v79 Cold-Start nodes (tcp<=200ms) rotate uTLS in Wave 1
    assert calls[1]["hashes"] == ["rec_w2", "rec_dead"] and "rec_w2" in calls[1]["utls_ov"]
    assert r_w1.resolved_ip == "8.8.4.4" and r_w1.runtime_address_override == ("8.8.4.4", None)
    assert r_w2.resolved_ip == "9.9.9.11" and bool(r_w2.runtime_utls_fp)
    print("[OK] 2 (MultiPassRetryEngine waves: DNS IP rotation, Wave 2+ uTLS rotation & permanent skip) PASSED!")


async def test_3_ip_prober_pass1_target_failover() -> None:
    cfg = AppConfig()
    cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
    cfg.fast_probe_urls = ("http://t2.local/",)
    cfg.connectivity_204_urls = ()
    prober = IpProber(cfg)

    seen_urls: list[str] = []

    async def _mock_reset_then_ok(*, port, auth_header, target, timeout_sec):
        seen_urls.append(target.url)
        if len(seen_urls) == 1:
            return 0, b"", 40.0, "connection_reset", None, False
        return 200, b"93.184.216.34\n", 95.0, "", None, True

    prober._dispatch_request = _mock_reset_then_ok  # type: ignore[method-assign]
    out = await prober.probe_proxy(port=21000, username="u", password="p", record=_mk_rec("fo1"), timeout_sec=4.0, use_rescue_targets=False)
    assert out.triage == TriageClass.ALIVE and out.exit_ipv4 == "93.184.216.34"
    assert len(seen_urls) == 2, f"Expected immediate Pass-1 failover to 2nd target, got {seen_urls}"

    # Hard error (proxy_auth_failed) must NOT waste target 2
    seen_urls.clear()

    async def _mock_auth_fail(*, port, auth_header, target, timeout_sec):
        seen_urls.append(target.url)
        return 407, b"", 10.0, "proxy_auth_failed", None, False

    prober._dispatch_request = _mock_auth_fail  # type: ignore[method-assign]
    out_h = await prober.probe_proxy(port=21000, username="u", password="p", record=_mk_rec("fo2"), timeout_sec=4.0, use_rescue_targets=False)
    assert out_h.triage == TriageClass.HARD_FAIL and len(seen_urls) == 1
    print("[OK] 3 (IpProber Pass-1 target failover on transient connection_reset + instant stop on 407) PASSED!")


async def test_4_pipeline_branch_b_multi_pass_stage_integration() -> None:
    class _DummyConsole:
        def print(self, *a, **kw): pass

    class _DummyProg:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def add_task(self, *a, **kw): return 1
        def update(self, *a, **kw): pass

    class _DummyDash:
        console = _DummyConsole()
        def create_progress(self): return _DummyProg()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "v76.db"
        cfg.checkpoint_file = td_p / ".cp.json"
        cfg.enable_clean_cf_revival = False
        cfg.enable_finalmask_rescue = False
        cfg.failed_retry_passes = 2
        cfg.failed_retry_cooldown_sec = 0.0

        db = SQLiteManager(cfg)
        await db.initialize()
        rid = await db.start_run("in.txt", "a.json", "26", "1.14")

        rec_flaky = _mk_rec("flaky_ok", ips=("8.8.8.8", "8.8.4.4", "1.1.1.1"))
        fail_l1 = build_failure_record(
            rec_flaky, failure_stage=FailureStage.RESCUE_TIMEOUT.value, triage_reason="ambiguous_timeout", attempts=2, last_error="timeout"
        )
        await db.add_failures_bulk([fail_l1])
        await db.flush_all()

        class _Wave2ReviveScanner:
            def __init__(self) -> None:
                self.wave_calls = 0

            async def scan_records(self, records, **kw):
                self.wave_calls += 1
                out = BatchScanOutput()
                for r in records:
                    if self.wave_calls == 2:
                        h_rec = _mk_healthy(r, rescue_pass=12, ping_ms=72.0)
                        await db.add_healthy(h_rec)
                        await db.flush_all()
                        out.healthy_records.append(h_rec)
                        out.healthy_source_proxies.append(r)
                    else:
                        out.failed_source_proxies.append(r)
                        out.hard_failures.append(fail_l1)
                return out

        bus = ScanEventBus()
        cp_state = CheckpointState(run_id=rid, input_signature="sig76")
        cp_state.mark_stage_done("stage3_tcp_l1")
        cp_state.mark_stage_done("stage_l1_rescue")
        cp_state.failed_source_hashes = ["flaky_ok"]

        deps = PipelineDeps(
            build_config=lambda a: (cfg, None), dashboard_cls=_DummyDash,
            xray_runner_cls=object, singbox_runner_cls=object, rescue_engine_cls=object,
            detect_core_versions=lambda c: ("", ""), detect_host_public_ips=lambda *a, **k: None,
            parse_and_export_single_json=lambda *a, **k: None, run_isp_preflight=lambda *a, **k: None,
            find_clean_cloudflare_ips=lambda *a, **k: None, run_dns_precheck=lambda *a, **k: None,
        )
        ctx = ScanContext(
            args=argparse.Namespace(stage="all"), config=cfg, upstream=None, dashboard=_DummyDash(),
            deps=deps, db=db, checkpoint_mgr=CheckpointManager(cfg.checkpoint_file),
            auto_tuner=AutoTuner(cfg, enabled=False), input_source_label="in.txt",
            xray_ver="26", sb_ver="1.14", input_sig="sig76", event_bus=bus,
            cp_state=cp_state, stats=ScanRunStats(run_id=rid),
        )
        ctx.run_id = rid
        ctx.active_records = [rec_flaky]
        ctx.dns_passed_records = [rec_flaky]
        ctx.records_by_hash = {"flaky_ok": rec_flaky}
        ctx.pending_fail_records_by_hash = {"flaky_ok": fail_l1}
        spy_sc = _Wave2ReviveScanner()
        ctx.scanner = spy_sc  # type: ignore[assignment]

        await run_branch_iran_funnel(ctx)
        await db.close()

        assert spy_sc.wave_calls == 2
        assert ctx.stats.multi_pass_rescued_count == 1 and ctx.stats.iran_healthy_count == 1
        assert len(ctx.all_healthy) == 1 and ctx.all_healthy[0].canonical_hash == "flaky_ok"
        assert cp_state.has_stage("stage_failed_retry")

        conn = sqlite3.connect(str(cfg.db_path))
        h_cnt = conn.execute("SELECT COUNT(*) FROM healthy_proxies WHERE canonical_hash='flaky_ok'").fetchone()[0]
        f_cnt = conn.execute("SELECT COUNT(*) FROM scan_failures WHERE canonical_hash='flaky_ok'").fetchone()[0]
        conn.close()
        assert h_cnt == 1 and f_cnt == 0, f"Expected revived proxy in healthy_proxies & removed from scan_failures: h={h_cnt}, f={f_cnt}"

        snap = bus.get_snapshot()
        assert "stage_failed_retry" in snap["stage_ledger"]
        assert "failed_retry" in snap["tracks"] and snap["tracks"]["failed_retry"]["status"] == "done"
    print("[OK] 4 (End-to-end run_branch_iran_funnel stage_failed_retry revival + DB cleanup + EventBus) PASSED!")


async def test_5_web_settings_roundtrip_and_ui_tokens() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
            try:
                patch = orjson.dumps({
                    "failed_retry_passes": 4,
                    "failed_retry_cooldown_sec": 1.5,
                    "failed_retry_rotate_ip": False,
                    "failed_retry_rotate_utls": True,
                })
                w.write(
                    f"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(patch)}\r\nConnection: close\r\n\r\n".encode("ascii") + patch
                )
                await w.drain()
                resp = await r.read()
                hdr, _, b = resp.partition(b"\r\n\r\n")
                assert int(hdr.split(b" ", 2)[1]) == 200 and orjson.loads(b)["ok"] is True
            finally:
                w.close()

            loaded = store.load()
            ns = _settings_to_cli_namespace(loaded, td_p)
            built, _ = main_mod._build_config(ns)
            assert built.failed_retry_passes == 4
            assert built.failed_retry_cooldown_sec == 1.5
            assert built.failed_retry_rotate_ip is False
            assert built.failed_retry_rotate_utls is True
        finally:
            await srv.stop()

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    dups = [k for k, v in collections.Counter(re.findall(r'\bid=["\']([^"\']+)["\']', html)).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        "stage_failed_retry",
        'id="cfg_failed_retry_passes"',
        'id="cfg_failed_retry_cooldown_sec"',
        'id="cfg_failed_retry_rotate_ip"',
        'id="cfg_failed_retry_rotate_utls"',
        "--failed-retry-passes",
    ):
        assert tok in html, f"Missing v76 UI token: {tok}"
    print("[OK] 5 (Web API -> AppConfig round-trip + web/index.html v76 Multi-Pass Retry controls) PASSED!")


def main() -> None:
    test_1_retryability_filter_and_wave_plan()
    asyncio.run(test_2_multi_pass_retry_waves_ip_and_utls_rotation())
    asyncio.run(test_3_ip_prober_pass1_target_failover())
    asyncio.run(test_4_pipeline_branch_b_multi_pass_stage_integration())
    asyncio.run(test_5_web_settings_roundtrip_and_ui_tokens())
    print("\n[ALL PASS] v76 Multi-Pass Failed-Proxy Retry & Scanner Redesign Suite PASSED!")


if __name__ == "__main__":
    main()
