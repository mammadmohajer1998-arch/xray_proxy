"""Regression test suite for xray_proxy_engine v30 audit fixes.
Covers: BUG-01 (RFC 8484 DoH + bootstrap), BUG-02/08 (multi-limiter + unified AIMD/AutoTuner),
BUG-05/06 (v2rayN raw_proxy vs sing-box strict JSON + .meta.json + stale cleanup + resume dedup),
BUG-09 (Tier 0 preserve_order), and RISK-01 (async streaming checkpoint save).
"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=False)

from config import AppConfig
from cores.batch_builder import _build_singbox_doh_dns, _format_xray_doh_servers
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.scheduler import interleave_anti_hammering
from storage.checkpoint import CheckpointManager, CheckpointState
from storage.live_exporter import LiveExporter, build_meta_json_path
from utils.auto_tuner import AutoTuner, SystemSnapshot


def test_bug01_doh_rfc8484_and_bootstrap() -> None:
    urls = (
        "https://dns.google/resolve",
        "https://1.1.1.1/dns-query",
        "https://dns.alidns.com/resolve",
    )
    xr_srvs, xr_hosts = _format_xray_doh_servers(urls)
    assert all("/resolve" not in s for s in xr_srvs), f"Found /resolve in Xray DoH: {xr_srvs}"
    assert "https+local://dns.google/dns-query" in xr_srvs
    assert xr_hosts.get("dns.google") == "8.8.8.8"
    assert xr_hosts.get("dns.alidns.com") == "223.5.5.5"

    sb_dns = _build_singbox_doh_dns(urls)
    for srv in sb_dns["servers"]:
        assert srv["path"] == "/dns-query", f"Bad sing-box DoH path: {srv}"
        sni = srv["tls"].get("server_name", "")
        assert sni != "1.1.1.1" and sni != "8.8.8.8", f"Raw IP in sing-box TLS SNI: {srv}"
    print("[OK] BUG-01 (RFC 8484 /dns-query + Xray bootstrap hosts + valid sing-box SNI) PASSED!")


async def test_bug02_bug08_multilimiter_and_unified_cap() -> None:
    cfg = AppConfig()
    cfg.aimd_initial_concurrency = 200
    cfg.aimd_min_concurrency = 40
    cfg.aimd_max_concurrency = 300
    snap_hot = SystemSnapshot(cpu_pct=92.0, ram_pct=88.0, ram_avail_mb=1024.0, net_kbps=5000.0, net_link_mbps=100.0, net_util_pct=40.0, cpu_cores=8)
    at = AutoTuner(cfg, enabled=True, sampler_fn=lambda: snap_hot)
    lim1 = AdaptiveConcurrencyLimiter(180, 40, 300)
    lim2 = AdaptiveConcurrencyLimiter(180, 40, 300)

    at.register_limiter(lim1)
    at.register_limiter(lim2)
    # Unregistering lim1 must NOT detach lim2
    at.unregister_limiter(lim1)
    ev = await at.step_once(loop_lag_ms=10.0, now=50.0)
    assert ev.action == "down"
    assert lim2.current_limit == at.params.probe_concurrency
    assert lim1.current_limit == 180

    # Hold action must NOT overwrite AIMD local congestion backoff
    await lim2.record_local_congestion()
    backed_off = lim2.current_limit
    await lim2.apply_auto_tune_target(250, action="hold")
    assert lim2.current_limit == backed_off
    print("[OK] BUG-02 & BUG-08 (Multi-limiter registry + unified AutoTuner/AIMD cap) PASSED!")


async def test_bug05_bug06_live_exporter_v2rayn_vs_singbox_and_clean() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        live_dir = td_p / "live_proxies"
        live_dir.mkdir(parents=True, exist_ok=True)
        stale_file = live_dir / "Iran_DE_0050ms_vless_xray_deadbeef00.json"
        stale_file.write_text("{}", encoding="utf-8")

        le = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", append=False, live_json_dir=live_dir)
        le.open()
        assert not stale_file.exists(), "Stale JSON was not cleaned on fresh run!"

        rec_xr = HealthyProxyRecord(
            canonical_hash="1111222233334444", raw_uri="vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#XR",
            working_uri="vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#DE", protocol="vless", remark="DE",
            server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443, transport="tcp", security="tls",
            allow_insecure=False, core_engine="xray", json_filename="all.json", outbound_tag="p_1",
            exit_ipv4="8.8.4.4", country_code="DE", country_name="Germany", colo="FRA", tcp_ms=20.0, ping_ms=100.0,
            warm_ping_ms=None, probe_source="t", rescue_pass=0, scan_route=ScanRoute.IRAN.value,
        )
        rec_sb = HealthyProxyRecord(
            canonical_hash="5555666677778888", raw_uri="tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:443#SB",
            working_uri="tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:443#NL", protocol="tuic", remark="NL",
            server_host="1.2.3.4", resolved_ip="1.2.3.4", server_port=443, transport="quic", security="tls",
            allow_insecure=False, core_engine="singbox", json_filename="all.json", outbound_tag="p_2",
            exit_ipv4="1.2.3.9", country_code="NL", country_name="Netherlands", colo="AMS", tcp_ms=None, ping_ms=120.0,
            warm_ping_ms=None, probe_source="t", rescue_pass=0, scan_route=ScanRoute.IRAN.value,
        )
        await le.write(rec_xr, outbound={"tag": "p_1", "protocol": "vless"})
        await le.write(rec_sb, outbound={"tag": "p_2", "type": "tuic"})
        le.close()

        p_xr = le.predict_json_path(rec_xr)
        p_sb = le.predict_json_path(rec_sb)
        assert p_xr is not None and p_xr.exists()
        assert p_sb is not None and p_sb.exists()
        p_sb_meta = build_meta_json_path(p_sb)
        assert p_sb_meta.exists()

        # Xray/v2rayN has raw_proxy inside JSON; no .meta.json
        assert "raw_proxy" in json.loads(p_xr.read_text(encoding="utf-8"))
        assert not build_meta_json_path(p_xr).exists()

        # sing-box has NO raw_proxy in config JSON; raw_proxy is in .meta.json
        sb_doc = json.loads(p_sb.read_text(encoding="utf-8"))
        assert set(sb_doc.keys()) == {"log", "inbounds", "outbounds", "route"}
        assert json.loads(p_sb_meta.read_text(encoding="utf-8"))["raw_proxy"] == rec_sb.raw_uri

        # Resume (append=True) with updated ping must replace old file without leaving duplicates
        le2 = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", append=True, live_json_dir=live_dir)
        le2.open()
        rec_sb.ping_ms = 85.0
        await le2.write(rec_sb, outbound={"tag": "p_2", "type": "tuic"})
        le2.close()
        sb_cfgs = [p for p in live_dir.glob("*_singbox_*.json") if not p.name.endswith(".meta.json")]
        sb_metas = list(live_dir.glob("*_singbox_*.meta.json"))
        assert len(sb_cfgs) == 1 and len(sb_metas) == 1, f"Duplicate sing-box files on resume: {sb_cfgs} / {sb_metas}"
    print("[OK] BUG-05 & BUG-06 (v2rayN raw_proxy, sing-box strict+.meta.json, stale cleanup, resume dedup) PASSED!")


def test_bug09_tier0_preserve_order() -> None:
    recs = [
        ProxyRecord(
            canonical_hash=f"h{i}", raw_uri=f"vless://u@1.1.{i}.1:443", protocol="vless", remark=f"r{i}",
            server_host=f"1.1.{i}.1", server_port=443, transport="tcp", security="tls",
            transport_layer=TransportLayer.TCP, allow_insecure=False, core_engine=CoreEngine.XRAY,
            outbound_tag=f"p_{i}", json_filename="a.json", resolved_ip=f"1.1.{i}.1", tcp_ms=50.0, history_tier=0,
        )
        for i in range(6)
    ]
    out = interleave_anti_hammering(recs, seed=42, preserve_order=True)
    assert [r.canonical_hash for r in out] == [f"h{i}" for i in range(6)]
    print("[OK] BUG-09 (Tier 0 preserve_order in interleave_anti_hammering) PASSED!")


async def test_risk01_async_streaming_checkpoint() -> None:
    with tempfile.TemporaryDirectory() as td:
        cp_path = Path(td) / ".scan_checkpoint.json"
        mgr = CheckpointManager(cp_path)
        st = CheckpointState(run_id=7, input_signature="sig_v30")
        rec = ProxyRecord(
            canonical_hash="abc123", raw_uri="vless://u@8.8.8.8:443", protocol="vless", remark="ok",
            server_host="8.8.8.8", server_port=443, transport="tcp", security="tls",
            transport_layer=TransportLayer.TCP, allow_insecure=False, core_engine=CoreEngine.XRAY,
            outbound_tag="p_abc", json_filename="all.json",
        )
        await mgr.save_all_async(st, records=[rec], pending_failures={})
        assert cp_path.exists()
        assert mgr.meta_path.exists()
    print("[OK] RISK-01 (Async streaming Checkpoint save) PASSED!")


def main() -> None:
    test_bug01_doh_rfc8484_and_bootstrap()
    asyncio.run(test_bug02_bug08_multilimiter_and_unified_cap())
    asyncio.run(test_bug05_bug06_live_exporter_v2rayn_vs_singbox_and_clean())
    test_bug09_tier0_preserve_order()
    asyncio.run(test_risk01_async_streaming_checkpoint())
    print("\n[ALL PASS] v30 audit regression suite PASSED!")


if __name__ == "__main__":
    main()
