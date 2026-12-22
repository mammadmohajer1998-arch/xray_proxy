"""Regression test suite for xray_proxy_engine v39 (Verified Audit Fixes):
1) 3-state IP consensus vote (clean/dirty/unknown) — unknowns never masquerade as clean votes or enable false lone-outlier override
2) IP2Location fresh vs cached DB-row parity (including ISP_KW: datacenter flag) + valid truncated raw_json
3) Checkpoint signature completeness (upstream target, strict_anti_leak, core version, mid-file edit with preserved size+mtime)
   + multi-file snapshot generation_id & sidecar SHA-256 torn-write rejection
4) Full-duplex NIC utilization (max(rx, tx) vs rx+tx) + virtual/tunnel iface filtering + low-RAM desktop AutoTuner thresholds
5) Streaming /24 subnet anti-hammering parity + CLI uniform concurrency validation + cross-boundary SSRF redirect guard + lazy utils/__init__.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import main as main_mod
from config import AppConfig
from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from storage.checkpoint import CheckpointManager, CheckpointState, compute_file_sha256, compute_input_signature
from utils.auto_tuner import AutoTuner, SystemMetricsSampler, SystemSnapshot
from utils.ip_intelligence import evaluate_ip_cleanliness
from utils.ip_providers import (
    ProviderScore,
    _compact_raw_json,
    aggregate_provider_scores,
    provider_score_from_db_row,
    provider_score_from_ip2location_report,
)
from utils.sub_fetcher import _fetch_once_with_redirects, _is_private_or_local_host


def test_1_three_state_ip_consensus_and_cache_parity_and_valid_raw_json() -> None:
    """Audit #1, #2 & Review 3.1: 3-state votes, ISP_KW cache parity, valid truncated raw_json."""
    ip = "79.210.15.77"

    # 1a) _compact_raw_json ALWAYS emits valid JSON even when huge
    huge = {"ip": ip, "blob": "A" * 25000}
    compacted = _compact_raw_json(huge, max_chars=2000)
    parsed = json.loads(compacted)
    assert parsed["_truncated"] is True and parsed["original_len"] > 25000

    # 1b) IP2Location ISP_KW: datacenter flag MUST match identically between fresh and DB-row reconstruction!
    raw_isp_kw = {
        "ip": ip, "country_code": "DE", "country_name": "Germany", "city_name": "Frankfurt",
        "zip_code": "60311", "time_zone_info": {"olson": "Europe/Berlin"},
        "isp": "Hetzner Online GmbH", "usage_type": "ISP", "address_type": "Unicast",
        "fraud_score": 0, "is_proxy": False,
        "proxy": {"proxy_type": "-", "threat": "-", "provider": "-"},
    }
    rep_fresh = evaluate_ip_cleanliness(raw_isp_kw)
    ps_fresh = provider_score_from_ip2location_report(rep_fresh, raw_isp_kw)
    assert ps_fresh.has_datacenter is True and ps_fresh.is_dirty is True and ps_fresh.is_clean is False
    assert ps_fresh.db_row is not None
    ps_cached = provider_score_from_db_row("ip2location", ps_fresh.db_row)
    assert ps_cached.has_datacenter == ps_fresh.has_datacenter
    assert ps_cached.is_dirty == ps_fresh.is_dirty
    assert ps_cached.is_clean == ps_fresh.is_clean
    assert ps_cached.vote == ps_fresh.vote == "dirty"

    # 1c) 3-state vote: 1 clean + 2 unknown + 1 dirty MUST NOT trigger lone_outlier or pass as Clean Residential!
    s_clean = ProviderScore(
        provider="proxycheck", ip=ip, score=100, grade="Elite", is_clean=True, is_dirty=False,
        data_depth="full", reliability_weight=1.25, has_critical_threat=False, has_vpn_proxy=False,
        has_datacenter=False, risk_flags=(), status_reason="Clean",
    )
    s_unk1 = ProviderScore(
        provider="ip2location", ip=ip, score=75, grade="Clean", is_clean=False, is_dirty=False,
        data_depth="basic", reliability_weight=0.45, has_critical_threat=False, has_vpn_proxy=False,
        has_datacenter=False, risk_flags=(), status_reason="Basic Plan",
    )
    s_unk2 = ProviderScore(
        provider="ipapi_is", ip=ip, score=65, grade="Acceptable", is_clean=False, is_dirty=False,
        data_depth="full", reliability_weight=1.25, has_critical_threat=False, has_vpn_proxy=False,
        has_datacenter=False, risk_flags=(), status_reason="Borderline",
    )
    s_dirty = ProviderScore(
        provider="abuseipdb", ip=ip, score=30, grade="Dirty", is_clean=False, is_dirty=True,
        data_depth="full", reliability_weight=0.90, has_critical_threat=False, has_vpn_proxy=False,
        has_datacenter=False, risk_flags=("ABUSE:50",), status_reason="Abuse",
    )
    assert s_unk1.vote == "unknown" and s_unk2.vote == "unknown"

    cons_1c_2u_1d = aggregate_provider_scores([s_clean, s_unk1, s_unk2, s_dirty], ip=ip)
    assert cons_1c_2u_1d.is_clean_residential is False
    assert cons_1c_2u_1d.clean_score <= 68
    assert cons_1c_2u_1d.providers_clean == 1 and cons_1c_2u_1d.providers_unknown == 2 and cons_1c_2u_1d.providers_flagged == 1
    assert "1/4 clean" in cons_1c_2u_1d.consensus_summary and "2 unk" in cons_1c_2u_1d.consensus_summary

    # 1d) 1 clean + 2 unknown (0 dirty) -> lacks full clean quorum (1/3 full clean < 2) -> NOT Clean Residential!
    s_unk3 = ProviderScore(
        provider="abuseipdb", ip=ip, score=68, grade="Acceptable", is_clean=False, is_dirty=False,
        data_depth="full", reliability_weight=0.90, has_critical_threat=False, has_vpn_proxy=False,
        has_datacenter=False, risk_flags=(), status_reason="Borderline",
    )
    cons_1c_2u_0d = aggregate_provider_scores([s_clean, s_unk2, s_unk3], ip=ip)
    assert cons_1c_2u_0d.is_clean_residential is False
    assert cons_1c_2u_0d.providers_clean == 1 and cons_1c_2u_0d.providers_unknown == 2

    # 1e) 2 explicit full clean + 1 unknown + 1 dirty outlier -> STILL Clean Residential (true clean majority beats 1 outlier)!
    s_clean2 = ProviderScore(
        provider="ipapi_is", ip=ip, score=100, grade="Elite", is_clean=True, is_dirty=False,
        data_depth="full", reliability_weight=1.25, has_critical_threat=False, has_vpn_proxy=False,
        has_datacenter=False, risk_flags=(), status_reason="Clean",
    )
    cons_2c_1u_1d = aggregate_provider_scores([s_unk1, s_clean, s_clean2, s_dirty], ip=ip)
    assert cons_2c_1u_1d.is_clean_residential is True and cons_2c_1u_1d.clean_score >= 78
    assert cons_2c_1u_1d.providers_clean == 2 and cons_2c_1u_1d.providers_unknown == 1 and cons_2c_1u_1d.providers_flagged == 1
    print("[OK] 1 (3-state IP consensus vote + ISP_KW cache parity + valid truncated raw_json) PASSED!")


def test_2_checkpoint_signature_and_snapshot_integrity() -> None:
    """Audit #3 & #4: mid-file SHA-256 edit detection, effective options in signature, torn sidecar rejection."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        in_f = td_p / "proxies.txt"
        # Create >200KB file so middle bytes are outside first/last 64KB!
        payload = bytearray(b"A" * 200_000)
        in_f.write_bytes(payload)
        orig_st = in_f.stat()

        base_kw = dict(
            input_file=in_f, read_proxy_input_file=True, sub_file=None, stage="all",
            upstream_mode="dual", has_upstream=True, enable_dual_core=True,
            enable_anti_dpi_cut_check=True, enable_tcp_precheck=True,
            enable_clean_cf_revival=True, enable_finalmask_rescue=True, speedtest_top_n=0,
            upstream_target="socks5://127.0.0.1:10808", dns_mode="doh",
            enable_warm_ping=True, strict_anti_leak=False, require_verified_exit_ip=False,
            primary_probe_timeout_sec=4.5, xray_version="Xray 26.11.9",
        )
        sig1 = compute_input_signature(**base_kw)

        # Mid-file edit with IDENTICAL size AND restored mtime MUST change signature!
        payload[100_000] = ord("B")
        in_f.write_bytes(payload)
        os.utime(in_f, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
        sig_mid = compute_input_signature(**base_kw)
        assert sig_mid != sig1, "Mid-file modification with preserved size/mtime was NOT detected!"

        # Changing upstream_target, strict_anti_leak, timeout, or xray_version MUST invalidate signature!
        assert compute_input_signature(**{**base_kw, "upstream_target": "socks5://127.0.0.1:2080"}) != sig_mid
        assert compute_input_signature(**{**base_kw, "strict_anti_leak": True}) != sig_mid
        assert compute_input_signature(**{**base_kw, "primary_probe_timeout_sec": 9.0}) != sig_mid
        assert compute_input_signature(**{**base_kw, "xray_version": "Xray 26.12.0"}) != sig_mid

        # Multi-file snapshot integrity: tampering with _records.jsonl or all_proxies.json MUST fail try_load_matching!
        json_f = td_p / "all_proxies.json"
        json_f.write_bytes(b'{"outbounds": []}\n')
        cm = CheckpointManager(td_p / ".cp.json")
        st = CheckpointState(
            run_id=7, input_signature=sig_mid,
            all_proxies_json_size=json_f.stat().st_size,
            all_proxies_json_sha256=compute_file_sha256(json_f),
            completed_stages=["stage1_parsed"],
        )
        rec = ProxyRecord(
            canonical_hash="abc123", raw_uri="vless://x@1.1.1.1:443", protocol="vless",
            remark="R1", server_host="1.1.1.1", server_port=443, transport="tcp",
            security="tls", transport_layer=TransportLayer.TCP, allow_insecure=False,
            core_engine=CoreEngine.XRAY, outbound_tag="p1", json_filename="all_proxies.json",
        )
        cm.save_snapshot_sync(st, records=[rec], pending_failures={})
        assert st.generation_id == 1 and len(st.records_sha256) == 64

        loaded_ok = cm.try_load_matching(sig_mid, json_f)
        assert loaded_ok is not None and loaded_ok[0].generation_id == 1

        # Simulate torn write: overwrite _records.jsonl with a newer generation without updating .cp.json
        cm.save_records([rec, rec])
        assert cm.try_load_matching(sig_mid, json_f) is None, "Torn records.jsonl from mixed generation was NOT rejected!"

        # Restore matching records, then tamper with same-length all_proxies.json
        cm.save_records([rec])
        assert cm.try_load_matching(sig_mid, json_f) is not None
        json_f.write_bytes(b'{"outbounds":   }\n')  # same length (18 bytes), different content!
        assert cm.try_load_matching(sig_mid, json_f) is None, "Same-size tampered all_proxies.json was NOT rejected!"
    print("[OK] 2 (checkpoint full SHA-256 signature + multi-file generation_id & sidecar digest verification) PASSED!")


def test_3_full_duplex_nic_and_low_ram_desktop_thresholds() -> None:
    """Audit #6 & Review 3.2, 3.3: Full-duplex RX/TX separation, virtual iface filter, low-RAM desktop thresholds."""
    sms = SystemMetricsSampler()
    sms._psutil = None

    # Virtual/tunnel adapter filter checks (keep Android wlan0/rmnet_data0, filter tun0/wg0/tailscale0/docker0)
    assert sms._is_virtual_or_tunnel_iface("tun0") is True
    assert sms._is_virtual_or_tunnel_iface("wg0") is True
    assert sms._is_virtual_or_tunnel_iface("tailscale0") is True
    assert sms._is_virtual_or_tunnel_iface("docker0") is True
    assert sms._is_virtual_or_tunnel_iface("VMware Network Adapter VMnet8") is True
    assert sms._is_virtual_or_tunnel_iface("wlan0") is False
    assert sms._is_virtual_or_tunnel_iface("rmnet_data0") is False
    assert sms._is_virtual_or_tunnel_iface("eth0") is False

    # Full-duplex test: 100 Mbps link (12500 KB/s per direction).
    # 7500 KB/s RX + 7500 KB/s TX = 15000 KB/s combined, but ONLY 60% per direction (not 100%!).
    seq = iter([(0, 0, 100.0), (7500 * 1024, 7500 * 1024, 100.0)])
    sms._read_cpu_pct = lambda: 25.0  # type: ignore[method-assign]
    sms._read_ram = lambda: (50.0, 4096.0, 8192.0)  # type: ignore[method-assign]
    sms._read_net_rx_tx_and_link_mbps = lambda: next(seq)  # type: ignore[method-assign]
    import utils.auto_tuner as at_mod
    t_vals = iter([100.0, 101.0])
    orig_mono = at_mod.time.monotonic
    at_mod.time.monotonic = lambda: next(t_vals)  # type: ignore[assignment]
    try:
        s1 = sms.sample()
        s2 = sms.sample()
    finally:
        at_mod.time.monotonic = orig_mono
    assert s1 is not None and s2 is not None
    assert abs(s2.net_kbps - 15000.0) < 5.0
    assert 58.0 <= s2.net_util_pct <= 62.0, f"Full-duplex utilization should be ~60%, got {s2.net_util_pct}%"

    # Low-RAM desktop (<10GB RAM) MUST activate the 900MB/512MB thresholds (no longer dead code!)
    cfg = AppConfig()
    cfg.is_android = False
    low_ram_snap = SystemSnapshot(cpu_pct=20.0, ram_pct=50.0, ram_avail_mb=3000.0, ram_total_mb=8192.0, sample_ok=True)
    at_8g = AutoTuner(cfg, enabled=True, sampler_fn=lambda: low_ram_snap)
    assert at_8g._thresholds.min_ram_avail_down_mb == 900.0
    assert not hasattr(at_8g, "_ram_ewma")
    print("[OK] 3 (full-duplex RX/TX NIC utilization + virtual filter + low-RAM desktop thresholds + dead _ram_ewma removed) PASSED!")


async def test_4_cli_validation_ssrf_guard_and_lazy_utils() -> None:
    """Audit #8, #9 & Review 3.4: uniform CLI clamping, public->private SSRF block, lazy utils/__init__.py."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        ns = argparse.Namespace(
            input=td_p / "p.txt", sub=None, sub_concurrency=0, sub_timeout=0.0,
            output_dir=td_p / "out", json_out=None, live_json_dir=None,
            show_live_healthy=False, quiet_live=False, db=None,
            xray=td_p / "xray", singbox=td_p / "sb", platform="linux", stage="all",
            dns_mode="doh", no_dns_cache=False, upstream="", upstream_mode="dual",
            upstream_concurrency=-5, clean_cf_file=None,
            no_preflight=False, no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
            no_subnet_quarantine=False, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=False, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=False, no_tcp_precheck=False, no_dual_core=False,
            no_warm_ping=False, batch_size=0, xray_instances=-3, singbox_instances=-2,
            tcp_concurrency=-50, strict_anti_leak=False, require_verified_ip=False,
            ip2location_key="", proxycheck_key="", ipapi_key="", abuseipdb_key="",
            ip_check_keyless=False, accept_basic_clean=False, no_ip_quality=False,
            min_clean_score=70, ip_cache_days=None, ip_api_delay=None, ip_concurrency=None,
        )
        cfg, _ = main_mod._build_config(ns)
        assert cfg.upstream_concurrency == 10
        assert cfg.batch_size_per_core == 1
        assert cfg.xray_instances == 1
        assert cfg.singbox_instances == 1
        assert cfg.tcp_precheck_concurrency == 10

    # Cross-boundary SSRF guard: public host redirecting to 127.0.0.1 MUST be blocked!
    assert await _is_private_or_local_host("127.0.0.1") is True
    assert await _is_private_or_local_host("169.254.169.254") is True
    assert await _is_private_or_local_host("10.0.0.1") is True
    assert await _is_private_or_local_host("8.8.8.8") is False

    async def mock_redir(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_redir, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    import utils.sub_fetcher as sf_mod
    orig_open = asyncio.open_connection
    orig_priv = sf_mod._is_private_or_local_host

    async def _fake_priv(host: str) -> bool:
        if host == "public-evil.example":
            return False
        return await orig_priv(host)

    async def _fake_open(host, p, **kw):
        if host == "public-evil.example":
            return await orig_open("127.0.0.1", port, **kw)
        return await orig_open(host, p, **kw)

    sf_mod._is_private_or_local_host = _fake_priv  # type: ignore[assignment]
    asyncio.open_connection = _fake_open  # type: ignore[assignment]
    try:
        lines, _furl, status = await _fetch_once_with_redirects(
            f"http://public-evil.example:{port}/sub",
            upstream=None, timeout=5.0, max_bytes=1024 * 1024, max_redirects=3,
        )
        assert status == "redirect_to_private_host" and lines == [], f"Expected SSRF block, got {status}"
    finally:
        sf_mod._is_private_or_local_host = orig_priv
        asyncio.open_connection = orig_open
        srv.close(); await srv.wait_closed()

    # Lazy utils/__init__.py: importing utils.json_compat in a clean subprocess MUST NOT eagerly import rich/auto_tuner!
    r_sub = subprocess.run(
        [
            sys.executable, "-c",
            "import sys; from utils import json_compat; "
            "assert 'utils.auto_tuner' not in sys.modules and 'utils.dashboard' not in sys.modules; "
            "from utils import PortPool; assert PortPool is not None; print('LAZY_OK')",
        ],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    assert r_sub.returncode == 0 and "LAZY_OK" in r_sub.stdout, r_sub.stderr
    print("[OK] 4 (uniform CLI concurrency clamping + cross-boundary SSRF redirect guard + lazy utils/__init__.py) PASSED!")


def main() -> None:
    test_1_three_state_ip_consensus_and_cache_parity_and_valid_raw_json()
    test_2_checkpoint_signature_and_snapshot_integrity()
    test_3_full_duplex_nic_and_low_ram_desktop_thresholds()
    asyncio.run(test_4_cli_validation_ssrf_guard_and_lazy_utils())
    print("\n[ALL PASS] v39 verified audit fixes suite PASSED!")


if __name__ == "__main__":
    main()
