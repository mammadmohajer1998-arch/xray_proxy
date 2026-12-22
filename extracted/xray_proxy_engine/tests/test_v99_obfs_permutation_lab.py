"""Comprehensive v99 Test Suite:
1) Capability inspection & Fragment (packets x length x interval) + Noise/uTLS/ALPN/Sockopt/Mux permutation generation
2) Non-destructive outbound mutation & client config export (FinalMask TCP/UDP, Freedom dialer, Sockopt MSS/TFO/MPTCP, Mux, sing-box TLS/Record Fragment)
3) Unified AutoTuner control (resolve_obfs_core_control Auto vs Manual) & live ObfsAutoTunerController dynamic scale-up/scale-down
4) End-to-end ObfsBenchmarkManager run with per-variant isolated execution, scoring, Fragment length/interval impact analysis, and JSON/MD/CSV/Winner exports
5) Live WebDashboardServer HTTP routes (/api/obfs-lab/*) + Web UI zero-redundancy AutoTuner tab & mtObfsLab tab audit
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig, ENGINE_USER_AGENT, ENGINE_VERSION
from parsers.registry import parse_uri
from utils import json_compat as orjson
from utils.obfs_benchmark_engine import (
    ObfsAutoTunerController,
    ObfsBenchmarkManager,
    ObfsBenchmarkResult,
    apply_obfs_variant_to_outbound,
    build_variant_client_config,
    compute_dimension_impact,
    compute_obfs_scores_and_deltas,
    generate_obfs_permutations,
    inspect_proxy_capabilities,
    render_obfs_report_csv,
    render_obfs_report_markdown,
    resolve_obfs_core_control,
)
from utils.platform_env import PlatformInfo, compute_obfs_lab_auto_instances, compute_recommended_defaults
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer

SAMPLE_VLESS_WS_TLS = (
    "vless://11111111-2222-3333-4444-555555555555@104.16.10.20:443"
    "?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws#DE-Test-WS"
)
SAMPLE_HY2 = "hysteria2://pass123@1.2.3.4:443/?sni=example.com#NL-Hy2"
SAMPLE_TUIC = "tuic://11111111-2222-3333-4444-555555555555:secret@5.6.7.8:443?sni=example.com&alpn=h3#SB-TUIC"


def test_1_fragment_grid_and_permutations_and_mutations() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 99
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    caps = inspect_proxy_capabilities(SAMPLE_VLESS_WS_TLS)
    assert caps["proxy"]["core_engine"] == "xray"
    assert caps["proxy"]["supports_frag_grid"] is True

    # Fragment packets x length x interval grid + uTLS + ALPN + Sockopt
    _, variants = generate_obfs_permutations(
        SAMPLE_VLESS_WS_TLS,
        mode="pairwise",
        fragment_packets=["tlshello", "1-3"],
        fragment_lengths=["10-20", "40-80"],
        fragment_intervals=["1-5", "10-20"],
        selected_dimensions={
            "utls": ["chrome", "firefox"],
            "alpn": ["h1_only"],
            "sockopt": ["mss_536", "tfo"],
            "noise": ["noise_freedom_pre"],
            "mux": ["mux_4"],
        },
        max_permutations=120,
    )
    assert variants[0].is_baseline is True and variants[0].variant_id == "baseline"
    # Verify exact 2 x 2 x 2 = 8 Fragment grid cells appear as single variants
    grid_singles = [v for v in variants if v.method_count == 1 and v.fragment_length and v.fragment_interval]
    assert len(grid_singles) == 8, f"Expected 8 fragment grid cells, got {len(grid_singles)}"
    assert {v.fragment_length for v in grid_singles} == {"10-20", "40-80"}
    assert {v.fragment_interval for v in grid_singles} == {"1-5", "10-20"}

    # Verify non-destructive outbound mutations (FinalMask TCP + Freedom Noise + uTLS + ALPN + MSS + Mux)
    rec, base_ob = parse_uri(SAMPLE_VLESS_WS_TLS)
    combo_v = next(v for v in variants if v.fragment_length == "10-20" and v.applied_methods.get("utls") == "firefox")
    mut_ob, extra = apply_obfs_variant_to_outbound(rec, base_ob, combo_v)
    assert extra == []
    fm_tcp = mut_ob["streamSettings"]["finalmask"]["tcp"][0]
    assert fm_tcp["type"] == "fragment"
    assert fm_tcp["settings"]["length"] == "10-20"
    assert mut_ob["streamSettings"]["tlsSettings"]["fingerprint"] == "firefox"
    # Original base_ob untouched
    assert "finalmask" not in base_ob.get("streamSettings", {})

    # Freedom noise + MSS 536 + Mux 4
    fn_v = next(v for v in variants if v.applied_methods.get("noise") == "noise_freedom_pre" and v.applied_methods.get("sockopt") == "mss_536")
    mut_fn, extra_fn = apply_obfs_variant_to_outbound(rec, base_ob, fn_v)
    assert len(extra_fn) == 1 and extra_fn[0]["protocol"] == "freedom"
    assert mut_fn["streamSettings"]["sockopt"]["dialerProxy"] == extra_fn[0]["tag"]
    assert mut_fn["streamSettings"]["sockopt"]["tcpMaxSeg"] == 536

    # Client config export
    cfg_json = build_variant_client_config(rec, base_ob, combo_v, iran_direct=True)
    assert cfg_json["outbounds"][0]["tag"] == "proxy"
    assert any("geosite:ir" in str(r) for r in cfg_json["routing"]["rules"])

    # UDP proxy on Xray (WireGuard or Hysteria2 with dual_core=False) gets UDP FinalMask noise options
    sample_wg = "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@162.159.192.1:2408?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D#WG-Test"
    caps_wg = inspect_proxy_capabilities(sample_wg, enable_dual_core=True)
    assert caps_wg["proxy"]["core_engine"] == "xray" and caps_wg["proxy"]["transport_layer"] == "udp"
    wg_noise_ids = {o["id"] for o in caps_wg["applicable_dimensions"]["noise"]}
    assert "noise_udp_light" in wg_noise_ids and "noise_udp_heavy" in wg_noise_ids

    caps_hy2_xr = inspect_proxy_capabilities(SAMPLE_HY2, enable_dual_core=False)
    assert caps_hy2_xr["proxy"]["core_engine"] == "xray" and caps_hy2_xr["proxy"]["transport_layer"] == "udp"
    hy2_xr_noise = {o["id"] for o in caps_hy2_xr["applicable_dimensions"]["noise"]}
    assert "noise_udp_light" in hy2_xr_noise and "noise_udp_heavy" in hy2_xr_noise

    # sing-box UDP proxy (Hysteria2 with dual_core=True) skips Xray-only finalmask.udp cleanly
    caps_hy2_sb = inspect_proxy_capabilities(SAMPLE_HY2, enable_dual_core=True)
    assert caps_hy2_sb["proxy"]["core_engine"] == "singbox" and caps_hy2_sb["proxy"]["transport_layer"] == "udp"
    assert [o["id"] for o in caps_hy2_sb["applicable_dimensions"]["noise"]] == ["none"]
    print("[OK] 1 (Fragment packets x length x interval grid + native mutations + client config) PASSED!")


async def test_2_unified_autotuner_control_auto_vs_manual_and_dynamic_scaling() -> None:
    win_info = PlatformInfo(os_family="windows", is_android=False, is_termux=False, is_windows=True, is_posix=False, arch="x86_64", android_api_level=None, cpu_cores=16, total_ram_mb=16384.0, nofile_soft=8192, nofile_hard=8192)
    and_info = PlatformInfo(os_family="android", is_android=True, is_termux=True, is_windows=False, is_posix=True, arch="arm64", android_api_level=36, cpu_cores=8, total_ram_mb=8192.0, nofile_soft=2048, nofile_hard=4096)

    w_bal = compute_obfs_lab_auto_instances(win_info, profile="balanced")
    w_ov = compute_obfs_lab_auto_instances(win_info, profile="overdrive")
    a_bal = compute_obfs_lab_auto_instances(and_info, profile="balanced")
    assert w_bal[0] == 4 and w_ov[0] == 8 and a_bal[0] == 2 and a_bal[2] <= 4

    rec_win = compute_recommended_defaults(win_info)
    assert rec_win.values["obfs_lab_instances"] == 4

    # Auto mode vs Manual mode via resolve_obfs_core_control
    ctrl_auto = resolve_obfs_core_control({"enable_auto_tune": True, "auto_tune_profile": "turbo", "obfs_lab_instances": 1}, platform_info=win_info)
    assert ctrl_auto["mode"] == "auto" and ctrl_auto["resolved_instances"] == 6

    ctrl_man = resolve_obfs_core_control({"enable_auto_tune": False, "auto_tune_profile": "turbo", "obfs_lab_instances": 7}, platform_info=win_info)
    assert ctrl_man["mode"] == "manual" and ctrl_man["resolved_instances"] == 7 and ctrl_man["min_instances"] == 7 and ctrl_man["max_instances"] == 7

    # Live dynamic scale-up and scale-down in ObfsAutoTunerController
    @dataclass
    class _FakeSnap:
        cpu_pct: float
        ram_pct: float

    class _FakeSampler:
        def __init__(self) -> None:
            self.cpu = 25.0
            self.ram = 40.0
        def sample(self) -> _FakeSnap:
            return _FakeSnap(cpu_pct=self.cpu, ram_pct=self.ram)

    fs = _FakeSampler()
    at_ctrl = ObfsAutoTunerController(
        {"mode": "auto", "profile": "balanced", "resolved_instances": 3, "min_instances": 1, "max_instances": 6, "interval_sec": 0.5},
        sampler=fs,  # type: ignore[arg-type]
    )
    # Low CPU/RAM -> scales UP from 3 to 4
    s1 = await at_ctrl.step_once()
    assert s1["action"] == "up" and s1["target_cores"] == 4
    # High CPU -> scales DOWN from 4 to 3
    fs.cpu = 85.0
    s2 = await at_ctrl.step_once()
    assert s2["action"] == "down" and s2["target_cores"] == 3
    print("[OK] 2 (Unified AutoTuner Auto vs Manual + live dynamic core scaling) PASSED!")


async def test_3_benchmark_manager_isolated_cores_and_reports() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "output"
        seen_concurrent = 0
        max_concurrent = 0
        active_now = 0
        done_ev = asyncio.Event()
        final_rep: dict = {}

        mgr = ObfsBenchmarkManager(
            project_root=td_p,
            on_done=lambda rep: (final_rep.update(rep), done_ev.set()),
        )

        async def _mock_eval(record, base_ob, variant):
            nonlocal active_now, max_concurrent, seen_concurrent
            active_now += 1
            if active_now > max_concurrent:
                max_concurrent = active_now
            seen_concurrent += 1
            await asyncio.sleep(0.03)
            active_now -= 1
            # Simulate realistic speed & stability differences by Fragment length/interval!
            if variant.is_baseline:
                return ObfsBenchmarkResult(
                    variant_id=variant.variant_id, label=variant.label, is_baseline=True,
                    applied_methods=dict(variant.applied_methods), tags=list(variant.tags), method_count=0,
                    core_instance_id="xray_base", status="ok", cold_ping_ms=260.0, ping_median_ms=240.0,
                    jitter_ms=35.0, rounds_total=3, rounds_passed=2, stability_pct=66.7,
                    dpi_64kb_ok=False, speed_kbps=180.0, speed_mbps=0.18,
                )
            spd = 950.0 if variant.fragment_length == "40-80" and variant.fragment_interval == "1-5" else (620.0 if variant.fragment_length == "10-20" else 420.0)
            pm = 145.0 if variant.fragment_interval == "1-5" else 210.0
            return ObfsBenchmarkResult(
                variant_id=variant.variant_id, label=variant.label, is_baseline=False,
                applied_methods=dict(variant.applied_methods), tags=list(variant.tags), method_count=variant.method_count,
                fragment_packets=variant.fragment_packets, fragment_length=variant.fragment_length, fragment_interval=variant.fragment_interval,
                core_instance_id=f"xray_{variant.variant_id[:6]}", status="ok", cold_ping_ms=pm + 20, ping_median_ms=pm,
                jitter_ms=8.0, rounds_total=3, rounds_passed=3, stability_pct=100.0,
                dpi_64kb_ok=True, speed_kbps=spd, speed_mbps=round(spd / 1024.0, 2),
            )

        await mgr.start(
            uri=SAMPLE_VLESS_WS_TLS,
            config=AppConfig(),
            output_dir=out_dir,
            settings={"enable_auto_tune": False, "obfs_lab_instances": 3},
            mode="single",
            fragment_packets=["tlshello"],
            fragment_lengths=["10-20", "40-80"],
            fragment_intervals=["1-5", "10-20"],
            selected_dimensions={"utls": ["firefox"], "sockopt": ["mss_536"]},
            max_permutations=20,
            eval_fn=_mock_eval,
        )
        await asyncio.wait_for(done_ev.wait(), timeout=10.0)

        assert final_rep["ok"] is True
        assert final_rep["passed_count"] == final_rep["tested_count"] == 7
        assert max_concurrent <= 3 and max_concurrent >= 2
        assert final_rep["best_overall"]["fragment_length"] == "40-80"
        assert final_rep["best_overall"]["fragment_interval"] == "1-5"
        assert final_rep["best_overall"]["speed_delta_pct"] > 300.0
        assert "fragment_length" in final_rep["dimension_impact"]
        assert "fragment_interval" in final_rep["dimension_impact"]
        assert (out_dir / "obfs_lab/obfs_report.json").is_file()
        assert (out_dir / "obfs_lab/obfs_report.md").is_file()
        assert (out_dir / "obfs_lab/obfs_report.csv").is_file()
        assert (out_dir / "obfs_lab/winner_config.json").is_file()
        md_txt = render_obfs_report_markdown(final_rep)
        assert "40-80" in md_txt and "1-5" in md_txt
        csv_b = render_obfs_report_csv(final_rep)
        assert b"Frag Length" in csv_b and b"40-80" in csv_b
    print("[OK] 3 (ObfsBenchmarkManager isolated per-variant cores + Fragment length/interval report exports) PASSED!")


async def test_4_live_web_routes_and_zero_redundancy_ui_audit() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        defs = store.default_settings()
        assert int(defs["obfs_lab_instances"]) >= 1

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

            st_cat, j_cat = await _req("GET", "/api/obfs-lab/catalog")
            assert st_cat == 200 and j_cat["ok"] is True
            assert j_cat["catalog"]["core_control"]["mode"] == "auto"

            # Switch AutoTuner to Manual mode with 5 obfs_lab_instances via /api/settings
            st_sv, j_sv = await _req("POST", "/api/settings", {"enable_auto_tune": False, "obfs_lab_instances": 5})
            assert st_sv == 200 and j_sv["ok"] is True

            st_pr, j_pr = await _req(
                "POST",
                "/api/obfs-lab/preview",
                {
                    "uri": SAMPLE_VLESS_WS_TLS,
                    "mode": "smart_full",
                    "fragment_packets": ["tlshello", "1-3"],
                    "fragment_lengths": ["10-20", "40-80"],
                    "fragment_intervals": ["1-5", "10-20"],
                    "selected_dimensions": {"utls": ["chrome", "firefox"], "alpn": ["h1_only"]},
                    "max_permutations": 50,
                },
            )
            assert st_pr == 200 and j_pr["ok"] is True
            assert j_pr["total_permutations"] >= 10
            assert j_pr["core_control"]["mode"] == "manual" and j_pr["core_control"]["resolved_instances"] == 5
        finally:
            await srv.stop()

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="mtObfsLab"',
        'id="atUnifiedModeBar"',
        'id="cfg_obfs_lab_instances"',
        'id="obfsCoreModePill"',
        'id="obfsFragLengthChips"',
        'id="obfsFragIntervalChips"',
        'id="obfsResultsTbody"',
        'id="obfsImpactTbody"',
        "openAutoTunerTabFromObfsLab()",
        "AUTO_TUNER_MANAGED_IDS",
        "/api/obfs-lab/preview",
        "/api/obfs-lab/start",
    ):
        assert tok in html, f"Missing v99 UI token: {tok}"
    print("[OK] 4 (Live v99 Web API routes + Unified AutoTuner Auto/Manual UI + mtObfsLab tab) PASSED!")




async def test_5_evaluate_variant_live_exact_runtime_wiring() -> None:
    import utils.obfs_benchmark_engine as ob_mod
    from models.schemas import TriageClass
    from scanner.ip_prober import ProbeOutcome
    from utils.port_pool import PortPool

    rec, base_ob = parse_uri(SAMPLE_VLESS_WS_TLS)
    _, variants = generate_obfs_permutations(
        SAMPLE_VLESS_WS_TLS,
        mode="single",
        fragment_packets=["tlshello"],
        fragment_lengths=["40-80"],
        fragment_intervals=["1-5"],
        selected_dimensions={},
        max_permutations=5,
    )
    frag_var = variants[1]

    seen_calls: dict[str, object] = {}

    class _FakeXrayRunner:
        def __init__(self, cfg): pass
        def is_available(self) -> bool: return True
        async def validate_config_bytes(self, cfg_bytes: bytes) -> tuple[bool, str]:
            seen_calls["validated_cfg"] = orjson.loads(cfg_bytes)
            return True, ""
        async def _start_from_cfg_bytes(self, cfg_bytes: bytes, port: int, auth_password: str, *, socks_port=None):
            seen_calls["started_port"] = port
            seen_calls["auth_pw"] = auth_password
            return {"port": port}
        async def stop_instance(self, handle) -> None:
            seen_calls["stopped"] = True

    class _FakeProber:
        def __init__(self, cfg): pass
        async def probe_proxy(self, *, port, username, password, record, timeout_sec):
            assert port == seen_calls["started_port"]
            assert username == record.outbound_tag
            assert password == seen_calls["auth_pw"]
            return ProbeOutcome(triage=TriageClass.ALIVE, exit_ipv4="1.1.1.1", country_code="DE", ping_ms=140.0)
        async def probe_warm_ping(self, *, port, username, password, timeout_sec, samples=1):
            return 125.0
        async def probe_anti_dpi_cut_with_ttfb(self, *, port, username, password, target_bytes, timeout_sec, prefer_non_cf=False):
            return "ok", 820.5, 110.0

    orig_xr, orig_pr = ob_mod.XrayRunner, ob_mod.IpProber
    ob_mod.XrayRunner = _FakeXrayRunner  # type: ignore[assignment]
    ob_mod.IpProber = _FakeProber        # type: ignore[assignment]
    try:
        pp = PortPool(37100, 37120, cooldown_sec=0.05)
        res = await ob_mod.evaluate_variant_live(
            rec, base_ob, frag_var, config=AppConfig(), port_pool=pp, rounds=2, download_bytes=131072, timeout_sec=5.0
        )
    finally:
        ob_mod.XrayRunner = orig_xr  # type: ignore[assignment]
        ob_mod.IpProber = orig_pr    # type: ignore[assignment]

    assert res.status == "ok" and res.dpi_64kb_ok is True
    assert res.speed_kbps == 820.5 and res.ping_median_ms == 125.0 and res.stability_pct == 100.0
    assert seen_calls.get("stopped") is True
    val_cfg = seen_calls["validated_cfg"]
    assert val_cfg["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["settings"]["length"] == "40-80"
    print("[OK] 5 (evaluate_variant_live exact runtime wiring with PortPool/XrayRunner/IpProber) PASSED!")


def main() -> None:
    test_1_fragment_grid_and_permutations_and_mutations()
    asyncio.run(test_2_unified_autotuner_control_auto_vs_manual_and_dynamic_scaling())
    asyncio.run(test_3_benchmark_manager_isolated_cores_and_reports())
    asyncio.run(test_4_live_web_routes_and_zero_redundancy_ui_audit())
    asyncio.run(test_5_evaluate_variant_live_exact_runtime_wiring())
    print("\n[ALL PASS] v99 Native Obfuscation & Fragment Permutation Lab + Unified AutoTuner Suite PASSED!")


if __name__ == "__main__":
    main()
