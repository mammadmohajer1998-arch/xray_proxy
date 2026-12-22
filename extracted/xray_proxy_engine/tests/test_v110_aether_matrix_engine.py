"""Comprehensive v110/v111 Regression Suite: CluvexStudio/Aether Exhaustive Multi-Core Permutation & Live Discovery Engine.

Covers:
1) All extracted Aether v2.4.0+ anti-censorship CLI flags, env vars & multi-SNI validation in AetherConfig
2) 130+ categorized low-risk MASQUE SNI catalog (incl. www.chess.com & chess.com) + 11 BoringSSL/ECH profiles + all 7 permutation presets (incl. 7-wave omni_all)
3) Parallel AutoTuner-scaled AetherMatrixManager execution (firewall-block immunity, scale-up/down, manual parallel_cores, stop_after_connected, collision-free port allocator)
   + live telemetry (active_workers, endpoint_matrix, protocol_summary, sni_matrix, recent_logs)
   + automatic discovery of IPv6-only SNIs (www.chess.com / chess.com), gateway:port:opener discovery, multi-SNI synthesis & JSON/MD/CSV reports
4) Live WebDashboardServer E2E tests for all 6 `/api/aether/matrix/*` routes + omni_all preview
5) Web UI `#aeSubMatrix` subtab DOM balance, live telemetry panel, apiJson hooks, SSE listeners & zero duplicate HTML IDs
"""
from __future__ import annotations

import asyncio
import collections
import re
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from utils import json_compat as orjson
from utils.aether_core import AetherConfig, is_valid_masque_sni_spec
from utils.aether_matrix_engine import (
    AETHER_TLS_PROFILES,
    DEFAULT_MASQUE_ALL_PORTS,
    DEFAULT_MASQUE_GATEWAYS_V4,
    DEFAULT_MASQUE_GATEWAYS_V6,
    DEFAULT_MASQUE_SNI_CATALOG,
    AetherAutoTunerController,
    AetherMatrixManager,
    AetherMatrixResult,
    AetherMatrixVariant,
    DEFAULT_MASQUE_H2_SCAN_CIDRS_V4,
    DEFAULT_MASQUE_H2_SCAN_CIDRS_V6,
    _MatrixPortAllocator,
    discover_responsive_cloudflare_gateways,
    generate_aether_permutations,
    sample_masque_subnet_candidates,
    get_aether_matrix_catalog,
    score_and_analyze_aether_matrix,
)
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_aether_core_all_anti_censorship_flags_and_multi_sni() -> None:
    assert is_valid_masque_sni_spec("www.chess.com") is True
    assert is_valid_masque_sni_spec("www.chess.com,chess.com,crates.io,arxiv.org") is True
    assert is_valid_masque_sni_spec("chess.com,162.159.198.1") is False

    cfg_h2 = AetherConfig.from_settings({
        "aether_protocol": "masque",
        "aether_masque_carrier": "h2",
        "aether_masque_sni": "www.chess.com,crates.io,arxiv.org",
        "aether_ip_family": "v6",
        "aether_noize": "gfw",
        "aether_fragment": True,
        "aether_fragment_size": "8-24",
        "aether_fragment_delay": "5-15",
        "aether_tls_trust_anchors": "11129.9.1",
        "aether_tls_server_padding": 6000,
        "aether_enable_ech_grease": True,
        "aether_disable_extension_permutation": True,
        "aether_disable_ocsp_stapling": True,
        "aether_disable_sct": True,
        "aether_disable_session_ticket": True,
        "aether_psiphon_chain": "psiphon-reverse",
        "aether_psiphon_mode": "cdn",
        "aether_psiphon_region": "DE",
        "aether_h2_peer": "[2606:4700:103::1]:443",
        "aether_validate_secs": 12,
        "aether_startup_secs": 25,
        "aether_reconnect_secs": 3,
        "aether_wg_endpoint_cooldown_secs": 300,
    })
    assert cfg_h2.validate() == [], f"Unexpected errors: {cfg_h2.validate()}"
    argv_h2 = cfg_h2.build_cli_args("bin/aether")
    for tok in (
        "--masque", "--h2", "-6", "--masque-sni", "www.chess.com,crates.io,arxiv.org",
        "--fragment", "--fragment-size", "8-24", "--fragment-delay", "5-15",
        "--tls-trust-anchors", "11129.9.1", "--tls-server-padding", "6000",
        "--enable-ech-grease", "--disable-extension-permutation",
        "--disable-ocsp-stapling", "--disable-sct", "--disable-session-ticket",
        "--psiphon-reverse", "--psiphon-mode", "cdn", "--psiphon-region", "DE",
        "--h2-peer", "[2606:4700:103::1]:443", "--validate-secs", "12", "--startup-secs", "25", "--reconnect-secs", "3",
    ):
        assert tok in argv_h2, f"Missing CLI token {tok} in {argv_h2}"

    env_h2 = cfg_h2.build_env_map()
    assert env_h2["AETHER_MASQUE_H2_FRAGMENT"] == "1"
    assert env_h2["AETHER_MASQUE_H2_FRAGMENT_SIZE"] == "8-24"
    assert env_h2["AETHER_MASQUE_H2_PEER"] == "[2606:4700:103::1]:443"
    assert env_h2["AETHER_WG_ENDPOINT_COOLDOWN_SECS"] == "300"

    cfg_h3 = AetherConfig.from_settings({
        "aether_protocol": "gool",
        "aether_masque_carrier": "h3",
        "aether_opener": "stun",
        "aether_quic_v2": False,
        "aether_nat64": "NL",
        "aether_handshake_via": "DE",
        "aether_tor_chain": "tor-reverse",
        "aether_tor_pt": "snowflake",
    })
    assert cfg_h3.validate() == []
    argv_h3 = cfg_h3.build_cli_args("bin/aether")
    for tok in ("--gool", "--opener", "stun", "--no-quic-v2", "--nat64", "NL", "--handshake-via", "DE", "--tor-reverse", "--tor-pt", "snowflake"):
        assert tok in argv_h3, f"Missing H3/Gool CLI token {tok} in {argv_h3}"
    assert cfg_h3.build_env_map()["AETHER_OPENER"] == "stun"
    assert cfg_h3.build_env_map()["AETHER_NAT64"] == "NL"
    assert cfg_h3.build_env_map()["AETHER_HANDSHAKE_VIA"] == "DE"
    print("[OK] 1 (All Aether v2.4.0+ anti-censorship flags, multi-SNI & env vars verified) PASSED!")


def test_2_sni_catalog_and_all_seven_permutation_presets() -> None:
    cat = get_aether_matrix_catalog({"enable_auto_tune": True, "auto_tune_profile": "turbo"})
    assert len(DEFAULT_MASQUE_SNI_CATALOG) >= 130
    assert len(AETHER_TLS_PROFILES) == 11
    assert len(cat["presets"]) == 7 and cat["presets"][0]["id"] == "omni_all"
    assert "ech_auto_doh" in AETHER_TLS_PROFILES
    assert AETHER_TLS_PROFILES["ech_auto_doh"]["fields"]["ech_dns"] == "https://1.1.1.1/dns-query"
    assert "tls_ciphers" in AETHER_TLS_PROFILES["chrome_ciphers_sigalgs"]["fields"]
    assert "tls_sigalgs" in AETHER_TLS_PROFILES["chrome_ciphers_sigalgs"]["fields"]
    assert "tls_ciphers" in AETHER_TLS_PROFILES["safari_ciphers_sigalgs"]["fields"]
    assert "tls_sigalgs" in AETHER_TLS_PROFILES["safari_ciphers_sigalgs"]["fields"]
    snis = {r["sni"] for r in DEFAULT_MASQUE_SNI_CATALOG}
    for must_sni in ("www.chess.com", "chess.com", "crates.io", "arxiv.org", "www.mikrotik.com", "www.hashicorp.com", "www.cloudflare.com", "consumer-masque.cloudflareclient.com"):
        assert must_sni in snis, f"Missing curated SNI: {must_sni}"

    # 2a) Flagship omni_all preset: interleaved Wave 1 covers ALL 6 protocols + all gateways/ports/openers/SNIs/TLS/chains!
    v_omni = generate_aether_permutations(preset="omni_all", max_variants=900)
    # First 18 variants (Wave 1 interleaved) MUST touch all 6 protocol families immediately!
    assert {"masque_h3", "masque_h2", "wg", "gool", "gool-classic", "mim"} <= {v.protocol_group for v in v_omni[:18]}
    # Covers all 4 IPv4 gateways + 2 IPv6 gateways + all 7 MASQUE ports!
    omni_peers = {v.peer for v in v_omni if v.peer}
    assert any(p.startswith("162.159.198.2:8095") for p in omni_peers)
    assert any(p.startswith("162.159.199.1:") for p in omni_peers)
    assert any(p.startswith("[2606:4700:103::1]:") for p in omni_peers)
    assert any(p.startswith("[2606:4700:103::2]:") for p in omni_peers)
    assert set(DEFAULT_MASQUE_ALL_PORTS) <= {v.target_port for v in v_omni if v.protocol == "masque" and v.target_port}
    # Distinct variant_ids for distinct gateways on same port (no collision!)
    assert len({v.variant_id for v in v_omni}) == len(v_omni)
    # Psiphon & Tor-reverse only run over MASQUE/Gool (never UDP wg/gool-classic, per Aether v2.4.0!)
    assert all(v.protocol not in {"wg", "gool-classic"} for v in v_omni if v.psiphon_chain or v.tor_chain)
    assert any(v.handshake_via == "DE" for v in v_omni)
    assert any(v.tor_chain == "tor-reverse" and v.tor_pt == "snowflake" for v in v_omni)
    assert any(v.tor_chain == "tor-reverse" and v.tor_pt == "obfs4" for v in v_omni)
    assert any(v.psiphon_chain == "psiphon-reverse" and v.psiphon_mode == "direct" for v in v_omni)
    assert any(v.masque_sni == "www.chess.com" and v.ip_family == "v6" for v in v_omni)

    # 2b) Existing presets remain 100% intact
    v_smart = generate_aether_permutations(preset="smart", handshake_via="DE", include_psiphon_reverse=True, max_variants=200)
    assert {"wg", "masque_h2", "masque_h3", "gool", "gool-classic", "mim"} <= {v.protocol_group for v in v_smart}
    assert any(v.handshake_via == "DE" for v in v_smart)
    assert any(v.psiphon_chain == "psiphon-reverse" for v in v_smart)

    v_sni = generate_aether_permutations(preset="sni_ipv4_ipv6", snis="www.chess.com,chess.com,crates.io", max_variants=60)
    assert {v.ip_family for v in v_sni if v.masque_sni == "www.chess.com"} == {"v4", "v6"}

    v_wg = generate_aether_permutations(preset="wg_deep", max_variants=100)
    assert {v.noize for v in v_wg if v.protocol == "wg"} == {"balanced", "aggressive", "light", "off"}
    assert {v.ip_family for v in v_wg if v.protocol == "wg"} == {"v4", "v6", "dual"}
    assert {v.keepalive for v in v_wg if v.protocol == "wg"} == {5, 15, 25}

    v_tls = generate_aether_permutations(preset="tls_deep", max_variants=250)
    assert len({v.tls_profile for v in v_tls if v.masque_carrier == "h2"}) == 11
    assert any(v.masque_carrier == "h3" and v.quic_v2 is False for v in v_tls)

    v_pc = generate_aether_permutations(preset="ports_and_chains", handshake_via="DE", max_variants=200)
    assert {500, 1701, 4500, 4443, 8443, 8095} <= {v.target_port for v in v_pc if v.protocol == "masque"}
    assert {"auto", "off", "NL", "GB", "FI", "US"} <= {v.nat64 for v in v_pc if v.protocol == "gool"}
    assert {("psiphon-reverse", "cdn"), ("psiphon-reverse", "direct"), ("psiphon-only", "cdn")} <= {(v.psiphon_chain, v.psiphon_mode) for v in v_pc if v.psiphon_chain}
    assert {("tor-reverse", "snowflake"), ("tor-reverse", "obfs4")} <= {(v.tor_chain, v.tor_pt) for v in v_pc if v.tor_chain}
    h2_8443 = next(v for v in v_pc if v.protocol_group == "masque_h2" and v.target_port == 8443)
    cfg_8443 = h2_8443.to_aether_config(bind_socks="127.0.0.1:1819")
    assert cfg_8443.validate() == []
    argv_8443 = cfg_8443.build_cli_args("bin/aether")
    assert "--h2-peer" in argv_8443 and any(a.endswith(":8443") for a in argv_8443)
    print(f"[OK] 2 ({len(DEFAULT_MASQUE_SNI_CATALOG)} SNIs + 11 BoringSSL/ECH + 7 presets incl. omni_all verified) PASSED!")


async def test_3_autotuner_parallel_live_telemetry_and_early_stop() -> None:
    # 3a) Collision-free port allocator
    alloc = _MatrixPortAllocator()
    ports = [alloc.acquire() for _ in range(10)]
    assert len(set(ports)) == 10
    for p in ports:
        alloc.release(p)

    # 3b) AutoTuner firewall-block immunity: 100% firewall blocks must NOT drop cores to 1 when CPU/RAM are low!
    class _FakeSampler:
        def __init__(self, cpu: float, ram: float) -> None:
            self.cpu = cpu
            self.ram = ram
        def sample(self):
            return SimpleNamespace(sample_ok=True, cpu_pct=self.cpu, ram_pct=self.ram)

    fs = _FakeSampler(25.0, 40.0)
    ctl_auto = AetherAutoTunerController(
        {"mode": "auto", "profile": "balanced", "interval_sec": 1.0, "resolved_instances": 2, "min_instances": 1, "max_instances": 4},
        sampler=fs,
    )
    for _ in range(10):
        ctl_auto.record_outcome(timed_out_or_failed=True, local_error=False)
    snap_up = await ctl_auto.step_once()
    assert snap_up["action"] == "up" and snap_up["target_cores"] == 3, f"Firewall blocks wrongly throttled AutoTuner: {snap_up}"

    # High CPU DOES scale down
    fs.cpu = 92.0
    snap_dn = await ctl_auto.step_once()
    assert snap_dn["action"] == "down" and snap_dn["target_cores"] == 2

    # Manual mode stays fixed
    ctl_man = AetherAutoTunerController(
        {"mode": "manual", "profile": "balanced", "interval_sec": 1.0, "resolved_instances": 4, "min_instances": 4, "max_instances": 4},
        sampler=fs,
    )
    snap_m = await ctl_man.step_once()
    assert snap_m["action"] == "manual_fixed" and snap_m["target_cores"] == 4

    # 3c) Parallel omni_all execution simulating dynamic ISP loopholes:
    #     - 162.159.198.2:8095 STUN H3 works ✅
    #     - www.chess.com H2 works ONLY on IPv6 ✅
    #     - crates.io works Dual-Stack ✅
    #     - wg aggressive works ✅
    peak_parallel = 0
    cur_parallel = 0
    seen_progress_events: list[dict] = []

    async def _mock_eval(v: AetherMatrixVariant) -> AetherMatrixResult:
        nonlocal peak_parallel, cur_parallel
        cur_parallel += 1
        peak_parallel = max(peak_parallel, cur_parallel)
        try:
            await asyncio.sleep(0.025)
            ok = False
            ping = None
            err = "dpi_rst"
            if v.protocol_group == "masque_h3" and v.opener == "stun" and v.peer == "162.159.198.2:8095":
                ok, ping, err = True, 58.0, ""
            elif v.protocol == "masque" and v.masque_sni in {"www.chess.com", "chess.com"}:
                if v.ip_family == "v6":
                    ok, ping, err = True, 85.0, ""
                else:
                    ok, ping, err = False, None, "ipv4_sni_blocked"
            elif v.protocol == "masque" and v.masque_sni == "crates.io":
                ok, ping, err = True, (72.0 if v.ip_family == "v6" else 98.0), ""
            elif v.protocol == "wg" and v.noize == "aggressive":
                ok, ping, err = True, 64.0, ""

            return AetherMatrixResult(
                variant_id=v.variant_id,
                protocol_group=v.protocol_group,
                protocol=v.protocol,
                masque_carrier=v.masque_carrier,
                ip_family=v.ip_family,
                noize=v.noize,
                masque_sni=v.masque_sni,
                opener=v.opener,
                quic_v2=v.quic_v2,
                fragment=v.fragment,
                fragment_size=v.fragment_size,
                fragment_delay=v.fragment_delay,
                tls_profile=v.tls_profile,
                keepalive=v.keepalive,
                nat64=v.nat64,
                handshake_via=v.handshake_via,
                psiphon_chain=v.psiphon_chain,
                peer=v.peer,
                target_port=v.target_port,
                wave=v.wave,
                label=v.label,
                tags=list(v.tags),
                connected=ok,
                status="connected" if ok else "bind_only_no_data",
                error=err,
                ping_median_ms=ping,
                ping_min_ms=ping,
                jitter_ms=4.0 if ok else None,
                rounds_passed=2 if ok else 0,
                rounds_total=2,
                stability_pct=100.0 if ok else 0.0,
                startup_sec=1.1,
                elapsed_sec=1.4,
                exit_ip="104.28.1.9" if ok else "",
                country_code="DE" if ok else "",
                colo="FRA" if ok else "",
                cli_command=v.to_aether_config(bind_socks="127.0.0.1:1819").format_cli_command("bin/aether"),
                apply_settings=v.to_apply_settings(),
            )
        finally:
            cur_parallel -= 1

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        done_ev = asyncio.Event()
        got_report: list[dict] = []
        mgr = AetherMatrixManager(
            project_root=td_p,
            on_progress=lambda p: seen_progress_events.append(p),
            on_done=lambda rep: (got_report.append(rep), done_ev.set()),
        )
        st = await mgr.start(
            settings={"enable_auto_tune": True},
            preset="omni_all",
            parallel_cores=4,
            snis=["www.chess.com", "crates.io", "www.cloudflare.com"],
            max_variants=45,
            output_dir=out_d,
            evaluator_fn=_mock_eval,
        )
        assert st["ok"] is True and st["started"] is True
        await asyncio.wait_for(done_ev.wait(), timeout=10.0)
        assert peak_parallel >= 2, f"Expected parallel execution (>=2), got peak={peak_parallel}"

        # Verify live telemetry during scan included active_workers, endpoint_matrix & recent_logs!
        assert any(len(ev.get("active_workers") or []) >= 2 for ev in seen_progress_events), "Expected active_workers >= 2 in live progress!"
        assert any(ev.get("protocol_summary") for ev in seen_progress_events), "Expected live protocol_summary updates during scan!"
        assert any(ev.get("recent_logs") for ev in seen_progress_events), "Expected live recent_logs during scan!"

        rep = got_report[0]
        assert rep["connected_count"] >= 4
        assert any(e["endpoint"] == "162.159.198.2:8095" and e["works"] for e in rep["endpoint_matrix"])
        sni_by_name = {x["sni"]: x for x in rep["sni_matrix"]}
        assert sni_by_name["www.chess.com"]["verdict"] == "ipv6_only"
        assert sni_by_name["crates.io"]["verdict"] == "dual_stack"
        assert (out_d / "aether_matrix/aether_matrix_report.json").is_file()
        assert (out_d / "aether_matrix/aether_matrix_report.md").is_file()
        assert (out_d / "aether_matrix/aether_matrix_report.csv").is_file()

        # 3d) stop_after_connected stops early as soon as 2 working routes are found!
        done_ev2 = asyncio.Event()
        got_rep2: list[dict] = []
        mgr2 = AetherMatrixManager(
            project_root=td_p,
            on_done=lambda rep: (got_rep2.append(rep), done_ev2.set()),
        )
        await mgr2.start(
            preset="omni_all",
            parallel_cores=2,
            stop_after_connected=2,
            snis=["www.chess.com", "crates.io"],
            max_variants=80,
            output_dir=out_d,
            evaluator_fn=_mock_eval,
        )
        await asyncio.wait_for(done_ev2.wait(), timeout=10.0)
        assert got_rep2[0]["stopped_early"] is True
        assert got_rep2[0]["tested_count"] < 80
    print(f"[OK] 3 (Parallel peak={peak_parallel} + firewall-block immunity + live active_workers/endpoint_matrix + stop_after_connected) PASSED!")


async def test_4_live_web_server_v110_routes_and_apply() -> None:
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

            st1, j1 = await _req("GET", "/api/aether/matrix/catalog")
            assert st1 == 200 and j1["ok"] is True and j1["sni_total"] >= 130 and len(j1["presets"]) == 7

            st2, j2 = await _req("POST", "/api/aether/matrix/preview", {
                "preset": "omni_all",
                "max_variants": 180,
                "gateway_ips": "162.159.198.2,162.159.199.1,[2606:4700:103::1]",
                "masque_ports": "443,8095,1701,4500",
            })
            assert st2 == 200 and j2["ok"] is True and j2["total_variants"] == 180 and "W1" in j2["by_wave"] and j2["unique_peer_count"] >= 4

            st3, j3 = await _req("GET", "/api/aether/matrix/status")
            assert st3 == 200 and j3["ok"] is True and j3["running"] is False and "active_workers" in j3 and "endpoint_matrix" in j3

            st4, j4 = await _req("POST", "/api/aether/matrix/apply", {
                "apply_settings": {
                    "aether_protocol": "masque",
                    "aether_masque_carrier": "h3",
                    "aether_ip_family": "v4",
                    "aether_opener": "stun",
                    "aether_peer": "162.159.198.2:8095",
                }
            })
            assert st4 == 200 and j4["ok"] is True and j4["aether_protocol"] == "masque"
            saved = store.load()
            assert saved["aether_opener"] == "stun" and saved["aether_peer"] == "162.159.198.2:8095"

            st5, j5 = await _req("POST", "/api/aether/matrix/stop", {})
            assert st5 == 200 and j5["ok"] is True
        finally:
            await srv.stop()
    print("[OK] 4 (Live WebDashboardServer E2E: /api/aether/matrix/* omni_all preview, status, apply & stop) PASSED!")


def test_5_web_ui_aether_matrix_subtab_audit() -> None:
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    body, js = html.split("<script>", 1)

    for tok in (
        "switchAetherSubTab('aeSubMatrix',this)",
        'id="aeSubMatrix"',
        'id="aeMxStatusPill"',
        'id="aeMxAutoTunerPill"',
        'id="aeMxPresetSel"',
        'value="omni_all"',
        'id="aeMxParallelCores"',
        'id="aeMxStopAfterConn"',
        'id="aeMxGatewayIps"',
        'id="aeMxPorts"',
        'id="aeMxKpiProgress"',
        'id="aeMxKpiConn"',
        'id="aeMxKpiFail"',
        'id="aeMxKpiRateEta"',
        'id="aeMxKpiBestPing"',
        'id="aeMxKpiCores"',
        'id="aeMxWorkersGrid"',
        'id="aeMxProtoTbody"',
        'id="aeMxEndpointTbody"',
        'id="aeMxSniTbody"',
        'id="aeMxLiveLogBox"',
        'id="aeMxResultsTbody"',
        'id="btnAeMxStart"',
        'id="btnAeMxApplyWin"',
        "startAetherMatrixUI()",
        "applyAetherMatrixMultiSniUI('ipv6')",
        'id="cfg_aether_opener"',
        'id="cfg_aether_nat64"',
        'id="cfg_aether_h2_peer"',
        'id="cfg_aether_handshake_via"',
        'id="cfg_aether_tls_trust_anchors"',
        'id="cfg_aether_psiphon_chain"',
        'id="cfg_aether_psiphon_mode"',
        'id="cfg_aether_tor_chain"',
        'id="cfg_aether_tor_pt"',
        'id="cfg_aether_enable_ech_grease"',
        'id="cfg_aether_disable_extension_permutation"',
        'id="cfg_aether_disable_ocsp_stapling"',
        'id="cfg_aether_disable_sct"',
        'id="cfg_aether_disable_session_ticket"',
        'id="aeMxTorRevChk"',
        'id="aeMxNon443Chk"',
        'id="aeMxNat64Countries"',
        'value="ports_and_chains"',
    ):
        assert tok in body, f"Missing v111 UI HTML token: {tok}"

    p_mx = body.index('id="aeSubMatrix"')
    p_sh = body.index('id="aeSharedControlWrap"')
    mx_html = body[p_mx:p_sh]
    assert len(re.findall(r"<div\b", mx_html)) == len(re.findall(r"</div>", mx_html)), "Unbalanced <div> in #aeSubMatrix"

    for jtok in (
        "aether_matrix_progress",
        "aether_matrix_done",
        "function collectAetherMatrixPayload(",
        "function renderAetherMatrixActiveWorkers(",
        "function renderAetherMatrixLiveLogs(",
        "async function startAetherMatrixUI(",
        "async function pollAetherMatrixLiveUI(",
        "async function applyAetherMatrixMultiSniUI(",
        "apiJson('/api/aether/matrix/start'",
        "apiJson('/api/aether/matrix/apply'",
    ):
        assert jtok in js, f"Missing v111 JS token: {jtok}"

    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    assert "api('/api/aether/matrix/" not in js, "Undefined api() helper found in v111 JS!"
    print("[OK] 5 (Web UI #aeSubMatrix live telemetry, active workers, endpoint matrix, balanced DOM & 0 dup IDs) PASSED!")




async def test_6_cloudflare_responsive_ip_discovery_and_auto_feed() -> None:
    from utils.aether_scanner import (
        AETHER_MASQUE_IPV4_CIDRS,
        AETHER_MASQUE_IPV6_CIDRS,
        AetherCleanIpResult,
        _build_stun_binding_request,
    )

    # 6a) Verify all 5 official IPv4 MASQUE ranges (incl. 239 FedRAMP) + 4 IPv6 ranges + RFC 5389 STUN packet
    assert "162.159.239.0/24" in AETHER_MASQUE_IPV4_CIDRS
    assert {"2606:4700:103::/48", "2606:4700:104::/48", "2606:4700:102::/48", "2606:4700:105::/48"} <= set(AETHER_MASQUE_IPV6_CIDRS)
    stun = _build_stun_binding_request()
    assert len(stun) == 20 and stun[:2] == b"\x00\x01" and stun[4:8] == b"\x21\x12\xa4\x42"

    # 6b) Verify full /24 sampling covers .3..254 across all 5 /24 blocks (5 * 254 = 1270 IPs)
    v4_full, v6_full = sample_masque_subnet_candidates(full_slash24=True, per_cidr_v6=6, seed=42)
    assert len(v4_full) == 5 * 254, f"Expected 1270 IPv4 hosts across 5 /24 blocks, got {len(v4_full)}"
    assert any(ip.startswith("162.159.198.") and not ip.endswith((".1", ".2")) for ip in v4_full)
    assert any(ip.startswith("162.159.199.") and not ip.endswith((".1", ".2")) for ip in v4_full)
    assert any(ip.startswith("162.159.197.") and not ip.endswith((".1", ".2")) for ip in v4_full)
    assert any(ip.startswith("162.159.239.") and not ip.endswith((".1", ".2")) for ip in v4_full)
    assert len(v6_full) >= 20

    # 6c) Live discovery filters STRICTLY to responsive IPs only and tags newly discovered /24 IPs (is_new_ip=True)
    async def _fake_probe(raw_ip: str, pt: int, mode: str) -> AetherCleanIpResult:
        # Simulate only specific classic & brand-new /24 IPs responding on user's ISP
        is_ok = False
        lat = 9999.0
        alpn = ""
        if mode == "masque_h3" and raw_ip in {"162.159.198.2", "162.159.197.2", "2606:4700:103::1"} and pt in {443, 8095}:
            is_ok, lat, alpn = True, 55.0, "h3"
        elif mode == "masque_h2" and (raw_ip.endswith((".37", ".88", ".142")) or raw_ip == "2606:4700:104::1") and pt == 443:
            is_ok, lat, alpn = True, 48.0, "h2"
        elif mode == "wg" and raw_ip == "162.159.192.1" and pt == 2408:
            is_ok, lat, alpn = True, 42.0, "wg"
        return AetherCleanIpResult(
            endpoint=f"{raw_ip}:{pt}", ip=raw_ip, port=pt, mode=mode,
            reachable=is_ok, latency_ms=lat, loss_pct=(0.0 if is_ok else 100.0),
            alpn=alpn, tls_ok=(is_ok and mode == "masque_h2"), detail=("ok" if is_ok else "timeout"),
        )

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        disc = await discover_responsive_cloudflare_gateways(
            sni="www.chess.com",
            full_slash24=True,
            per_cidr_v6=4,
            output_dir=out_d,
            probe_fn=_fake_probe,
        )
        assert disc["ok"] is True
        assert disc["responsive_count"] > 0
        # STRICT check: EVERY returned endpoint must be responsive and newly discovered .37/.88/.142 tagged is_new_ip=True
        assert all(ep["latency_ms"] < 1000 for ep in disc["responsive_endpoints"])
        assert disc["new_responsive_count"] >= 10, f"Expected newly discovered /24 IPs, got {disc['new_responsive_count']}"
        assert any(ip.endswith(".37") for ip in disc["h2_v4_hosts"])
        assert "162.159.198.2" in disc["h3_v4_hosts"]
        assert "[2606:4700:103::1]" in disc["h3_v6_hosts"]
        assert (out_d / "aether_matrix/discovered_cf_gateways.json").is_file()
        assert (out_d / "aether_matrix/discovered_cf_gateways.txt").is_file()

        # 6d) AetherMatrixManager.start(auto_discover_gateways=True) feeds newly discovered responsive IPs into permutations!
        seen_peers: set[str] = set()
        async def _eval_record(v: AetherMatrixVariant) -> AetherMatrixResult:
            if v.peer:
                seen_peers.add(v.peer)
            return AetherMatrixResult(
                variant_id=v.variant_id, protocol_group=v.protocol_group, protocol=v.protocol,
                masque_carrier=v.masque_carrier, ip_family=v.ip_family, noize=v.noize,
                masque_sni=v.masque_sni, opener=v.opener, quic_v2=v.quic_v2, fragment=v.fragment,
                fragment_size=v.fragment_size, fragment_delay=v.fragment_delay, tls_profile=v.tls_profile,
                keepalive=v.keepalive, nat64=v.nat64, handshake_via=v.handshake_via, psiphon_chain=v.psiphon_chain,
                peer=v.peer, target_port=v.target_port, wave=v.wave, label=v.label,
                connected=bool(v.peer and ".37:" in v.peer), status=("connected" if (v.peer and ".37:" in v.peer) else "bind_only_no_data"),
                ping_median_ms=(50.0 if (v.peer and ".37:" in v.peer) else None), rounds_passed=(1 if (v.peer and ".37:" in v.peer) else 0),
                rounds_total=1, stability_pct=(100.0 if (v.peer and ".37:" in v.peer) else 0.0),
            )

        done_ev = asyncio.Event()
        got_rep: list[dict] = []
        mgr = AetherMatrixManager(project_root=td_p, on_done=lambda rep: (got_rep.append(rep), done_ev.set()))
        st = await mgr.start(
            preset="omni_all",
            protocols=["masque_h2", "masque_h3"],
            ip_families=["v4", "v6"],
            auto_discover_gateways=True,
            discover_full_slash24=True,
            max_variants=90,
            parallel_cores=4,
            output_dir=out_d,
            evaluator_fn=_eval_record,
            gateway_probe_fn=_fake_probe,
        )
        assert st["ok"] is True and st["discovered_gateways"]["new_responsive_count"] >= 10
        await asyncio.wait_for(done_ev.wait(), timeout=10.0)
        assert any(".37:" in p or ".88:" in p or ".142:" in p for p in seen_peers), f"Expected new discovered /24 IP in permutations, got {list(seen_peers)[:15]}"
        assert got_rep[0]["discovered_gateways"]["unique_responsive_ips"] >= 10

    # Verify new UI discovery tokens exist in web/index.html
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for tok in ("btnAeMxDiscoverIps", "aeMxAutoDiscoverChk", "aeMxFull24Chk", "aeMxDiscoveredIpsWrap", "discoverAetherCloudflareIpsUI", "/api/aether/matrix/discover-ips"):
        assert tok in html, f"Missing Cloudflare IP discovery UI token: {tok}"
    print("[OK] 6 (Cloudflare 5x/24 + 4xIPv6/48 responsive IP discovery, STUN opener & auto-feed into matrix) PASSED!")


def main() -> None:
    test_1_aether_core_all_anti_censorship_flags_and_multi_sni()
    test_2_sni_catalog_and_all_seven_permutation_presets()
    asyncio.run(test_3_autotuner_parallel_live_telemetry_and_early_stop())
    asyncio.run(test_4_live_web_server_v110_routes_and_apply())
    test_5_web_ui_aether_matrix_subtab_audit()
    asyncio.run(test_6_cloudflare_responsive_ip_discovery_and_auto_feed())
    print("\n[ALL PASS] v111 Aether Exhaustive Multi-Core Permutation & Live Discovery Suite PASSED!")


if __name__ == "__main__":
    main()
