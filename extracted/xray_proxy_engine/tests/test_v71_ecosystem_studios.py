"""Comprehensive v71 Ecosystem-Inspired & Creative Studios Test Suite:
1) REALITY SNI/Dest Target Scanner: domain/CIDR expansion, TLS 1.3 + ALPN h2 scoring & report export
2) Smart Config Surgeon: Stealth audit (0-100), VLESS/VMess/Trojan mutation, Fragment+Mux Xray JSON & CDN Clean-IP Mass Cloner
3) Composite QoS Index (0-100) + Persona Auto-Tagger (Gaming/AI/Banking/Stream/Daily) + Self-Healing Multi-Core Balancers
   (Xray burstObservatory leastPing/leastLoad, Mihomo consistent-hashing, strict sing-box 1.14+ urltest)
4) Live WebDashboardServer /api/tools/* & /sub/*-balancer endpoints + Web UI v71 integrity (0 dup IDs, all JS/API links valid)
"""
from __future__ import annotations

import asyncio
import base64
import collections
import json
import re
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from models.schemas import HealthyProxyRecord
from utils import json_compat as orjson
from utils.config_surgeon import (
    audit_proxy_uri,
    build_fragment_mux_xray_config,
    clone_with_clean_ips,
    mutate_proxy_uri,
)
from utils.qos_balancer import (
    build_mihomo_smart_balancer_yaml,
    build_singbox_urltest_balancer,
    build_xray_observatory_balancer,
    export_smart_balancer_suite,
    rank_pool_by_qos,
    score_healthy_record,
)
from utils.reality_scanner import (
    RealityTargetResult,
    evaluate_reality_score,
    expand_reality_targets,
    scan_reality_targets,
)
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


async def test_1_reality_sni_scanner_scoring_and_export() -> None:
    # 1a) Domain, host:port & CIDR expansion
    exp = expand_reality_targets("www.microsoft.com, https://swdist.apple.com:8443/path, 198.51.100.0/30")
    assert ("www.microsoft.com", 443, "www.microsoft.com") in exp
    assert ("swdist.apple.com", 8443, "swdist.apple.com") in exp
    assert ("198.51.100.1", 443, "") in exp and ("198.51.100.2", 443, "") in exp

    # 1b) Scoring matrix: Ideal TLS1.3+h2+valid vs TLS1.2 Incompatible
    sc_id, gr_id, _ = evaluate_reality_score(
        tls_version="TLSv1.3", alpn="h2", latency_ms=85.0, cert_valid=True, cert_days_left=90, cert_cn="www.microsoft.com", san_count=5
    )
    assert sc_id == 100 and gr_id == "Ideal"

    sc_bad, gr_bad, _ = evaluate_reality_score(
        tls_version="TLSv1.2", alpn="http/1.1", latency_ms=50.0, cert_valid=True, cert_days_left=90, cert_cn="old.test", san_count=1
    )
    assert gr_bad == "Incompatible" and sc_bad == 0

    # 1c) Concurrent scan_reality_targets with deterministic mock prober + file export
    import utils.reality_scanner as rs_mod
    orig_probe = rs_mod.probe_reality_target

    async def _mock_probe(host: str, port: int = 443, *, sni: str = "", timeout_sec: float = 4.0) -> RealityTargetResult:
        if "apple" in host:
            return RealityTargetResult(target=f"{host}:{port}", host=host, port=port, sni=host, ok=True, tls_version="TLSv1.3", alpn="h2", latency_ms=72.0, cert_valid=True, cert_cn=host, cert_days_left=120, reality_score=100, grade="Ideal")
        return RealityTargetResult(target=f"{host}:{port}", host=host, port=port, sni=host, ok=False, tls_version="TLSv1.2", alpn="http/1.1", latency_ms=220.0, cert_valid=True, reality_score=0, grade="Incompatible")

    rs_mod.probe_reality_target = _mock_probe  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as td:
            out_d = Path(td)
            rep = await scan_reality_targets(["old.example.com", "swdist.apple.com"], output_dir=out_d)
            assert rep["tested"] == 2 and rep["suitable_count"] == 1 and rep["ideal_count"] == 1
            assert rep["best_sni"] == "swdist.apple.com"
            assert (out_d / "reality_targets.json").is_file()
            assert "swdist.apple.com" in (out_d / "reality_snis.txt").read_text(encoding="utf-8")
    finally:
        rs_mod.probe_reality_target = orig_probe
    print("[OK] 1 (REALITY SNI/Dest Target Scanner expansion, TLS1.3+h2 scoring & exports) PASSED!")


def test_2_config_surgeon_audit_mutate_and_cdn_cloner() -> None:
    # 2a) Weak VLESS URI (allowInsecure=1, missing fp & alpn) -> low stealth score -> harden -> high score!
    weak_vless = "vless://11111111-2222-3333-4444-555555555551@example.com:443?type=ws&security=tls&allowInsecure=1&host=cdn.example.com&sni=cdn.example.com#OLD"
    aud = audit_proxy_uri(weak_vless)
    assert aud.ok is True and aud.cdn_cloneable is True and aud.stealth_score < 70
    assert any("ALLOW_INSECURE" in x for x in aud.issues)

    mut = mutate_proxy_uri(
        weak_vless,
        fingerprint="chrome",
        alpn="h2,http/1.1",
        harden_tls=True,
        sni_override="swdist.apple.com",
        remark_override="DE-Stealth",
        enable_fragment_json=True,
        enable_mux_json=True,
    )
    assert mut["ok"] is True and mut["score_delta"] >= 30 and mut["after"]["stealth_score"] >= 90
    assert "allowInsecure" not in mut["mutated_uri"] and "fp=chrome" in mut["mutated_uri"] and "sni=swdist.apple.com" in mut["mutated_uri"]
    xr = mut["xray_json"]
    assert xr is not None and any(ob.get("tag") == "fragment" for ob in xr["outbounds"])
    assert xr["outbounds"][0]["mux"]["enabled"] is True

    # 2b) XTLS Vision flow must NOT get Mux enabled
    vision_ob = {"protocol": "vless", "settings": {"vnext": [{"users": [{"flow": "xtls-rprx-vision"}]}]}}
    xr_vis = build_fragment_mux_xray_config(vision_ob, enable_fragment=True, enable_mux=True)
    assert "mux" not in xr_vis["outbounds"][0]

    # 2c) VMess base64 mutation + CDN Clean-IP Mass Cloner
    vm_obj = {"v": "2", "ps": "VM", "add": "cdn.example.com", "port": "443", "id": "11111111-2222-3333-4444-555555555552", "aid": "0", "net": "ws", "tls": "tls", "sni": "cdn.example.com", "host": "cdn.example.com", "allowInsecure": 1}
    vm_uri = "vmess://" + base64.b64encode(json.dumps(vm_obj).encode()).decode()
    vm_mut = mutate_proxy_uri(vm_uri, fingerprint="firefox", harden_tls=True, remark_override="VM-Hard")
    assert vm_mut["ok"] is True and vm_mut["after"]["fingerprint"] == "firefox" and vm_mut["after"]["allow_insecure"] is False

    cl = clone_with_clean_ips(weak_vless, "104.16.10.1:443\n172.67.20.2:443\n104.16.10.1:443", remark_prefix="CF71")
    assert cl["ok"] is True and cl["count"] == 2 and cl["cdn_cloneable"] is True
    assert "104.16.10.1" in cl["uris"][0] and "172.67.20.2" in cl["uris"][1]
    assert len(base64.b64decode(cl["base64"]).decode("utf-8").splitlines()) == 2
    print("[OK] 2 (Smart Config Surgeon stealth audit, VLESS/VMess mutation, Fragment+Mux JSON & CDN Mass Cloner) PASSED!")


def test_3_qos_scoring_personas_and_self_healing_balancers() -> None:
    rec_elite = HealthyProxyRecord(
        canonical_hash="h_elite",
        raw_uri="vless://11111111-2222-3333-4444-555555555551@1.2.3.4:443?security=reality&pbk=abc&sni=www.microsoft.com&fp=chrome#DE-Elite",
        working_uri="vless://11111111-2222-3333-4444-555555555551@1.2.3.4:443?security=reality&pbk=abc&sni=www.microsoft.com&fp=chrome#DE-Elite",
        protocol="vless", remark="DE-Elite", server_host="1.2.3.4", resolved_ip="1.2.3.4", server_port=443,
        transport="tcp", security="reality", allow_insecure=False, core_engine="xray", json_filename="t",
        outbound_tag="p1", exit_ipv4="88.1.2.3", country_code="DE", colo="FRA", tcp_ms=30.0, ping_ms=75.0,
        warm_ping_ms=70.0, probe_source="cf", rescue_pass=0, scan_route="Iran",
        speed_kbps=2400.0, dpi_cut_passed=True, clean_score=94, is_clean_residential=True,
        kyc_score=95, kyc_grade="Bank-Ready", site_unlocks="GPT,Claude,NF,YT",
        udp_ok=True, nat_type="FullCone", jitter_ms=8.0, stability_score=98, security_status="clean",
    )
    rec_basic = HealthyProxyRecord(
        canonical_hash="h_basic",
        raw_uri="trojan://pw123@5.6.7.8:443?sni=ex.com#US-Basic",
        working_uri="trojan://pw123@5.6.7.8:443?sni=ex.com#US-Basic",
        protocol="trojan", remark="US-Basic", server_host="5.6.7.8", resolved_ip="5.6.7.8", server_port=443,
        transport="tcp", security="tls", allow_insecure=False, core_engine="xray", json_filename="t",
        outbound_tag="p2", exit_ipv4="44.1.2.3", country_code="US", colo="IAD", tcp_ms=120.0, ping_ms=340.0,
        warm_ping_ms=340.0, probe_source="cf", rescue_pass=0, scan_route="Proxy",
    )

    q_el = score_healthy_record(rec_elite)
    q_bs = score_healthy_record(rec_basic)
    assert q_el.qos_score >= 90 and q_el.qos_grade == "S-Tier"
    assert {"Gaming", "AI", "Banking", "Stream", "Daily"}.issubset(set(q_el.personas))
    assert q_el.qos_score > q_bs.qos_score

    ranked = rank_pool_by_qos([rec_basic, rec_elite])
    assert ranked[0][0].canonical_hash == "h_elite"

    xr_bal = build_xray_observatory_balancer(ranked)
    assert "burstObservatory" in xr_bal
    bal_types = {b["strategy"]["type"] for b in xr_bal["routing"]["balancers"]}
    assert "leastPing" in bal_types and "leastLoad" in bal_types

    mi_yaml = build_mihomo_smart_balancer_yaml(ranked)
    assert "consistent-hashing" in mi_yaml and "url-test" in mi_yaml and "fallback" in mi_yaml and "🤖 AI-Nodes" in mi_yaml

    sb_bal = build_singbox_urltest_balancer(ranked)
    assert sb_bal["route"]["rules"][0] == {"action": "sniff"}
    assert sb_bal["route"]["default_domain_resolver"] == "dns_local"
    assert all("address" not in ds and "type" in ds for ds in sb_bal["dns"]["servers"])
    assert any(ob.get("type") == "urltest" for ob in sb_bal["outbounds"])

    with tempfile.TemporaryDirectory() as td:
        res = export_smart_balancer_suite(Path(td), [rec_basic, rec_elite])
        assert res["total_ranked"] == 2 and res["persona_counts"]["Gaming"] == 1
        assert Path(res["files"]["xray_balancer"]).is_file()
        assert Path(res["files"]["mihomo_balancer"]).is_file()
        assert Path(res["files"]["singbox_balancer"]).is_file()
    print("[OK] 3 (QoS Index 0-100 + Persona Tagger + Xray Observatory / Mihomo / sing-box 1.14+ Balancers) PASSED!")


async def test_4_live_web_api_and_ui_integrity() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 71 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_d = td_p / "output"
        out_d.mkdir(parents=True)
        # Seed verified.txt with one proxy so QoS/Balancer endpoints have a live pool
        sample_uri = "vless://11111111-2222-3333-4444-555555555551@example.com:443?type=ws&security=tls&allowInsecure=1&host=cdn.example.com&sni=cdn.example.com#DE-Test"
        (out_d / "verified.txt").write_text(sample_uri + "\n", encoding="utf-8")
        (out_d / "aether_clean_ips.txt").write_text("104.16.10.1:443\n172.67.10.2:443\n", encoding="utf-8")

        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        assert hasattr(srv, "_route_ecosystem_studios")
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None, parse_json: bool = True):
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
                    st = int(hdr.split(b" ", 2)[1])
                    return st, (orjson.loads(b) if parse_json else b.decode("utf-8", errors="replace"))
                finally:
                    w.close()

            st1, j1 = await _req("POST", "/api/tools/surgeon/inspect", {"uri": sample_uri})
            assert st1 == 200 and j1["ok"] is True and j1["audit"]["cdn_cloneable"] is True

            st2, j2 = await _req("POST", "/api/tools/surgeon/mutate", {"uri": sample_uri, "fingerprint": "chrome", "harden_tls": True, "enable_fragment_json": True})
            assert st2 == 200 and j2["ok"] is True and j2["score_delta"] > 0

            # Auto-loads aether_clean_ips.txt when clean_ips omitted!
            st3, j3 = await _req("POST", "/api/tools/surgeon/clone-cdn", {"uri": sample_uri})
            assert st3 == 200 and j3["ok"] is True and j3["count"] == 2

            st4, j4 = await _req("GET", "/api/tools/qos-matrix")
            assert st4 == 200 and j4["ok"] is True and j4["total_ranked"] == 1

            st5, j5 = await _req("POST", "/api/tools/balancer/build", {})
            assert st5 == 200 and j5["ok"] is True and j5["balancer"]["total_ranked"] == 1

            st_sub1, txt_mi = await _req("GET", "/sub/mihomo-balancer", parse_json=False)
            st_sub2, j_xr = await _req("GET", "/sub/xray-balancer", parse_json=True)
            st_sub3, j_sb = await _req("GET", "/sub/singbox-balancer", parse_json=True)
            assert st_sub1 == 200 and "consistent-hashing" in txt_mi
            assert st_sub2 == 200 and "burstObservatory" in j_xr
            assert st_sub3 == 200 and j_sb["route"]["rules"][0] == {"action": "sniff"}
        finally:
            await srv.stop()

    # Audit web/index.html v71 tokens & zero duplicate IDs
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")
    dups = [k for k, v in collections.Counter(re.findall(r'\bid=["\']([^"\']+)["\']', html)).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        'id="gwSubReality"', 'id="gwSubSurgeon"', 'id="qosBalancerStudio"',
        'id="btnRealityScan"', 'id="btnSurgeonMutate"', 'id="btnSurgeonClone"', 'id="btnBuildBalancers"',
        "function runRealityScanUI(", "function mutateSurgeonUriUI(", "function cloneSurgeonCdnUI(", "function buildSmartBalancersUI(",
    ):
        assert tok in html, f"Missing v71 UI token: {tok}"
    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"
    print("[OK] 4 (Live WebDashboardServer /api/tools/* + /sub/*-balancer + Web UI v71 integrity) PASSED!")


def main() -> None:
    asyncio.run(test_1_reality_sni_scanner_scoring_and_export())
    test_2_config_surgeon_audit_mutate_and_cdn_cloner()
    test_3_qos_scoring_personas_and_self_healing_balancers()
    asyncio.run(test_4_live_web_api_and_ui_integrity())
    print("\n[ALL PASS] v71 Ecosystem-Inspired & Creative Studios Suite PASSED!")


if __name__ == "__main__":
    main()
