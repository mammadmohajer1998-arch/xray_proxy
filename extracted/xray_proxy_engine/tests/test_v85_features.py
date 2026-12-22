"""Comprehensive v85 Test Suite:
1. Multi-Edge Self-Healing Cloudflare Failover (utils/multi_edge_failover.py)
2. ISP Censorship & Survival Profiler (utils/isp_survival_profiler.py)
3. Smart Config Auto-Healer (scanner/config_healer.py + batch_builder ALPN/uTLS/port)
4. Iran Deep Network Bottleneck Fixes (tcp_precheck /16 + SYN pacer, DoH multi-IP rotation,
   batch_builder tcpNoDelay + alpn_override, AdaptiveConcurrencyLimiter upstream_hol_guard)
5. Web API, Config Registry & Dashboard HTML integration (/api/isp-profile, /api/tools/cf-multi-edge/build, /sub/cf-multi-edge*)
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig, ENGINE_USER_AGENT, ENGINE_VERSION
from cores.batch_builder import prepare_outbound_for_runtime
from models.schemas import (
    CoreEngine,
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
)
from precheck.dns_resolver import DOH_BOOTSTRAP_IP_POOLS, _DohEndpointPool, _is_poisoned_ip
from precheck.tcp_precheck import _SynRatePacer, _ipv4_slash16
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.config_healer import (
    SmartConfigAutoHealer,
    build_healed_uri,
    plan_healing_mutations,
)
from scanner.health_scanner import BatchScanOutput
from utils.advanced_config_registry import (
    ADVANCED_SPECS_BY_KEY,
    apply_advanced_config_overrides,
)
from utils.cf_cleaner import CleanCfEndpoint
from utils.isp_survival_profiler import (
    build_isp_survival_profile,
    load_isp_survival_profile,
    prioritize_records_by_isp_profile,
    save_isp_survival_profile,
)
from utils.multi_edge_failover import (
    build_cf_multi_edge_bundle,
    select_diverse_clean_edges,
)


def _mk_healthy(
    idx: int,
    *,
    protocol: str = "vless",
    transport: str = "ws",
    security: str = "tls",
    server_host: str = "cf.example.com",
    server_port: int = 443,
    is_cf: bool = True,
    ping_ms: float = 120.0,
    country_code: str = "DE",
    dpi_status: str = "ok",
    dpi_cut_passed: bool | None = True,
    uri: str | None = None,
) -> HealthyProxyRecord:
    raw = uri or f"vless://11111111-1111-1111-1111-1111111111{idx:02d}@{server_host}:{server_port}?encryption=none&security={security}&type={transport}&host={server_host}&sni={server_host}#Node{idx}"
    return HealthyProxyRecord(
        canonical_hash=f"h_{idx:04d}",
        raw_uri=raw,
        protocol=protocol,
        remark=f"Node{idx}",
        server_host=server_host,
        resolved_ip="104.16.1.1" if is_cf else "5.6.7.8",
        server_port=server_port,
        transport=transport,
        security=security,
        allow_insecure=False,
        core_engine="xray",
        json_filename=f"p{idx}.json",
        outbound_tag=f"p_{idx}",
        exit_ipv4=f"45.10.20.{idx}",
        country_code=country_code,
        colo="FRA",
        tcp_ms=40.0,
        ping_ms=ping_ms,
        warm_ping_ms=ping_ms * 0.7,
        probe_source="http://cp.cloudflare.com",
        rescue_pass=0,
        is_cloudflare=is_cf,
        is_cdn=is_cf,
        cdn_type="Cloudflare" if is_cf else "Direct",
        scan_route=ScanRoute.IRAN.value,
        sni=server_host,
        host_header=server_host,
        dpi_status=dpi_status,
        dpi_cut_passed=dpi_cut_passed,
        working_uri=raw,
    )


def _mk_proxy(
    idx: int,
    *,
    protocol: str = "vless",
    transport: str = "ws",
    security: str = "tls",
    server_host: str = "edge.example.com",
    server_port: int = 443,
    is_cf: bool = False,
    tcp_ms: float | None = 85.0,
) -> ProxyRecord:
    raw = f"{protocol}://22222222-2222-2222-2222-2222222222{idx:02d}@{server_host}:{server_port}?security={security}&type={transport}&sni={server_host}&host={server_host}#P{idx}"
    return ProxyRecord(
        canonical_hash=f"p_{idx:04d}",
        raw_uri=raw,
        protocol=protocol,
        remark=f"P{idx}",
        server_host=server_host,
        server_port=server_port,
        transport=transport,
        security=security,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        json_filename=f"p{idx}.json",
        outbound_tag=f"tag_{idx}",
        resolved_ip="104.18.10.1" if is_cf else "91.10.20.30",
        is_cloudflare=is_cf,
        sni=server_host,
        host_header=server_host,
        tcp_ms=tcp_ms,
    )


# ---------------------------------------------------------------------------
# 1. Multi-Edge Self-Healing Cloudflare Failover Tests
# ---------------------------------------------------------------------------
def test_select_diverse_clean_edges_prefers_distinct_slash24() -> None:
    eps = [
        CleanCfEndpoint(ip="104.16.1.10", port=443, latency_ms=40.0),
        CleanCfEndpoint(ip="104.16.1.20", port=443, latency_ms=45.0),  # same /24 as .10
        CleanCfEndpoint(ip="104.16.2.10", port=443, latency_ms=55.0),
        CleanCfEndpoint(ip="172.64.5.10", port=443, latency_ms=60.0),
        CleanCfEndpoint(ip="188.114.96.5", port=443, latency_ms=65.0),
    ]
    chosen = select_diverse_clean_edges(eps, max_edges=4)
    assert len(chosen) == 4
    slash24s = {".".join(e.ip.split(".")[:3]) for e in chosen}
    assert len(slash24s) == 4
    assert chosen[0].ip == "104.16.1.10"
    assert "104.16.1.20" not in {e.ip for e in chosen}


def test_build_cf_multi_edge_bundle_exports_all_formats(tmp_path: Path | None = None) -> None:
    with tempfile.TemporaryDirectory() as td:
        out_dir = tmp_path if tmp_path is not None else Path(td)
        cf1 = _mk_healthy(1, is_cf=True, ping_ms=110.0)
        cf2 = _mk_healthy(2, is_cf=True, ping_ms=130.0)
        direct = _mk_healthy(3, is_cf=False, security="reality", server_host="direct.example.com")
        edges = [
            CleanCfEndpoint(ip="104.16.10.5", port=443, latency_ms=42.0),
            CleanCfEndpoint(ip="172.64.20.8", port=443, latency_ms=50.0),
            CleanCfEndpoint(ip="188.114.96.12", port=443, latency_ms=58.0),
        ]
        res = build_cf_multi_edge_bundle(
            [cf1, cf2, direct],
            edges,
            output_dir=out_dir,
            max_cf_nodes=5,
            edges_per_node=3,
        )
        assert res.source_cf_nodes == 2  # direct REALITY excluded!
        assert res.edges_per_node == 3
        assert res.total_edge_variants == 6
        assert res.xray_outbounds == 6
        assert res.singbox_outbounds == 6
        assert res.clash_proxies == 6

        xr = json.loads((out_dir / "exports/cf_multi_edge_xray.json").read_text(encoding="utf-8"))
        assert xr["observatory"]["subjectSelector"] == ["cf-edge-"]
        assert xr["routing"]["balancers"][0]["strategy"]["type"] == "leastPing"

        sb = json.loads((out_dir / "exports/cf_multi_edge_singbox.json").read_text(encoding="utf-8"))
        assert any(ob.get("type") == "urltest" and ob.get("tag") == "cf-auto" for ob in sb["outbounds"])
        assert sb["route"]["default_domain_resolver"] == "local-dns"

        cl_txt = (out_dir / "exports/cf_multi_edge_clash.yaml").read_text(encoding="utf-8")
        assert "CF-AUTO-FASTEST" in cl_txt
        assert "CF-Node-01-DE" in cl_txt
        assert "type: fallback" in cl_txt


# ---------------------------------------------------------------------------
# 2. ISP Censorship & Survival Profiler Tests
# ---------------------------------------------------------------------------
def test_isp_survival_profiler_scoring_persistence_and_prioritization(tmp_path: Path | None = None) -> None:
    with tempfile.TemporaryDirectory() as td:
        out_dir = tmp_path if tmp_path is not None else Path(td)
        healthy = [
            _mk_healthy(1, protocol="vless", transport="xhttp", security="reality", is_cf=False, ping_ms=95.0),
            _mk_healthy(2, protocol="vless", transport="xhttp", security="reality", is_cf=False, ping_ms=110.0),
            _mk_healthy(3, protocol="vmess", transport="ws", security="tls", is_cf=True, ping_ms=210.0, dpi_status="dpi_cut", dpi_cut_passed=False),
        ]
        failures = [
            ScanFailureRecord(
                canonical_hash="f_1", raw_uri="vmess://x", protocol="vmess", json_filename="f1.json",
                failure_stage="probe", triage_reason="timeout", attempts=2, last_error="timeout",
                transport="ws", security="tls", server_port=443, is_cloudflare=True,
            ),
            ScanFailureRecord(
                canonical_hash="f_2", raw_uri="trojan://y", protocol="trojan", json_filename="f2.json",
                failure_stage="post_handshake_cut", triage_reason="dpi_cut", attempts=1, last_error="cut",
                transport="tcp", security="tls", server_port=443, is_cloudflare=False,
            ),
        ]
        prof = build_isp_survival_profile(healthy, failures, cut_hashes={"h_0003"}, run_id=7)
        assert prof["totals"]["alive"] == 2
        assert prof["totals"]["dpi_cut"] == 2
        assert prof["totals"]["failed"] == 1
        assert prof["top_combos"][0]["key"] == "vless+xhttp+reality|Direct"
        assert prof["top_combos"][0]["survival_pct"] == 100.0
        assert prof["recommendations"]

        saved = save_isp_survival_profile(out_dir, prof)
        assert saved.is_file()
        loaded = load_isp_survival_profile(out_dir)
        assert loaded is not None and loaded["run_id"] == 7

        # Prioritization moves winning vless+xhttp+reality ahead of low-score vmess+ws+tls without dropping anything
        r_bad = _mk_proxy(10, protocol="vmess", transport="ws", security="tls", is_cf=True)
        r_win = _mk_proxy(11, protocol="vless", transport="xhttp", security="reality", is_cf=False)
        ordered, boosted = prioritize_records_by_isp_profile([r_bad, r_win], loaded)
        assert len(ordered) == 2
        assert ordered[0].canonical_hash == r_win.canonical_hash
        assert boosted >= 1


# ---------------------------------------------------------------------------
# 3. Smart Config Auto-Healer + Runtime ALPN/uTLS/Port Mutation Tests
# ---------------------------------------------------------------------------
def test_build_healed_uri_vless_and_vmess() -> None:
    vless = "vless://aaaa@1.2.3.4:443?security=tls&type=ws&sni=cdn.example.com#MyNode"
    healed = build_healed_uri(vless, utls_fp="firefox", alpn="http/1.1", new_port=2083)
    assert ":2083?" in healed
    assert "fp=firefox" in healed
    assert "alpn=http%2F1.1" in healed
    assert healed.endswith("#MyNode")

    vm_obj = {"v": "2", "add": "1.2.3.4", "port": 443, "id": "uuid", "net": "ws", "tls": "tls"}
    vm_uri = "vmess://" + base64.b64encode(json.dumps(vm_obj).encode()).decode()
    healed_vm = build_healed_uri(vm_uri, utls_fp="safari", alpn="h2,http/1.1", new_port=8443)
    dec = json.loads(base64.b64decode(healed_vm[8:] + "==").decode())
    assert dec["fp"] == "safari"
    assert dec["alpn"] == "h2,http/1.1"
    assert dec["port"] == 8443


def test_plan_healing_mutations_respects_security_and_cloudflare() -> None:
    r_rel = _mk_proxy(1, security="reality", is_cf=False)
    m_rel = plan_healing_mutations(r_rel)
    assert len(m_rel) == 2
    assert all(m.alt_port is None and m.alpn == "" for m in m_rel)

    r_cf = _mk_proxy(2, security="tls", is_cf=True, server_port=443)
    m_cf = plan_healing_mutations(r_cf)
    assert len(m_cf) == 2
    assert m_cf[0].alpn == "http/1.1" and m_cf[0].utls_fp == "firefox"
    assert m_cf[1].alt_port in {2053, 2083, 2087, 2096, 8443}


def test_smart_config_auto_healer_passes_alpn_and_utls_overrides() -> None:
    async def _run():
        cfg = AppConfig()
        rec = _mk_proxy(1, security="tls", is_cf=True, server_port=443)
        captured_calls: list[dict] = []

        class _FakeScanner:
            async def scan_records(self, recs, **kwargs):
                captured_calls.append(kwargs)
                out = BatchScanOutput()
                h = _mk_healthy(1, is_cf=True, uri=recs[0].revived_uri)
                h.canonical_hash = recs[0].canonical_hash
                h.revived_uri = recs[0].revived_uri
                out.healthy_records.append(h)
                out.healthy_source_proxies.append(recs[0])
                return out

        healer = SmartConfigAutoHealer(cfg, _FakeScanner())  # type: ignore[arg-type]
        summary = await healer.heal_candidates([rec], max_candidates=10)
        assert summary.candidates_tested == 1
        assert len(summary.healed_healthy) == 1
        assert summary.mutations_won == {"alpn_h1_firefox": 1}
        assert len(captured_calls) == 1
        assert captured_calls[0]["utls_fp_overrides"] == {rec.canonical_hash: "firefox"}
        assert captured_calls[0]["alpn_overrides"] == {rec.canonical_hash: "http/1.1"}
        assert "fp=firefox" in rec.revived_uri
        assert "alpn=http%2F1.1" in rec.revived_uri

    asyncio.run(_run())


def test_prepare_outbound_applies_alpn_and_tcp_nodelay() -> None:
    rec = _mk_proxy(1, security="tls", is_cf=False)
    rec.resolved_ip = rec.server_host
    ob = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": rec.server_host, "port": 443}]},
        "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": rec.server_host}},
    }
    prep = prepare_outbound_for_runtime(rec, ob, alpn_override="http/1.1", tcp_nodelay=True)
    assert prep["streamSettings"]["tlsSettings"]["alpn"] == ["http/1.1"]
    assert prep["streamSettings"]["sockopt"]["tcpNoDelay"] is True


# ---------------------------------------------------------------------------
# 4. Iran Deep Network Bottleneck & Config Registry Tests
# ---------------------------------------------------------------------------
def test_iran_bottleneck_primitives() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 85
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    assert _ipv4_slash16("45.134.252.9") == "45.134.0.0/16"
    assert _ipv4_slash16("2001:db8::1") is None
    assert _is_poisoned_ip("10.10.34.99") is True
    assert _is_poisoned_ip("1.1.1.1") is False
    assert len(DOH_BOOTSTRAP_IP_POOLS["cloudflare-dns.com"]) == 2

    pool = _DohEndpointPool("https://cloudflare-dns.com/dns-query", pool_size=1, qps=10, timeout=2.0)
    first_ip = pool.connect_host
    pool._record_cb_transient_fail()
    assert pool.connect_host != first_ip
    assert pool.bootstrap_rotations == 1

    async def _test_hol_and_pacer():
        pacer = _SynRatePacer(1000.0, burst=2)
        await pacer.acquire()
        await pacer.acquire()
        lim = AdaptiveConcurrencyLimiter(
            initial_limit=40, min_limit=10, max_limit=60, upstream_hol_guard=True
        )
        for _ in range(10):
            await lim.record_success(100.0)
        for _ in range(12):
            await lim.record_success(550.0)
        assert lim.hol_backoff_events >= 1
        assert lim.current_limit < 40

    asyncio.run(_test_hol_and_pacer())


def test_v85_advanced_config_registry_roundtrip() -> None:
    for key in (
        "enable_cf_multi_edge_failover",
        "cf_multi_edge_max_nodes",
        "cf_multi_edge_count",
        "enable_isp_survival_profiler",
        "enable_isp_profile_prioritize",
        "enable_smart_config_healer",
        "smart_healer_max_candidates",
        "enable_xray_tcp_nodelay",
    ):
        assert key in ADVANCED_SPECS_BY_KEY

    cfg = AppConfig()
    applied = apply_advanced_config_overrides(
        cfg,
        {
            "cf_multi_edge_count": 5,
            "smart_healer_max_candidates": 80,
            "enable_smart_config_healer": False,
        },
    )
    assert applied == 3
    assert cfg.cf_multi_edge_count == 5
    assert cfg.smart_healer_max_candidates == 80
    assert cfg.enable_smart_config_healer is False


# ---------------------------------------------------------------------------
# 5. Web API & Dashboard Integration Tests
# ---------------------------------------------------------------------------
def test_v85_web_api_and_dashboard_tokens() -> None:
    from web_server import WebDashboardServer

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="cfMultiEdgeStudio"',
        'id="ispSurvivalStudio"',
        "buildCfMultiEdgeUI()",
        "loadIspSurvivalProfileUI(true)",
        "/api/tools/cf-multi-edge/build",
        "/api/isp-profile",
        "downloadOutput('cf_multi_edge_xray')",
        "downloadOutput('isp_survival_profile')",
    ):
        assert tok in html, f"Missing v85 HTML token: {tok}"

    async def _http_req(port: int, method: str, path: str, body_obj: dict | None = None) -> tuple[int, bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            body_b = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body_b)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body_b
            writer.write(req)
            await writer.drain()
            raw = await reader.read()
            head, _, payload = raw.partition(b"\r\n\r\n")
            status = int(head.split(b"\r\n", 1)[0].split(b" ")[1])
            return status, payload
        finally:
            writer.close()

    async def _run_srv():
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "output").mkdir(parents=True, exist_ok=True)
            cf1 = _mk_healthy(1, is_cf=True, ping_ms=95.0)
            cf2 = _mk_healthy(2, is_cf=True, ping_ms=115.0)
            (proj / "output" / "verified.txt").write_text(
                "\n".join([cf1.working_uri, cf2.working_uri]) + "\n", encoding="utf-8"
            )
            srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=proj, web_dir=ROOT / "web")

            async def _fake_pool(_settings):
                return [cf1, cf2]

            srv._load_healthy_pool_for_composer = _fake_pool  # type: ignore[method-assign]
            await srv.start()
            try:
                st1, b1 = await _http_req(
                    srv.bound_port,
                    "POST",
                    "/api/tools/cf-multi-edge/build",
                    {
                        "edges_per_node": 3,
                        "clean_ips": ["104.16.10.5:443", "172.64.20.8:443", "188.114.96.12:443"],
                    },
                )
                assert st1 == 200, f"Unexpected status {st1}: {b1!r}"
                j1 = json.loads(b1)
                assert j1["ok"] is True
                assert j1["result"]["source_cf_nodes"] == 2
                assert j1["result"]["total_edge_variants"] == 6

                st_sub, b_sub = await _http_req(srv.bound_port, "GET", "/sub/cf-multi-edge")
                assert st_sub == 200
                assert len(b_sub.decode("utf-8").strip().splitlines()) == 6

                st2, b2 = await _http_req(srv.bound_port, "GET", "/api/isp-profile?refresh=1")
                assert st2 == 200, f"Unexpected status {st2}: {b2!r}"
                j2 = json.loads(b2)
                assert j2["ok"] is True and j2["has_profile"] is True
                assert j2["profile"]["totals"]["alive"] == 2
            finally:
                await srv.stop()

    asyncio.run(_run_srv())


def main() -> None:
    test_select_diverse_clean_edges_prefers_distinct_slash24()
    test_build_cf_multi_edge_bundle_exports_all_formats()
    test_isp_survival_profiler_scoring_persistence_and_prioritization()
    test_build_healed_uri_vless_and_vmess()
    test_plan_healing_mutations_respects_security_and_cloudflare()
    test_smart_config_auto_healer_passes_alpn_and_utls_overrides()
    test_prepare_outbound_applies_alpn_and_tcp_nodelay()
    test_iran_bottleneck_primitives()
    test_v85_advanced_config_registry_roundtrip()
    test_v85_web_api_and_dashboard_tokens()
    print("\n[ALL PASS] v85 Multi-Edge CF Failover + ISP Survival Profiler + Smart Config Auto-Healer Suite PASSED!")


if __name__ == "__main__":
    main()
