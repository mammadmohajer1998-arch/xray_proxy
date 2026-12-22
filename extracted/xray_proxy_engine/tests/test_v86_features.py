"""Comprehensive v86 Test Suite (Packages 1-5):
1) Package 1: Multi-CDN Clean-IP (Fastly/Gcore/CloudFront/ArvanCloud/BunnyCDN) + RescueEngine.run_multi_cdn_revival + Multi-CDN Failover Bundles
2) Package 2: Self-Healing VPN Client (Multi-Node Observatory Xray/sing-box configs, Auto-Failover with Sticky Bank Lock, Telemetry Sparkline)
3) Package 3: Sub Yield Attribution (kyc_count) + Exponential Backoff Quarantine (SQLite + sub_fetcher), Multi-ISP Profiles, ResidentCorePool Prewarm
4) Package 4: Auto-ECH (HTTPS/SVCB text & RFC 9460 wire parsing + DoH + injection), Hysteria2 hop_interval, XHTTP Split downloadSettings, Fragment Client Bundle
5) Package 5: Modular web_routes (StaticAssetServer gzip + ETag + 304 + traversal block), live WebDashboardServer v86 endpoints & web/index.html pagination
"""
from __future__ import annotations

import asyncio
import base64
import gzip
import json
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig, ENGINE_USER_AGENT, ENGINE_VERSION
from cores.base_runner import CoreRunnerBase
from cores.resident_pool import ResidentCorePool
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from parsers.registry import parse_uri
from scanner.health_scanner import BatchScanOutput
from scanner.rescue_engine import RescueEngine
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.advanced_config_registry import ADVANCED_SPECS_BY_KEY, apply_advanced_config_overrides
from utils.ech_and_fragment import (
    export_fragment_client_bundle,
    fetch_ech_config_list_via_doh,
    inject_ech_into_outbound,
    parse_ech_from_https_rr_data,
    parse_ech_from_https_wire,
)
from utils.isp_survival_profiler import (
    build_isp_survival_profile,
    infer_isp_profile_key,
    list_isp_survival_profiles,
    load_isp_survival_profile,
    save_isp_survival_profile,
)
from utils.multi_cdn_cleaner import CleanCdnEndpoint, apply_clean_cdn_ip_to_records
from utils.multi_edge_failover import build_multi_cdn_failover_bundles
from utils.port_pool import PortPool
from utils.settings_store import SettingsStore
from utils.sub_fetcher import fetch_subscriptions_detailed
from utils.vpn_client import (
    VALID_CLIENT_SETTING_KEYS,
    DeviceVpnClientManager,
    VpnClientConfig,
    build_singbox_multinode_client_config,
    build_xray_multinode_client_config,
)
from web_routes.static_assets import StaticAssetServer
from web_server import WebDashboardServer


def _mk_healthy(
    h: str,
    *,
    uri: str,
    cdn_type: str = "Direct",
    scan_route: str = ScanRoute.IRAN.value,
    ping_ms: float = 90.0,
    sni: str = "edge.example.com",
    dpi_profile: str = "",
) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=h,
        raw_uri=uri,
        working_uri=uri,
        protocol="vless",
        remark=h,
        server_host="151.101.1.1" if cdn_type == "Fastly" else "8.8.8.8",
        resolved_ip="151.101.1.1" if cdn_type == "Fastly" else "8.8.8.8",
        server_port=443,
        transport="ws",
        security="tls",
        sni=sni,
        host_header=sni,
        allow_insecure=False,
        core_engine="xray",
        json_filename="all.json",
        outbound_tag=f"p_{h}",
        exit_ipv4="93.184.216.34",
        country_code="DE",
        colo="FRA",
        tcp_ms=25.0,
        ping_ms=ping_ms,
        warm_ping_ms=ping_ms,
        probe_source="trace",
        rescue_pass=0,
        scan_route=scan_route,
        is_cdn=(cdn_type != "Direct"),
        cdn_type=cdn_type,
        dpi_profile=dpi_profile,
    )


async def test_1_multi_cdn_revival_and_failover_bundle() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 86 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    fastly_uri = "vless://11111111-2222-3333-4444-555555555555@151.101.1.10:443?type=ws&security=tls&sni=app.fastly.example&host=app.fastly.example&path=/ws#F1"
    rec, _ = parse_uri(fastly_uri, json_filename="a.json", enable_dual_core=False)
    rec.resolved_ip = "151.101.1.10"
    clean_map = {
        "Fastly": [
            CleanCdnEndpoint("Fastly", "151.101.2.10", 443, 35.0),
            CleanCdnEndpoint("Fastly", "151.101.3.10", 443, 42.0),
            CleanCdnEndpoint("Fastly", "151.101.4.10", 443, 48.0),
        ]
    }
    cnt = apply_clean_cdn_ip_to_records([rec], clean_map)
    assert cnt == 1 and rec.runtime_address_override == ("151.101.2.10", 443) and "151.101.2.10" in rec.revived_uri

    seen_ov: dict[str, tuple[str, int | None]] = {}

    class _SpyScanner:
        async def scan_records(self, records, **kw):
            seen_ov.update(kw.get("address_overrides") or {})
            out = BatchScanOutput()
            out.healthy_records.append(_mk_healthy(records[0].canonical_hash, uri=records[0].revived_uri, cdn_type="Fastly"))
            out.healthy_source_proxies.append(records[0])
            return out

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    eng = RescueEngine(AppConfig(), _SpyScanner(), _NoSb())  # type: ignore[arg-type]
    r_sum = await eng.run_multi_cdn_revival([rec], clean_map)
    assert r_sum.rescued_from_clean_cf == 1
    assert seen_ov[rec.canonical_hash][0] == "151.101.3.10", "Should pick alternate Fastly edge IP!"

    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        h_f = _mk_healthy("f_node_1", uri=fastly_uri, cdn_type="Fastly", ping_ms=65.0)
        res = build_multi_cdn_failover_bundles([h_f], clean_map, output_dir=out_dir, edges_per_node=3)
        assert res["source_nodes"] == 1 and res["total_variants"] == 3 and res["by_cdn"] == {"Fastly": 1}
        assert (out_dir / "exports/multi_cdn_failover_xray.json").is_file()
        assert (out_dir / "exports/multi_cdn_failover_singbox.json").is_file()
        assert (out_dir / "exports/multi_cdn_failover_clash.yaml").is_file()
        assert (out_dir / "exports/multi_cdn_failover_uris.txt").is_file()
    print("[OK] 1 (Package 1: Multi-CDN Clean-IP + RescueEngine.run_multi_cdn_revival + Multi-CDN Failover Bundle) PASSED!")


async def test_2_self_healing_vpn_client_multinode_and_sticky_bank_lock() -> None:
    for k in ("client_auto_failover", "client_multi_node", "client_multi_node_count", "client_sticky_bank_lock"):
        assert k in VALID_CLIENT_SETTING_KEYS
    cfg = VpnClientConfig.from_settings({"client_auto_failover": True, "client_multi_node": True, "client_multi_node_count": 4, "client_sticky_bank_lock": True})
    assert cfg.auto_failover is True and cfg.multi_node is True and cfg.multi_node_count == 4 and cfg.sticky_bank_lock is True

    u1 = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.ex.com#N1"
    u2 = "vless://11111111-2222-3333-4444-555555555552@8.8.4.4:443?security=tls&sni=b.ex.com#N2"
    _, x1 = parse_uri(u1, enable_dual_core=False, force_core=CoreEngine.XRAY)
    _, x2 = parse_uri(u2, enable_dual_core=False, force_core=CoreEngine.XRAY)
    xr_mn = build_xray_multinode_client_config([x1, x2], cfg)
    assert "observatory" in xr_mn and xr_mn["routing"]["balancers"][0]["strategy"]["type"] == "leastPing"
    assert [o["tag"] for o in xr_mn["outbounds"][:2]] == ["mn-node-01", "mn-node-02"]

    _, s1 = parse_uri(u1, enable_dual_core=True, force_core=CoreEngine.SINGBOX)
    _, s2 = parse_uri(u2, enable_dual_core=True, force_core=CoreEngine.SINGBOX)
    sb_mn = build_singbox_multinode_client_config([s1, s2], cfg)
    assert sb_mn["outbounds"][0]["type"] == "selector" and sb_mn["outbounds"][1]["type"] == "urltest"
    assert sb_mn["outbounds"][1]["outbounds"] == ["mn-node-01", "mn-node-02"]

    with tempfile.TemporaryDirectory() as td:
        mgr = DeviceVpnClientManager(project_root=Path(td))
        mgr.set_fallback_pool([{"uri": u1, "remark": "N1"}, {"uri": u2, "remark": "N2"}])
        mgr._active_node = {"uri": u1, "remark": "N1"}
        mgr._active_cfg = VpnClientConfig(banking_shield=True, sticky_bank_lock=True, auto_failover=True)
        ok_bank, reason_bank = await mgr.trigger_failover_once()
        assert ok_bank is False and reason_bank == "sticky_bank_lock_active"

        switched_to: list[str] = []
        async def _fake_connect(uri, c, **kw):
            switched_to.append(uri)
            return {}
        mgr._active_cfg = VpnClientConfig(banking_shield=False, sticky_bank_lock=True, auto_failover=True)
        mgr.connect = _fake_connect  # type: ignore[method-assign]
        ok_fo, detail_fo = await mgr.trigger_failover_once()
        assert ok_fo is True and switched_to == [u2] and "N2" in detail_fo
        mgr._record_telemetry_point(ping_ms=85.5)
        st = mgr.status()
        assert st["failover_count"] == 1 and len(st["telemetry_sparkline"]) == 1 and st["telemetry_sparkline"][0]["ping_ms"] == 85.5
    print("[OK] 2 (Package 2: Self-Healing VPN Client Multi-Node Observatory + Sticky Bank Lock + Failover + Telemetry) PASSED!")


async def test_3_sub_quarantine_multi_isp_and_resident_prewarm() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "v86_sub.db"
        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("sub.txt", "all.json", "26.11.9", "1.14")

        good_url = "https://good.sub.test/list.txt"
        bad_url = "https://zero.sub.test/list.txt"
        for _ in range(3):
            await db.upsert_sub_sources_bulk([
                {"url": good_url, "ok": True, "status": "ok", "extracted_count": 20, "unique_valid_count": 20, "healthy_count": 8, "clean_count": 3, "kyc_count": 2, "yield_evaluated": True},
                {"url": bad_url, "ok": True, "status": "ok", "extracted_count": 50, "unique_valid_count": 50, "healthy_count": 0, "clean_count": 0, "kyc_count": 0, "yield_evaluated": True},
            ], quarantine_streak_threshold=3)

        q_urls = await db.get_quarantined_sub_urls()
        assert bad_url in q_urls and good_url not in q_urls
        lb = await db.get_sub_leaderboard()
        by_u = {x["url"]: x for x in lb}
        assert by_u[good_url]["kyc_count"] == 2 and by_u[good_url]["zero_yield_streak"] == 0
        assert by_u[bad_url]["zero_yield_streak"] == 3 and bool(by_u[bad_url]["quarantined_until"])
        await db.close()

        sub_res = await fetch_subscriptions_detailed([bad_url], skip_quarantined_urls=q_urls)
        assert sub_res.quarantined_skipped == 1 and sub_res.items[0].status == "quarantined"

        k_wifi = infer_isp_profile_key(frozenset({"5.200.10.22"}))
        k_mob = infer_isp_profile_key(frozenset({"37.152.99.4"}))
        assert k_wifi == "isp_5_200" and k_mob == "isp_37_152"
        p_wifi = build_isp_survival_profile([_mk_healthy("w1", uri="vless://1@1.1.1.1:443#W", ping_ms=60.0)], [], run_id=1)
        p_mob = build_isp_survival_profile([_mk_healthy("m1", uri="vless://2@2.2.2.2:443#M", cdn_type="Cloudflare", ping_ms=90.0)], [], run_id=2)
        save_isp_survival_profile(td_p, p_wifi, isp_key=k_wifi)
        save_isp_survival_profile(td_p, p_mob, isp_key=k_mob)
        assert load_isp_survival_profile(td_p, isp_key=k_wifi)["run_id"] == 1
        assert load_isp_survival_profile(td_p, isp_key=k_mob)["run_id"] == 2
        listed = list_isp_survival_profiles(td_p)
        assert {x["isp_key"] for x in listed} >= {k_wifi, k_mob}

        class _FakeXr(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        fake_bin = td_p / "xray_mock"
        fake_bin.write_bytes(b"mock")
        cfg.xray_bin = fake_bin
        pool = ResidentCorePool(cfg, PortPool(29600, 29620, cooldown_sec=0.01), _FakeXr(), None)
        prewarmed_ids: list[int] = []
        async def _fake_ensure(slot):
            prewarmed_ids.append(slot.slot_id)
            return True
        pool._ensure_xray_slot_process = _fake_ensure  # type: ignore[method-assign]
        await pool.start(pool_size=2, prewarm=True)
        st_p = pool.stats()
        assert sorted(prewarmed_ids) == [0, 1] and st_p["prewarmed_slots"] == 2
        await pool.stop()
    print("[OK] 3 (Package 3: Sub Yield+Quarantine Backoff + Multi-ISP Profiles + ResidentCorePool Prewarm) PASSED!")


async def test_4_ech_hysteria2_mport_xhttp_split_and_fragment_bundle() -> None:
    sample_ech_raw = b"\x00\x20" + b"ECH_CONFIG_SAMPLE_PAYLOAD_BYTES!"
    sample_b64 = base64.b64encode(sample_ech_raw).decode("ascii")
    assert parse_ech_from_https_rr_data(f'1 . alpn="h2,h3" ech={sample_b64}') == sample_b64

    wire = b"\x00\x01\x00" + b"\x00\x05" + len(sample_ech_raw).to_bytes(2, "big") + sample_ech_raw
    assert parse_ech_from_https_wire(wire) == sample_b64
    assert parse_ech_from_https_rr_data(f"\\# {len(wire)} {wire.hex()}") == sample_b64

    async def _mock_doh(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await r.readuntil(b"\r\n\r\n")
            body = orjson.dumps({"Status": 0, "Answer": [{"type": 65, "TTL": 300, "data": f'1 . ech={sample_b64}'}]})
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await w.drain()
        finally:
            w.close()

    dsrv = await asyncio.start_server(_mock_doh, "127.0.0.1", 0)
    dport = dsrv.sockets[0].getsockname()[1]
    try:
        ech_live = await fetch_ech_config_list_via_doh("ech.test.example", doh_urls=(f"http://127.0.0.1:{dport}/dns-query",))
        assert ech_live == sample_b64
    finally:
        dsrv.close()
        await dsrv.wait_closed()

    v_uri = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=ws&security=tls&sni=ech.test.example#E1"
    _, x_ob = parse_uri(v_uri, enable_dual_core=False, force_core=CoreEngine.XRAY)
    _, s_ob = parse_uri(v_uri, enable_dual_core=True, force_core=CoreEngine.SINGBOX)
    assert inject_ech_into_outbound(x_ob, sample_b64, engine=CoreEngine.XRAY)["streamSettings"]["tlsSettings"]["echConfigList"] == sample_b64
    assert inject_ech_into_outbound(s_ob, sample_b64, engine=CoreEngine.SINGBOX)["tls"]["ech"] == {"enabled": True, "config": [sample_b64]}

    hy_uri = "hy2://pass123@8.8.8.8:443?sni=hy.ex.com&mport=20000-20500&hop_interval=30#HY2"
    _, hy_sb = parse_uri(hy_uri, enable_dual_core=True, force_core=CoreEngine.SINGBOX)
    _, hy_xr = parse_uri(hy_uri, enable_dual_core=False, force_core=CoreEngine.XRAY)
    assert hy_sb["server_ports"] == ["20000:20500"] and hy_sb["hop_interval"] == "30s"
    uh = [m for m in hy_xr["streamSettings"]["finalmask"]["udp"] if m["type"] == "udphop"][0]
    assert uh["settings"]["port"] == "20000-20500" and uh["settings"]["interval"] == "30"

    xh_uri = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=xhttp&security=tls&sni=up.ex.com&path=/up&dl_addr=dl.ex.com&dl_port=8443&dl_path=/dl&dl_mode=stream-one#XH"
    _, xh_ob = parse_uri(xh_uri, enable_dual_core=False)
    dl_cfg = xh_ob["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]
    assert dl_cfg["address"] == "dl.ex.com" and dl_cfg["port"] == 8443 and dl_cfg["xhttpSettings"]["path"] == "/dl"

    with tempfile.TemporaryDirectory() as td:
        od = Path(td)
        h_frag = _mk_healthy("fr1", uri=v_uri, scan_route=ScanRoute.IRAN_FRAGMENT.value, sni="ech.test.example", dpi_profile="tcp_frag:iran_balanced:chrome")
        fb = export_fragment_client_bundle([h_frag], output_dir=od, ech_by_sni={"ech.test.example": sample_b64})
        assert fb.source_nodes == 1 and fb.xray_outbounds == 1 and fb.singbox_outbounds == 1
        x_doc = json.loads((od / "exports/fragment_v2rayng.json").read_text(encoding="utf-8"))
        s_doc = json.loads((od / "exports/fragment_singbox.json").read_text(encoding="utf-8"))
        assert x_doc["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"] == "fragment"
        assert x_doc["outbounds"][0]["streamSettings"]["tlsSettings"]["echConfigList"] == sample_b64
        assert s_doc["outbounds"][2]["tls"]["fragment"] is True
        assert s_doc["outbounds"][2]["tls"]["ech"]["enabled"] is True
    print("[OK] 4 (Package 4: Auto-ECH DoH/Wire + Hysteria2 hop_interval + XHTTP Split downloadSettings + Fragment Bundle) PASSED!")


async def test_5_modular_web_routes_gzip_etag_and_ui_pagination() -> None:
    assets = StaticAssetServer(ROOT / "web")
    assert assets.resolve_safe_path("../config.py") is None
    css_p = assets.resolve_safe_path("css/v86_modules.css")
    js_p = assets.resolve_safe_path("js/v86_modules.js")
    assert css_p is not None and js_p is not None

    st1, _, b1, ct1, hdr1 = assets.prepare_response(ROOT / "web/index.html", accept_encoding="gzip, deflate")  # type: ignore[misc]
    assert st1 == 200 and hdr1.get("Content-Encoding") == "gzip" and "ETag" in hdr1
    assert len(b1) < (ROOT / "web/index.html").stat().st_size * 0.40
    assert b"Xray Proxy Engine v" in gzip.decompress(b1)

    st304, _, b304, _, _ = assets.prepare_response(ROOT / "web/index.html", accept_encoding="gzip", if_none_match=hdr1["ETag"])  # type: ignore[misc]
    assert st304 == 304 and b304 == b""

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _http(method: str, path: str, body: bytes = b"", extra_hdrs: dict[str, str] | None = None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    eh = "".join(f"{k}: {v}\r\n" for k, v in (extra_hdrs or {}).items())
                    req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{eh}Content-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
                    w.write(req)
                    await w.drain()
                    raw = await r.read()
                    hdr_b, _, b = raw.partition(b"\r\n\r\n")
                    h_lines = hdr_b.decode("latin-1").splitlines()
                    code = int(h_lines[0].split(" ")[1])
                    h_map = {ln.split(":", 1)[0].strip().lower(): ln.split(":", 1)[1].strip() for ln in h_lines[1:] if ":" in ln}
                    return code, h_map, b
                finally:
                    w.close()

            c_idx, h_idx, b_idx = await _http("GET", "/", extra_hdrs={"Accept-Encoding": "gzip"})
            assert c_idx == 200 and h_idx.get("content-encoding") == "gzip" and "etag" in h_idx
            c_304, _, b_304 = await _http("GET", "/", extra_hdrs={"Accept-Encoding": "gzip", "If-None-Match": h_idx["etag"]})
            assert c_304 == 304 and b_304 == b""

            c_css, h_css, b_css = await _http("GET", "/assets/css/v86_modules.css")
            assert c_css == 200 and "text/css" in h_css.get("content-type", "") and b".v86-pager" in b_css

            c_js, h_js, b_js = await _http("GET", "/assets/js/v86_modules.js")
            assert c_js == 200 and "javascript" in h_js.get("content-type", "") and b"renderSparklineSvg" in b_js

            c_trav, _, _ = await _http("GET", "/assets/../../config.py")
            assert c_trav == 404

            c_isp, _, b_isp = await _http("GET", "/api/isp-profiles")
            assert c_isp == 200 and json.loads(b_isp)["ok"] is True

            c_tel, _, b_tel = await _http("GET", "/api/client/telemetry")
            assert c_tel == 200 and json.loads(b_tel)["ok"] is True

            c_qc, _, b_qc = await _http("POST", "/api/sub-quarantine/clear", b"{}")
            assert c_qc == 200 and json.loads(b_qc)["ok"] is True

            c_ebad, _, _ = await _http("POST", "/api/tools/ech-lookup", b'{"domain":""}')
            assert c_ebad == 400
        finally:
            await srv.stop()

    v86_keys = (
        "enable_multi_cdn_clean_ip", "multi_cdn_sample_per_provider", "clean_cdn_ips_file",
        "enable_multi_cdn_edge_failover", "enable_sub_yield_attribution", "enable_sub_backoff_quarantine",
        "sub_quarantine_zero_streak", "enable_multi_isp_profiles", "enable_resident_prewarm",
        "enable_auto_ech_discovery", "export_fragment_client_bundle",
    )
    for k in v86_keys:
        assert k in ADVANCED_SPECS_BY_KEY, f"Missing v86 registry spec: {k}"
    cfg_rt = AppConfig()
    applied = apply_advanced_config_overrides(cfg_rt, {"enable_auto_ech_discovery": True, "sub_quarantine_zero_streak": 5})
    assert applied == 2 and cfg_rt.enable_auto_ech_discovery is True and cfg_rt.sub_quarantine_zero_streak == 5

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    for marker in (
        "/assets/css/v86_modules.css",
        "/assets/js/v86_modules.js",
        'id="healthyPagerBar"',
        'id="healthyPageSize"',
        'id="btnClConnectMulti"',
        'id="btnClFailover"',
        'id="clientSparklineWrap"',
        'id="v86StudiosCard"',
        "function changeHealthyPage(",
        "async function scanMultiCdnUI(",
        "async function lookupEchDomainUI(",
    ):
        assert marker in html, f"Missing v86 UI marker: {marker}"
    print("[OK] 5 (Package 5: StaticAssetServer gzip/ETag/304 + Modular web_routes + Registry + UI Pagination) PASSED!")


def main() -> None:
    asyncio.run(test_1_multi_cdn_revival_and_failover_bundle())
    asyncio.run(test_2_self_healing_vpn_client_multinode_and_sticky_bank_lock())
    asyncio.run(test_3_sub_quarantine_multi_isp_and_resident_prewarm())
    asyncio.run(test_4_ech_hysteria2_mport_xhttp_split_and_fragment_bundle())
    asyncio.run(test_5_modular_web_routes_gzip_etag_and_ui_pagination())
    print("\n[ALL PASS] v86 Complete 5-Package Feature & Regression Suite PASSED!")


if __name__ == "__main__":
    main()
