"""Comprehensive v89 Same-Country / Same-Region 5-Proxy Failover Batch Test Suite:
1) Region resolution priority: SQLite ip_intelligence (region/city/lat/lon) > Cloudflare colo > IANA timezone > /16 > country_only
2) Strict Same-Country invariant + Same-Region preference (exact_region vs Haversine region_plus_country top-up)
3) Anti-Correlated Failover diversity: distinct servers & /24 subnets prioritized (high independence_score)
4) DPI-cut & MITM/security filtering + direct_iran_only & clean_only flags + multi-batch generation
5) Multi-core Failover Config generation: Xray v26+ (Observatory 25s + leastPing + fallbackTag),
   sing-box 1.14+ (urltest 30s + selector + strict typed DNS), Clash YAML (fallback + url-test + Iran-Smart) & disk export
6) End-to-End WebDashboardServer HTTP routes (/api/v89/region-batch/catalog, /api/v89/region-batch/build,
   /sub/region-batch-xray|singbox|clash|uris, /sub/region-batch/<id>/<fmt>), Registry, CLI & UI integrity
"""
from __future__ import annotations

import asyncio
import collections
import json
import re
import sqlite3
import sys
import tempfile
import urllib.request
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from models.schemas import CoreEngine, HealthyProxyRecord, ScanRoute
from utils.advanced_config_registry import ADVANCED_CONFIG_GROUPS, ADVANCED_SPECS_BY_KEY
from utils.regional_batch import (
    build_regional_batch_clash_yaml,
    build_regional_batch_singbox_config,
    build_regional_batch_xray_config,
    build_regional_failover_batches,
    export_regional_failover_batches,
    list_country_region_catalog,
    load_ip_geo_lookup_from_sqlite,
    resolve_node_region,
)
from utils.settings_store import SettingsStore


def _mk_healthy(
    idx: int,
    *,
    cc: str = "DE",
    colo: str = "FRA",
    host: str | None = None,
    resolved_ip: str | None = None,
    exit_ip: str | None = None,
    ping_ms: float = 100.0,
    scan_route: str = ScanRoute.IRAN.value,
    clean_score: int | None = 82,
    is_clean: bool = True,
    dpi_cut_passed: bool | None = True,
    dpi_status: str = "ok",
    security_status: str = "clean",
    kyc_timezone: str = "",
) -> HealthyProxyRecord:
    srv_host = host or f"srv{idx}.{cc.lower()}.example.com"
    rip = resolved_ip or f"185.10.{idx % 200}.{(idx % 200) + 10}"
    ex = exit_ip or f"195.20.{idx % 200}.{(idx % 200) + 10}"
    port = 443
    uid = f"11111111-2222-3333-4444-{idx:012d}"
    uri = f"vless://{uid}@{srv_host}:{port}?security=tls&type=ws&path=%2Fws&sni={srv_host}#{cc}-{colo}-{idx}"
    return HealthyProxyRecord(
        canonical_hash=f"h_{cc}_{idx}",
        raw_uri=uri,
        working_uri=uri,
        protocol="vless",
        remark=f"{cc}-{colo}-{idx}",
        server_host=srv_host,
        resolved_ip=rip,
        server_port=port,
        transport="ws",
        security="tls",
        allow_insecure=False,
        core_engine=CoreEngine.XRAY.value,
        json_filename="all_proxies.json",
        outbound_tag=f"p_{idx}",
        exit_ipv4=ex,
        country_code=cc,
        colo=colo,
        tcp_ms=ping_ms * 0.5,
        ping_ms=ping_ms,
        warm_ping_ms=ping_ms,
        probe_source="cf_trace",
        rescue_pass=0,
        scan_route=scan_route,
        sni=srv_host,
        dpi_cut_passed=dpi_cut_passed,
        dpi_status=dpi_status,
        clean_score=clean_score,
        is_clean_residential=is_clean,
        kyc_timezone=kyc_timezone,
        security_status=security_status,
    )


def test_1_region_resolution_and_sqlite_geo_lookup() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 89
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    with tempfile.TemporaryDirectory() as td:
        db_p = Path(td) / "test.db"
        conn = sqlite3.connect(str(db_p))
        conn.execute(
            """CREATE TABLE ip_intelligence (
                ip TEXT PRIMARY KEY, country_code TEXT, region_name TEXT,
                city_name TEXT, latitude REAL, longitude REAL, timezone_olson TEXT
            )"""
        )
        conn.execute(
            "INSERT INTO ip_intelligence VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("88.198.10.1", "DE", "Bavaria", "Nuremberg", 49.4521, 11.0767, "Europe/Berlin"),
        )
        conn.commit()
        conn.close()

        geo_map = load_ip_geo_lookup_from_sqlite(db_p)
        assert "88.198.10.1" in geo_map

        # Priority 1: ip_intelligence region/city overrides colo
        rk1, rl1, src1, lat1, lon1 = resolve_node_region(
            {"exit_ipv4": "88.198.10.1", "colo": "FRA"}, ip_geo_map=geo_map
        )
        assert src1 == "ip_intel" and "Nuremberg" in rl1 and "Bavaria" in rl1
        assert lat1 is not None and abs(lat1 - 49.4521) < 0.01

        # Priority 2: Cloudflare colo fallback
        rk2, rl2, src2, _, _ = resolve_node_region({"exit_ipv4": "1.2.3.4", "colo": "FRA"})
        assert src2 == "colo" and "Frankfurt" in rl2

        # Priority 3: Timezone fallback
        rk3, rl3, src3, _, _ = resolve_node_region({"exit_ipv4": "1.2.3.5", "kyc_timezone": "Europe/Amsterdam"})
        assert src3 == "timezone" and "Amsterdam" in rl3

        # Priority 4: /16 subnet fallback
        rk4, rl4, src4, _, _ = resolve_node_region({"exit_ipv4": "195.20.44.9"})
        assert src4 == "ip16" and "195.20" in rl4
    print("[OK] 1 (Region resolution priority & SQLite ip_intelligence lookup) PASSED!")


def test_2_same_country_same_region_diversity_and_topup() -> None:
    # 5 Frankfurt nodes on 5 distinct servers/subnets + 2 duplicate-server Frankfurt nodes + 3 Munich nodes + 4 NL nodes + 1 bad DPI-cut + 1 MITM
    pool: list[HealthyProxyRecord] = [
        # Duplicate server in Frankfurt (fast ping, but same server_host -> anti-correlated failover should prefer distinct servers!)
        _mk_healthy(1, cc="DE", colo="FRA", host="dup.de.example.com", resolved_ip="185.10.1.10", exit_ip="195.20.1.10", ping_ms=60.0),
        _mk_healthy(2, cc="DE", colo="FRA", host="dup.de.example.com", resolved_ip="185.10.1.11", exit_ip="195.20.1.10", ping_ms=65.0),
        _mk_healthy(3, cc="DE", colo="FRA", host="fra2.de.example.com", resolved_ip="185.10.2.10", exit_ip="195.20.2.10", ping_ms=70.0),
        _mk_healthy(4, cc="DE", colo="FRA", host="fra3.de.example.com", resolved_ip="185.10.3.10", exit_ip="195.20.3.10", ping_ms=75.0),
        _mk_healthy(5, cc="DE", colo="FRA", host="fra4.de.example.com", resolved_ip="185.10.4.10", exit_ip="195.20.4.10", ping_ms=80.0),
        _mk_healthy(6, cc="DE", colo="FRA", host="fra5.de.example.com", resolved_ip="185.10.5.10", exit_ip="195.20.5.10", ping_ms=85.0),
        # Munich (3 nodes -> fewer than 5)
        _mk_healthy(7, cc="DE", colo="MUC", host="muc1.de.example.com", resolved_ip="185.10.10.10", exit_ip="195.20.10.10", ping_ms=90.0),
        _mk_healthy(8, cc="DE", colo="MUC", host="muc2.de.example.com", resolved_ip="185.10.11.10", exit_ip="195.20.11.10", ping_ms=95.0),
        _mk_healthy(9, cc="DE", colo="MUC", host="muc3.de.example.com", resolved_ip="185.10.12.10", exit_ip="195.20.12.10", ping_ms=100.0),
        # Bad nodes (must be excluded!)
        _mk_healthy(10, cc="DE", colo="FRA", ping_ms=30.0, dpi_cut_passed=False, dpi_status="dpi_cut"),
        _mk_healthy(11, cc="DE", colo="FRA", ping_ms=35.0, security_status="mitm"),
        # Netherlands (3 AMS + 2 different TZ)
        _mk_healthy(12, cc="NL", colo="AMS", ping_ms=110.0),
        _mk_healthy(13, cc="NL", colo="AMS", ping_ms=115.0),
        _mk_healthy(14, cc="NL", colo="AMS", ping_ms=120.0),
        _mk_healthy(15, cc="NL", colo="", kyc_timezone="Europe/Amsterdam", ping_ms=125.0),
        _mk_healthy(16, cc="NL", colo="", kyc_timezone="Europe/Amsterdam", ping_ms=130.0),
    ]

    cat = list_country_region_catalog(pool)
    assert [c["country_code"] for c in cat] == ["DE", "NL"]
    assert cat[0]["count"] == 9  # 11 DE minus 2 bad (dpi_cut + mitm)

    # Case A: Auto-pick best batch for DE -> MUST pick exact 5 Frankfurt nodes on 5 DISTINCT servers (100% independence!)
    batches_de = build_regional_failover_batches(pool, batch_size=5, country_code="DE")
    assert len(batches_de) == 1
    b_de = batches_de[0]
    assert b_de.country_code == "DE"
    assert b_de.total_nodes == 5
    assert b_de.region_match_mode == "exact_region"
    assert b_de.same_region_count == 5
    assert b_de.unique_servers == 5
    assert b_de.unique_subnets24 == 5
    assert b_de.independence_score == 100
    assert all(n["country_code"] == "DE" for n in b_de.nodes)
    assert "h_DE_10" not in {n["canonical_hash"] for n in b_de.nodes}
    assert "h_DE_11" not in {n["canonical_hash"] for n in b_de.nodes}

    # Case B: Request Munich (only 3 Munich nodes exist) -> MUST take all 3 Munich + top up 2 from DE (strictly same country!)
    batches_muc = build_regional_failover_batches(pool, batch_size=5, country_code="DE", preferred_region="Munich")
    assert len(batches_muc) == 1
    b_muc = batches_muc[0]
    assert b_muc.country_code == "DE"
    assert b_muc.total_nodes == 5
    assert b_muc.region_match_mode == "region_plus_country"
    assert b_muc.same_region_count == 3
    assert all(n["country_code"] == "DE" for n in b_muc.nodes)

    # Case C: Auto across all countries -> produces both DE and NL batches
    batches_all = build_regional_failover_batches(pool, batch_size=5)
    assert {b.country_code for b in batches_all} == {"DE", "NL"}
    assert all(len({n["country_code"] for n in b.nodes}) == 1 for b in batches_all)
    print("[OK] 2 (Strict same-country, same-region exact/top-up, anti-correlated 5-server diversity & safety filtering) PASSED!")


def test_3_multicore_failover_configs_and_disk_export() -> None:
    pool = [_mk_healthy(i, cc="DE", colo="FRA", ping_ms=70.0 + i * 5) for i in range(1, 7)]
    batches = build_regional_failover_batches(pool, batch_size=5, country_code="DE")
    assert len(batches) == 1
    b = batches[0]

    # Xray v26+ Observatory + leastPing + fallbackTag
    xr = build_regional_batch_xray_config(b)
    rb_obs = [o for o in xr["outbounds"] if str(o.get("tag", "")).startswith("rb-node-")]
    assert len(rb_obs) == 5
    assert xr["observatory"]["subjectSelector"] == ["rb-node-"]
    assert xr["observatory"]["probeInterval"] == "25s"
    assert xr["observatory"]["enableConcurrency"] is True
    bal = xr["routing"]["balancers"][0]
    assert bal["strategy"]["type"] == "leastPing"
    assert bal["fallbackTag"] == "rb-node-02"

    # sing-box 1.14+ urltest + selector + strict typed DNS (no deprecated fields)
    sb = build_regional_batch_singbox_config(b)
    ut = next(o for o in sb["outbounds"] if o.get("type") == "urltest")
    assert len(ut["outbounds"]) == 5 and ut["interval"] == "30s"
    assert all("sniff" not in ib for ib in sb["inbounds"])
    assert all("address" not in ds for ds in sb["dns"]["servers"])

    # Clash YAML fallback + url-test
    cl_yaml, cl_cnt = build_regional_batch_clash_yaml(b)
    assert cl_cnt == 5
    assert "type: fallback" in cl_yaml and "type: url-test" in cl_yaml and "GEOIP,IR,DIRECT" in cl_yaml

    # Disk export
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        man = export_regional_failover_batches(batches, output_dir=out_dir)
        assert man["total_batches"] == 1
        assert (out_dir / "exports/region_batch_xray.json").is_file()
        assert (out_dir / "exports/region_batch_singbox.json").is_file()
        assert (out_dir / "exports/region_batch_clash.yaml").is_file()
        assert (out_dir / "exports/region_batch_uris.txt").is_file()
        assert (out_dir / "exports/region_batch_base64.txt").is_file()
        assert (out_dir / "exports/regional_batches_manifest.json").is_file()
        assert len((out_dir / "exports/region_batch_uris.txt").read_text(encoding="utf-8").splitlines()) == 5
    print("[OK] 3 (Xray Observatory + sing-box 1.14+ urltest + Clash fallback configs & atomic export) PASSED!")


async def test_4_web_api_and_sub_endpoints() -> None:
    from web_server import WebDashboardServer

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_dir = td_p / "output"
        out_dir.mkdir(parents=True, exist_ok=True)

        # Seed candidates-live.jsonl with 6 DE (5 FRA + 1 MUC) and 3 NL (AMS)
        live_rows = [
            {
                "canonical_hash": f"de_{i}",
                "working_uri": f"vless://11111111-2222-3333-4444-{i:012d}@de{i}.example.com:443?security=tls&type=ws&sni=de{i}.example.com#DE-{i}",
                "protocol": "vless",
                "remark": f"DE-FRA-{i}",
                "server_host": f"de{i}.example.com",
                "exit_ipv4": f"195.10.{i}.1",
                "country_code": "DE",
                "country_name": "Germany",
                "colo": "FRA" if i <= 5 else "MUC",
                "scan_route": "Iran",
                "ping_ms": 80.0 + i * 4,
                "clean_score": 85,
                "is_clean_residential": True,
            }
            for i in range(1, 7)
        ] + [
            {
                "canonical_hash": f"nl_{i}",
                "working_uri": f"vless://22222222-2222-3333-4444-{i:012d}@nl{i}.example.com:443?security=tls&type=ws&sni=nl{i}.example.com#NL-{i}",
                "protocol": "vless",
                "remark": f"NL-AMS-{i}",
                "server_host": f"nl{i}.example.com",
                "exit_ipv4": f"194.20.{i}.1",
                "country_code": "NL",
                "country_name": "Netherlands",
                "colo": "AMS",
                "scan_route": "Iran",
                "ping_ms": 110.0 + i * 5,
            }
            for i in range(1, 4)
        ]
        (out_dir / "candidates-live.jsonl").write_text(
            "\n".join(json.dumps(r) for r in live_rows) + "\n", encoding="utf-8"
        )

        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p)
        await srv.start()
        base = f"http://127.0.0.1:{srv.bound_port}"
        try:
            def _http(method: str, path: str, payload: dict | None = None) -> tuple[int, bytes]:
                data = json.dumps(payload).encode("utf-8") if payload is not None else None
                req = urllib.request.Request(
                    base + path,
                    data=data,
                    method=method,
                    headers={"Content-Type": "application/json"} if data is not None else {},
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    return resp.status, resp.read()

            st1, b1 = await asyncio.to_thread(_http, "GET", "/api/v89/region-batch/catalog")
            assert st1 == 200
            j1 = json.loads(b1.decode("utf-8"))
            assert j1["ok"] is True and [c["country_code"] for c in j1["countries"]] == ["DE", "NL"]
            assert any("Frankfurt" in r["region_label"] for r in j1["countries"][0]["regions"])

            st2, b2 = await asyncio.to_thread(
                _http,
                "POST",
                "/api/v89/region-batch/build",
                {"country_code": "DE", "preferred_region": "Frankfurt", "batch_size": 5, "strategy": "leastPing"},
            )
            assert st2 == 200
            j2 = json.loads(b2.decode("utf-8"))
            assert j2["ok"] is True
            b0 = j2["manifest"]["batches"][0]
            assert b0["country_code"] == "DE" and b0["total_nodes"] == 5 and b0["same_region_count"] == 5
            bid = b0["batch_id"]

            # Test /sub/region-batch-* and dynamic /sub/region-batch/<id>/xray
            for sp in ("/sub/region-batch-xray", "/sub/region-batch-singbox", "/sub/region-batch-clash", "/sub/region-batch-uris", f"/sub/region-batch/{bid}/xray"):
                st_s, b_s = await asyncio.to_thread(_http, "GET", sp)
                assert st_s == 200 and len(b_s) > 40, f"Failed sub route {sp}"
        finally:
            await srv.stop()
    print("[OK] 4 (Live WebDashboardServer v89 API & /sub/region-batch-* routes) PASSED!")


def test_5_registry_settings_cli_and_ui_integrity() -> None:
    valid_groups = {gid for gid, _ in ADVANCED_CONFIG_GROUPS}
    v89_keys = (
        "enable_regional_batches",
        "regional_batch_size",
        "regional_batch_max_batches",
        "regional_batch_country",
        "regional_batch_region",
        "regional_batch_strategy",
        "regional_batch_direct_iran_only",
        "regional_batch_clean_only",
    )
    for k in v89_keys:
        assert k in ADVANCED_SPECS_BY_KEY, f"Missing v89 key in registry: {k}"
        assert ADVANCED_SPECS_BY_KEY[k].group in valid_groups

    import main as main_mod
    from web_server import _settings_to_cli_namespace

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        st = SettingsStore(project_root=td_p)
        saved = st.save(
            {
                "enable_regional_batches": True,
                "regional_batch_size": 5,
                "regional_batch_country": "DE",
                "regional_batch_region": "Frankfurt",
                "regional_batch_strategy": "fallback",
            },
            sync_dotenv=False,
        )
        ns = _settings_to_cli_namespace(saved, td_p)
        cfg_built, _ = main_mod._build_config(ns)
        assert cfg_built.enable_regional_batches is True
        assert cfg_built.regional_batch_size == 5
        assert cfg_built.regional_batch_country == "DE"
        assert cfg_built.regional_batch_region == "Frankfurt"
        assert cfg_built.regional_batch_strategy == "fallback"

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for must_id in (
        "v89RegionBatchCard",
        "v89RbCountry",
        "v89RbRegion",
        "v89RbSize",
        "v89RbStrategy",
        "btnV89LoadCatalog",
        "btnV89BuildBatch",
        "btnV89ConnectBatch",
        "v89RegionBatchOut",
    ):
        assert must_id in set(ids), f"Missing v89 UI ID: {must_id}"
    print("[OK] 5 (Registry, SettingsStore/CLI round-trip & Web UI v89 integrity) PASSED!")


def main() -> None:
    test_1_region_resolution_and_sqlite_geo_lookup()
    test_2_same_country_same_region_diversity_and_topup()
    test_3_multicore_failover_configs_and_disk_export()
    asyncio.run(test_4_web_api_and_sub_endpoints())
    test_5_registry_settings_cli_and_ui_integrity()
    test_6_configurable_batch_size_large_no_truncation()
    test_7_exact_region_beats_partial_lower_ping_region()
    test_8_configurable_ui_and_cli_range()
    print("\n[ALL PASS] v89 Same-Country / Same-Region 5-Proxy Failover Batch Test Suite PASSED!")


def test_6_configurable_batch_size_large_no_truncation() -> None:
    """تست تعداد دلخواه پراکسی در Batch (مثلاً ۳، ۸ و ۱۲) بدون برش ۶تایی در sing-box یا Clash."""
    pool = []
    # ۱۲ پراکسی در فرانکفورت آلمان (یک منطقه واحد)
    for i in range(1, 13):
        pool.append(_mk_healthy(i, cc="DE", colo="FRA", ping_ms=50.0 + i * 2.0))
    # ۳ پراکسی در آمریکا (نباید هرگز قاطی Batch آلمان شود)
    for i in range(101, 104):
        pool.append(_mk_healthy(i, cc="US", colo="JFK", ping_ms=35.0 + (i - 100)))

    for req_sz in (3, 8, 12):
        batches = build_regional_failover_batches(pool, batch_size=req_sz, country_code="DE", max_batches=1)
        assert len(batches) == 1
        b = batches[0]
        assert b.total_nodes == req_sz
        assert b.country_code == "DE"
        assert b.region_match_mode == "exact_region"
        assert b.same_region_count == req_sz
        assert all(n["country_code"] == "DE" for n in b.nodes)

        xr = build_regional_batch_xray_config(b)
        xr_nodes = [o for o in xr["outbounds"] if str(o.get("tag", "")).startswith("rb-node-")]
        assert len(xr_nodes) == req_sz, f"Xray expected {req_sz}, got {len(xr_nodes)}"

        sb = build_regional_batch_singbox_config(b)
        sb_nodes = [o for o in sb["outbounds"] if str(o.get("tag", "")).startswith("rb-node-")]
        urltest = next(o for o in sb["outbounds"] if o.get("type") == "urltest")
        assert len(sb_nodes) == req_sz, f"sing-box expected {req_sz}, got {len(sb_nodes)}"
        assert len(urltest["outbounds"]) == req_sz

        cl_yaml, cl_cnt = build_regional_batch_clash_yaml(b)
        assert cl_cnt == req_sz
        assert f"DE Failover-{req_sz}" in cl_yaml
    print("[OK] 6 (Configurable batch_size 3/8/12 without 6-node sing-box truncation & dynamic Clash group) PASSED!")


def test_7_exact_region_beats_partial_lower_ping_region() -> None:
    """ترجیح منطقه کامل (exact_region) بر منطقه ناقص با پینگ کمی کمتر؛ و تکمیل صرفاً از همان کشور در صورت کمبود."""
    pool = [
        # منطقه A (برلین): فقط ۳ نود با پینگ خیلی پایین (35ms)
        _mk_healthy(1, cc="DE", colo="BER", ping_ms=35.0),
        _mk_healthy(2, cc="DE", colo="BER", ping_ms=37.0),
        _mk_healthy(3, cc="DE", colo="BER", ping_ms=39.0),
        # منطقه B (فرانکفورت): ۵ نود کامل با پینگ کمی بالاتر (60ms)
        _mk_healthy(4, cc="DE", colo="FRA", ping_ms=60.0),
        _mk_healthy(5, cc="DE", colo="FRA", ping_ms=62.0),
        _mk_healthy(6, cc="DE", colo="FRA", ping_ms=64.0),
        _mk_healthy(7, cc="DE", colo="FRA", ping_ms=66.0),
        _mk_healthy(8, cc="DE", colo="FRA", ping_ms=68.0),
        # کشور دیگر (هلند) — نباید هرگز وارد Batch آلمان شود
        _mk_healthy(9, cc="NL", colo="AMS", ping_ms=25.0),
        _mk_healthy(10, cc="NL", colo="AMS", ping_ms=26.0),
    ]
    # با batch_size=5 باید فرانکفورت (۵ نود کامل exact_region) انتخاب شود
    b5 = build_regional_failover_batches(pool, batch_size=5, country_code="DE", max_batches=1)[0]
    assert "Frankfurt" in b5.primary_region_label
    assert b5.region_match_mode == "exact_region"
    assert b5.same_region_count == 5

    # با batch_size=7 هیچ منطقه‌ای ۷ نود ندارد -> ۵ تا فرانکفورت + ۲ تا برلین (صرفاً از همان کشور DE)
    b7 = build_regional_failover_batches(pool, batch_size=7, country_code="DE", max_batches=1)[0]
    assert b7.total_nodes == 7
    assert b7.country_code == "DE"
    assert "Frankfurt" in b7.primary_region_label
    assert b7.region_match_mode == "region_plus_country"
    assert b7.same_region_count == 5
    assert all(n["country_code"] == "DE" for n in b7.nodes)
    print("[OK] 7 (Exact-region priority over partial lower-ping region + strict same-country fallback) PASSED!")


def test_8_configurable_ui_and_cli_range() -> None:
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'type="number" id="v89RbSize" min="2" max="50"' in html
    assert 'id="cfg_regional_batch_size" min="2" max="50"' in html
    assert 'id="cfg_enable_regional_batches"' in html
    assert 'id="stRegionalBatchBox"' in html

    import main as main_mod
    from web_server import _settings_to_cli_namespace
    from utils.settings_store import SettingsStore

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        st = SettingsStore(project_root=td_p)
        saved = st.save({"regional_batch_size": 12, "regional_batch_country": "NL"}, sync_dotenv=False)
        ns = _settings_to_cli_namespace(saved, td_p)
        cfg, _ = main_mod._build_config(ns)
        assert cfg.regional_batch_size == 12
        assert cfg.regional_batch_country == "NL"
    print("[OK] 8 (Configurable UI number input 2..50, Settings panel & CLI round-trip) PASSED!")


if __name__ == "__main__":
    main()
