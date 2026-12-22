"""Regression & refactor verification test suite for xray_proxy_engine v36.
Covers ALL verified audit bugs + high-value Stage 2 refactors:
1) Bug 1 (Fail-Safe AutoTuner): broken/raising/None/sample_ok=False sensor NEVER scales up; holds cleanly & recovers
2) Bug 2 (usage_type normalization): 'unknown'/'none'/'null'/'n/a' match '-' & '' without spurious USAGE:UNKNOWN penalty
3) Bug 3 (Basic plan accuracy): basic/free responses default is_clean_residential=False unless accept_basic_clean=True
4) Bug 4 (Numeric overflow): 'inf', '-inf', 'nan' safely return None (no OverflowError)
5) Bug 5 (Secret hygiene & .env): no hardcoded key in config.py; load_dotenv_file + precedence CLI > OS env > .env
6) Bug 6 (Visible DB/cache errors): SQLite cache load & write failures set cache_load_failed & increment db_errors
7) Bug 7 (Gzip bomb guard): compressed bomb rejected with 'too_large' by decompress_body_safely & _http_get_json_async
8) O(1) incremental drain() progress callback + Golden scoring characterization + AutoTuner Replay + LRU poison cache
"""
from __future__ import annotations

import asyncio
import gzip
import json
import os
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import DEFAULT_MIN_CLEAN_SCORE, IP2LOCATION_API_KEY, AppConfig
from scanner.health_scanner import _BoundedLruSet
from storage.sqlite_manager import SQLiteManager
from utils.auto_tuner import (
    AutoTuner,
    ReplayFrame,
    SystemSnapshot,
    replay_auto_tune,
)
from utils.io_helpers import load_dotenv_file
from utils.ip_intelligence import (
    RealtimeIpQualityAnalyzer,
    _http_get_json_async,
    _parse_int_or_none,
    evaluate_ip_cleanliness,
)
from utils.net_socket import decompress_body_safely


def _full_payload(ip: str = "79.210.15.42", **overrides) -> dict:
    base = {
        "ip": ip,
        "country_code": "DE",
        "country_name": "Germany",
        "city_name": "Frankfurt",
        "zip_code": "60311",
        "time_zone": "+01:00",
        "time_zone_info": {"olson": "Europe/Berlin", "is_dst": False},
        "isp": "Deutsche Telekom AG",
        "domain": "telekom.de",
        "as_info": {"as_name": "Deutsche Telekom AG", "as_usage_type": "ISP"},
        "usage_type": "ISP",
        "address_type": "Unicast",
        "fraud_score": 0,
        "is_proxy": False,
        "proxy": {
            "last_seen": 0,
            "proxy_type": "-",
            "threat": "-",
            "provider": "-",
            "is_vpn": False,
            "is_tor": False,
            "is_data_center": False,
            "is_public_proxy": False,
            "is_web_proxy": False,
            "is_web_crawler": False,
            "is_ai_crawler": False,
            "is_residential_proxy": False,
            "is_consumer_privacy_network": False,
            "is_enterprise_private_network": False,
            "is_spammer": False,
            "is_scanner": False,
            "is_botnet": False,
            "is_bogon": False,
        },
    }
    base.update(overrides)
    return base


async def test_1_bug1_autotuner_failsafe_sensor_and_replay() -> None:
    """Bug 1: Broken sensor MUST hold parameters (zero scale-up), and ReplayFrame deterministically tests scenarios."""
    cfg = AppConfig()
    cfg.aimd_initial_concurrency = 240
    cfg.xray_instances = 24
    cfg.batch_size_per_core = 10

    def _boom():
        raise RuntimeError("win32_sensor_failed")

    at = AutoTuner(cfg, enabled=True, interval_sec=2.0, sampler_fn=_boom)
    actions = []
    for i in range(6):
        ev = await at.step_once(loop_lag_ms=0.0, now=1000.0 + i * 3.0)
        actions.append((ev.action, ev.reason, ev.bottleneck))

    assert all(a == ("hold", "sensor_unavailable", "sensor") for a in actions), f"Broken sensor scaled up! {actions}"
    assert at.params.probe_concurrency == 240 and at.params.xray_instances == 24 and at.params.batch_size == 10
    assert at.sensor_failures == 6 and at.get_telemetry_summary()["sensor_ok"] is False

    # Replay test: broken sensor -> hold; healthy headroom -> up; CPU spike -> down; broken sensor again -> hold
    snap_ok = SystemSnapshot(cpu_pct=25.0, ram_pct=40.0, ram_avail_mb=8192.0, net_util_pct=5.0, cpu_cores=16)
    snap_cpu = SystemSnapshot(cpu_pct=93.0, ram_pct=45.0, ram_avail_mb=8192.0, net_util_pct=5.0, cpu_cores=16)
    snap_bad_flag = SystemSnapshot(cpu_pct=0.0, ram_pct=0.0, ram_avail_mb=8192.0, sample_ok=False)

    trace = [
        ReplayFrame(now=100.0, snapshot=None, ok_count=20, avg_latency_ms=80.0),
        ReplayFrame(now=103.0, snapshot=snap_bad_flag, ok_count=20, avg_latency_ms=80.0),
        ReplayFrame(now=106.0, snapshot=snap_ok, ok_count=20, avg_latency_ms=80.0),
        ReplayFrame(now=109.0, snapshot=snap_cpu, ok_count=20, avg_latency_ms=90.0),
        ReplayFrame(now=112.0, snapshot=None, ok_count=20, avg_latency_ms=80.0),
    ]
    events = await replay_auto_tune(cfg, trace)
    assert [e.action for e in events] == ["hold", "hold", "up", "down", "hold"], f"Unexpected replay actions: {[e.action for e in events]}"
    assert events[0].reason == "sensor_unavailable" and events[1].reason == "sensor_unavailable"
    assert events[3].bottleneck == "cpu" and events[4].reason == "sensor_unavailable"
    print("[OK] 1 (Bug 1 Fail-Safe AutoTuner on broken sensor + deterministic replay_auto_tune) PASSED!")


def test_2_3_4_ip_scoring_bugs_and_golden_matrix() -> None:
    """Bugs 2, 3, 4 + Golden characterization matrix for decomposed 9-layer evaluate_ip_cleanliness."""
    # Bug 2: usage_type / as_usage_type invalid markers ('unknown', 'none', 'null', 'n/a') MUST match '-' & ''
    ref_dash = evaluate_ip_cleanliness(_full_payload(usage_type="-", as_info={"as_usage_type": "-"}))
    for bad_txt in ("unknown", "UNKNOWN", "none", "null", "n/a", "N/A", ""):
        rep = evaluate_ip_cleanliness(_full_payload(usage_type=bad_txt, as_info={"as_usage_type": bad_txt}))
        assert rep.usage_type == "" and rep.as_usage_type == "", f"Bug 2 failed for {bad_txt!r}: {rep.usage_type}/{rep.as_usage_type}"
        assert rep.clean_score == ref_dash.clean_score, f"Score mismatch for {bad_txt!r}: {rep.clean_score} vs {ref_dash.clean_score}"
        assert not any(fl.startswith("USAGE:") for fl in rep.risk_flags), f"Spurious flag for {bad_txt!r}: {rep.risk_flags}"

    # Bug 3: Basic/Free plan without fraud_score/proxy MUST NOT claim is_clean_residential=True by default
    basic_payload = {
        "ip": "79.210.15.77",
        "country_code": "DE",
        "city_name": "Berlin",
        "zip_code": "10115",
        "time_zone_info": {"olson": "Europe/Berlin"},
        "isp": "Vodafone GmbH",
        "usage_type": "ISP",
        "is_proxy": False,
    }
    rep_basic_strict = evaluate_ip_cleanliness(basic_payload)
    assert rep_basic_strict.clean_confidence == "basic" and rep_basic_strict.clean_score == 75
    assert rep_basic_strict.is_clean_residential is False, "Bug 3 failed: basic plan wrongly marked Clean Residential!"

    rep_basic_optin = evaluate_ip_cleanliness(basic_payload, accept_basic_clean=True)
    assert rep_basic_optin.clean_score == 75 and rep_basic_optin.is_clean_residential is True

    # Bug 4: inf / -inf / nan MUST NOT raise OverflowError or ValueError
    for weird in ("inf", "-inf", "Infinity", "nan", "NaN", float("inf"), float("-inf"), float("nan")):
        assert _parse_int_or_none(weird) is None
    rep_inf = evaluate_ip_cleanliness(_full_payload(fraud_score="inf", latitude=float("nan"), longitude=float("inf")))
    assert rep_inf.fraud_score is None and rep_inf.latitude is None and rep_inf.longitude is None

    # Golden characterization matrix (locks scoring stability across modular layers)
    golden_cases = [
        ("elite_res", _full_payload(), 100, "Elite", True),
        ("mild_fraud_8", _full_payload(fraud_score=8), 95, "Elite", True),
        ("mod_fraud_20", _full_payload(fraud_score=20), 72, "Acceptable", False),
        ("crit_fraud_85", _full_payload(fraud_score=85), 20, "Dirty", False),
        ("botnet_tor", _full_payload(proxy={**_full_payload()["proxy"], "is_botnet": True, "is_tor": True}), 15, "Dirty", False),
        ("anycast_cdn", _full_payload(address_type="Anycast", usage_type="CDN", as_info={"as_usage_type": "CDN"}), 43, "Suspicious", False),
    ]
    for name, payload, exp_score, exp_grade, exp_clean in golden_cases:
        r = evaluate_ip_cleanliness(payload)
        assert (r.clean_score, r.clean_grade, r.is_clean_residential) == (exp_score, exp_grade, exp_clean), (
            f"Golden mismatch [{name}]: got ({r.clean_score}, {r.clean_grade}, {r.is_clean_residential})"
        )
    print("[OK] 2 (Bugs 2/3/4: usage_type normalization, basic-plan honesty, inf/nan safety + Golden matrix) PASSED!")


def test_5_secret_hygiene_and_dotenv_loader() -> None:
    """Bug 5: No hardcoded API key in config.py; .env loader respects OS env precedence & DEFAULT_MIN_CLEAN_SCORE."""
    assert IP2LOCATION_API_KEY == ""
    assert DEFAULT_MIN_CLEAN_SCORE == 70
    cfg_text = (ROOT / "config.py").read_text(encoding="utf-8")
    assert "DCA61DE2D630F261414D96B5D9B6B012" not in cfg_text, "Bug 5 failed: hardcoded API key still in config.py!"
    assert (ROOT / ".env.example").exists() and (ROOT / ".gitignore").exists()
    assert ".env" in (ROOT / ".gitignore").read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory() as td:
        env_p = Path(td) / ".env"
        env_p.write_text(
            '# comment line\nIP2LOCATION_API_KEY="DOTENV_SECRET_36"\nexport TEST_EXTRA_V36=hello # inline\n',
            encoding="utf-8",
        )
        old_k = os.environ.pop("IP2LOCATION_API_KEY", None)
        old_e = os.environ.pop("TEST_EXTRA_V36", None)
        try:
            loaded = load_dotenv_file(env_p)
            assert loaded["IP2LOCATION_API_KEY"] == "DOTENV_SECRET_36"
            assert os.environ["IP2LOCATION_API_KEY"] == "DOTENV_SECRET_36"
            assert os.environ["TEST_EXTRA_V36"] == "hello"

            # Existing OS env var MUST NOT be overwritten when override=False
            os.environ["IP2LOCATION_API_KEY"] = "OS_ENV_WINS"
            load_dotenv_file(env_p, override=False)
            assert os.environ["IP2LOCATION_API_KEY"] == "OS_ENV_WINS"
        finally:
            if old_k is None:
                os.environ.pop("IP2LOCATION_API_KEY", None)
            else:
                os.environ["IP2LOCATION_API_KEY"] = old_k
            if old_e is None:
                os.environ.pop("TEST_EXTRA_V36", None)
            else:
                os.environ["TEST_EXTRA_V36"] = old_e
    print("[OK] 3 (Bug 5: zero hardcoded key, .env.example/.gitignore, load_dotenv_file precedence) PASSED!")


async def test_6_7_8_gzip_bomb_db_visibility_o1_drain_and_lru_poison() -> None:
    """Bug 6 (DB error visibility), Bug 7 (gzip bomb guard), O(1) drain event & _BoundedLruSet LRU eviction."""
    # Bug 7a: Unit test decompress_body_safely against 4MB zero gzip bomb with 256KB cap
    bomb_raw = gzip.compress(b"\x00" * (4 * 1024 * 1024))
    assert len(bomb_raw) < 20_000  # tiny compressed payload
    out_b, err_b = decompress_body_safely(bomb_raw, "gzip", max_bytes=256 * 1024)
    assert out_b == b"" and err_b == "too_large", f"Bug 7 failed: gzip bomb not rejected! err={err_b}"

    # Bug 7b: Live mock HTTP server returning gzip bomb -> _http_get_json_async safely returns (200, None)
    async def mock_bomb_srv(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                + f"Content-Length: {len(bomb_raw)}\r\n\r\n".encode()
                + bomb_raw
            )
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_bomb_srv, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    st, data = await _http_get_json_async(
        f"http://127.0.0.1:{port}/?ip=1.1.1.1",
        headers={},
        max_decompressed_bytes=256 * 1024,
    )
    srv.close(); await srv.wait_closed()
    assert st == 200 and data is None, f"Bug 7 HTTP bomb not rejected: st={st}, data={data}"

    # Bug 6 + O(1) drain(): Failing SQLite cache preload sets cache_load_failed=True & db_errors>=1;
    # progress_callback receives incremental clean count via asyncio.Event
    async def mock_ok_srv(reader, writer):
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            ip_val = raw_hdr.decode("ascii", errors="ignore").splitlines()[0].split("ip=", 1)[1].split("&", 1)[0]
            body = json.dumps(_full_payload(ip=ip_val)).encode()
            writer.write(b"HTTP/1.1 200 OK\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        finally:
            writer.close()

    srv2 = await asyncio.start_server(mock_ok_srv, "127.0.0.1", 0)
    port2 = srv2.sockets[0].getsockname()[1]

    with tempfile.TemporaryDirectory() as td:
        cfg = AppConfig()
        cfg.db_path = Path(td) / "err.db"
        cfg.ip2location_api_key = "TEST_KEY_36"
        cfg.ip_quality_api_delay_sec = 0.0
        db = SQLiteManager(cfg)
        await db.initialize()

        # Simulate SQLite cache preload failure
        async def _boom_load(*a, **kw):
            raise RuntimeError("sqlite_corrupt_cache")
        db.load_ip_intelligence_cache = _boom_load  # type: ignore[method-assign]

        az = RealtimeIpQualityAnalyzer(cfg, db, api_base_url=f"http://127.0.0.1:{port2}")
        await az.start()
        assert az.cache_load_failed is True and az.db_errors == 1

        az.submit("h1", "79.210.15.10")
        az.submit("h2", "79.210.15.11")
        prog: list[tuple[int, int, int]] = []
        await az.drain(progress_callback=lambda d, t, c: prog.append((d, t, c)))
        assert az.clean_residential_count == 2 and prog and prog[-1] == (2, 2, 2), f"O(1) drain mismatch: {prog}"
        await db.close()
    srv2.close(); await srv2.wait_closed()

    # _BoundedLruSet LRU eviction (keeps newest/recently-used instead of wiping entire set)
    lru = _BoundedLruSet(max_entries=3)
    lru.add(("a", "c"))
    lru.add(("b", "c"))
    lru.add(("c", "c"))
    assert ("a", "c") in lru  # touches 'a', making 'b' the least recently used
    lru.add(("d", "c"))
    assert len(lru) == 3 and ("b", "c") not in lru and ("a", "c") in lru and ("d", "c") in lru
    print("[OK] 4 (Bug 6 DB visibility, Bug 7 Gzip bomb guard, O(1) drain Event & _BoundedLruSet LRU) PASSED!")


def main() -> None:
    asyncio.run(test_1_bug1_autotuner_failsafe_sensor_and_replay())
    test_2_3_4_ip_scoring_bugs_and_golden_matrix()
    test_5_secret_hygiene_and_dotenv_loader()
    asyncio.run(test_6_7_8_gzip_bomb_db_visibility_o1_drain_and_lru_poison())
    print("\n[ALL PASS] v36 complete audit fixes & clean-code refactor suite PASSED!")


if __name__ == "__main__":
    main()
