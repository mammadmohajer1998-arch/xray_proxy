"""Standalone regression test suite for xray_proxy_engine v29
Covers ALL 3 pillars requested by user:
1) True Stage-Level Resumable Checkpoint (interrupt before L3 -> --resume skips Stage 1, 0, 2, L1, L2, attaches same run_id, rescues L3, clears stale scan_failures, cleans up checkpoint)
2) Mid-Stage Resume + Input-Change Fingerprint Safety
3) Live Auto-Tuner (manual enable/disable, scale-up on headroom, error-spike rollback guard, high CPU/RAM/NIC scale-down, live parameter reporting)
4) Live Terminal Healthy Display + Live Per-Proxy Standalone JSON Folder (exactly 1 proxy in outbounds, raw_proxy present, __upstream__ stripped, dpi_cut auto-removed)
Usage: python -X dev tests/test_v29_checkpoint_autotune_livejson.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, HealthyProxyRecord, ScanRoute
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from storage.checkpoint import CheckpointManager, compute_input_signature
from storage.live_exporter import LiveExporter, build_single_proxy_client_json
from utils.auto_tuner import AutoTuner, DynamicConcurrencyGate, SystemSnapshot
from utils.cf_cleaner import CleanCfEndpoint
from utils.isp_tuner import DEFAULT_DPI_PROFILES, IspPreflightReport


async def test_1_autotuner_scale_up_rollback_pressure_and_manual_toggle() -> None:
    """AutoTuner: manual disable, headroom scale-up, error-spike rollback, high CPU/RAM/NIC scale-down, live reporting."""
    cfg = AppConfig()
    cfg.aimd_initial_concurrency = 180
    cfg.aimd_min_concurrency = 60
    cfg.aimd_max_concurrency = 320
    cfg.xray_instances = 16
    cfg.singbox_instances = 3
    cfg.tcp_precheck_concurrency = 120
    cfg.batch_size_per_core = 10

    # 1a) Manual disable (--no-auto-tune): ZERO changes even under 99% CPU + errors!
    snap_hot = SystemSnapshot(cpu_pct=98.0, ram_pct=96.0, ram_avail_mb=400.0, net_kbps=50000.0, net_link_mbps=100.0, net_util_pct=95.0, cpu_cores=16)
    at_off = AutoTuner(cfg, enabled=False, sampler_fn=lambda: snap_hot)
    ev_off = await at_off.step_once(loop_lag_ms=250.0, now=10.0)
    assert ev_off.action == "disabled"
    assert at_off.params.probe_concurrency == 180 and at_off.params.xray_instances == 16
    assert "AT:OFF" in at_off.format_compact_status()

    # 1b) Dynamic enabled: headroom -> scale UP -> error spike -> immediate ROLLBACK -> high NIC/RAM -> scale DOWN!
    cur_snap = [SystemSnapshot(cpu_pct=35.0, ram_pct=45.0, ram_avail_mb=8192.0, net_kbps=1200.0, net_link_mbps=1000.0, net_util_pct=1.0, cpu_cores=16)]
    events = []
    at = AutoTuner(cfg, enabled=True, interval_sec=1.0, sampler_fn=lambda: cur_snap[0], on_event=lambda e: events.append(e))
    limiter = AdaptiveConcurrencyLimiter(180, 60, 320)
    at.attach_limiter(limiter)

    # Tick 1: low error rate (1/20 = 5%) + ample headroom -> SCALE UP!
    for _ in range(19):
        at.record_probe_outcome("ok")
    at.record_probe_outcome("timeout")
    ev1 = await at.step_once(loop_lag_ms=8.0, now=100.0)
    assert ev1.action == "up", f"Expected scale up on headroom, got {ev1}"
    assert at.params.probe_concurrency > 180 and at.params.xray_instances > 16
    assert limiter.current_limit == at.params.probe_concurrency
    assert at.xray_gate.current_limit == at.params.xray_instances
    assert at.tcp_gate.current_limit == at.params.tcp_concurrency
    up_conc = at.params.probe_concurrency

    # Tick 2: right after scaling UP, errors jump from 5% to 45% (9/20 timeouts) -> MUST ROLLBACK immediately!
    for _ in range(11):
        at.record_probe_outcome("ok")
    for _ in range(9):
        at.record_probe_outcome("timeout")
    ev2 = await at.step_once(loop_lag_ms=15.0, now=102.0)
    assert ev2.action == "rollback", f"Expected error_spike rollback after scale-up, got {ev2}"
    assert at.params.probe_concurrency < up_conc
    assert limiter.current_limit == at.params.probe_concurrency

    # Tick 3: during cooldown (now=105 < 102+18), even with low errors & low CPU, must NOT scale back up!
    for _ in range(20):
        at.record_probe_outcome("ok")
    ev3 = await at.step_once(loop_lag_ms=5.0, now=105.0)
    assert ev3.action == "hold", f"Expected hold during rollback cooldown, got {ev3}"

    # Tick 4: NIC saturation (88%) + high RAM (90%) -> MUST scale DOWN!
    cur_snap[0] = SystemSnapshot(cpu_pct=55.0, ram_pct=90.0, ram_avail_mb=1024.0, net_kbps=11000.0, net_link_mbps=100.0, net_util_pct=88.0, cpu_cores=16)
    prev_c4 = at.params.probe_concurrency
    ev4 = await at.step_once(loop_lag_ms=12.0, now=108.0)
    assert ev4.action == "down", f"Expected down on high RAM/NIC, got {ev4}"
    assert at.params.probe_concurrency < prev_c4
    assert "conc=" in at.format_compact_status() and "xray=" in at.format_detailed_status()
    assert len(events) >= 3, f"Expected live callback events on changes, got {len(events)}"

    # Verify DynamicConcurrencyGate enforces live limit dynamically
    gate = DynamicConcurrencyGate(initial_limit=2, min_limit=1, max_limit=5)
    active = 0
    peak = 0
    async def _use_gate():
        nonlocal active, peak
        async with gate.slot():
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.03)
            active -= 1
    await asyncio.gather(*(_use_gate() for _ in range(6)))
    assert peak == 2, f"DynamicConcurrencyGate peak={peak} (expected 2)"
    await gate.set_limit(4)
    peak = 0
    await asyncio.gather(*(_use_gate() for _ in range(6)))
    assert peak == 4, f"DynamicConcurrencyGate after set_limit(4) peak={peak}"
    print("[OK] 1 (AutoTuner: manual off, scale-up, error-spike rollback, RAM/NIC scale-down, live reporting, DynamicGate) PASSED!")


async def test_2_live_single_proxy_json_folder_and_raw_proxy() -> None:
    """LiveExporter saves 1 standalone JSON per healthy proxy with raw_proxy, 1 outbound, stripped __upstream__, and removes dpi_cut."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        live_dir = td_p / "live_proxies"
        le = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", live_json_dir=live_dir)
        le.open()

        raw_vless = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=ws&security=tls&sni=node.ex.com#MyNode"
        rec_xr = HealthyProxyRecord(
            canonical_hash="aaaa111122223333",
            raw_uri=raw_vless,
            working_uri=raw_vless.replace("#MyNode", "#🇩🇪 Germany | MyNode"),
            protocol="vless",
            remark="🇩🇪 Germany | MyNode",
            server_host="8.8.8.8",
            resolved_ip="8.8.8.8",
            server_port=443,
            transport="ws",
            security="tls",
            allow_insecure=False,
            core_engine="xray",
            json_filename="all_proxies.json",
            outbound_tag="p_aaaa1111",
            exit_ipv4="8.8.4.4",
            country_code="DE",
            country_name="Germany",
            colo="FRA",
            tcp_ms=25.0,
            ping_ms=132.4,
            warm_ping_ms=None,
            probe_source="http://1.1.1.1/cdn-cgi/trace",
            rescue_pass=0,
            scan_route=ScanRoute.IRAN.value,
        )
        # Simulated runtime outbound with internal dialerProxy="__upstream__" that MUST be stripped in standalone JSON!
        rt_ob_xr = {
            "tag": "p_aaaa1111",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "8.8.8.8", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]}]},
            "streamSettings": {"network": "ws", "security": "tls", "sockopt": {"dialerProxy": "__upstream__"}},
        }

        raw_tuic = "tuic://11111111-2222-3333-4444-555555555555:secret@1.2.3.4:443?sni=tuic.ex.com#TuicNode"
        rec_sb = HealthyProxyRecord(
            canonical_hash="bbbb444455556666",
            raw_uri=raw_tuic,
            working_uri=raw_tuic,
            protocol="tuic",
            remark="🇳🇱 Netherlands | TuicNode",
            server_host="1.2.3.4",
            resolved_ip="1.2.3.4",
            server_port=443,
            transport="quic",
            security="tls",
            allow_insecure=False,
            core_engine="singbox",
            json_filename="all_proxies.json",
            outbound_tag="p_bbbb4444",
            exit_ipv4="1.2.3.9",
            country_code="NL",
            country_name="Netherlands",
            colo="AMS",
            tcp_ms=None,
            ping_ms=95.0,
            warm_ping_ms=None,
            probe_source="http://1.1.1.1/cdn-cgi/trace",
            rescue_pass=0,
            scan_route=ScanRoute.PROXY.value,
        )
        rt_ob_sb = {
            "type": "tuic",
            "tag": "p_bbbb4444",
            "server": "1.2.3.4",
            "server_port": 443,
            "detour": "__upstream__",
            "domain_resolver": "doh-dns",
        }

        await le.write(rec_xr, outbound=rt_ob_xr)
        await le.write(rec_sb, outbound=rt_ob_sb)
        le.close()

        assert le.write_errors == 0 and le.json_written_count == 2
        p_xr = le.predict_json_path(rec_xr)
        p_sb = le.predict_json_path(rec_sb)
        assert p_xr is not None and p_xr.exists()
        assert p_sb is not None and p_sb.exists()

        doc_xr = json.loads(p_xr.read_text(encoding="utf-8"))
        assert doc_xr["raw_proxy"] == raw_vless
        assert len(doc_xr["outbounds"]) == 1, f"Expected EXACTLY 1 proxy outbound, got {len(doc_xr['outbounds'])}"
        assert doc_xr["outbounds"][0]["tag"] == "proxy"
        assert "sockopt" not in doc_xr["outbounds"][0]["streamSettings"], "Internal dialerProxy __upstream__ leaked into standalone JSON!"
        # Original runtime outbound must NOT be mutated
        assert rt_ob_xr["streamSettings"]["sockopt"]["dialerProxy"] == "__upstream__"

        doc_sb = json.loads(p_sb.read_text(encoding="utf-8"))
        assert "raw_proxy" not in doc_sb, "sing-box strict JSON must not contain unknown top-level raw_proxy"
        assert len(doc_sb["outbounds"]) == 1 and doc_sb["outbounds"][0]["tag"] == "proxy"
        assert "detour" not in doc_sb["outbounds"][0] and "domain_resolver" not in doc_sb["outbounds"][0]
        p_sb_meta = le.predict_meta_path(rec_sb)
        assert p_sb_meta is not None and p_sb_meta.exists()
        meta_sb = json.loads(p_sb_meta.read_text(encoding="utf-8"))
        assert meta_sb["raw_proxy"] == raw_tuic and meta_sb["config_file"] == p_sb.name

        # Test dpi_cut cleanup from live folder (removes both .json and .meta.json)
        assert le.remove_proxy_json("bbbb444455556666") is True
        assert not p_sb.exists() and not p_sb_meta.exists() and p_xr.exists()
    print("[OK] 2 (Live single-proxy JSON folder: 1 proxy/file, raw_proxy present, __upstream__ stripped, dpi_cut removed) PASSED!")


async def test_3_stage_level_checkpoint_resume_end_to_end() -> None:
    """Interrupt pipeline before Layer 3 -> --resume skips Stage 1, 0, 2, L1, L2, reuses run_id, finishes L3, cleans up checkpoint."""
    import main as main_mod

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        fake_xray = td_p / "xray.exe"; fake_xray.write_bytes(b"mock")
        u_alive = "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls&sni=alive.ex.com#ALIVE_L1"
        u_fm = "vless://22222222-2222-3333-4444-555555555555@8.8.4.4:443?security=tls&sni=fm.ex.com#RESCUE_L3"
        in_f = td_p / "in.txt"
        in_f.write_text(f"{u_alive}\n{u_fm}\n", encoding="utf-8")
        out_dir = td_p / "out"

        # Local mock core server:
        # - 8.8.8.8 (ALIVE_L1) always succeeds in L1 + 64KB
        # - 8.8.4.4 (RESCUE_L3) fails with 503 in L1, succeeds ONLY when FinalMask is active in L3!
        batch_ctx = {"has_fm": False, "tag_to_host": {}}

        async def mock_proxy_srv(reader, writer):
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                hdr_txt = raw.decode("ascii", errors="ignore")
                first = hdr_txt.splitlines()[0]
                import base64 as _b64
                tag = ""
                for hl in hdr_txt.splitlines()[1:]:
                    if hl.lower().startswith("proxy-authorization: basic "):
                        tok = hl.split(" ", 2)[2].strip()
                        tag = _b64.b64decode(tok).decode("utf-8", errors="ignore").split(":", 1)[0]
                        break
                host = batch_ctx["tag_to_host"].get(tag, "")
                if first.startswith("CONNECT "):
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                    req1 = await reader.readuntil(b"\r\n\r\n")
                    if b"Range:" in req1:
                        writer.write(
                            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-65535/100000\r\nContent-Length: 65536\r\n\r\n"
                            + b"G" * 65536
                        )
                        await writer.drain()
                        return
                    for i in range(4):
                        if i > 0 and not await reader.readuntil(b"\r\n\r\n"):
                            break
                        ch = b"close" if i == 3 else b"keep-alive"
                        writer.write(b"HTTP/1.1 204 No Content\r\nServer: gws\r\nConnection: " + ch + b"\r\n\r\n")
                        await writer.drain()
                    return
                if host == "8.8.4.4" and not batch_ctx["has_fm"]:
                    writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                body = f"ip={'9.9.9.1' if host == '8.8.8.8' else '9.9.9.2'}\nloc=DE\ncolo=FRA\n".encode()
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        srv = await asyncio.start_server(mock_proxy_srv, "127.0.0.1", 0)
        sp = srv.sockets[0].getsockname()[1]

        class _MX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def __init__(self, c): self._c = c
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                batch_ctx["has_fm"] = any("finalmask" in (ob.get("streamSettings") or {}) for _, ob in items)
                for r, _ in items:
                    batch_ctx["tag_to_host"][r.outbound_tag] = r.server_host
                return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
            async def stop_instance(self, h): return None

        class _MS(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def __init__(self, c): self._c = c
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        stage_calls = {"parse": 0, "preflight": 0, "cf": 0, "dns": 0, "l3": 0}
        crash_once = {"armed": True}
        live_printed: list[str] = []

        o_xr, o_sb, o_ver, o_hip, o_bc, o_pre, o_cf, o_parse, o_dns, o_re, o_dash_live = (
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions,
            main_mod.detect_host_public_ips, main_mod._build_config,
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips,
            main_mod.parse_and_export_single_json, main_mod.run_dns_precheck,
            main_mod.RescueEngine, main_mod.Dashboard.print_live_healthy,
        )

        def _spy_parse(*a, **kw):
            stage_calls["parse"] += 1
            return o_parse(*a, **kw)
        async def _spy_pre(*a, **kw):
            stage_calls["preflight"] += 1
            return IspPreflightReport("", (), (), DEFAULT_DPI_PROFILES[0], 12.0)
        async def _spy_cf(*a, **kw):
            stage_calls["cf"] += 1
            return [CleanCfEndpoint("104.16.88.1", 443, 25.0)]
        async def _spy_dns(*a, **kw):
            stage_calls["dns"] += 1
            return await o_dns(*a, **kw)
        async def _ok_hip(*a, **kw):
            return frozenset({"5.200.100.99"})
        def _spy_live_print(self, rec, jp=None):
            live_printed.append(f"{rec.scan_route}:{rec.server_host}:{jp.name if jp else ''}")
            return o_dash_live(self, rec, jp)

        class _InterruptOnceRescue(o_re):
            async def run_finalmask_dpi_rescue(self, *a, **kw):
                stage_calls["l3"] += 1
                if crash_once["armed"]:
                    crash_once["armed"] = False
                    raise KeyboardInterrupt("simulated_cut_before_L3")
                return await super().run_finalmask_dpi_rescue(*a, **kw)

        def _cbc(ns_arg):
            cfg, up = o_bc(ns_arg)
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.rescue_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ("http://w.local/generate_204",)
            cfg.speed_check_urls = ("http://m1.local/f", "http://m2.local/f")
            cfg.enable_tcp_precheck = False
            cfg.enable_ip_quality_check = False
            cfg.auto_tune_interval_sec = 0.5
            return cfg, up

        main_mod.XrayRunner, main_mod.SingBoxRunner = _MX, _MS
        main_mod.detect_core_versions = lambda c: ("Xray 26.11.9", "not_found")
        main_mod.detect_host_public_ips = _ok_hip
        main_mod._build_config = _cbc
        main_mod.run_isp_preflight = _spy_pre
        main_mod.find_clean_cloudflare_ips = _spy_cf
        main_mod.parse_and_export_single_json = _spy_parse
        main_mod.run_dns_precheck = _spy_dns
        main_mod.RescueEngine = _InterruptOnceRescue
        main_mod.Dashboard.print_live_healthy = _spy_live_print  # type: ignore[method-assign]

        ns_base = argparse.Namespace(
            input=in_f, sub=None, sub_concurrency=4, sub_timeout=5.0,
            output_dir=out_dir, json_out=None, live_json_dir=None, show_live_healthy=True, quiet_live=False, db=None,
            xray=fake_xray, singbox=td_p / "no_sb.exe", stage="all",
            dns_mode="doh", no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=False, no_clean_cf=False, no_finalmask=False, no_anti_dpi_cut=False,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=True, no_auto_tune=False, auto_tune_interval=0.5,
            retain_runs=20, fetch_subs=False, no_shuffle=False, speedtest_top=0, speed_url="",
            no_streaming=True, no_tcp_precheck=True, no_dual_core=False,
            no_warm_ping=True, batch_size=None, xray_instances=2, singbox_instances=1,
            tcp_concurrency=None, strict_anti_leak=False, require_verified_ip=False,
        )

        try:
            # RUN 1: Runs Stage 1, 0, 2, L1, L2 -> gets interrupted right at L3!
            try:
                await main_mod.run_pipeline(ns_base)
                assert False, "Expected KeyboardInterrupt in Run 1"
            except KeyboardInterrupt:
                pass

            assert (out_dir / ".scan_checkpoint.json").exists(), "Checkpoint file was not saved on interruption!"
            assert (out_dir / ".scan_checkpoint_records.jsonl").exists()
            assert stage_calls == {"parse": 1, "preflight": 1, "cf": 1, "dns": 1, "l3": 1}, f"Run 1 stage calls wrong: {stage_calls}"
            # Verify live single-proxy JSON ALREADY exists during/after interrupted Run 1 for ALIVE_L1!
            live_jsons_r1 = list((out_dir / "live_proxies").glob("*.json"))
            assert len(live_jsons_r1) == 1, f"Expected 1 live single-proxy JSON after Run 1, got {live_jsons_r1}"
            d1 = json.loads(live_jsons_r1[0].read_text(encoding="utf-8"))
            assert d1["raw_proxy"] == u_alive and len(d1["outbounds"]) == 1

            # RUN 2 (--resume): MUST skip Stage 1, 0, 2, L1, L2 and continue directly at L3 under the SAME run_id!
            ns_resume = argparse.Namespace(**{**vars(ns_base), "resume": True})
            rc2 = await main_mod.run_pipeline(ns_resume)
            assert rc2 == 0

            # Stage 1, 0, 2 MUST NOT have run again! Only L3 ran a second time!
            assert stage_calls == {"parse": 1, "preflight": 1, "cf": 1, "dns": 1, "l3": 2}, (
                f"Stage-level resume re-ran earlier stages! calls={stage_calls}"
            )
            assert not (out_dir / ".scan_checkpoint.json").exists(), "Checkpoint should be cleared after clean finish!"

            # Verify DB has ONLY 1 run_id, finished_at != NULL, 2 healthy proxies, 0 stale scan_failures!
            conn = sqlite3.connect(str(out_dir / "proxy_scanner.db"))
            runs = conn.execute("SELECT run_id, finished_at, healthy_count, iran_healthy_count, finalmask_rescued_count FROM scan_runs").fetchall()
            h_rows = conn.execute("SELECT server_host, scan_route, dpi_cut_passed FROM healthy_proxies ORDER BY server_host").fetchall()
            f_cnt = conn.execute("SELECT COUNT(*) FROM scan_failures").fetchone()[0]
            conn.close()

            assert len(runs) == 1 and runs[0][1] is not None, f"Expected 1 finished run_id reused, got {runs}"
            assert runs[0][2] == 2 and runs[0][3] == 1 and runs[0][4] == 1, f"Resumed run stats wrong: {runs}"
            assert len(h_rows) == 2 and f_cnt == 0, f"Stale failure not cleared after L3 rescue! h={h_rows}, fails={f_cnt}"

            # Verify verified.txt has BOTH proxies & live_proxies/ has 2 standalone single-proxy JSON files!
            ver_lines = (out_dir / "verified.txt").read_text(encoding="utf-8").splitlines()
            assert len(ver_lines) == 2, f"Expected 2 verified proxies, got {ver_lines}"
            live_jsons_r2 = sorted((out_dir / "live_proxies").glob("*.json"))
            assert len(live_jsons_r2) == 2, f"Expected 2 live JSONs, got {live_jsons_r2}"
            raws_in_jsons = set()
            for jp in live_jsons_r2:
                dj = json.loads(jp.read_text(encoding="utf-8"))
                assert len(dj["outbounds"]) == 1 and dj["outbounds"][0]["tag"] == "proxy"
                raws_in_jsons.add(dj["raw_proxy"])
            assert raws_in_jsons == {u_alive, u_fm}, f"raw_proxy mismatch in live JSONs: {raws_in_jsons}"
            assert len(live_printed) >= 2, f"Live terminal callback missed healthy proxies: {live_printed}"

            # Input-change safety check: changing input invalidates signature!
            sig1 = compute_input_signature(
                input_file=in_f, read_proxy_input_file=True, sub_file=None, stage="all",
                upstream_mode="dual", has_upstream=False, enable_dual_core=True,
                enable_anti_dpi_cut_check=True, enable_tcp_precheck=False,
                enable_clean_cf_revival=True, enable_finalmask_rescue=True, speedtest_top_n=0,
            )
            in_f.write_text(u_alive + "\n", encoding="utf-8")
            sig2 = compute_input_signature(
                input_file=in_f, read_proxy_input_file=True, sub_file=None, stage="all",
                upstream_mode="dual", has_upstream=False, enable_dual_core=True,
                enable_anti_dpi_cut_check=True, enable_tcp_precheck=False,
                enable_clean_cf_revival=True, enable_finalmask_rescue=True, speedtest_top_n=0,
            )
            assert sig1 != sig2, "Input file modification did not change checkpoint signature!"
        finally:
            main_mod.XrayRunner, main_mod.SingBoxRunner, main_mod.detect_core_versions = o_xr, o_sb, o_ver
            main_mod.detect_host_public_ips, main_mod._build_config = o_hip, o_bc
            main_mod.run_isp_preflight, main_mod.find_clean_cloudflare_ips = o_pre, o_cf
            main_mod.parse_and_export_single_json, main_mod.run_dns_precheck = o_parse, o_dns
            main_mod.RescueEngine = o_re
            main_mod.Dashboard.print_live_healthy = o_dash_live  # type: ignore[method-assign]
            srv.close(); await srv.wait_closed()

    print("[OK] 3 (End-to-End Stage Checkpoint Resume: skipped S1/S0/S2/L1/L2, reused run_id, rescued L3, 0 stale fails, 2 live JSONs) PASSED!")


def main() -> None:
    asyncio.run(test_1_autotuner_scale_up_rollback_pressure_and_manual_toggle())
    asyncio.run(test_2_live_single_proxy_json_folder_and_raw_proxy())
    asyncio.run(test_3_stage_level_checkpoint_resume_end_to_end())
    print("\n[ALL PASS] v29 complete feature suite (Checkpoint + AutoTuner + Live Single-Proxy JSON) PASSED!")


if __name__ == "__main__":
    main()
