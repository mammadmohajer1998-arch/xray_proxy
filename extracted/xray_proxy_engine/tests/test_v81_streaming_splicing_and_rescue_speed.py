"""Comprehensive v81 Streaming Path Parity, Zero-Parse Raw-Byte Splicing, Active Saturation Oracle,
Keep-Alive Warm Ping, Deduplicated Cert-Pinning & Zero-Disk sing-box stdin Test Suite:
1) Streaming Path Parity: run_streaming_scan collapses 20 CF CDN clones -> 1 representative & uses Macro-Batching (32/batch)
2) Zero-Parse Raw-Byte Outbound Splicing: build_xray_batch_config_raw_spliced() matches build_xray_batch_config() semantically with 0 outbound dict parsing
3) Active ClientSaturationOracle in HealthScanner: Canary saturation during a batch automatically requeues timed-out nodes once without infinite loop
4) Single-Socket Keep-Alive Trace + Warm Ping: probe_trace_and_warm_ping_keepalive() returns ALIVE + warm_ping_ms over ONE single TCP connection!
5) RescueEngine Deduplicated Cert-Pinning (25 proxies sharing 2 (ip,port,sni) -> only 2 TLS handshakes!) + Layer 2 CleanCF Macro-Batching
6) Zero-Disk-IO SingBoxRunner via stdin (writes 0 temp files on stdin, falls back to temp file on legacy binary error)
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION, AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from cores.batch_builder import build_xray_batch_config, build_xray_batch_config_raw_spliced
from cores.singbox_runner import SingBoxRunner
from models.schemas import CoreEngine, ProxyRecord, ScanRoute, TransportLayer, TriageClass
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, HealthScanner
from scanner.ip_prober import IpProber, ProbeOutcome
import scanner.rescue_engine as re_mod
from scanner.rescue_engine import RescueEngine, _pin_certs_deduplicated
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils.cf_cleaner import CleanCfEndpoint
from utils.port_pool import PortPool


def _mk_rec(
    h: str,
    *,
    host: str = "8.8.8.8",
    ip: str = "8.8.8.8",
    port: int = 443,
    is_cf: bool = False,
    sni: str = "cdn.example.com",
    uuid: str = "11111111-2222-3333-4444-555555555555",
) -> ProxyRecord:
    return ProxyRecord(
        canonical_hash=h,
        raw_uri=f"vless://{uuid}@{host}:{port}?type={'ws' if is_cf else 'tcp'}&security=tls&sni={sni}&host={sni}&path=/ws#{h}",
        protocol="vless",
        remark=h,
        server_host=host,
        server_port=port,
        transport="ws" if is_cf else "tcp",
        security="tls",
        sni=sni,
        host_header=sni,
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=CoreEngine.XRAY,
        outbound_tag=f"p_{h}",
        json_filename="empty.json",
        resolved_ip=ip,
        resolved_ips=(ip,),
        tcp_ms=30.0,
        is_cloudflare=is_cf,
        runtime_outbound={
            "tag": f"p_{h}",
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uuid}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": sni}},
        },
    )


async def test_1_streaming_cdn_collapse_and_macro_batching() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 81 and ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "v81_st.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.batch_size_per_core = 10
        cfg.macro_batch_size_desktop = 32
        cfg.is_android = False
        cfg.xray_instances = 1
        cfg.enable_macro_batching = True
        cfg.enable_cdn_origin_collapse = True
        cfg.enable_anti_hammer_shuffle = False

        batch_sizes: list[int] = []

        class _SpyXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                batch_sizes.append(len(items))
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)  # type: ignore[arg-type]
            async def stop_instance(self, h): return None

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        live.open()
        hs = HealthScanner(cfg, db, live, PortPool(29400, 29430, cooldown_sec=0.01), _SpyXray(), _NoSb())

        async def _ok_probe(**kw):
            return ProbeOutcome(triage=TriageClass.ALIVE, exit_ipv4="93.184.216.34", country_code="DE", ping_ms=25.0)

        hs._prober.probe_proxy = _ok_probe  # type: ignore[method-assign]

        # 45 distinct non-CF proxies + 20 CF CDN clones sharing 1 backend (should collapse 19 clones -> 46 total!)
        non_cf = [_mk_rec(f"nc_{i}", host=f"8.8.4.{i + 1}", ip=f"8.8.4.{i + 1}", is_cf=False) for i in range(45)]
        cf_clones = [_mk_rec(f"cf_{i}", host=f"104.16.1.{i + 1}", ip=f"104.16.1.{i + 1}", is_cf=True) for i in range(20)]

        async def _producer(on_ready):
            await on_ready(non_cf + cf_clones)
            return "done"

        _, out = await hs.run_streaming_scan(
            timeout_sec=2.0,
            limiter=AdaptiveConcurrencyLimiter(60, 10, 80),
            producer_coro_factory=_producer,
        )
        live.close()
        await db.close()

    assert hs._cdn_collapsed_count == 19, f"Expected 19 collapsed CDN clones in streaming, got {hs._cdn_collapsed_count}"
    assert len(out.healthy_records) == 46
    assert max(batch_sizes) == 32 and len(batch_sizes) <= 2, f"Streaming Macro-Batching did not activate: {batch_sizes}"
    print(f"[OK] 1 (Streaming Path Parity: 19 CDN clones collapsed + 46 nodes scanned in {len(batch_sizes)} spawns {batch_sizes}) PASSED!")


def test_2_zero_parse_raw_byte_splicing_equivalence() -> None:
    cfg = AppConfig()
    recs = [_mk_rec(f"sp_{i}", host=f"8.8.4.{i + 1}", ip=f"8.8.4.{i + 1}") for i in range(5)]
    dict_items = [(r, dict(r.runtime_outbound)) for r in recs]  # type: ignore[arg-type]
    raw_items = [(r, orjson.dumps(r.runtime_outbound)) for r in recs]

    b_std = build_xray_batch_config(dict_items, 22001, "pw123", cfg, has_udp=False)
    b_raw = build_xray_batch_config_raw_spliced(raw_items, 22001, "pw123", cfg, has_udp=False)

    assert orjson.loads(b_raw) == orjson.loads(b_std), "Raw-byte spliced Xray config differs from standard build_xray_batch_config!"
    print("[OK] 2 (Zero-Parse Raw-Byte Outbound Splicing matches standard Xray JSON 100%) PASSED!")


async def test_3_active_saturation_oracle_requeues_affected_batch() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "v81_sat.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.enable_saturation_oracle = True

        class _OkXray(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)  # type: ignore[arg-type]
            async def stop_instance(self, h): return None

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("in.txt", "empty.json", "26", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        live.open()
        hs = HealthScanner(cfg, db, live, PortPool(29440, 29460, cooldown_sec=0.01), _OkXray(), _NoSb())

        # Prime baseline at 35ms
        hs.record_saturation_canary(35.0)
        attempts = {"n": 0}

        async def _flaky_during_sat(**kw):
            attempts["n"] += 1
            if attempts["n"] == 1:
                # Simulate router/NAT saturation spike mid-batch!
                hs.record_saturation_canary(420.0)
                return ProbeOutcome(triage=TriageClass.AMBIGUOUS_TIMEOUT, error_message="timeout")
            # Second pass (requeued by Saturation Oracle!) succeeds cleanly!
            return ProbeOutcome(triage=TriageClass.ALIVE, exit_ipv4="93.184.216.34", country_code="NL", ping_ms=42.0)

        hs._prober.probe_proxy = _flaky_during_sat  # type: ignore[method-assign]
        rec = _mk_rec("sat_node")
        out = await hs.scan_records([rec], timeout_sec=1.5, limiter=AdaptiveConcurrencyLimiter(10, 4, 20), rescue_pass=1)
        live.close()
        await db.close()

    assert attempts["n"] == 2, f"Expected Saturation Oracle to requeue & retry once, got attempts={attempts['n']}"
    assert len(out.healthy_records) == 1 and out.healthy_records[0].canonical_hash == "sat_node"
    assert len(out.failed_source_proxies) == 0
    print("[OK] 3 (Active ClientSaturationOracle auto-requeued & rescued false-negative timeout during saturation spike) PASSED!")


async def test_4_keepalive_single_socket_trace_and_warm_ping() -> None:
    conn_count = {"n": 0}
    req_count = {"n": 0}

    async def _ka_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        conn_count["n"] += 1
        try:
            while True:
                try:
                    hdr = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=1.5)
                except Exception:
                    break
                req_count["n"] += 1
                first = hdr.decode("ascii", errors="ignore").splitlines()[0]
                if "cdn-cgi/trace" in first:
                    body = b"ip=93.184.216.34\nloc=DE\ncolo=FRA\n"
                    w.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\nConnection: keep-alive\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                    await w.drain()
                else:
                    w.write(b"HTTP/1.1 204 No Content\r\nServer: cloudflare\r\nConnection: keep-alive\r\n\r\n")
                    await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(_ka_proxy, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        cfg = AppConfig()
        cfg.trace_probe_urls = ("http://www.cloudflare.com/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ("http://cp.cloudflare.com/generate_204",)
        prober = IpProber(cfg)
        out = await prober.probe_trace_and_warm_ping_keepalive(
            port=port, username="u", password="p", record=_mk_rec("ka1"), timeout_sec=3.0, warm_samples=2
        )
        assert out is not None and out.triage == TriageClass.ALIVE and out.exit_ipv4 == "93.184.216.34"
        assert out.warm_ping_ms is not None and out.warm_ping_ms >= 0.0
        assert conn_count["n"] == 1 and req_count["n"] == 3, f"Expected 1 TCP conn & 3 pipelined/KA reqs, got conn={conn_count['n']}, reqs={req_count['n']}"
    finally:
        srv.close()
        await srv.wait_closed()
    print(f"[OK] 4 (Single-Socket Keep-Alive Trace + Warm Ping: 3 requests on 1 TCP connection, warm={out.warm_ping_ms}ms) PASSED!")


async def test_5_dedup_cert_pinning_and_cleancf_macro_batching() -> None:
    tls_calls: list[tuple[str, int, str]] = []
    orig_fetch = re_mod.fetch_peer_cert_sha256_with_attempts

    async def _spy_cert(target: str, port: int, sni: str, timeout: float = 4.5, retries: int = 1):
        tls_calls.append((target, port, sni))
        return f"sha256_{target}_{port}_{sni}", 1

    re_mod.fetch_peer_cert_sha256_with_attempts = _spy_cert  # type: ignore[assignment]
    try:
        # 25 proxies sharing only 2 unique (ip, port, sni) endpoints -> MUST trigger only 2 TLS handshakes!
        recs = [
            _mk_rec(
                f"cp_{i}",
                host="1.2.3.4" if i < 15 else "5.6.7.8",
                ip="1.2.3.4" if i < 15 else "5.6.7.8",
                sni="a.example.com" if i < 15 else "b.example.com",
            )
            for i in range(25)
        ]
        pinned, attempts = await _pin_certs_deduplicated(recs)
        assert len(tls_calls) == 2, f"Expected 2 deduplicated TLS handshakes for 25 proxies, got {len(tls_calls)}"
        assert len(pinned) == 25 and len(attempts) == 25
        assert pinned["cp_0"] == pinned["cp_14"] and pinned["cp_15"] == pinned["cp_24"]
    finally:
        re_mod.fetch_peer_cert_sha256_with_attempts = orig_fetch

    # Verify Layer 2 CleanCF passes batch_size_override >= 24 when >=24 eligible CF records
    seen_bs_override: list[int | None] = []

    class _SpyScan:
        async def scan_records(self, records, **kw):
            seen_bs_override.append(kw.get("batch_size_override"))
            return BatchScanOutput()

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    cfg = AppConfig()
    cfg.is_android = False
    cfg.enable_macro_batching = True
    cfg.macro_batch_size_desktop = 32
    eng = RescueEngine(cfg, _SpyScan(), _NoSb())  # type: ignore[arg-type]
    cf_recs = [_mk_rec(f"l2_{i}", host=f"104.16.2.{i+1}", ip=f"104.16.2.{i+1}", is_cf=True) for i in range(30)]
    await eng.run_clean_cf_revival(cf_recs, [CleanCfEndpoint("104.16.10.1", 443, 35.0)])
    assert seen_bs_override and seen_bs_override[0] == 24, f"Expected L2 CleanCF Macro-Batch=24, got {seen_bs_override}"
    print("[OK] 5 (Deduplicated Cert-Pinning 25->2 TLS handshakes + L2 CleanCF Macro-Batch=24) PASSED!")


async def test_6_singbox_zero_disk_stdin_and_fallback() -> None:
    import cores.singbox_runner as sb_mod

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.singbox_bin = td_p / "sb_mock"
        cfg.singbox_bin.write_bytes(b"mock")
        cfg.singbox_use_stdin = True
        sb = SingBoxRunner(cfg)

        seen_cmds: list[list[str]] = []
        written_stdin: list[bytes] = []

        class _FakeStdin:
            def write(self, data: bytes) -> None:
                written_stdin.append(data)
            async def drain(self) -> None:
                pass
            def close(self) -> None:
                pass

        class _FakeProc:
            def __init__(self, fail_stdin: bool = False) -> None:
                self.pid = 77701
                self.returncode = 1 if fail_stdin else None
                self.stdin = _FakeStdin()
                self.stderr = None

        orig_exec = asyncio.create_subprocess_exec
        orig_ready = sb_mod.wait_local_port_ready
        orig_term = sb_mod.terminate_process_cleanly
        orig_drain = sb_mod.start_stderr_drainer

        mode = {"legacy": False}

        async def _fake_exec(*cmd, **kw):
            seen_cmds.append(list(cmd))
            return _FakeProc(fail_stdin=(mode["legacy"] and cmd[-1] == "stdin"))

        async def _fake_ready(port, proc, **kw):
            return proc.returncode is None

        async def _fake_term(proc):
            pass

        def _fake_drain(_stderr):
            if mode["legacy"]:
                return None, [b"open stdin: no such file or directory"]
            return None, []

        asyncio.create_subprocess_exec = _fake_exec  # type: ignore[assignment]
        sb_mod.wait_local_port_ready = _fake_ready  # type: ignore[assignment]
        sb_mod.terminate_process_cleanly = _fake_term  # type: ignore[assignment]
        sb_mod.start_stderr_drainer = _fake_drain  # type: ignore[assignment]
        try:
            rec = _mk_rec("sb1")
            # 6a) Modern sing-box -> uses `-c stdin`, ZERO temp files written to disk!
            h1 = await sb.start_batch([(rec, {"type": "vless", "tag": "p_sb1"})], 29500, "pw", False)
            assert seen_cmds[-1][-2:] == ["-c", "stdin"]
            assert h1.temp_config_path is None and list(sb._tmp_dir.glob("*.json")) == []
            assert written_stdin and b"p_sb1" in written_stdin[-1]

            # 6b) Legacy sing-box rejecting `stdin` -> auto-falls back to temp file & disables _stdin_supported
            mode["legacy"] = True
            h2 = await sb.start_batch([(rec, {"type": "vless", "tag": "p_sb1"})], 29501, "pw", False)
            assert sb._stdin_supported is False
            assert h2.temp_config_path is not None and h2.temp_config_path.exists()
            await sb.stop_instance(h2)
            assert not h2.temp_config_path.exists()
        finally:
            asyncio.create_subprocess_exec = orig_exec  # type: ignore[assignment]
            sb_mod.wait_local_port_ready = orig_ready  # type: ignore[assignment]
            sb_mod.terminate_process_cleanly = orig_term  # type: ignore[assignment]
            sb_mod.start_stderr_drainer = orig_drain  # type: ignore[assignment]
            sb.cleanup()
    print("[OK] 6 (SingBoxRunner Zero-Disk-IO `-c stdin` + automatic temp-file fallback on legacy binary) PASSED!")


def main() -> None:
    asyncio.run(test_1_streaming_cdn_collapse_and_macro_batching())
    test_2_zero_parse_raw_byte_splicing_equivalence()
    asyncio.run(test_3_active_saturation_oracle_requeues_affected_batch())
    asyncio.run(test_4_keepalive_single_socket_trace_and_warm_ping())
    asyncio.run(test_5_dedup_cert_pinning_and_cleancf_macro_batching())
    asyncio.run(test_6_singbox_zero_disk_stdin_and_fallback())
    print("\n[ALL PASS] v81 Streaming Parity, Raw-Byte Splicing, Saturation Oracle, Keep-Alive Warm Ping & Zero-Disk SingBox Suite PASSED!")


if __name__ == "__main__":
    main()
