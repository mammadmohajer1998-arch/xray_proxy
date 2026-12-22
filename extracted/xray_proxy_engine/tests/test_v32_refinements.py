"""Regression & unit test suite for xray_proxy_engine v32 refinements.
Covers:
1) tests/conftest.py native async pytest_pyfunc_call hook (no pytest-asyncio needed)
2) ProxyRecord.copy_runtime_state_from() (with and without overrides)
3) Decoupled ScanContext + pipeline.checkpoint_sync helpers
4) Non-silent DB write error tracking in HealthScanner._execute_single_batch finally block
5) Table-driven flag mapping in main._build_config
6) Clean requirements.txt, README.md, and CHANGELOG.md
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

import conftest as conf_mod
import main as main_mod
from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, ProxyRecord, ScanRunStats, TransportLayer
from pipeline.checkpoint_sync import merge_in_batch_post, sync_checkpoint
from pipeline.context import PipelineDeps, ScanContext
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import BatchScanOutput, HealthScanner, SpeedCheckResult
from storage.checkpoint import CheckpointManager, CheckpointState
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.auto_tuner import AutoTuner
from utils.port_pool import PortPool


def test_1_conftest_pytest_async_hook() -> None:
    """conftest.pytest_pyfunc_call executes async test_* coroutines and skips sync functions."""
    ran = {"async": False}

    async def sample_async_test(val: int = 0) -> None:
        await asyncio.sleep(0)
        ran["async"] = (val == 42)

    def sample_sync_test() -> None:
        pass

    class _FixtureInfo:
        argnames = ("val",)

    class _Item:
        def __init__(self, fn, funcargs=None):
            self.obj = fn
            self.funcargs = funcargs or {}
            self._fixtureinfo = _FixtureInfo()

    assert conf_mod.pytest_pyfunc_call(_Item(sample_sync_test)) is None
    assert conf_mod.pytest_pyfunc_call(_Item(sample_async_test, {"val": 42})) is True
    assert ran["async"] is True
    print("[OK] 1 (conftest.py pytest_pyfunc_call native async hook) PASSED!")


def test_2_proxy_record_copy_runtime_state() -> None:
    """ProxyRecord.copy_runtime_state_from copies metadata accurately with & without overrides."""
    src = ProxyRecord(
        "h1", "vless://u@8.8.8.8:443", "vless", "R", "8.8.8.8", 443, "tcp", "tls",
        TransportLayer.TCP, False, CoreEngine.SINGBOX, "p_1", "all.json",
        resolved_ip="8.8.8.8", resolved_ips=("8.8.8.8", "8.8.4.4"), tcp_ms=15.0,
        is_cloudflare=True, iran_failure_reason="timeout", history_tier=0,
        runtime_address_override=("104.16.1.1", 443),
        runtime_finalmask_tcp={"type": "fragment"},
        runtime_finalmask_udp={"type": "noise"},
        runtime_utls_fp="chrome",
        runtime_pinned_cert="deadbeef",
        tcp_state="alive",
        dns_was_poisoned=True,
    )
    dst_full = ProxyRecord(
        "h1", "vless://u@8.8.8.8:443", "vless", "R", "8.8.8.8", 443, "tcp", "tls",
        TransportLayer.TCP, False, CoreEngine.XRAY, "p_1", "all.json",
    )
    dst_full.copy_runtime_state_from(src, include_overrides=True)
    assert dst_full.resolved_ip == "8.8.8.8" and dst_full.resolved_ips == ("8.8.8.8", "8.8.4.4")
    assert dst_full.tcp_ms == 15.0 and dst_full.tcp_state == "alive" and dst_full.dns_was_poisoned is True
    assert dst_full.runtime_address_override == ("104.16.1.1", 443)
    assert dst_full.runtime_finalmask_tcp == {"type": "fragment"}
    assert dst_full.runtime_pinned_cert == "deadbeef"

    dst_no_ov = ProxyRecord(
        "h1", "vless://u@8.8.8.8:443", "vless", "R", "8.8.8.8", 443, "tcp", "tls",
        TransportLayer.TCP, False, CoreEngine.XRAY, "p_1", "all.json",
    )
    dst_no_ov.copy_runtime_state_from(src, include_overrides=False)
    assert dst_no_ov.runtime_pinned_cert == "deadbeef"
    assert dst_no_ov.runtime_address_override is None
    assert dst_no_ov.runtime_finalmask_tcp is None
    print("[OK] 2 (ProxyRecord.copy_runtime_state_from) PASSED!")


async def test_3_decoupled_scan_context_and_checkpoint_sync() -> None:
    """ScanContext has no checkpoint persistence methods; pipeline.checkpoint_sync handles persistence & merge."""
    assert not hasattr(ScanContext, "sync_checkpoint")
    assert not hasattr(ScanContext, "sync_checkpoint_sync")
    assert not hasattr(ScanContext, "merge_in_batch_post")

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "sync.db"
        cfg.checkpoint_file = td_p / ".scan_checkpoint.json"
        db = SQLiteManager(cfg)
        await db.initialize()
        cp_mgr = CheckpointManager(cfg.checkpoint_file)
        at = AutoTuner(cfg, enabled=False)
        deps = PipelineDeps(
            build_config=lambda a: (cfg, None),
            dashboard_cls=object,
            xray_runner_cls=object,
            singbox_runner_cls=object,
            rescue_engine_cls=object,
            detect_core_versions=lambda c: ("", ""),
            detect_host_public_ips=lambda *a, **k: None,
            parse_and_export_single_json=lambda *a, **k: None,
            run_isp_preflight=lambda *a, **k: None,
            find_clean_cloudflare_ips=lambda *a, **k: None,
            run_dns_precheck=lambda *a, **k: None,
        )
        ctx = ScanContext(
            args=argparse.Namespace(stage="all"),
            config=cfg,
            upstream=None,
            dashboard=None,
            deps=deps,
            db=db,
            checkpoint_mgr=cp_mgr,
            auto_tuner=at,
            input_source_label="in.txt",
            xray_ver="26.11.9",
            sb_ver="1.14",
            input_sig="sig32",
            cp_state=CheckpointState(run_id=1, input_signature="sig32"),
            stats=ScanRunStats(run_id=1),
        )
        out_mock = BatchScanOutput(
            post_check_result=SpeedCheckResult(passed_hashes={"h_ok"}, cut_hashes={"h_cut"}),
            post_checked_hashes={"h_ok", "h_cut"},
            db_write_errors=2,
        )
        merge_in_batch_post(ctx, out_mock)
        assert ctx.all_verified_hashes == {"h_ok"}
        assert ctx.all_cut_hashes == {"h_cut"}
        assert ctx.total_db_write_errors == 2

        await sync_checkpoint(ctx, mark_stage="stage1_parsed")
        assert cfg.checkpoint_file.exists()
        await db.close()
    print("[OK] 3 (Decoupled ScanContext + pipeline.checkpoint_sync) PASSED!")


async def test_4_batch_failure_db_write_error_tracked() -> None:
    """Data-path DB failure in _execute_single_batch finally increments output.db_write_errors (not silent)."""
    async def mock_503(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(mock_503, "127.0.0.1", 0)
    sp = srv.sockets[0].getsockname()[1]

    class _MX(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self): return True
        async def validate_config_bytes(self, b): return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            return CoreInstanceHandle(CoreEngine.XRAY, sp, pw, None)
        async def stop_instance(self, h): return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self): return False
        async def validate_config_bytes(self, b): return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, h): return None

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "err.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")
        cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
        cfg.connectivity_204_urls = ()

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("i.txt", "empty.json", "26.11.9", "none")
        orig_add_fail = db.add_failures_bulk

        async def _boom_add_failures(recs):
            raise OSError("simulated_db_disk_full")

        db.add_failures_bulk = _boom_add_failures  # type: ignore[method-assign]
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28800, 28820), _MX(), _NoSb())
        rec = ProxyRecord(
            "h_dbf", "vless://u@8.8.8.8:443", "vless", "F", "8.8.8.8", 443, "tcp", "tls",
            TransportLayer.TCP, False, CoreEngine.XRAY, "p_f", "empty.json",
            resolved_ip="8.8.8.8", tcp_ms=10.0,
            runtime_outbound={"tag": "p_f", "protocol": "vless", "settings": {}},
        )
        out = await hs.scan_records(
            [rec], timeout_sec=0.8, limiter=AdaptiveConcurrencyLimiter(10, 5, 20), rescue_pass=0
        )
        db.add_failures_bulk = orig_add_fail  # type: ignore[method-assign]
        live.close()
        await db.close()
        srv.close()
        await srv.wait_closed()
        assert out.db_write_errors == 1, f"Expected db_write_errors=1, got {out.db_write_errors}"
    print("[OK] 4 (Non-silent batch_db_failures write error tracked in output.db_write_errors) PASSED!")


def test_5_build_config_table_and_docs_hygiene() -> None:
    """Table-driven _build_config disable flags + clean requirements.txt, README.md & CHANGELOG.md."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        ns = argparse.Namespace(
            input=td_p / "p.txt", sub=None, sub_concurrency=None, sub_timeout=None,
            output_dir=td_p / "out", json_out=None, live_json_dir=None, quiet_live=False,
            db=None, xray=td_p / "xray.exe", singbox=td_p / "sb.exe", stage="all",
            dns_mode=None, no_dns_cache=True, upstream="", upstream_mode="dual",
            upstream_concurrency=None, clean_cf_file=None,
            no_preflight=True, no_clean_cf=True, no_finalmask=True, no_anti_dpi_cut=True,
            no_subnet_quarantine=True, resume=False, reset_checkpoint=False,
            resume_mode="all", resume_ttl=24.0, smart_order=False,
            auto_tune=False, no_auto_tune=True, auto_tune_interval=None,
            retain_runs=20, fetch_subs=False, no_shuffle=True, speedtest_top=0,
            speed_url="", no_streaming=True, no_tcp_precheck=True, no_dual_core=True,
            no_warm_ping=True, batch_size=None, xray_instances=None,
            singbox_instances=None, tcp_concurrency=None, strict_anti_leak=False,
            require_verified_ip=False,
        )
        cfg, _ = main_mod._build_config(ns)
        for attr in (
            "enable_anti_hammer_shuffle", "enable_isp_preflight", "enable_clean_cf_revival",
            "enable_finalmask_rescue", "enable_anti_dpi_cut_check", "enable_subnet_24_quarantine",
            "enable_streaming", "enable_tcp_precheck", "enable_dual_core", "enable_warm_ping",
            "enable_auto_tune",
        ):
            assert getattr(cfg, attr) is False, f"Flag {attr} was not disabled!"

    req_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "pycares" not in req_txt
    assert (ROOT / "CHANGELOG.md").exists()
    readme_lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    assert len(readme_lines) < 120, f"README.md still bloated ({len(readme_lines)} lines)"
    print(f"[OK] 5 (_build_config table, requirements.txt clean, README={len(readme_lines)} lines, CHANGELOG.md present) PASSED!")


def main() -> None:
    test_1_conftest_pytest_async_hook()
    test_2_proxy_record_copy_runtime_state()
    asyncio.run(test_3_decoupled_scan_context_and_checkpoint_sync())
    asyncio.run(test_4_batch_failure_db_write_error_tracked())
    test_5_build_config_table_and_docs_hygiene()
    print("\n[ALL PASS] v32 refinements regression suite PASSED!")


if __name__ == "__main__":
    main()
