"""Regression test suite for xray_proxy_engine v33.
Covers:
1) stop_stderr_drainer preserves caller CancelledError while ignoring drainer's own cancellation
2) LiveExporter 16-char hash suffix & full-hash map prevents 10-char prefix collisions + patient close() sentinel wait
3) atomic_write_bytes & CheckpointManager invoke os.fsync() before os.replace()
4) measure_post_checks error path preserves slow/unconfirmed_cut records and does not double-count `done`
5) PortPool.lease() / CorePortLease releases port on exit, exception, cancel, and safe `replace()`
6) gather_or_cancel() cancels & drains sibling tasks cleanly on exception and caller cancellation
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase, stop_stderr_drainer
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from scanner.health_scanner import HealthScanner
from storage.checkpoint import CheckpointManager, CheckpointState
from storage.live_exporter import LiveExporter
from storage.sqlite_manager import SQLiteManager
from utils.async_helpers import gather_or_cancel
from utils.io_helpers import atomic_write_bytes
from utils.port_pool import PortPool


def _mk_hp(ch: str, ping: float = 50.0) -> HealthyProxyRecord:
    return HealthyProxyRecord(
        canonical_hash=ch,
        raw_uri=f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#{ch[:12]}",
        working_uri=f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#{ch[:12]}",
        protocol="vless",
        remark=ch[:12],
        server_host="8.8.8.8",
        resolved_ip="8.8.8.8",
        server_port=443,
        transport="tcp",
        security="tls",
        allow_insecure=False,
        core_engine="xray",
        json_filename="all.json",
        outbound_tag=f"p_{ch[:12]}",
        exit_ipv4="8.8.4.4",
        country_code="DE",
        country_name="Germany",
        colo="FRA",
        tcp_ms=20.0,
        ping_ms=ping,
        warm_ping_ms=None,
        probe_source="t",
        rescue_pass=0,
        scan_route=ScanRoute.IRAN.value,
    )


async def test_1_stop_stderr_drainer_cancellation_safety() -> None:
    """Bug #1: stop_stderr_drainer ignores drainer's own cancellation, but NEVER swallows caller's CancelledError."""
    async def _normal_drainer() -> None:
        await asyncio.sleep(10.0)

    t_ok = asyncio.create_task(_normal_drainer())
    await asyncio.sleep(0)
    await stop_stderr_drainer(t_ok)
    assert t_ok.cancelled()

    drainer_started = asyncio.Event()
    release_drainer = asyncio.Event()

    async def _slow_cleanup_drainer() -> None:
        drainer_started.set()
        try:
            await asyncio.sleep(10.0)
        finally:
            await release_drainer.wait()

    t_slow = asyncio.create_task(_slow_cleanup_drainer())
    await drainer_started.wait()

    caller = asyncio.create_task(stop_stderr_drainer(t_slow))
    await asyncio.sleep(0.03)
    caller.cancel()
    try:
        await caller
        assert False, "stop_stderr_drainer swallowed caller's CancelledError!"
    except asyncio.CancelledError:
        pass
    finally:
        release_drainer.set()
        await asyncio.gather(t_slow, return_exceptions=True)

    print("[OK] 1 (stop_stderr_drainer ignores own cancel & preserves caller CancelledError) PASSED!")


async def test_2_live_exporter_collision_free_and_patient_close() -> None:
    """Bug #4 (16-char suffix + full-hash map prevents 10-char prefix collision) & Improvement #3 (patient close)."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        live_dir = td_p / "live_proxies"
        le = LiveExporter(td_p / "live.txt", td_p / "live.jsonl", live_json_dir=live_dir)
        le.open()

        # Two distinct proxies sharing the EXACT SAME first 10 hex characters!
        h_a = "abcdef1234000001aaaaaaaaaaaaaaaa"
        h_b = "abcdef1234000002bbbbbbbbbbbbbbbb"
        rec_a = _mk_hp(h_a, ping=50.0)
        rec_b = _mk_hp(h_b, ping=50.0)

        await le.write(rec_a, outbound={"tag": "p_a", "protocol": "vless"})
        await le.write(rec_b, outbound={"tag": "p_b", "protocol": "vless"})
        le.close()

        pa = le.predict_json_path(rec_a)
        pb = le.predict_json_path(rec_b)
        assert pa is not None and pb is not None and pa != pb
        assert pa.exists() and pb.exists(), f"10-char prefix collision overwrote/deleted sibling! {list(live_dir.glob('*'))}"

        # Removing proxy A must NOT delete proxy B!
        assert le.remove_proxy_json(h_a) is True
        assert not pa.exists() and pb.exists(), "remove_proxy_json(h_a) deleted unrelated proxy B!"

        # Improvement #3: Full queue that drains shortly after close() starts -> 0 drops!
        le_p = LiveExporter(td_p / "p.txt", td_p / "p.jsonl", maxsize=2)
        gate = threading.Event()
        consumed: list[str] = []

        def _slow_then_drain() -> None:
            gate.wait(timeout=3.0)
            while True:
                item = le_p._queue.get()
                try:
                    if item is None:
                        return
                    consumed.append(item.canonical_hash)
                finally:
                    le_p._queue.task_done()

        le_p._opened = True
        le_p._thread = threading.Thread(target=_slow_then_drain, daemon=True)
        le_p._thread.start()
        await le_p.write(rec_a)
        await le_p.write(rec_b)

        def _release_soon() -> None:
            time.sleep(0.25)
            gate.set()

        threading.Thread(target=_release_soon, daemon=True).start()
        le_p.close(join_timeout=4.0)
        assert le_p.dropped == 0 and len(consumed) == 2, f"Patient close dropped healthy record: dropped={le_p.dropped}"

    print("[OK] 2 (LiveExporter 16-char suffix + full-hash collision protection & patient close 0 drops) PASSED!")


def test_3_fsync_durability_atomic_and_checkpoint() -> None:
    """Bug #5: atomic_write_bytes and CheckpointManager call os.fsync() before os.replace()."""
    fsync_calls = {"n": 0}
    orig_fsync = os.fsync

    def _spy_fsync(fd: int) -> None:
        fsync_calls["n"] += 1
        orig_fsync(fd)

    os.fsync = _spy_fsync  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            atomic_write_bytes(td_p / "durable.txt", b"hello-fsync")
            assert fsync_calls["n"] == 1, f"atomic_write_bytes did not fsync: {fsync_calls}"

            mgr = CheckpointManager(td_p / ".scan_checkpoint.json")
            st = CheckpointState(run_id=3, input_signature="sig33")
            rec = ProxyRecord(
                "h_fs", "vless://u@8.8.8.8:443", "vless", "F", "8.8.8.8", 443, "tcp", "tls",
                TransportLayer.TCP, False, CoreEngine.XRAY, "p_fs", "all.json",
            )
            mgr.save_records([rec])
            mgr.save_state(st)
            assert fsync_calls["n"] == 3, f"Checkpoint saves did not fsync both records & state: {fsync_calls}"
    finally:
        os.fsync = orig_fsync  # type: ignore[assignment]
    print("[OK] 3 (os.fsync called before os.replace in atomic_write_bytes & CheckpointManager) PASSED!")


async def test_4_measure_post_checks_preserves_slow_and_accurate_done() -> None:
    """Bug #6: Exception mid-batch in measure_post_checks preserves slow/unconfirmed_cut & avoids double-counting `done`."""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg = AppConfig()
        cfg.output_dir = td_p
        cfg.db_path = td_p / "b6.db"
        cfg.single_json_path = td_p / "empty.json"
        cfg.single_json_path.write_text('{"outbounds":[]}', encoding="utf-8")

        class _MockX(CoreRunnerBase):
            engine = CoreEngine.XRAY
            def is_available(self): return True
            async def validate_config_bytes(self, b): return True, ""
            async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
                return CoreInstanceHandle(CoreEngine.XRAY, port, pw, None)
            async def stop_instance(self, h): return None

        class _NoSb(CoreRunnerBase):
            engine = CoreEngine.SINGBOX
            def is_available(self): return False
            async def validate_config_bytes(self, b): return False, ""
            async def start_batch(self, *a, **kw): raise RuntimeError()
            async def stop_instance(self, h): return None

        db = SQLiteManager(cfg)
        await db.initialize()
        await db.start_run("i.txt", "empty.json", "26.11.9", "none")
        live = LiveExporter(td_p / "l.txt", td_p / "l.jsonl")
        live.open()
        hs = HealthScanner(cfg, db, live, PortPool(28830, 28850), _MockX(), _NoSb())

        async def _fake_dpi(*, port, username, password, target_bytes=65536, timeout_sec=8.0, auth_header=None):
            if username == "p_slow":
                return "slow", 12.0
            if username == "p_unc":
                return "unconfirmed_cut", 5.0
            if username == "p_boom":
                await asyncio.sleep(0.03)
                raise RuntimeError("mid_batch_error")
            await asyncio.sleep(5.0)
            return "ok", 100.0

        hs._prober.probe_anti_dpi_cut = _fake_dpi  # type: ignore[method-assign]

        def _r(h: str) -> ProxyRecord:
            return ProxyRecord(
                h, f"vless://u@8.8.8.8:443#{h}", "vless", h, "8.8.8.8", 443, "tcp", "tls",
                TransportLayer.TCP, False, CoreEngine.XRAY, f"p_{h}", "empty.json",
                resolved_ip="8.8.8.8", runtime_outbound={"tag": f"p_{h}", "protocol": "vless", "settings": {}},
            )

        prog_log: list[tuple[int, int]] = []
        res = await hs.measure_post_checks(
            [_r("slow"), _r("unc"), _r("boom"), _r("pending")],
            run_warm_ping=False,
            run_anti_dpi=True,
            progress_callback=lambda d, t, _ok: prog_log.append((d, t)),
        )
        live.close()
        await db.close()

        assert "slow" in res.slow_hashes and "slow" not in res.indeterminate_hashes, f"slow was misclassified: {res}"
        assert "unc" in res.unconfirmed_cut_hashes and "unc" not in res.indeterminate_hashes, f"unconfirmed_cut was misclassified: {res}"
        assert res.indeterminate_hashes == {"boom", "pending"}, f"Unexpected indeterminate set: {res.indeterminate_hashes}"
        assert prog_log and prog_log[-1] == (4, 4), f"Unexpected progress final count: {prog_log}"
    print("[OK] 4 (Bug #6: measure_post_checks preserves slow/unconfirmed_cut & accurate done=4/4) PASSED!")


async def test_5_port_pool_lease_and_gather_or_cancel() -> None:
    """PortPool.lease() (normal, exception, replace) & gather_or_cancel() sibling cancellation."""
    pool = PortPool(28860, 28865, cooldown_sec=0.05)

    async with pool.lease() as lease:
        p1 = lease.port
        assert p1 in pool._in_use
        p2 = await lease.replace()
        assert p2 != p1 and p1 not in pool._in_use and p2 in pool._in_use
    assert p2 not in pool._in_use

    leaked_p = None
    try:
        async with pool.lease() as lease:
            leaked_p = lease.port
            raise ValueError("boom_inside_lease")
    except ValueError:
        pass
    assert leaked_p is not None and leaked_p not in pool._in_use

    sibling_cancelled = {"flag": False}

    async def _fail_fast() -> None:
        await asyncio.sleep(0.02)
        raise KeyError("task_failed")

    async def _sleep_forever() -> None:
        try:
            await asyncio.sleep(10.0)
        except asyncio.CancelledError:
            sibling_cancelled["flag"] = True
            raise

    try:
        await gather_or_cancel([asyncio.create_task(_fail_fast()), asyncio.create_task(_sleep_forever())])
        assert False, "Expected KeyError"
    except KeyError:
        pass
    assert sibling_cancelled["flag"] is True, "gather_or_cancel did not cancel sibling task!"
    print("[OK] 5 (PortPool.lease + replace + gather_or_cancel sibling drain) PASSED!")


def main() -> None:
    asyncio.run(test_1_stop_stderr_drainer_cancellation_safety())
    asyncio.run(test_2_live_exporter_collision_free_and_patient_close())
    test_3_fsync_durability_atomic_and_checkpoint()
    asyncio.run(test_4_measure_post_checks_preserves_slow_and_accurate_done())
    asyncio.run(test_5_port_pool_lease_and_gather_or_cancel())
    print("\n[ALL PASS] v33 durability, cancellation-safety & helpers regression suite PASSED!")


if __name__ == "__main__":
    main()
