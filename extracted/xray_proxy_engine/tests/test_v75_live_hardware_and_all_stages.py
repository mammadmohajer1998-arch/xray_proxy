"""Comprehensive v75 Live Full Hardware Monitor & All-Stages Pipeline Matrix Test Suite:
1) HardwareMonitor.sample_sync(): CPU, RAM, Swap, Disk, Network RX/TX, Process RSS/Threads/FDs
2) ScanEventBus: stage_ledger tracks every stage transition/progress/completion + hardware_telemetry + subscriber_count
3) Live WebDashboardServer: /api/bootstrap includes hardware, GET /api/hardware/live returns live snapshot
4) Web UI mtLive integrity: all hardware gauges, sparklines & all-stages matrix present inside mtLive
"""
from __future__ import annotations

import asyncio
import collections
import re
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from pipeline.events import ScanEventBus
from utils import json_compat as orjson
from utils.hardware_monitor import HardwareMonitor
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


def test_1_hardware_monitor_and_event_bus_stage_ledger() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 75
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    mon = HardwareMonitor(disk_path=ROOT, interval_sec=1.0)
    s1 = mon.sample_sync(loop_lag_ms=2.5)
    d1 = s1.to_dict()
    assert d1["cpu_cores"] >= 1 and d1["ram_total_mb"] > 0 and d1["disk_total_gb"] >= 0 and d1["proc_threads"] >= 1
    assert d1["loop_lag_ms"] == 2.5 and d1["ts"] > 0

    bus = ScanEventBus()
    assert bus.subscriber_count == 0
    q = bus.subscribe()
    assert bus.subscriber_count == 1

    bus.emit("hardware_telemetry", **d1)
    bus.emit("stage", stage="stage1_parse", label="پارس فایل ورودی")
    bus.emit("progress", stage="stage1_parse", done=50, total=100)
    bus.emit("stage", stage="stage2_dns", label="حل نام دامنه DoH")
    bus.emit("progress", stage="stage2_dns", done=20, total=20)
    bus.emit("finished")

    snap = bus.get_snapshot()
    assert snap["hardware"]["cpu_cores"] == d1["cpu_cores"]
    ledger = snap["stage_ledger"]
    assert ledger["stage1_parse"]["status"] == "done" and ledger["stage1_parse"]["done"] == 50
    assert ledger["stage2_dns"]["status"] == "done" and ledger["stage2_dns"]["done"] == 20
    bus.unsubscribe(q)
    assert bus.subscriber_count == 0
    print("[OK] 1 (HardwareMonitor full telemetry + ScanEventBus stage_ledger & subscriber_count) PASSED!")


async def test_2_live_web_hardware_endpoint_and_ui_tokens() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _get(path: str):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    w.write(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii"))
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), orjson.loads(b)
                finally:
                    w.close()

            st_hw, j_hw = await _get("/api/hardware/live")
            assert st_hw == 200 and j_hw["ok"] is True
            assert j_hw["hardware"]["cpu_cores"] >= 1 and j_hw["hardware"]["ram_total_mb"] > 0 and j_hw["hardware"]["disk_total_gb"] >= 0

            st_bs, j_bs = await _get("/api/bootstrap")
            assert st_bs == 200 and "hardware" in j_bs and "stage_ledger" in j_bs["snapshot"]
        finally:
            await srv.stop()

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    js = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    ws_txt = (ROOT / "web_server.py").read_text(encoding="utf-8")
    dups = [k for k, v in collections.Counter(re.findall(r'\bid=["\']([^"\']+)["\']', html)).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        'id="liveHardwareCard"', 'id="hwCpuSpark"', 'id="hwRamSpark"', 'id="hwNetSpark"',
        'id="hwDiskVal"', 'id="hwProcVal"', 'id="allStagesMatrixCard"', 'id="allStagesTbody"',
        "function updateHardwareUI(", "function refreshHardwareLive(", "function renderAllStagesMatrix(",
        "hardware_telemetry",
    ):
        assert tok in html, f"Missing v75 UI token: {tok}"
    missing_apis = [ep for ep in sorted(set(re.findall(r"['\"`](/api/[a-zA-Z0-9_/-]+)", js))) if ep not in ws_txt]
    assert not missing_apis, f"Missing API routes: {missing_apis}"
    print("[OK] 2 (Live /api/hardware/live + /api/bootstrap + mtLive hardware & all-stages UI) PASSED!")


def main() -> None:
    test_1_hardware_monitor_and_event_bus_stage_ledger()
    asyncio.run(test_2_live_web_hardware_endpoint_and_ui_tokens())
    print("\n[ALL PASS] v75 Live Full Hardware Monitor & All-Stages Pipeline Matrix Suite PASSED!")


if __name__ == "__main__":
    main()
