from __future__ import annotations

import asyncio
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class ScanEvent:
    """رویداد ساختاریافته پایپ‌لاین برای رصد زنده در وب‌داشبورد (SSE) و ناظران خارجی."""

    event_type: str      # stage | sub_summary | parse_summary | progress | healthy | dpi_cut | ip_analyzed | autotune | log | finished | error | stopped
    payload: dict[str, Any]
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.event_type,
            "ts": round(self.ts, 3),
            **self.payload,
        }


class ScanEventBus:
    """
    گذرگاه رویدادهای شی‌ءگرا و Thread-Safe (Observer / Pub-Sub) بدون سربار در حالت CLI:
    - ایمن در برابر فراخوانی از Threadهای پس‌زمینه (مانند _on_parse در asyncio.to_thread) با call_soon_threadsafe.
    - آخرین وضعیت دقیق و تجمعی کل اسکن (snapshot) را زیر قفل سبک نگه می‌دارد تا اتصال‌مجدد مرورگر فوراً همگام شود.
    """

    def __init__(self, *, max_healthy_history: int = 2500, max_ip_history: int = 2500, max_logs: int = 300) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[tuple[asyncio.Queue[ScanEvent | None], asyncio.AbstractEventLoop | None]] = set()
        self._max_healthy = max(100, int(max_healthy_history))
        self._max_ip = max(100, int(max_ip_history))
        self._logs: deque[dict[str, Any]] = deque(maxlen=max(50, int(max_logs)))
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._running: bool = False
            self._stage_id: str = "idle"
            self._stage_label: str = "آماده شروع اسکن"
            self._started_at: float = 0.0
            self._sub_summary: dict[str, Any] = {
                "total_urls": 0,
                "succeeded_urls": 0,
                "failed_urls": 0,
                "extracted_proxies": 0,
                "via_upstream": False,
                "upstream_label": "",
                "items": [],
            }
            self._parse_summary: dict[str, Any] = {
                "total_lines": 0,
                "unique_valid": 0,
                "duplicate_count": 0,
                "parse_error_count": 0,
            }
            self._progress: dict[str, Any] = {
                "stage": "idle",
                "done": 0,
                "total": 0,
                "healthy": 0,
                "failed": 0,
                "rescued": 0,
                "dpi_cut": 0,
                "remaining": 0,
                "clean_ip_count": 0,
                "ip_analyzed_count": 0,
            }
            self._dns_progress: dict[str, Any] = {
                "active": False,
                "parallel": False,
                "done": 0,
                "total": 0,
                "resolved": 0,
                "nxdomain": 0,
                "cache_hits": 0,
            }
            self._tracks: dict[str, dict[str, Any]] = {}
            self._stage_ledger: dict[str, dict[str, Any]] = {}
            self._autotune: dict[str, Any] = {}
            if not hasattr(self, "_hardware"):
                self._hardware: dict[str, Any] = {}
            self._healthy_by_hash: dict[str, dict[str, Any]] = {}
            self._ip_by_addr: dict[str, dict[str, Any]] = {}
            self._logs.clear()

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def subscribe(self, maxsize: int = 1024) -> asyncio.Queue[ScanEvent | None]:
        q: asyncio.Queue[ScanEvent | None] = asyncio.Queue(maxsize=max(32, int(maxsize)))
        try:
            loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        with self._lock:
            self._subscribers.add((q, loop))
        return q

    def unsubscribe(self, q: asyncio.Queue[ScanEvent | None]) -> None:
        with self._lock:
            self._subscribers = {item for item in self._subscribers if item[0] is not q}

    @staticmethod
    def _push_event_to_queue(q: asyncio.Queue[ScanEvent | None], ev: ScanEvent) -> None:
        try:
            q.put_nowait(ev)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(ev)
            except asyncio.QueueFull:
                pass

    def emit(self, event_type: str, **payload: Any) -> None:
        ev = ScanEvent(event_type=event_type, payload=payload)
        with self._lock:
            self._update_snapshot_locked(ev)
            subs = tuple(self._subscribers)
        if not subs:
            return
        try:
            cur_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            cur_loop = None

        for q, sub_loop in subs:
            if sub_loop is not None and sub_loop is not cur_loop and not sub_loop.is_closed():
                try:
                    sub_loop.call_soon_threadsafe(self._push_event_to_queue, q, ev)
                except RuntimeError:
                    pass
            else:
                self._push_event_to_queue(q, ev)

    def _update_snapshot_locked(self, ev: ScanEvent) -> None:
        t = ev.event_type
        p = ev.payload
        if t == "hardware_telemetry":
            self._hardware = dict(p)
            return
        if t == "stage":
            prev_st = self._stage_id
            new_st = str(p.get("stage") or self._stage_id)
            self._running = new_st not in {"idle", "finished", "stopped", "error"}
            if self._started_at <= 0.0 and self._running:
                self._started_at = ev.ts
            if prev_st and prev_st != new_st and prev_st in self._stage_ledger:
                ent = self._stage_ledger[prev_st]
                if ent.get("status") == "running":
                    ent["status"] = "done"
                    ent["finished_at"] = round(ev.ts, 3)
                    ent["elapsed_sec"] = round(max(0.0, ev.ts - float(ent.get("started_at") or ev.ts)), 2)
            self._stage_id = new_st
            self._stage_label = str(p.get("label") or self._stage_label)
            if new_st not in {"idle", "finished", "stopped", "error"}:
                cur_ent = self._stage_ledger.get(new_st, {})
                self._stage_ledger[new_st] = {
                    "stage": new_st,
                    "label": self._stage_label,
                    "status": "running",
                    "started_at": cur_ent.get("started_at") or round(ev.ts, 3),
                    "finished_at": 0.0,
                    "elapsed_sec": cur_ent.get("elapsed_sec", 0.0),
                    "done": cur_ent.get("done", 0),
                    "total": cur_ent.get("total", 0),
                    "detail": str(p.get("detail") or cur_ent.get("detail") or self._stage_label),
                }
        elif t == "sub_summary":
            self._sub_summary.update(p)
        elif t == "parse_summary":
            self._parse_summary.update(p)
        elif t == "progress":
            prev_healthy = len(self._healthy_by_hash)
            self._progress.update(p)
            pst = str(p.get("stage") or self._stage_id or "")
            if pst and pst not in {"idle", "finished", "stopped", "error"}:
                ent = self._stage_ledger.setdefault(
                    pst,
                    {"stage": pst, "label": self._stage_label, "status": "running", "started_at": round(ev.ts, 3), "finished_at": 0.0, "elapsed_sec": 0.0, "done": 0, "total": 0, "detail": ""},
                )
                if "done" in p:
                    ent["done"] = int(p.get("done") or 0)
                if "total" in p:
                    ent["total"] = int(p.get("total") or 0)
                ent["elapsed_sec"] = round(max(0.0, ev.ts - float(ent.get("started_at") or ev.ts)), 2)
                if p.get("detail"):
                    ent["detail"] = str(p["detail"])
            if prev_healthy > 0 and p.get("stage") != "stage_finalize":
                self._progress["healthy"] = max(prev_healthy, int(self._progress.get("healthy") or 0))
            if p.get("stage") == "stage1_sub":
                if "sub_ok" in p:
                    self._sub_summary["succeeded_urls"] = int(p["sub_ok"])
                if "sub_fail" in p:
                    self._sub_summary["failed_urls"] = int(p["sub_fail"])
                if "total" in p:
                    self._sub_summary["total_urls"] = int(p["total"])
                if "sub_proxies" in p:
                    self._sub_summary["extracted_proxies"] = int(p["sub_proxies"])
        elif t == "dns_progress":
            self._dns_progress.update(p)
            done_d = int(self._dns_progress.get("done") or 0)
            tot_d = max(1, int(self._dns_progress.get("total") or 0))
            ok_d = int(self._dns_progress.get("resolved") or 0)
            nx_d = int(self._dns_progress.get("nxdomain") or 0)
            ch_d = int(self._dns_progress.get("cache_hits") or 0)
            is_act = bool(self._dns_progress.get("active", True))
            self._tracks["dns"] = {
                "track": "dns",
                "label": "🌐 حل موازی DNS (DoH + کش)",
                "stage": "stage2_dns",
                "status": "running" if is_act else "done",
                "done": done_d,
                "total": tot_d,
                "ok": ok_d,
                "failed": nx_d,
                "detail": f"حل‌شده={ok_d:,} | NX={nx_d:,}" + (f" | کش={ch_d:,}" if ch_d else ""),
                "color": "cyan",
                "workers": int(p.get("workers") or self._tracks.get("dns", {}).get("workers") or 24),
                "started_at": round(float(self._tracks.get("dns", {}).get("started_at") or ev.ts), 3),
                "elapsed_sec": round(max(0.0, ev.ts - float(self._tracks.get("dns", {}).get("started_at") or ev.ts)), 2),
                "rate_pps": round(done_d / max(0.05, ev.ts - float(self._tracks.get("dns", {}).get("started_at") or ev.ts)), 1) if done_d > 0 else 0.0,
                "updated_at": round(ev.ts, 3),
            }
        elif t == "track_progress":
            tid = str(p.get("track") or "").strip()
            if tid:
                prev = self._tracks.get(tid, {})
                started_at = float(prev.get("started_at") or p.get("started_at") or ev.ts)
                merged = {**prev, **p, "track": tid, "started_at": round(started_at, 3), "updated_at": round(ev.ts, 3)}
                elapsed = max(0.0, ev.ts - started_at)
                merged["elapsed_sec"] = round(float(p["elapsed_sec"]) if "elapsed_sec" in p and p["elapsed_sec"] is not None else elapsed, 2)
                done_v = int(merged.get("done") or 0)
                if "rate_pps" not in p or p["rate_pps"] is None:
                    merged["rate_pps"] = round(done_v / elapsed, 1) if (done_v > 0 and elapsed >= 0.05) else 0.0
                if "workers" not in merged:
                    merged["workers"] = int(p.get("workers") or 1)
                self._tracks[tid] = merged
        elif t == "autotune":
            self._autotune = dict(p)
        elif t == "healthy":
            h_key = str(p.get("canonical_hash") or p.get("uri") or len(self._healthy_by_hash))
            self._healthy_by_hash[h_key] = dict(p)
            while len(self._healthy_by_hash) > self._max_healthy:
                self._healthy_by_hash.pop(next(iter(self._healthy_by_hash)))
            self._progress["healthy"] = len(self._healthy_by_hash)
        elif t == "dpi_cut":
            cut_list = p.get("hashes") or ()
            for ch in cut_list:
                self._healthy_by_hash.pop(str(ch), None)
            self._progress["healthy"] = len(self._healthy_by_hash)
            self._progress["dpi_cut"] = max(int(self._progress.get("dpi_cut") or 0), len(cut_list))
        elif t == "ip_analyzed":
            ip_k = str(p.get("ip") or "")
            if ip_k:
                self._ip_by_addr[ip_k] = dict(p)
                while len(self._ip_by_addr) > self._max_ip:
                    self._ip_by_addr.pop(next(iter(self._ip_by_addr)))
                self._progress["ip_analyzed_count"] = len(self._ip_by_addr)
                self._progress["clean_ip_count"] = sum(
                    1 for v in self._ip_by_addr.values() if v.get("is_clean_residential")
                )
                for h_row in self._healthy_by_hash.values():
                    if h_row.get("exit_ipv4") == ip_k:
                        h_row["clean_score"] = p.get("clean_score")
                        h_row["clean_grade"] = p.get("clean_grade")
                        h_row["is_clean_residential"] = p.get("is_clean_residential")
                        h_row["ip_consensus_summary"] = p.get("consensus_summary")
        elif t == "log":
            self._logs.append({"ts": round(ev.ts, 3), **p})
        elif t in {"finished", "error", "stopped"}:
            self._running = False
            self._stage_id = t
            for tr in self._tracks.values():
                if tr.get("status") == "running":
                    tr["status"] = "done" if t == "finished" else t
                    tr["updated_at"] = round(ev.ts, 3)
            for ent in self._stage_ledger.values():
                if ent.get("status") == "running":
                    ent["status"] = "done" if t == "finished" else t
                    ent["finished_at"] = round(ev.ts, 3)
                    ent["elapsed_sec"] = round(max(0.0, ev.ts - float(ent.get("started_at") or ev.ts)), 2)

    def _compute_parallel_summary_locked(self) -> dict[str, Any]:
        tracks = list(self._tracks.values())
        active = [tr for tr in tracks if tr.get("status") == "running"]
        done_t = [tr for tr in tracks if tr.get("status") == "done"]
        active_workers = sum(max(1, int(tr.get("workers") or 1)) for tr in active)
        total_workers = sum(max(1, int(tr.get("workers") or 1)) for tr in tracks)
        agg_pps = round(sum(float(tr.get("rate_pps") or 0.0) for tr in active), 1)
        total_done = sum(int(tr.get("done") or 0) for tr in tracks)
        total_ok = sum(int(tr.get("ok") or 0) for tr in tracks)
        return {
            "total_tracks": len(tracks),
            "active_tracks": len(active),
            "done_tracks": len(done_t),
            "active_workers": active_workers,
            "total_workers": total_workers,
            "aggregate_pps": agg_pps,
            "total_items_done": total_done,
            "total_items_ok": total_ok,
        }

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "stage": self._stage_id,
                "stage_label": self._stage_label,
                "started_at": self._started_at,
                "sub_summary": dict(self._sub_summary),
                "parse_summary": dict(self._parse_summary),
                "progress": dict(self._progress),
                "dns_progress": dict(self._dns_progress),
                "tracks": {k: dict(v) for k, v in self._tracks.items()},
                "parallel_summary": self._compute_parallel_summary_locked(),
                "stage_ledger": {k: dict(v) for k, v in self._stage_ledger.items()},
                "autotune": dict(self._autotune),
                "hardware": dict(self._hardware),
                "healthy_proxies": list(self._healthy_by_hash.values()),
                "ip_reports": list(self._ip_by_addr.values()),
                "logs": list(self._logs),
            }
