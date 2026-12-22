from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, get_logger
from utils.notifier import PublishSummary, build_summary_from_output_dir, publish_all_channels

_LOG = get_logger("autopilot")

VALID_AUTOPILOT_MODES: frozenset[str] = frozenset({"smart", "recheck", "full"})


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).isoformat(timespec="seconds")


@dataclass(slots=True)
class AutoPilotConfig:
    """تنظیمات موتور اتوپایلوت ۲۴/۷."""

    interval_minutes: int = 180        # هر ۳ ساعت (حداقل ۵ دقیقه)
    mode: str = "smart"                # smart | recheck | full
    discover_before_full: bool = True  # کشف خودکار ساب‌های تازه از گیت‌هاب پیش از اسکن کامل
    prune_dead_subs: bool = True       # پاک‌سازی خودکار ساب‌های مرده پس از اسکن کامل
    reload_gateway: bool = True        # بارگذاری مجدد خودکار درگاه محلی پس از هر چرخه موفق
    publish_after_cycle: bool = True   # انتشار خودکار به تلگرام / Private Gist / Webhook
    min_alive_threshold: int = 15      # در حالت smart: اگر تعداد سالم کمتر از این شد، اسکن کامل اجرا شود
    full_scan_every_n: int = 4         # در حالت smart: هر N چرخه یک‌بار اسکن کامل اجرا شود

    @classmethod
    def from_settings(cls, settings: dict[str, Any]) -> AutoPilotConfig:
        raw_mode = str(settings.get("autopilot_mode") or "smart").strip().lower()
        return cls(
            interval_minutes=max(5, min(1440, int(settings.get("autopilot_interval_min") or 180))),
            mode=raw_mode if raw_mode in VALID_AUTOPILOT_MODES else "smart",
            discover_before_full=bool(settings.get("autopilot_discover_before_full", True)),
            prune_dead_subs=bool(settings.get("autopilot_prune_dead_subs", True)),
            reload_gateway=bool(settings.get("autopilot_reload_gateway", True)),
            publish_after_cycle=bool(settings.get("autopilot_publish_after_cycle", True)),
            min_alive_threshold=max(1, min(1000, int(settings.get("autopilot_min_alive") or 15))),
            full_scan_every_n=max(1, min(50, int(settings.get("autopilot_full_every_n") or 4))),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AutoPilotCycleRecord:
    cycle_id: int
    mode_requested: str
    mode_executed: str
    started_at: str
    finished_at: str = ""
    elapsed_sec: float = 0.0
    ok: bool = False
    discovered_subs: int = 0
    alive_count: int = 0
    clean_count: int = 0
    kyc_ready_count: int = 0
    gateway_reloaded: bool = False
    published_channels: int = 0
    gist_url: str = ""
    note: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AutoPilotCallbacks:
    """تزریق وابستگی‌های چرخه اتوپایلوت (کاملاً تست‌پذیر بدون نیاز به هسته یا اینترنت در تست واحد)."""

    load_settings: Callable[[], dict[str, Any]]
    save_settings_patch: Callable[[dict[str, Any]], Awaitable[None]]
    is_scan_busy: Callable[[], bool]
    run_discover: Callable[[dict[str, Any]], Awaitable[int]]
    run_recheck: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]
    run_full_scan: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]
    prune_dead_subs: Callable[[dict[str, Any]], Awaitable[int]]
    reload_gateway: Callable[[dict[str, Any]], Awaitable[bool]]
    publish_summary: Callable[[dict[str, Any], PublishSummary], Awaitable[dict[str, Any]]]
    emit_event: Callable[[str, dict[str, Any]], None] | None = None


class AutoPilotDaemon:
    """
    موتور اتوپایلوت ۲۴/۷ زمان‌بندی‌شده (الهام از subs-check و Hiddify):
    - در حالت `smart`: هر بازه ابتدا بازتست فوق‌سریع Keep-Alive اجرا می‌کند؛ اگر تعداد پراکسی زنده به زیر آستانه افت کرد
      یا نوبت چرخه Nام رسید، به‌طور خودکار کشف ساب گیت‌هاب + اسکن کامل + پاک‌سازی ساب‌های مرده را اجرا می‌کند.
    - پس از هر چرخه، درگاه محلی را Hot-Reload و خروجی‌ها را در تلگرام / Private GitHub Gist / Webhook منتشر می‌کند.
    """

    def __init__(
        self,
        callbacks: AutoPilotCallbacks,
        *,
        history_path: Path | None = None,
        max_history: int = 30,
    ) -> None:
        self._cb = callbacks
        self._history_path = history_path
        self._max_history = max(5, int(max_history))
        self._config = AutoPilotConfig()
        self._task: asyncio.Task[None] | None = None
        self._wake_event = asyncio.Event()
        self._cycle_lock = asyncio.Lock()

        self._enabled = False
        self._running_cycle = False
        self._current_phase = "idle"
        self._cycle_counter = 0
        self._next_run_at: str = ""
        self._next_run_mono: float = 0.0
        self._last_error: str = ""
        self._history: list[AutoPilotCycleRecord] = []
        self._load_history()

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def running_cycle(self) -> bool:
        return self._running_cycle

    def _load_history(self) -> None:
        if self._history_path is None or not self._history_path.is_file():
            return
        try:
            raw = orjson.loads(self._history_path.read_bytes())
            if isinstance(raw, list):
                loaded: list[AutoPilotCycleRecord] = []
                for item in raw[-self._max_history :]:
                    if isinstance(item, dict):
                        loaded.append(
                            AutoPilotCycleRecord(
                                cycle_id=int(item.get("cycle_id") or 0),
                                mode_requested=str(item.get("mode_requested") or "smart"),
                                mode_executed=str(item.get("mode_executed") or "recheck"),
                                started_at=str(item.get("started_at") or ""),
                                finished_at=str(item.get("finished_at") or ""),
                                elapsed_sec=float(item.get("elapsed_sec") or 0.0),
                                ok=bool(item.get("ok", False)),
                                discovered_subs=int(item.get("discovered_subs") or 0),
                                alive_count=int(item.get("alive_count") or 0),
                                clean_count=int(item.get("clean_count") or 0),
                                kyc_ready_count=int(item.get("kyc_ready_count") or 0),
                                gateway_reloaded=bool(item.get("gateway_reloaded", False)),
                                published_channels=int(item.get("published_channels") or 0),
                                gist_url=str(item.get("gist_url") or ""),
                                note=str(item.get("note") or ""),
                                error=str(item.get("error") or ""),
                            )
                        )
                self._history = loaded
                if loaded:
                    self._cycle_counter = max(c.cycle_id for c in loaded)
        except Exception:
            pass

    def _save_history(self) -> None:
        if self._history_path is None:
            return
        try:
            self._history_path.parent.mkdir(parents=True, exist_ok=True)
            payload = [c.to_dict() for c in self._history[-self._max_history :]]
            atomic_write_bytes(self._history_path, orjson.dumps(payload, option=orjson.OPT_INDENT_2), fsync=False)
        except Exception:
            pass

    def _emit(self, ev_type: str, data: dict[str, Any]) -> None:
        if self._cb.emit_event is not None:
            try:
                self._cb.emit_event(ev_type, data)
            except Exception:
                pass

    def status(self) -> dict[str, Any]:
        rem_sec = max(0, int(round(self._next_run_mono - time.monotonic()))) if (self._enabled and self._next_run_mono > 0) else 0
        return {
            "enabled": self._enabled,
            "running_cycle": self._running_cycle,
            "phase": self._current_phase,
            "cycle_count": self._cycle_counter,
            "next_run_at": self._next_run_at if self._enabled else "",
            "next_run_in_sec": rem_sec,
            "last_error": self._last_error,
            "config": self._config.to_dict(),
            "history": [c.to_dict() for c in reversed(self._history[-self._max_history :])],
        }

    async def start(self, config: AutoPilotConfig | None = None, *, run_immediately: bool = False) -> dict[str, Any]:
        if config is not None:
            self._config = config
        self._enabled = True
        self._last_error = ""
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._scheduler_loop(run_immediately=run_immediately), name="autopilot-daemon")
        else:
            self._wake_event.set()
        st = self.status()
        self._emit("autopilot_status", st)
        return st

    async def stop(self) -> dict[str, Any]:
        self._enabled = False
        self._next_run_at = ""
        self._next_run_mono = 0.0
        self._wake_event.set()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        self._running_cycle = False
        self._current_phase = "stopped"
        st = self.status()
        self._emit("autopilot_status", st)
        return st

    async def _scheduler_loop(self, *, run_immediately: bool = False) -> None:
        first = True
        try:
            while self._enabled:
                if not (first and run_immediately):
                    interval_sec = max(60, int(self._config.interval_minutes) * 60)
                    self._next_run_mono = time.monotonic() + interval_sec
                    self._next_run_at = _utc_iso(datetime.now(timezone.utc) + timedelta(seconds=interval_sec))
                    self._current_phase = "waiting"
                    self._emit("autopilot_status", self.status())
                    self._wake_event.clear()
                    try:
                        await asyncio.wait_for(self._wake_event.wait(), timeout=interval_sec)
                        if not self._enabled:
                            return
                    except asyncio.TimeoutError:
                        pass
                first = False
                if not self._enabled:
                    return
                await self.run_single_cycle()
        except asyncio.CancelledError:
            return

    async def run_single_cycle(self, *, mode_override: str | None = None) -> AutoPilotCycleRecord:
        """اجرای یک چرخه کامل Auto-Pilot (ایمن در برابر هم‌پوشانی با اسکن دستی)."""
        async with self._cycle_lock:
            t0 = time.perf_counter()
            self._cycle_counter += 1
            req_mode = (mode_override or self._config.mode or "smart").strip().lower()
            if req_mode not in VALID_AUTOPILOT_MODES:
                req_mode = "smart"

            rec = AutoPilotCycleRecord(
                cycle_id=self._cycle_counter,
                mode_requested=req_mode,
                mode_executed=req_mode,
                started_at=_utc_iso(),
            )

            if self._cb.is_scan_busy():
                rec.ok = False
                rec.mode_executed = "skipped"
                rec.note = "اسکن دستی در حال اجرا بود؛ این چرخه رد شد"
                rec.finished_at = _utc_iso()
                self._history.append(rec)
                self._save_history()
                self._emit("autopilot_cycle_done", {"cycle": rec.to_dict(), "status": self.status()})
                return rec

            self._running_cycle = True
            self._last_error = ""
            settings = self._cb.load_settings()

            try:
                do_full = req_mode == "full"
                recheck_res: dict[str, Any] | None = None

                # در حالت smart: اول بازتست سریع Keep-Alive (مگر اینکه نوبت چرخه Nام کامل باشد)
                if req_mode == "recheck" or (
                    req_mode == "smart" and (self._cycle_counter % max(1, self._config.full_scan_every_n) != 0)
                ):
                    self._current_phase = "recheck"
                    self._emit("autopilot_status", self.status())
                    recheck_res = await self._cb.run_recheck(settings)
                    rec.alive_count = int(recheck_res.get("alive_count") or 0)
                    rec.clean_count = int(recheck_res.get("clean_alive_count") or 0)
                    rec.kyc_ready_count = int(recheck_res.get("kyc_alive_count") or 0)
                    rec.mode_executed = "recheck"
                    if req_mode == "smart" and rec.alive_count < self._config.min_alive_threshold:
                        do_full = True
                        rec.note = f"استخر زنده ({rec.alive_count}) زیر آستانه ({self._config.min_alive_threshold}) -> ارتقا به اسکن کامل"
                elif req_mode == "smart":
                    do_full = True
                    rec.note = f"نوبت دوره‌ای اسکن کامل (هر {self._config.full_scan_every_n} چرخه)"

                fastest_ms = recheck_res.get("fastest_ms") if isinstance(recheck_res, dict) else None
                failed_cnt = int(recheck_res.get("dead_count") or 0) if isinstance(recheck_res, dict) else 0
                top_nodes: list[dict[str, Any]] = []

                if do_full:
                    rec.mode_executed = "full"
                    if self._config.discover_before_full:
                        self._current_phase = "discover"
                        self._emit("autopilot_status", self.status())
                        rec.discovered_subs = int(await self._cb.run_discover(settings))
                        # بازخوانی تنظیمات پس از بروزرسانی sub.txt
                        settings = self._cb.load_settings()

                    self._current_phase = "full_scan"
                    self._emit("autopilot_status", self.status())
                    scan_res = await self._cb.run_full_scan(settings)
                    rec.alive_count = int(scan_res.get("healthy_count") or 0)
                    rec.clean_count = int(scan_res.get("clean_count") or 0)
                    rec.kyc_ready_count = int(scan_res.get("kyc_ready_count") or 0)
                    failed_cnt = int(scan_res.get("failed_count") or 0)
                    fastest_ms = scan_res.get("fastest_ms")
                    if isinstance(scan_res.get("top_nodes"), list):
                        top_nodes = scan_res["top_nodes"]

                    if self._config.prune_dead_subs:
                        self._current_phase = "prune"
                        self._emit("autopilot_status", self.status())
                        pruned = int(await self._cb.prune_dead_subs(settings))
                        if pruned > 0:
                            rec.note = (rec.note + " | " if rec.note else "") + f"حذف {pruned} ساب مرده"
                elif isinstance(recheck_res, dict) and isinstance(recheck_res.get("alive_records"), list):
                    top_nodes = [
                        {
                            "country": n.get("country_code", "--"),
                            "protocol": n.get("protocol", ""),
                            "ping_ms": n.get("ping_ms", 0),
                            "clean_score": n.get("clean_score"),
                        }
                        for n in recheck_res["alive_records"][:5]
                    ]

                if self._config.reload_gateway and rec.alive_count > 0:
                    self._current_phase = "reload_gateway"
                    self._emit("autopilot_status", self.status())
                    rec.gateway_reloaded = bool(await self._cb.reload_gateway(settings))

                if self._config.publish_after_cycle:
                    self._current_phase = "publishing"
                    self._emit("autopilot_status", self.status())
                    pub_sum = PublishSummary(
                        mode="autopilot",
                        healthy_count=rec.alive_count,
                        clean_count=rec.clean_count,
                        kyc_ready_count=rec.kyc_ready_count,
                        failed_count=failed_cnt,
                        elapsed_sec=round(time.perf_counter() - t0, 1),
                        discovered_subs=rec.discovered_subs,
                        fastest_ms=fastest_ms,
                        top_nodes=top_nodes,
                        extra_note=rec.note,
                    )
                    pub_res = await self._cb.publish_summary(settings, pub_sum)
                    rec.published_channels = int(pub_res.get("ok_count") or 0)
                    rec.gist_url = str(pub_res.get("gist_url") or "")
                    new_gid = str(pub_res.get("new_gist_id") or "").strip()
                    if new_gid and new_gid != str(settings.get("github_gist_id") or "").strip():
                        await self._cb.save_settings_patch({"github_gist_id": new_gid})

                rec.ok = True
            except asyncio.CancelledError:
                rec.ok = False
                rec.error = "cancelled"
                raise
            except Exception as exc:
                rec.ok = False
                rec.error = str(exc)
                self._last_error = str(exc)
                _LOG.warning("AutoPilot cycle #%d failed: %s", rec.cycle_id, exc)
            finally:
                rec.elapsed_sec = round(time.perf_counter() - t0, 2)
                rec.finished_at = _utc_iso()
                self._running_cycle = False
                self._current_phase = "waiting" if self._enabled else "idle"
                self._history.append(rec)
                if len(self._history) > self._max_history:
                    self._history = self._history[-self._max_history :]
                self._save_history()
                self._emit("autopilot_cycle_done", {"cycle": rec.to_dict(), "status": self.status()})
            return rec


async def publish_from_output_dir(
    settings: dict[str, Any],
    output_dir: Path,
    *,
    mode: str = "test",
    extra_note: str = "",
    upstream: Any = None,
) -> dict[str, Any]:
    """تابع کمکی برای انتشار مستقیم وضعیت فعلی پوشه output به تمام کانال‌های فعال."""
    summary = build_summary_from_output_dir(output_dir, mode=mode, extra_note=extra_note)
    return await publish_all_channels(
        settings=settings,
        output_dir=output_dir,
        summary=summary,
        upstream=upstream,
    )
