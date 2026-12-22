"""Unified Batch & Streaming TCP Pre-Check Engine (Stage 3).

Low-level protocols, OSError classification, SYN rate pacer, and /24+/16 quarantine
tracker live in precheck/tcp_probes.py and are re-exported here for 100% compatibility.
"""
from __future__ import annotations

import asyncio
import inspect
import random
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from config import AppConfig
from models.schemas import (
    FailureStage,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
    build_failure_record,
)
from precheck.tcp_probes import (
    _FusedTcpTlsPeekProtocol,
    _SubnetQuarantineTracker,
    _SynRatePacer,
    _TcpConnectProbeProtocol,
    _classify_tcp_os_error,
    _ipv4_slash16,
    _ipv4_slash24,
    _pick_tls_peek_sni,
    probe_tcp_and_tls_peek,
    probe_tcp_once,
)
from utils.async_helpers import cancel_and_drain, gather_or_cancel


@dataclass(slots=True)
class TcpPreCheckResult:
    passed_records: list[ProxyRecord]
    failures: list[ScanFailureRecord]
    udp_bypassed_count: int
    unique_endpoints_tested: int
    endpoints_alive_pass1: int
    endpoints_rescued_pass2: int
    endpoints_dead: int
    subnet_quarantined_count: int = 0
    quarantined_subnet_count: int = 0
    pass2_effective_timeout_sec: float = 0.0
    pass2_yield_pct: float = 0.0


async def _emit_ready(
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
    recs: list[ProxyRecord],
) -> None:
    if on_records_ready is None or not recs:
        return
    res = on_records_ready(recs)
    if inspect.isawaitable(res):
        await res


def _build_ordered_endpoints(
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]],
    *,
    enable_smart_order: bool,
    rng: random.Random,
) -> list[tuple[str, int]]:
    """شافل ایمن اندپوینت‌ها با حفظ اولویت سبدهای history_tier در حالت --smart-order."""
    if not enable_smart_order:
        eps = list(endpoint_map.keys())
        rng.shuffle(eps)
        return eps
    t0_eps: list[tuple[str, int]] = []
    t1_eps: list[tuple[str, int]] = []
    t2_eps: list[tuple[str, int]] = []
    for ep_k, ep_recs in endpoint_map.items():
        best_tier = min(r.history_tier for r in ep_recs)
        if best_tier == 0:
            t0_eps.append(ep_k)
        elif best_tier == 1:
            t1_eps.append(ep_k)
        else:
            t2_eps.append(ep_k)
    rng.shuffle(t0_eps)
    rng.shuffle(t1_eps)
    rng.shuffle(t2_eps)
    return t0_eps + t1_eps + t2_eps


def _compute_pass2_timeout(pass1_rtts: list[float], config: AppConfig) -> float:
    """محاسبه تایم‌اوت مؤثر Pass 2 بر اساس صدک ۹۹ زنده‌های Pass 1 با کف >= Pass 1."""
    min_p2_floor = max(config.tcp_precheck_timeout_sec, config.tcp_rescue_min_timeout_sec)
    effective = max(min_p2_floor, config.tcp_rescue_timeout_sec)
    if len(pass1_rtts) >= 20:
        sorted_rtts = sorted(pass1_rtts)
        p99_ms = sorted_rtts[min(len(sorted_rtts) - 1, int(len(sorted_rtts) * 0.99))]
        p99_sec = p99_ms / 1000.0
        effective = round(
            max(
                min_p2_floor,
                min(config.tcp_rescue_timeout_sec, p99_sec * config.tcp_rescue_p99_multiplier),
            ),
            2,
        )
    return effective


def _record_tcp_tuner_outcome(
    auto_tuner: Any, status: str, *, pass2: bool = False, rtt_ms: float | None = None
) -> None:
    if auto_tuner is None:
        return
    if status == "alive":
        auto_tuner.record_probe_outcome("ok", latency_ms=rtt_ms)
    elif status == "local_err":
        auto_tuner.record_probe_outcome("local_err")
    elif status == "timeout" or pass2:
        auto_tuner.record_probe_outcome("timeout")
    else:
        auto_tuner.record_probe_outcome("hard_fail")


def compute_dynamic_pass1_timeout(
    pass1_rtts: list[float],
    base_timeout_sec: float,
    *,
    enabled: bool = True,
    min_samples: int = 80,
    min_timeout_sec: float = 1.2,
) -> float:
    """محاسبه تایم‌اوت پویا برای Pass 1 پیش‌چک TCP بر مبنای P99 زنده (Pass 2 همچنان ۵ ثانیه کامل است)."""
    base = max(0.5, float(base_timeout_sec))
    if not enabled or len(pass1_rtts) < max(10, int(min_samples)):
        return base
    s_rtts = sorted(pass1_rtts)
    p99_ms = s_rtts[min(len(s_rtts) - 1, int(0.99 * (len(s_rtts) - 1)))]
    dyn = (p99_ms / 1000.0) * 2.2
    return round(max(min(base, min_timeout_sec), min(base, dyn)), 2)


async def _verify_quarantined_subnets(
    *,
    suspect_quarantined_by_subnet: dict[str, list[tuple[str, int]]],
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]],
    alive_rtt: dict[tuple[str, int], float],
    hard_dead: dict[tuple[str, int], str],
    tracker: _SubnetQuarantineTracker,
    requeued_from_false_quarantine: list[tuple[str, int]],
    config: AppConfig,
    rng: random.Random,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
    auto_tuner: Any = None,
    use_tcp_gate: bool = False,
) -> None:
    """راستی‌آزمایی ۲ تا ۵ نمونه‌ای از هر ساب‌نت /24 یا /16 قرنطینه‌شده با تایم‌اوت Pass 2."""
    if not suspect_quarantined_by_subnet:
        return

    probe_samples: list[tuple[str, tuple[str, int]]] = []
    for subnet, eps_in_sub in suspect_quarantined_by_subnet.items():
        by_ip: dict[str, tuple[str, int]] = {}
        for sample_ep in eps_in_sub:
            if sample_ep[0] not in by_ip:
                by_ip[sample_ep[0]] = sample_ep
        distinct_eps = list(by_ip.values())
        sample_target = min(5, max(2, len(distinct_eps) // 10))
        chosen = rng.sample(distinct_eps, sample_target) if len(distinct_eps) > sample_target else distinct_eps
        for cep in chosen:
            probe_samples.append((subnet, cep))
        if len(chosen) == 1 and len(eps_in_sub) > 1:
            for sample_ep in eps_in_sub:
                if sample_ep != chosen[0]:
                    probe_samples.append((subnet, sample_ep))
                    break

    verify_sem = asyncio.Semaphore(max(10, config.tcp_rescue_concurrency))
    revived_subnets: set[str] = set()

    async def _verify_one(sub: str, ep: tuple[str, int]) -> None:
        async with verify_sem:
            if use_tcp_gate and auto_tuner is not None:
                async with auto_tuner.tcp_gate.slot():
                    st, rtt, _ = await probe_tcp_once(ep[0], ep[1], config.tcp_rescue_timeout_sec)
            else:
                st, rtt, _ = await probe_tcp_once(ep[0], ep[1], config.tcp_rescue_timeout_sec)
        if st == "alive" and rtt is not None:
            revived_subnets.add(sub)
            # record_alive هر دو /24 و /16 را دقیقاً یک بار ثبت و از قرنطینه خارج می‌کند
            tracker.record_alive(ep[0])
            tracker.quarantined_subnets.discard(sub)
            tracker.quarantined_eps.pop(ep, None)
            alive_rtt[ep] = rtt
            recs = list(endpoint_map[ep])
            for r in recs:
                r.tcp_ms = rtt
                r.tcp_state = "alive"
            await _emit_ready(on_records_ready, recs)

    await gather_or_cancel([asyncio.create_task(_verify_one(s, e)) for s, e in probe_samples])

    for sub in revived_subnets:
        for ep in suspect_quarantined_by_subnet[sub]:
            tracker.quarantined_eps.pop(ep, None)
            if ep not in alive_rtt and ep not in hard_dead:
                requeued_from_false_quarantine.append(ep)


async def _run_alt_ip_fallback(
    *,
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]],
    alive_rtt: dict[tuple[str, int], float],
    hard_dead: dict[tuple[str, int], str],
    effective_p2_timeout: float,
    config: AppConfig,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
) -> tuple[set[str], int]:
    """تست IPهای جایگزین دامنه‌های چند-IP در صورت شکست IP اول (با استفاده مجدد از نتایج زنده و رد deadهای قطعی)."""
    alt_ep_records: dict[tuple[str, int], list[ProxyRecord]] = defaultdict(list)
    alt_rescued_hashes: set[str] = set()
    alt_rescued_eps: set[tuple[str, int]] = set()
    instant_rescued: list[ProxyRecord] = []

    for ep, rec_list in endpoint_map.items():
        if ep in alive_rtt:
            continue
        for rec in rec_list:
            if rec.runtime_address_override is not None or len(rec.resolved_ips) <= 1:
                continue
            rescued_instant = False
            for alt_ip in rec.resolved_ips[1:]:
                if alt_ip == rec.resolved_ip:
                    continue
                cand_ep = (alt_ip, rec.server_port)
                if cand_ep in alive_rtt and alive_rtt[cand_ep] >= 0:
                    if rec.canonical_hash not in alt_rescued_hashes:
                        alt_rescued_hashes.add(rec.canonical_hash)
                        rec.resolved_ip = alt_ip
                        rec.tcp_ms = alive_rtt[cand_ep]
                        rec.tcp_state = "alive"
                        instant_rescued.append(rec)
                        alt_rescued_eps.add(cand_ep)
                    rescued_instant = True
                    break
            if rescued_instant:
                continue
            for alt_ip in rec.resolved_ips[1:]:
                if alt_ip == rec.resolved_ip:
                    continue
                cand_ep = (alt_ip, rec.server_port)
                if cand_ep not in hard_dead:
                    alt_ep_records[cand_ep].append(rec)

    if instant_rescued:
        await _emit_ready(on_records_ready, instant_rescued)
    if not alt_ep_records:
        return alt_rescued_hashes, len(alt_rescued_eps)

    alt_eps = list(alt_ep_records.keys())
    alt_wc = min(max(10, config.tcp_rescue_concurrency), len(alt_eps))
    alt_q: asyncio.Queue[tuple[str, int] | None] = asyncio.Queue(maxsize=alt_wc * 4)

    async def _alt_producer() -> None:
        for aep in alt_eps:
            await alt_q.put(aep)
        for _ in range(alt_wc):
            await alt_q.put(None)

    async def _alt_worker() -> None:
        while True:
            alt_ep = await alt_q.get()
            if alt_ep is None:
                alt_q.task_done()
                return
            try:
                st, rtt, _ = await probe_tcp_once(alt_ep[0], alt_ep[1], effective_p2_timeout)
                if st == "alive" and rtt is not None:
                    alt_rescued_eps.add(alt_ep)
                    newly_alive: list[ProxyRecord] = []
                    for rec in alt_ep_records[alt_ep]:
                        if rec.canonical_hash not in alt_rescued_hashes:
                            alt_rescued_hashes.add(rec.canonical_hash)
                            rec.resolved_ip = alt_ep[0]
                            rec.tcp_ms = rtt
                            rec.tcp_state = "alive"
                            newly_alive.append(rec)
                    if newly_alive:
                        await _emit_ready(on_records_ready, newly_alive)
            finally:
                alt_q.task_done()

    alt_tasks = [asyncio.create_task(_alt_producer()), *(asyncio.create_task(_alt_worker()) for _ in range(alt_wc))]
    await gather_or_cancel(alt_tasks)
    return alt_rescued_hashes, len(alt_rescued_eps)


async def _run_tcp_pass2(
    *,
    filtered_rescue: list[tuple[str, int]],
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]],
    alive_rtt: dict[tuple[str, int], float],
    hard_dead: dict[tuple[str, int], str],
    effective_p2_timeout: float,
    config: AppConfig,
    auto_tuner: Any,
    use_tcp_gate: bool,
    progress_callback: Callable[[str, int, int, int], None] | None,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
) -> tuple[int, int]:
    """اجرای پاس دوم نجات TCP با تایم‌اوت تطبیقی و کنترل ازدحام سوکت."""
    total_rescue = len(filtered_rescue)
    if total_rescue == 0:
        return 0, 0

    rescued2 = 0
    rescued2_genuine = 0
    done2 = 0
    local_err_burst = 0
    worker_count_2 = min(max(1, config.tcp_rescue_concurrency), total_rescue)
    q2: asyncio.Queue[tuple[str, int] | None] = asyncio.Queue(maxsize=worker_count_2 * 4)

    async def _producer_q2() -> None:
        for ep in filtered_rescue:
            await q2.put(ep)
        for _ in range(worker_count_2):
            await q2.put(None)

    async def _worker_pass2() -> None:
        nonlocal done2, rescued2, rescued2_genuine, local_err_burst
        while True:
            ep = await q2.get()
            if ep is None:
                q2.task_done()
                return
            try:
                if use_tcp_gate:
                    async with auto_tuner.tcp_gate.slot():
                        status, rtt, err = await probe_tcp_once(ep[0], ep[1], effective_p2_timeout)
                else:
                    status, rtt, err = await probe_tcp_once(ep[0], ep[1], effective_p2_timeout)
                _record_tcp_tuner_outcome(auto_tuner, status, pass2=True, rtt_ms=rtt)

                if status == "alive" and rtt is not None:
                    alive_rtt[ep] = rtt
                    rescued2 += 1
                    rescued2_genuine += 1
                    local_err_burst = 0
                    recs = list(endpoint_map[ep])
                    for r in recs:
                        r.tcp_ms = rtt
                        r.tcp_state = "alive"
                    await _emit_ready(on_records_ready, recs)
                elif status == "local_err":
                    local_err_burst += 1
                    alive_rtt[ep] = -1.0
                    rescued2 += 1
                    await _emit_ready(on_records_ready, list(endpoint_map[ep]))
                    await asyncio.sleep(min(0.25, 0.05 * local_err_burst))
                else:
                    hard_dead[ep] = err

                done2 += 1
                if progress_callback is not None and (done2 % 150 == 0 or done2 == total_rescue):
                    progress_callback("tcp_rescue", done2, total_rescue, rescued2)
            finally:
                q2.task_done()

    p2_tasks = [
        asyncio.create_task(_producer_q2()),
        *(asyncio.create_task(_worker_pass2()) for _ in range(worker_count_2)),
    ]
    await gather_or_cancel(p2_tasks)
    return rescued2, rescued2_genuine


async def _assemble_tcp_results(
    *,
    bypassed_records: list[ProxyRecord],
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]],
    alive_rtt: dict[tuple[str, int], float],
    quarantined_eps: dict[tuple[str, int], str],
    hard_dead: dict[tuple[str, int], str],
    rescue_set: set[tuple[str, int]],
    alt_rescued_hashes: set[str],
    alt_rescued_endpoints: int = 0,
    quarantined_subnet_count: int = 0,
    udp_bypassed: int,
    total_ep: int,
    alive1: int,
    rescued2: int,
    rescued2_genuine: int,
    total_rescue: int,
    effective_p2_timeout: float,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
) -> TcpPreCheckResult:
    """تجمیع نهایی نتایج TCP، تفکیک رکوردهای قرنطینه (untested) و ساخت گزارش شکست‌ها."""
    passed_records: list[ProxyRecord] = list(bypassed_records)
    deferred_quarantined_recs: list[ProxyRecord] = []
    failures: list[ScanFailureRecord] = []
    quarantined_rec_count = 0

    for ep, rec_list in endpoint_map.items():
        if ep in alive_rtt:
            rtt_val = alive_rtt[ep]
            for rec in rec_list:
                if rtt_val < 0:
                    rec.tcp_ms = None
                    rec.tcp_state = "untested"
                else:
                    rec.tcp_ms = rtt_val
                    rec.tcp_state = "alive"
                passed_records.append(rec)
        elif ep in quarantined_eps:
            for rec in rec_list:
                if rec.canonical_hash in alt_rescued_hashes:
                    passed_records.append(rec)
                    continue
                quarantined_rec_count += 1
                rec.tcp_ms = None
                rec.tcp_state = "untested"
                deferred_quarantined_recs.append(rec)
        else:
            reason = hard_dead.get(ep, "tcp_unreachable")
            attempts = 2 if ep in rescue_set else 1
            for rec in rec_list:
                if rec.canonical_hash in alt_rescued_hashes:
                    passed_records.append(rec)
                    continue
                rec.tcp_state = "dead"
                rec.iran_failure_reason = f"tcp_precheck: {reason}"
                failures.append(
                    build_failure_record(
                        rec,
                        failure_stage=FailureStage.TCP_PRECHECK.value,
                        triage_reason="tcp_closed_or_timeout",
                        attempts=attempts,
                        last_error=reason,
                        scan_route=ScanRoute.IRAN.value,
                    )
                )

    if deferred_quarantined_recs:
        passed_records.extend(deferred_quarantined_recs)
        await _emit_ready(on_records_ready, deferred_quarantined_recs)

    return TcpPreCheckResult(
        passed_records=passed_records,
        failures=failures,
        udp_bypassed_count=udp_bypassed,
        unique_endpoints_tested=total_ep,
        endpoints_alive_pass1=alive1,
        endpoints_rescued_pass2=rescued2 + alt_rescued_endpoints,
        endpoints_dead=len(hard_dead),
        subnet_quarantined_count=quarantined_rec_count,
        quarantined_subnet_count=quarantined_subnet_count,
        pass2_effective_timeout_sec=effective_p2_timeout,
        pass2_yield_pct=round((rescued2_genuine / total_rescue) * 100.0, 2) if total_rescue > 0 else 0.0,
    )


class _TcpPass1Engine:
    """
    موتور واحد Pass 1 پیش‌چک TCP برای هر دو حالت Batch و Streaming (حذف کامل تکرار ۲۰۰ خطی):
    - مدیریت واحد قرنطینه `/24` و `/16` از طریق `_SubnetQuarantineTracker`
    - تایم‌اوت پویا P99، نرخ‌پاش `_SynRatePacer`، تلفیق تک‌سوکتی `TCP + TLS Peek` و بازتلاش غیرمسدودکننده `refused`.
    """

    def __init__(
        self,
        *,
        endpoint_map: dict[tuple[str, int], list[ProxyRecord]],
        config: AppConfig,
        auto_tuner: Any,
        use_tcp_gate: bool,
        worker_count: int,
        progress_callback: Callable[[str, int, int, int], None] | None,
        on_alive_emit: Callable[[list[ProxyRecord]], Awaitable[None]],
        streaming: bool,
        initial_total: int = 0,
    ) -> None:
        self.endpoint_map = endpoint_map
        self.config = config
        self.auto_tuner = auto_tuner
        self.use_tcp_gate = use_tcp_gate
        self.worker_count = max(1, int(worker_count))
        self.progress_callback = progress_callback
        self.on_alive_emit = on_alive_emit
        self.streaming = streaming
        self.total_ep = initial_total

        self.alive_rtt: dict[tuple[str, int], float] = {}
        self.alive_tls_peek: dict[tuple[str, int], tuple[str, float | None, str]] = {}
        self.pass1_rtts: list[float] = []
        self.hard_dead: dict[tuple[str, int], str] = {}
        self.rescue_candidates: list[tuple[str, int]] = []
        self.done1: int = 0
        self.alive1: int = 0

        self.tracker = _SubnetQuarantineTracker(
            enabled=config.enable_subnet_24_quarantine,
            slash24_threshold=config.subnet_24_timeout_threshold,
            enable_slash16=bool(getattr(config, "enable_subnet_16_escalation", True)),
            slash16_threshold=int(getattr(config, "subnet_16_timeout_threshold", 24)),
        )
        syn_rate = float(getattr(config, "tcp_syn_rate_per_sec", 0.0) or 0.0)
        self._syn_pacer = _SynRatePacer(syn_rate) if syn_rate > 0 else None
        self._dyn_p1_enabled = bool(getattr(config, "enable_dynamic_tcp_p99_timeout", True))
        self._cur_p1_timeout = float(config.tcp_precheck_timeout_sec)
        self._fused_tls_enabled = bool(getattr(config, "enable_fused_tcp_tls_peek", False))

        self.queue: asyncio.Queue[tuple[str, int] | None] = asyncio.Queue(maxsize=self.worker_count * 4)
        self.refused_retry_tasks: set[asyncio.Task[None]] = set()
        self._refused_retry_sem = asyncio.Semaphore(max(16, min(128, self.worker_count)))
        self._refused_queue: asyncio.Queue[tuple[float, tuple[str, int], str | None, str | None, str] | None] = asyncio.Queue()
        self._refused_workers_started: bool = False

    def _report_progress(self) -> None:
        if self.progress_callback is None:
            return
        if self.streaming:
            if self.done1 <= 10 or self.done1 % 100 == 0 or self.done1 == self.total_ep:
                self.progress_callback("tcp_pass1", self.done1, max(self.done1, self.total_ep), self.alive1)
        elif self.done1 % 250 == 0 or self.done1 == self.total_ep:
            self.progress_callback("tcp_pass1", self.done1, self.total_ep, self.alive1)

    async def _probe_endpoint(self, ep: tuple[str, int], timeout: float) -> tuple[str, float | None, str, str, float | None, str]:
        ip_str, port = ep
        peek_sni = _pick_tls_peek_sni(self.endpoint_map.get(ep, [])) if self._fused_tls_enabled else ""
        if self.use_tcp_gate:
            async with self.auto_tuner.tcp_gate.slot():
                if peek_sni:
                    st, rtt, err, tls_st, tls_ms = await probe_tcp_and_tls_peek(ip_str, port, timeout, sni=peek_sni)
                    return st, rtt, err, tls_st, tls_ms, peek_sni
                st, rtt, err = await probe_tcp_once(ip_str, port, timeout)
                return st, rtt, err, "", None, ""
        if peek_sni:
            st, rtt, err, tls_st, tls_ms = await probe_tcp_and_tls_peek(ip_str, port, timeout, sni=peek_sni)
            return st, rtt, err, tls_st, tls_ms, peek_sni
        st, rtt, err = await probe_tcp_once(ip_str, port, timeout)
        return st, rtt, err, "", None, ""

    async def _mark_alive(
        self,
        ep: tuple[str, int],
        rtt: float,
        s24: str | None,
        s16: str | None,
        tls_st: str = "",
        tls_ms: float | None = None,
        peek_sni: str = "",
    ) -> None:
        self.alive_rtt[ep] = rtt
        self.pass1_rtts.append(rtt)
        self.alive1 += 1
        if self._dyn_p1_enabled and (self.alive1 == 80 or (self.alive1 > 80 and self.alive1 % 40 == 0)):
            self._cur_p1_timeout = compute_dynamic_pass1_timeout(
                self.pass1_rtts, self.config.tcp_precheck_timeout_sec, enabled=True
            )
        self.tracker.record_alive(ep[0], s24, s16)
        peek_sni_low = peek_sni.strip().lower()
        if tls_st:
            self.alive_tls_peek[ep] = (tls_st, tls_ms, peek_sni_low)
        recs = list(self.endpoint_map[ep])
        for r in recs:
            r.tcp_ms = rtt
            r.tcp_state = "alive"
            if tls_st and r.security == "tls":
                rec_sni_low = (r.sni or r.server_host or "").strip().lower()
                if not peek_sni_low or rec_sni_low == peek_sni_low:
                    r.tls_peek_state = tls_st
                    r.tls_rtt_ms = tls_ms
        await self.on_alive_emit(recs)

    def _ensure_refused_workers(self) -> None:
        if self._refused_workers_started:
            return
        self._refused_workers_started = True
        wc = max(4, min(24, self.worker_count))
        for _ in range(wc):
            wt = asyncio.create_task(self._refused_worker())
            self.refused_retry_tasks.add(wt)
            wt.add_done_callback(self.refused_retry_tasks.discard)

    async def _refused_worker(self) -> None:
        loop = asyncio.get_running_loop()
        retry_to = min(2.0, self.config.tcp_precheck_timeout_sec)
        while True:
            item = await self._refused_queue.get()
            if item is None:
                self._refused_queue.task_done()
                return
            try:
                ready_at, ep, s24, s16, first_err = item
                wait_s = ready_at - loop.time()
                if wait_s > 0.0:
                    await asyncio.sleep(wait_s)
                if self._syn_pacer is not None:
                    await self._syn_pacer.acquire()
                async with self._refused_retry_sem:
                    st_r, rtt_r, err_r, tls_st, tls_ms, peek_sni = await self._probe_endpoint(ep, retry_to)
                _record_tcp_tuner_outcome(self.auto_tuner, st_r, pass2=False, rtt_ms=rtt_r)
                if st_r == "alive" and rtt_r is not None:
                    await self._mark_alive(ep, rtt_r, s24, s16, tls_st=tls_st, tls_ms=tls_ms, peek_sni=peek_sni)
                elif st_r == "refused":
                    self.hard_dead[ep] = err_r or first_err
                else:
                    self.rescue_candidates.append(ep)
                    if st_r == "timeout":
                        self.tracker.record_timeout(ep[0], s24, s16)
                self.done1 += 1
                self._report_progress()
            finally:
                self._refused_queue.task_done()

    async def worker(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            ep = await self.queue.get()
            if ep is None:
                self.queue.task_done()
                return
            try:
                ip_str, _port = ep
                s24, s16 = self.tracker.subnets_for_ip(ip_str)
                if self.tracker.check_and_quarantine(ep, s24, s16):
                    self.done1 += 1
                    self._report_progress()
                    continue

                if self._syn_pacer is not None:
                    await self._syn_pacer.acquire()
                status, rtt, err, tls_st, tls_ms, peek_sni = await self._probe_endpoint(ep, self._cur_p1_timeout)
                _record_tcp_tuner_outcome(self.auto_tuner, status, pass2=False, rtt_ms=rtt)

                if status == "alive" and rtt is not None:
                    await self._mark_alive(ep, rtt, s24, s16, tls_st=tls_st, tls_ms=tls_ms, peek_sni=peek_sni)
                elif status == "refused":
                    # صف محدود با Worker ثابت به‌جای ساخت هزاران Task هم‌زمان هنگام سیل ECONNREFUSED
                    self._ensure_refused_workers()
                    self._refused_queue.put_nowait((loop.time() + 0.25, ep, s24, s16, err))
                    continue
                else:
                    self.rescue_candidates.append(ep)
                    if status == "timeout":
                        self.tracker.record_timeout(ip_str, s24, s16)
                    elif status == "local_err":
                        await asyncio.sleep(0.08)

                self.done1 += 1
                self._report_progress()
            finally:
                self.queue.task_done()

    async def drain_refused_retries(self) -> None:
        if not self._refused_workers_started:
            return
        active_w = list(self.refused_retry_tasks)
        for _ in active_w:
            self._refused_queue.put_nowait(None)
        if active_w:
            await gather_or_cancel(active_w)

    async def cancel_refused_retries(self) -> None:
        if self.refused_retry_tasks:
            await cancel_and_drain(list(self.refused_retry_tasks))


async def _finalize_tcp_after_pass1(
    *,
    engine: _TcpPass1Engine,
    bypassed_records: list[ProxyRecord],
    udp_bypassed: int,
    config: AppConfig,
    auto_tuner: Any,
    use_tcp_gate: bool,
    rng: random.Random,
    progress_callback: Callable[[str, int, int, int], None] | None,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
) -> TcpPreCheckResult:
    """توالی مشترک پس از Pass 1 برای هر دو حالت Batch و Streaming: راستی‌آزمایی قرنطینه -> Pass 2 -> Alt-IP -> تجمیع."""
    requeued, suspect_by_subnet = engine.tracker.partition_after_pass1(
        engine.rescue_candidates, engine.alive_rtt, engine.hard_dead
    )

    await _verify_quarantined_subnets(
        suspect_quarantined_by_subnet=suspect_by_subnet,
        endpoint_map=engine.endpoint_map,
        alive_rtt=engine.alive_rtt,
        hard_dead=engine.hard_dead,
        tracker=engine.tracker,
        requeued_from_false_quarantine=requeued,
        config=config,
        rng=rng,
        on_records_ready=on_records_ready,
        auto_tuner=auto_tuner,
        use_tcp_gate=use_tcp_gate,
    )

    filtered_rescue: list[tuple[str, int]] = list(requeued)
    seen_rescue: set[tuple[str, int]] = set(filtered_rescue)
    for ep in engine.rescue_candidates:
        if ep in seen_rescue or ep in engine.alive_rtt or ep in engine.tracker.quarantined_eps:
            continue
        seen_rescue.add(ep)
        filtered_rescue.append(ep)

    effective_p2_timeout = _compute_pass2_timeout(engine.pass1_rtts, config)
    rescued2, rescued2_genuine = await _run_tcp_pass2(
        filtered_rescue=filtered_rescue,
        endpoint_map=engine.endpoint_map,
        alive_rtt=engine.alive_rtt,
        hard_dead=engine.hard_dead,
        effective_p2_timeout=effective_p2_timeout,
        config=config,
        auto_tuner=auto_tuner,
        use_tcp_gate=use_tcp_gate,
        progress_callback=progress_callback,
        on_records_ready=on_records_ready,
    )

    alt_rescued_hashes, alt_rescued_endpoints = await _run_alt_ip_fallback(
        endpoint_map=engine.endpoint_map,
        alive_rtt=engine.alive_rtt,
        hard_dead=engine.hard_dead,
        effective_p2_timeout=effective_p2_timeout,
        config=config,
        on_records_ready=on_records_ready,
    )

    return await _assemble_tcp_results(
        bypassed_records=bypassed_records,
        endpoint_map=engine.endpoint_map,
        alive_rtt=engine.alive_rtt,
        quarantined_eps=engine.tracker.quarantined_eps,
        hard_dead=engine.hard_dead,
        rescue_set=set(filtered_rescue),
        alt_rescued_hashes=alt_rescued_hashes,
        alt_rescued_endpoints=alt_rescued_endpoints,
        quarantined_subnet_count=len(engine.tracker.quarantined_subnets),
        udp_bypassed=udp_bypassed,
        total_ep=engine.total_ep,
        alive1=engine.alive1,
        rescued2=rescued2,
        rescued2_genuine=rescued2_genuine,
        total_rescue=len(filtered_rescue),
        effective_p2_timeout=effective_p2_timeout,
        on_records_ready=on_records_ready,
    )


async def run_tcp_precheck(
    records: list[ProxyRecord],
    config: AppConfig,
    progress_callback: Callable[[str, int, int, int], None] | None = None,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None = None,
    auto_tuner: Any = None,
) -> TcpPreCheckResult:
    """مرحله ۳ (حالت Batch): پیش‌چک TCP با قرنطینه یکپارچه /24 و /16، دروازه AutoTuner و Pass 2 + Alt-IP."""
    if not config.enable_tcp_precheck:
        await _emit_ready(on_records_ready, records)
        return TcpPreCheckResult(
            passed_records=records, failures=[], udp_bypassed_count=0,
            unique_endpoints_tested=0, endpoints_alive_pass1=0,
            endpoints_rescued_pass2=0, endpoints_dead=0, subnet_quarantined_count=0,
        )

    bypassed_records: list[ProxyRecord] = []
    udp_bypassed = 0
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]] = defaultdict(list)

    for rec in records:
        if rec.transport_layer == TransportLayer.UDP:
            bypassed_records.append(rec)
            udp_bypassed += 1
        elif not rec.resolved_ip:
            bypassed_records.append(rec)
        else:
            ov = rec.runtime_address_override
            eff_ip = ov[0] if ov else rec.resolved_ip
            eff_port = ov[1] if (ov and ov[1] is not None) else rec.server_port
            endpoint_map[(eff_ip, eff_port)].append(rec)

    await _emit_ready(on_records_ready, bypassed_records)

    rng = random.Random()
    endpoints = _build_ordered_endpoints(endpoint_map, enable_smart_order=config.enable_smart_order, rng=rng)
    total_ep = len(endpoints)
    if total_ep == 0:
        return TcpPreCheckResult(
            passed_records=bypassed_records, failures=[], udp_bypassed_count=udp_bypassed,
            unique_endpoints_tested=0, endpoints_alive_pass1=0,
            endpoints_rescued_pass2=0, endpoints_dead=0, subnet_quarantined_count=0,
        )

    use_tcp_gate = auto_tuner is not None and getattr(auto_tuner, "enabled", False)
    tcp_max_workers = (
        max(config.tcp_precheck_concurrency, getattr(auto_tuner, "max_tcp_concurrency", config.tcp_precheck_concurrency))
        if use_tcp_gate
        else config.tcp_precheck_concurrency
    )
    worker_count = min(max(1, tcp_max_workers), total_ep)

    async def _emit_batch(recs: list[ProxyRecord]) -> None:
        await _emit_ready(on_records_ready, recs)

    engine = _TcpPass1Engine(
        endpoint_map=endpoint_map,
        config=config,
        auto_tuner=auto_tuner,
        use_tcp_gate=use_tcp_gate,
        worker_count=worker_count,
        progress_callback=progress_callback,
        on_alive_emit=_emit_batch,
        streaming=False,
        initial_total=total_ep,
    )

    async def _producer() -> None:
        for ep in endpoints:
            await engine.queue.put(ep)
        for _ in range(worker_count):
            await engine.queue.put(None)

    p1_tasks = [
        asyncio.create_task(_producer()),
        *(asyncio.create_task(engine.worker()) for _ in range(worker_count)),
    ]
    try:
        await gather_or_cancel(p1_tasks)
        await engine.drain_refused_retries()
    except BaseException:
        await engine.cancel_refused_retries()
        raise

    return await _finalize_tcp_after_pass1(
        engine=engine,
        bypassed_records=bypassed_records,
        udp_bypassed=udp_bypassed,
        config=config,
        auto_tuner=auto_tuner,
        use_tcp_gate=use_tcp_gate,
        rng=rng,
        progress_callback=progress_callback,
        on_records_ready=on_records_ready,
    )


async def run_streaming_tcp_precheck(
    *,
    upstream_producer_factory: Callable[[Callable[[list[ProxyRecord]], Awaitable[None]]], Awaitable[Any]],
    config: AppConfig,
    progress_callback: Callable[[str, int, int, int], None] | None = None,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None = None,
    auto_tuner: Any = None,
) -> tuple[Any, TcpPreCheckResult]:
    """پیش‌چک جریانی TCP هم‌زمان با حل نام دامنه (DNS -> TCP -> Core Scan) بر پایه موتور واحد _TcpPass1Engine."""
    if not config.enable_tcp_precheck:
        passed_all: list[ProxyRecord] = []

        async def _passthrough(recs: list[ProxyRecord]) -> None:
            if not recs:
                return
            passed_all.extend(recs)
            await _emit_ready(on_records_ready, recs)

        prod_res = await upstream_producer_factory(_passthrough)
        return prod_res, TcpPreCheckResult(
            passed_records=passed_all, failures=[], udp_bypassed_count=0,
            unique_endpoints_tested=0, endpoints_alive_pass1=0,
            endpoints_rescued_pass2=0, endpoints_dead=0, subnet_quarantined_count=0,
        )

    bypassed_records: list[ProxyRecord] = []
    udp_bypassed = 0
    endpoint_map: dict[tuple[str, int], list[ProxyRecord]] = defaultdict(list)
    queued_endpoints: set[tuple[str, int]] = set()
    emitted_hashes: set[str] = set()

    use_tcp_gate = auto_tuner is not None and getattr(auto_tuner, "enabled", False)
    tcp_max_workers = (
        max(config.tcp_precheck_concurrency, getattr(auto_tuner, "max_tcp_concurrency", config.tcp_precheck_concurrency))
        if use_tcp_gate
        else config.tcp_precheck_concurrency
    )
    worker_count = max(1, tcp_max_workers)

    async def _emit_unique(recs: list[ProxyRecord]) -> None:
        fresh = [r for r in recs if r.canonical_hash not in emitted_hashes]
        if not fresh:
            return
        for r in fresh:
            emitted_hashes.add(r.canonical_hash)
        await _emit_ready(on_records_ready, fresh)

    engine = _TcpPass1Engine(
        endpoint_map=endpoint_map,
        config=config,
        auto_tuner=auto_tuner,
        use_tcp_gate=use_tcp_gate,
        worker_count=worker_count,
        progress_callback=progress_callback,
        on_alive_emit=_emit_unique,
        streaming=True,
        initial_total=0,
    )

    async def _on_dns_records(recs: list[ProxyRecord]) -> None:
        nonlocal udp_bypassed
        if not recs:
            return
        to_bypass: list[ProxyRecord] = []
        already_alive_recs: list[ProxyRecord] = []
        new_eps: list[tuple[str, int]] = []

        for rec in recs:
            if rec.transport_layer == TransportLayer.UDP:
                bypassed_records.append(rec)
                udp_bypassed += 1
                to_bypass.append(rec)
            elif not rec.resolved_ip:
                bypassed_records.append(rec)
                to_bypass.append(rec)
            else:
                ov = rec.runtime_address_override
                eff_ip = ov[0] if ov else rec.resolved_ip
                eff_port = ov[1] if (ov and ov[1] is not None) else rec.server_port
                ep = (eff_ip, eff_port)
                endpoint_map[ep].append(rec)
                if ep in engine.alive_rtt:
                    rtt_v = engine.alive_rtt[ep]
                    rec.tcp_ms = None if rtt_v < 0 else rtt_v
                    rec.tcp_state = "untested" if rtt_v < 0 else "alive"
                    if ep in engine.alive_tls_peek and rec.security == "tls":
                        p_st, p_ms, p_sni = engine.alive_tls_peek[ep]
                        rec_sni_low = (rec.sni or rec.server_host or "").strip().lower()
                        if not p_sni or rec_sni_low == p_sni:
                            rec.tls_peek_state, rec.tls_rtt_ms = p_st, p_ms
                    already_alive_recs.append(rec)
                elif ep not in queued_endpoints:
                    queued_endpoints.add(ep)
                    engine.total_ep += 1
                    new_eps.append(ep)

        if to_bypass:
            await _emit_unique(to_bypass)
        if already_alive_recs:
            await _emit_unique(already_alive_recs)
        for ep in new_eps:
            await engine.queue.put(ep)

    p1_workers = [asyncio.create_task(engine.worker()) for _ in range(worker_count)]
    try:
        prod_res = await upstream_producer_factory(_on_dns_records)
    except BaseException:
        await cancel_and_drain([*p1_workers, *list(engine.refused_retry_tasks)])
        raise

    for _ in range(worker_count):
        await engine.queue.put(None)
    try:
        await gather_or_cancel(p1_workers)
        await engine.drain_refused_retries()
    except BaseException:
        await engine.cancel_refused_retries()
        raise

    if engine.total_ep == 0:
        return prod_res, TcpPreCheckResult(
            passed_records=bypassed_records, failures=[], udp_bypassed_count=udp_bypassed,
            unique_endpoints_tested=0, endpoints_alive_pass1=0,
            endpoints_rescued_pass2=0, endpoints_dead=0, subnet_quarantined_count=0,
        )

    tcp_res = await _finalize_tcp_after_pass1(
        engine=engine,
        bypassed_records=bypassed_records,
        udp_bypassed=udp_bypassed,
        config=config,
        auto_tuner=auto_tuner,
        use_tcp_gate=use_tcp_gate,
        rng=random.Random(),
        progress_callback=progress_callback,
        on_records_ready=_emit_unique,
    )
    return prod_res, tcp_res
