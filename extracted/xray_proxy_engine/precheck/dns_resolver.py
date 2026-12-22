"""Streaming-capable DNS Pre-Check Orchestrator (DoH HTTP/2 + Hedged DoH + UDP Fallback).

Transport pooling and IP sanitization live in precheck/doh_pool.py and are re-exported
here for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import inspect
import ipaddress
import socket
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

try:
    import aiodns  # type: ignore[import-not-found]
    from aiodns.error import DNSError  # type: ignore[import-not-found]
    _HAS_AIODNS = True
except ImportError:
    aiodns = None  # type: ignore[assignment]
    _HAS_AIODNS = False

    class DNSError(Exception):  # type: ignore[no-redef]
        pass

from config import AppConfig
from models.schemas import FailureStage, ProxyRecord, ScanFailureRecord, ScanRoute, build_failure_record
from precheck.doh_pool import (
    DOH_BOOTSTRAP_IP_POOLS,
    DOH_BOOTSTRAP_IPS,
    _IRAN_POISON_IPS,
    _AsyncRateLimiter,
    _DohEndpointPool,
    _is_ip_literal,
    _is_poisoned_ip,
    _is_public_routable_ip,
    filter_dns_ip_answers,
)
from utils.async_helpers import cancel_and_drain, gather_or_cancel
from utils.cloudflare_ips import is_cloudflare_ip
from utils.net_socket import get_shared_ssl_context
from utils.upstream import UpstreamProxy

_ARES_ENODATA = 1
_ARES_ESERVFAIL = 2
_ARES_ENOTFOUND = 4
_ARES_EREFUSED = 5
_ARES_ETIMEOUT = 12


@dataclass(slots=True)
class DnsPreCheckResult:
    passed_records: list[ProxyRecord]
    failures: list[ScanFailureRecord]
    unique_domains: int
    resolved_domains: int
    nxdomain_domains: int
    ambiguous_domains: int
    poisoned_detected: int = 0
    cache_hits: int = 0
    # {domain: (ips_tuple, is_cloudflare, ttl_sec, was_poisoned)}
    newly_resolved: dict[str, tuple[tuple[str, ...], bool, int, bool]] | None = None


def _clamp_ttl(raw_ttl: int | None, config: AppConfig) -> int:
    """محدودسازی سقف TTL با حفظ دقیق TTL کوتاه واقعی رکورد DNS."""
    max_ttl = max(60, config.dns_cache_max_ttl_sec)
    if config.dns_cache_ttl_hours > 0:
        max_ttl = min(max_ttl, max(1, int(config.dns_cache_ttl_hours * 3600)))
    if raw_ttl is None:
        return min(max(60, config.dns_cache_min_ttl_sec), max_ttl)
    ttl_i = int(raw_ttl)
    if ttl_i <= 0:
        return 0
    return min(ttl_i, max_ttl)


_HOST_IPV6_CACHE: bool | None = None


def detect_host_ipv6_capable(*, force_refresh: bool = False) -> bool:
    """بررسی فوق‌سریع (<0.2ms، بدون ارسال پکت) وجود مسیر IPv6 واقعی در جدول مسیریابی سیستم‌عامل."""
    global _HOST_IPV6_CACHE
    if _HOST_IPV6_CACHE is not None and not force_refresh:
        return _HOST_IPV6_CACHE
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2606:4700:4700::1111", 53))
            local_ip = s.getsockname()[0]
            ip_obj = ipaddress.ip_address(local_ip.split("%", 1)[0])
            _HOST_IPV6_CACHE = bool(ip_obj.is_global)
    except Exception:
        _HOST_IPV6_CACHE = False
    return _HOST_IPV6_CACHE


def _extract_aiodns_answers(raw_resp: Any) -> list[tuple[str, int | None]]:
    """استخراج یکپارچه (ip, ttl) سازگار با aiodns 3.x (query -> host) و aiodns 4.x / Python 3.14 (query_dns -> data.addr)."""
    items = getattr(raw_resp, "answer", None)
    if items is None:
        items = raw_resp if isinstance(raw_resp, (list, tuple)) else []
    extracted: list[tuple[str, int | None]] = []
    for ans in items:
        ip_val = getattr(ans, "host", "")
        if not ip_val:
            data_obj = getattr(ans, "data", None)
            if data_obj is not None:
                ip_val = getattr(data_obj, "addr", "") or getattr(data_obj, "host", "")
        if not ip_val:
            continue
        ip_str = ip_val.decode("ascii", errors="ignore").strip() if isinstance(ip_val, (bytes, bytearray)) else str(ip_val).strip()
        if not ip_str:
            continue
        ttl_raw = getattr(ans, "ttl", None)
        ttl_v = int(ttl_raw) if isinstance(ttl_raw, (int, float)) and ttl_raw >= 0 else None
        extracted.append((ip_str, ttl_v))
    return extracted


async def _close_aiodns_resolver(resolver: Any) -> None:
    """بستن ایمن resolver در aiodns 4.x (async close) و 3.x (sync close/cancel) بدون ResourceWarning."""
    close_fn = getattr(resolver, "close", None)
    if callable(close_fn):
        try:
            res = close_fn()
            if inspect.isawaitable(res):
                await res
            return
        except Exception:
            pass
    cancel_fn = getattr(resolver, "cancel", None)
    if callable(cancel_fn):
        try:
            cancel_fn()
        except Exception:
            pass


async def _query_udp_resolver(
    resolver: Any,
    limiter: _AsyncRateLimiter,
    domain: str,
    qtype: str,
    timeout: float,
) -> tuple[str, tuple[str, ...], int | None, str]:
    await limiter.acquire()
    try:
        query_fn = getattr(resolver, "query_dns", None)
        if callable(query_fn):
            raw_answers = await asyncio.wait_for(query_fn(domain, qtype), timeout=timeout)
        else:
            raw_answers = await asyncio.wait_for(resolver.query(domain, qtype), timeout=timeout)
        answers = _extract_aiodns_answers(raw_answers)
        if answers:
            valid_ips, min_ttl, saw_poisoned = filter_dns_ip_answers(answers, max_ips=3)
            if valid_ips:
                return "ok", valid_ips, min_ttl, ("poisoned_partial" if saw_poisoned else "")
            if saw_poisoned:
                return "poisoned", (), None, "udp_dns_poisoned_private_ip"
        return "nodata", (), None, f"empty_{qtype.lower()}_record"
    except DNSError as exc:
        code = exc.args[0] if exc.args else -1
        msg = str(exc.args[1]) if len(exc.args) > 1 else str(exc)
        if code == _ARES_ENOTFOUND:
            return "nxdomain", (), None, f"NXDOMAIN: {msg}"
        if code == _ARES_ENODATA:
            return "nodata", (), None, f"NODATA: {msg}"
        if code in {_ARES_ETIMEOUT, _ARES_ESERVFAIL, _ARES_EREFUSED}:
            return "transient", (), None, f"DNS_TRANSIENT({code}): {msg}"
        return "transient", (), None, f"DNS_ERR({code}): {msg}"
    except asyncio.TimeoutError:
        return "transient", (), None, "dns_query_timeout"
    except Exception as exc:
        return "transient", (), None, f"{type(exc).__name__}: {exc}"


def _apply_dns_cache_to_records(
    records: list[ProxyRecord],
    cached_dns: dict[str, tuple] | None,
) -> tuple[list[str], int]:
    """اعمال کش DNS روی رکوردها و استخراج دامنه‌های یکتای نیازمند استعلام."""
    unique_domains_set: set[str] = set()
    cache_hits = 0
    cache_map_norm = {
        str(k).strip().lower().rstrip("."): v for k, v in (cached_dns or {}).items()
    }
    for rec in records:
        raw_host_clean = rec.server_host.strip().strip("[]")
        host_key = raw_host_clean.lower().rstrip(".")
        if _is_ip_literal(raw_host_clean):
            rec.resolved_ip = raw_host_clean
            rec.resolved_ips = (raw_host_clean,)
            rec.is_cloudflare = is_cloudflare_ip(raw_host_clean)
            continue
        cached_entry = cache_map_norm.get(host_key)
        if cached_entry is not None:
            cached_ips_raw = cached_entry[0]
            cached_cf = bool(cached_entry[1])
            cached_poison = bool(cached_entry[2]) if len(cached_entry) >= 3 else False
            cached_ips = (cached_ips_raw,) if isinstance(cached_ips_raw, str) else tuple(cached_ips_raw)
            if cached_ips:
                rec.resolved_ip = cached_ips[0]
                rec.resolved_ips = cached_ips
                rec.is_cloudflare = cached_cf
                if cached_poison:
                    rec.dns_was_poisoned = True
                cache_hits += 1
                continue
        unique_domains_set.add(host_key)
    return list(unique_domains_set), cache_hits


def _build_doh_pools(
    config: AppConfig,
    *,
    doh_upstream: UpstreamProxy | None,
    ssl_ctx: ssl.SSLContext | None,
    doh_endpoints_override: tuple[str, ...] | None,
) -> list[_DohEndpointPool]:
    shared_ssl = ssl_ctx or get_shared_ssl_context()
    use_boot = bool(getattr(config, "enable_doh_bootstrap_ip", True))
    use_cb = bool(getattr(config, "enable_doh_circuit_breaker", True))
    pools = [
        _DohEndpointPool(
            ep_url,
            pool_size=config.doh_workers_per_endpoint,
            qps=config.doh_qps_per_endpoint,
            timeout=config.doh_timeout_sec,
            upstream=doh_upstream,
            ssl_ctx=shared_ssl,
            use_bootstrap_ip=use_boot,
            enable_circuit_breaker=use_cb,
        )
        for ep_url in (doh_endpoints_override or config.doh_endpoints)
    ]
    if not bool(getattr(config, "enable_doh_http2", True)):
        for p in pools:
            p._h2_supported = False
    return pools


async def _resolve_domain_via_doh(
    idx: int,
    domain: str,
    doh_pools: list[_DohEndpointPool],
    config: AppConfig,
    *,
    allow_aaaa: bool = True,
) -> tuple[str, tuple[str, ...], int, str, int, bool]:
    """
    استعلام یک دامنه روی استخر DoH با الگوی Tail-Latency Hedging و لغو تضمینی بدون بلعیدن CancelledError:
    خروجی: (outcome_kind, ips, ttl, last_reason, dead_votes, saw_poison).
    """
    dead_votes = 0
    last_reason = ""
    saw_poison = False
    active_pools = [p for p in doh_pools if not getattr(p, "circuit_open", False)]
    doh_pools = active_pools or doh_pools
    n_doh = len(doh_pools)
    start_doh = idx % n_doh
    doh_attempts = 2 if n_doh == 1 else min(n_doh, max(2, config.dns_max_retries + 1))

    async def _eval_a_and_aaaa(
        pool: _DohEndpointPool,
        status: str,
        ips: tuple[str, ...],
        raw_ttl: int | None,
        msg: str,
    ) -> tuple[str, tuple[str, ...], int, str, bool]:
        if status == "ok" and ips:
            return "ok", ips, _clamp_ttl(raw_ttl, config), "", (msg == "poisoned_partial")
        if status == "nodata":
            if not allow_aaaa:
                return "dead_vote", (), 0, msg, False
            st6, ips6, ttl6, msg6 = await pool.query(domain, "AAAA")
            if st6 == "ok" and ips6:
                return "ok", ips6, _clamp_ttl(ttl6, config), "", (msg6 == "poisoned_partial")
            if st6 in {"nodata", "nxdomain"}:
                return "dead_vote", (), 0, (msg6 or msg), False
            if st6 == "poisoned":
                return "poisoned", (), 0, msg6, True
            return "err", (), 0, (msg6 or msg), False
        if status == "nxdomain":
            return "dead_vote", (), 0, msg, False
        if status == "poisoned":
            return "poisoned", (), 0, msg, True
        return "err", (), 0, msg, False

    use_hedge = bool(getattr(config, "enable_hedged_doh", True)) and n_doh >= 2
    hedge_delay = max(0.05, float(getattr(config, "hedged_doh_delay_ms", 600.0)) / 1000.0)
    step = 0

    while step < doh_attempts:
        if n_doh == 1 and step > 0:
            if dead_votes == 0:
                break
            await asyncio.sleep(0.30)

        pool1 = doh_pools[(start_doh + step) % n_doh]

        if use_hedge and step + 1 < doh_attempts:
            pool2 = doh_pools[(start_doh + step + 1) % n_doh]
            t1: asyncio.Task[tuple[str, tuple[str, ...], int | None, str]] = asyncio.create_task(pool1.query(domain, "A"))
            t2: asyncio.Task[tuple[str, tuple[str, ...], int | None, str]] | None = None
            try:
                done_set, _ = await asyncio.wait({t1}, timeout=hedge_delay)
                if t1 in done_set:
                    st1, ips1, ttl1, msg1 = t1.result()
                    kind, res_ips, res_ttl, res_msg, res_pois = await _eval_a_and_aaaa(pool1, st1, ips1, ttl1, msg1)
                    if kind == "ok":
                        return "ok", res_ips, res_ttl, "", dead_votes, (saw_poison or res_pois)
                    if kind == "dead_vote":
                        dead_votes += 1
                    elif kind == "poisoned":
                        saw_poison = True
                    last_reason = res_msg
                    if dead_votes >= 2:
                        return "dead", (), 0, last_reason, dead_votes, saw_poison
                    step += 1
                    continue

                t2 = asyncio.create_task(pool2.query(domain, "A"))
                pending_map = {t1: pool1, t2: pool2}
                pending_tasks: set[asyncio.Task[tuple[str, tuple[str, ...], int | None, str]]] = {t1, t2}

                while pending_tasks:
                    done_now, pending_tasks = await asyncio.wait(pending_tasks, return_when=asyncio.FIRST_COMPLETED)
                    # اولویت‌بندی پاسخ‌های آماده "ok" پیش از ارسال استعلام تکمیلی AAAA روی "nodata"
                    ordered_done = sorted(
                        done_now,
                        key=lambda t: 0 if (not t.cancelled() and t.exception() is None and t.result()[0] == "ok") else 1,
                    )
                    for finished_t in ordered_done:
                        p_ref = pending_map[finished_t]
                        st_x, ips_x, ttl_x, msg_x = finished_t.result()
                        kind, res_ips, res_ttl, res_msg, res_pois = await _eval_a_and_aaaa(p_ref, st_x, ips_x, ttl_x, msg_x)
                        if kind == "ok":
                            return "ok", res_ips, res_ttl, "", dead_votes, (saw_poison or res_pois)
                        if kind == "dead_vote":
                            dead_votes += 1
                        elif kind == "poisoned":
                            saw_poison = True
                        last_reason = res_msg
                        if dead_votes >= 2:
                            return "dead", (), 0, last_reason, dead_votes, saw_poison
                step += 2
                continue
            finally:
                # استفاده از cancel_and_drain تا CancelledError تسک صدا‌کننده هرگز بلعیده نشود
                await cancel_and_drain([t for t in (t1, t2) if t is not None])

        status, ips, raw_ttl, msg = await pool1.query(domain, "A")
        kind, res_ips, res_ttl, res_msg, res_pois = await _eval_a_and_aaaa(pool1, status, ips, raw_ttl, msg)
        if kind == "ok":
            return "ok", res_ips, res_ttl, "", dead_votes, (saw_poison or res_pois)
        if kind == "dead_vote":
            dead_votes += 1
        elif kind == "poisoned":
            saw_poison = True
        last_reason = res_msg
        if dead_votes >= 2:
            return "dead", (), 0, last_reason, dead_votes, saw_poison
        step += 1

    return "unresolved", (), 0, last_reason, dead_votes, saw_poison


async def _resolve_domain_via_udp(
    idx: int,
    domain: str,
    udp_pool: list[tuple[str, Any, _AsyncRateLimiter]],
    config: AppConfig,
    *,
    dead_votes: int,
    last_reason: str,
    saw_poison: bool,
    allow_aaaa: bool = True,
) -> tuple[str, tuple[str, ...], int, str, bool]:
    """مسیر مکمل UDP (در حالت udp یا Fallback در auto) با رعایت IPv6 Blackhole Guard."""
    n_udp = len(udp_pool)
    start_ns = idx % n_udp
    udp_attempts = min(n_udp, max(2, config.dns_max_retries + 1))

    visited_ns: set[int] = set()
    for step in range(udp_attempts):
        ns_idx = (start_ns + step * 2) % n_udp
        if ns_idx in visited_ns:
            ns_idx = next(((start_ns + off) % n_udp for off in range(n_udp) if (start_ns + off) % n_udp not in visited_ns), ns_idx)
        visited_ns.add(ns_idx)
        _, resolver, limiter = udp_pool[ns_idx]
        status, ips, raw_ttl, msg = await _query_udp_resolver(
            resolver, limiter, domain, "A", config.dns_timeout_sec
        )
        if status == "ok" and ips:
            return "ok", ips, _clamp_ttl(raw_ttl, config), "", (saw_poison or msg == "poisoned_partial")
        if status == "poisoned":
            return "unresolved", (), 0, msg, True
        if status == "nodata":
            if not allow_aaaa:
                dead_votes += 1
                last_reason = msg
            else:
                st6, ips6, ttl6, msg6 = await _query_udp_resolver(
                    resolver, limiter, domain, "AAAA", config.dns_timeout_sec
                )
                if st6 == "ok" and ips6:
                    return "ok", ips6, _clamp_ttl(ttl6, config), "", (saw_poison or msg6 == "poisoned_partial")
                if st6 in {"nodata", "nxdomain"}:
                    dead_votes += 1
                    last_reason = msg6 or msg
                elif st6 == "poisoned":
                    saw_poison = True
                    last_reason = msg6
                else:
                    last_reason = msg6 or msg
        elif status == "nxdomain":
            dead_votes += 1
            last_reason = msg
        else:
            last_reason = msg

        if dead_votes >= 2:
            return "dead", (), 0, last_reason, saw_poison

    return "unresolved", (), 0, last_reason, saw_poison


async def _emit_dns_ready(
    cb: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
    recs: list[ProxyRecord],
) -> None:
    if cb is None or not recs:
        return
    res = cb(recs)
    if inspect.isawaitable(res):
        await res


async def _apply_and_emit_domain_records(
    domain: str,
    outcome: tuple[str, tuple[str, ...], int, str],
    is_poisoned: bool,
    domain_to_records: dict[str, list[ProxyRecord]],
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None,
) -> None:
    """اعمال نتیجه DNS یک دامنه روی رکوردهایش و ارسال فوری آن‌ها به اسکنر در حالت موازی."""
    if on_records_ready is None:
        return
    recs = domain_to_records.get(domain)
    if not recs:
        return
    kind, ips, _ttl, _err = outcome
    if kind == "ok" and ips:
        is_cf = any(is_cloudflare_ip(ip) for ip in ips)
        for rec in recs:
            rec.resolved_ip = ips[0]
            rec.resolved_ips = ips
            rec.is_cloudflare = is_cf
            if is_poisoned:
                rec.dns_was_poisoned = True
        await _emit_dns_ready(on_records_ready, recs)
    elif kind == "ambiguous":
        await _emit_dns_ready(on_records_ready, recs)


def _assemble_dns_result(
    records: list[ProxyRecord],
    domain_outcomes: dict[str, tuple[str, tuple[str, ...], int, str]],
    poisoned_domains: set[str],
    *,
    doh_upstream: UpstreamProxy | None,
    total_domains: int,
    resolved_count: int,
    nxdomain_count: int,
    ambiguous_count: int,
    poisoned_count: int,
    cache_hits: int,
) -> DnsPreCheckResult:
    """اعمال نتایج DNS روی رکوردهای ورودی و ساخت خروجی DnsPreCheckResult."""
    newly_resolved: dict[str, tuple[tuple[str, ...], bool, int, bool]] = {
        d: (ips, any(is_cloudflare_ip(ip) for ip in ips), ttl_sec, d in poisoned_domains)
        for d, (st, ips, ttl_sec, _) in domain_outcomes.items()
        if st == "ok" and ips and ttl_sec > 0
    }
    passed_records: list[ProxyRecord] = []
    failures: list[ScanFailureRecord] = []

    for rec in records:
        if rec.resolved_ip:
            passed_records.append(rec)
            continue
        host_key = rec.server_host.strip().lower().rstrip(".")
        outcome = domain_outcomes.get(host_key)
        if outcome is None or outcome[0] == "ambiguous":
            passed_records.append(rec)
        elif outcome[0] == "ok" and outcome[1]:
            ips = outcome[1]
            rec.resolved_ip = ips[0]
            rec.resolved_ips = ips
            rec.is_cloudflare = any(is_cloudflare_ip(ip) for ip in ips)
            if host_key in poisoned_domains:
                rec.dns_was_poisoned = True
            passed_records.append(rec)
        else:
            dns_route = ScanRoute.PROXY.value if doh_upstream is not None else ScanRoute.IRAN.value
            failures.append(
                build_failure_record(
                    rec,
                    failure_stage=FailureStage.DNS.value,
                    triage_reason="confirmed_nxdomain",
                    attempts=2,
                    last_error=outcome[3],
                    scan_route=dns_route,
                )
            )

    return DnsPreCheckResult(
        passed_records=passed_records,
        failures=failures,
        unique_domains=total_domains,
        resolved_domains=resolved_count,
        nxdomain_domains=nxdomain_count,
        ambiguous_domains=ambiguous_count,
        poisoned_detected=max(poisoned_count, len(poisoned_domains)),
        cache_hits=cache_hits,
        newly_resolved=newly_resolved,
    )


async def run_dns_precheck(
    records: list[ProxyRecord],
    config: AppConfig,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
    upstream: UpstreamProxy | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    cached_dns: dict[str, tuple] | None = None,
    doh_endpoints_override: tuple[str, ...] | None = None,
    on_records_ready: Callable[[list[ProxyRecord]], Awaitable[None] | None] | None = None,
) -> DnsPreCheckResult:
    """
    مرحله ۲ (پشتیبانی کامل از Streaming موازی DNS کنار اسکن پراکسی):
    - رکوردهای دارای IP مستقیم یا کش‌شده بلافاصله از طریق on_records_ready به اسکنر تحویل داده می‌شوند.
    - هر دامنه به محض دریافت پاسخ DoH/UDP بدون معطلی برای دامنه‌های دیگر وارد پیش‌چک TCP / اسکن هسته می‌شود.
    """
    unique_domains, cache_hits = _apply_dns_cache_to_records(records, cached_dns)
    domain_to_records: dict[str, list[ProxyRecord]] = {}
    if on_records_ready is not None:
        immediate_recs: list[ProxyRecord] = []
        for rec in records:
            if rec.resolved_ip:
                immediate_recs.append(rec)
            else:
                domain_to_records.setdefault(rec.server_host.strip().lower().rstrip("."), []).append(rec)
        await _emit_dns_ready(on_records_ready, immediate_recs)

    total_domains = len(unique_domains)
    if total_domains == 0:
        return DnsPreCheckResult(
            passed_records=records, failures=[], unique_domains=0, resolved_domains=0,
            nxdomain_domains=0, ambiguous_domains=0, poisoned_detected=0,
            cache_hits=cache_hits, newly_resolved={},
        )

    dns_mode = (config.dns_mode or "doh").lower()
    use_doh = dns_mode in {"doh", "auto"}
    use_udp = dns_mode in {"udp", "auto"}
    proactor_cls = getattr(asyncio, "ProactorEventLoop", None)
    if use_udp and (not _HAS_AIODNS or (proactor_cls is not None and isinstance(asyncio.get_running_loop(), proactor_cls))):
        use_udp, use_doh = False, True

    doh_upstream = upstream if (upstream is not None and config.dns_use_upstream) else None
    doh_pools = _build_doh_pools(config, doh_upstream=doh_upstream, ssl_ctx=ssl_ctx, doh_endpoints_override=doh_endpoints_override) if use_doh else []
    udp_pool: list[tuple[str, Any, _AsyncRateLimiter]] = []
    if use_udp:
        try:
            for ns in config.dns_resolvers:
                udp_pool.append((ns, aiodns.DNSResolver(nameservers=[ns], timeout=config.dns_timeout_sec, tries=1), _AsyncRateLimiter(config.dns_qps_per_resolver)))
        except (NotImplementedError, RuntimeError, OSError, TypeError):
            for _, partial_res, _ in udp_pool:
                await _close_aiodns_resolver(partial_res)
            udp_pool.clear()
            if not doh_pools:
                doh_pools = _build_doh_pools(config, doh_upstream=doh_upstream, ssl_ctx=ssl_ctx, doh_endpoints_override=doh_endpoints_override)

    max_inflight = 240 if use_doh else min(1000, max(1, len(udp_pool)) * max(50, config.dns_qps_per_resolver))
    if doh_upstream is not None:
        max_inflight = min(max_inflight, max(32, config.upstream_concurrency))
    sem = asyncio.Semaphore(max_inflight)
    allow_aaaa_eff = bool(getattr(config, "enable_ipv6_dns_fallback", True)) and (doh_upstream is not None or detect_host_ipv6_capable())

    domain_outcomes: dict[str, tuple[str, tuple[str, ...], int, str]] = {}
    poisoned_domains: set[str] = set()
    resolved_count = nxdomain_count = ambiguous_count = poisoned_count = done_count = 0

    async def resolve_domain(idx: int, domain: str) -> None:
        nonlocal resolved_count, nxdomain_count, ambiguous_count, poisoned_count, done_count
        async with sem:
            dead_votes, last_reason, saw_poison = 0, "", False
            if doh_pools:
                st, ips, ttl_s, last_reason, dead_votes, saw_poison = await _resolve_domain_via_doh(
                    idx, domain, doh_pools, config, allow_aaaa=allow_aaaa_eff
                )
                if saw_poison:
                    poisoned_domains.add(domain)
                if st == "ok":
                    domain_outcomes[domain] = ("ok", ips, ttl_s, "")
                    resolved_count += 1
                elif st == "dead":
                    domain_outcomes[domain] = ("dead", (), 0, last_reason)
                    nxdomain_count += 1

            if domain not in domain_outcomes and udp_pool:
                st_u, ips_u, ttl_u, last_reason, saw_poison = await _resolve_domain_via_udp(
                    idx, domain, udp_pool, config,
                    dead_votes=dead_votes, last_reason=last_reason, saw_poison=saw_poison,
                    allow_aaaa=allow_aaaa_eff,
                )
                if saw_poison:
                    poisoned_domains.add(domain)
                if st_u == "ok":
                    domain_outcomes[domain] = ("ok", ips_u, ttl_u, "")
                    resolved_count += 1
                elif st_u == "dead":
                    domain_outcomes[domain] = ("dead", (), 0, last_reason)
                    nxdomain_count += 1

            if domain not in domain_outcomes:
                if saw_poison:
                    poisoned_count += 1
                domain_outcomes[domain] = ("ambiguous", (), 0, last_reason or "dns_ambiguous")
                ambiguous_count += 1

            done_count += 1
            if progress_callback is not None and (done_count <= 5 or done_count % 50 == 0 or done_count == total_domains):
                progress_callback(done_count, total_domains, resolved_count, nxdomain_count)
        await _apply_and_emit_domain_records(domain, domain_outcomes[domain], domain in poisoned_domains, domain_to_records, on_records_ready)

    worker_count = min(max(1, max_inflight), total_domains)
    domain_q: asyncio.Queue[tuple[int, str] | None] = asyncio.Queue(maxsize=worker_count * 4)

    async def _dns_producer() -> None:
        for i, d in enumerate(unique_domains):
            await domain_q.put((i, d))
        for _ in range(worker_count):
            await domain_q.put(None)

    async def _dns_worker() -> None:
        while True:
            item = await domain_q.get()
            if item is None:
                domain_q.task_done()
                return
            try:
                await resolve_domain(item[0], item[1])
            finally:
                domain_q.task_done()

    dns_tasks = [asyncio.create_task(_dns_producer()), *(asyncio.create_task(_dns_worker()) for _ in range(worker_count))]
    try:
        await gather_or_cancel(dns_tasks)
    finally:
        for p in doh_pools:
            await p.close_all()
        for _, u_res, _ in udp_pool:
            await _close_aiodns_resolver(u_res)

    return _assemble_dns_result(
        records, domain_outcomes, poisoned_domains,
        doh_upstream=doh_upstream, total_domains=total_domains,
        resolved_count=resolved_count, nxdomain_count=nxdomain_count,
        ambiguous_count=ambiguous_count, poisoned_count=poisoned_count,
        cache_hits=cache_hits,
    )
