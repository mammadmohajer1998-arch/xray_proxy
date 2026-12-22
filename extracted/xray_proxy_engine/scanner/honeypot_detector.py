"""Active Proxy Counter-Intelligence & Honeypot Farm Detector (v87).

Detects malicious logging proxies, NXDOMAIN hijacking/sinkholing traps, selective
censorship nodes, header-injection relays, and coordinated honeypot farms sharing
identical synthetic clock skew / sinkhole fingerprints — 100% client-side, zero paid APIs.
"""
from __future__ import annotations

import asyncio
import email.utils
import hashlib
import secrets
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import timezone
from typing import Any

from utils.net_socket import fast_close_writer, parse_http_status_and_headers

_SUSPICIOUS_PROXY_HDRS: frozenset[str] = frozenset(
    {"via", "x-forwarded-for", "x-real-ip", "forwarded", "x-cache-lookup", "x-squid-error", "x-tinyproxy"}
)


@dataclass(slots=True)
class ProbeSnapshot:
    ok: bool
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    latency_ms: float = 0.0
    error: str = ""


@dataclass(slots=True)
class HoneypotAuditReport:
    node_id: str
    exit_ipv4: str = ""
    trust_score: int = 100
    verdict: str = "Clean"  # Clean | Caution | Trap
    nxdomain_sinkholed: bool = False
    selective_censored: bool = False
    header_tampered: bool = False
    clock_skew_sec: float | None = None
    neutral_ms: float | None = None
    sensitive_ms: float | None = None
    sinkhole_signature: str = ""
    farm_cluster_id: str = ""
    farm_cluster_size: int = 0
    flags: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_http_date_clock_skew_sec(date_hdr: str, *, now_epoch: float | None = None) -> float | None:
    """محاسبه اختلاف ساعت هدر Date پاسخ HTTP با ساعت UTC واقعی (برای کشف پاسخ‌های جعلی/کش‌شده تله‌عسل)."""
    if not date_hdr or not date_hdr.strip():
        return None
    try:
        dt = email.utils.parsedate_to_datetime(date_hdr.strip())
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        srv_ts = dt.timestamp()
        cur = time.time() if now_epoch is None else float(now_epoch)
        return round(srv_ts - cur, 1)
    except Exception:
        return None


async def _raw_http_via_local_proxy(
    proxy_host: str,
    proxy_port: int,
    target_url: str,
    *,
    username: str = "",
    password: str = "",
    timeout_sec: float = 4.5,
) -> ProbeSnapshot:
    """ارسال درخواست HTTP مستقیم از طریق پراکسی محلی (پشتیبانی از HTTP proxy با Basic Auth)."""
    from urllib.parse import urlsplit
    from scanner.ip_prober import _make_basic_auth_header

    sp = urlsplit(target_url)
    host = sp.hostname or ""
    if not host:
        return ProbeSnapshot(ok=False, error="invalid_url")
    auth = _make_basic_auth_header(username, password) if username else ""
    req_lines = [
        f"GET {target_url} HTTP/1.1",
        f"Host: {host}",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Accept: */*",
        "Connection: close",
    ]
    if auth:
        req_lines.append(f"Proxy-Authorization: {auth}")
    req_b = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii", errors="ignore")

    t0 = time.perf_counter()
    deadline = t0 + max(0.5, float(timeout_sec))

    def _rem(cap: float | None = None) -> float:
        r = deadline - time.perf_counter()
        if r <= 0:
            raise asyncio.TimeoutError()
        return min(r, cap) if cap is not None else r

    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(proxy_host, int(proxy_port)), timeout=_rem())
        writer.write(req_b)
        await asyncio.wait_for(writer.drain(), timeout=_rem())
        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
        st, hdrs = parse_http_status_and_headers(raw_hdr)
        cl_raw = hdrs.get("content-length", "").strip()
        cl_val = int(cl_raw) if cl_raw.isdigit() else None
        if st in {204, 304} or cl_val == 0:
            body = b""
        elif cl_val is not None and cl_val > 0:
            want = min(cl_val, 8192)
            body = await asyncio.wait_for(reader.read(want), timeout=_rem(min(2.0, timeout_sec)))
        else:
            body = await asyncio.wait_for(reader.read(8192), timeout=_rem(min(2.0, timeout_sec)))
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return ProbeSnapshot(ok=True, status=st, headers=hdrs, body=body, latency_ms=ms)
    except Exception as exc:
        return ProbeSnapshot(ok=False, latency_ms=round((time.perf_counter() - t0) * 1000.0, 1), error=f"{type(exc).__name__}: {exc}")
    finally:
        fast_close_writer(writer, linger_zero=True)


async def audit_node_for_honeypot(
    node_id: str,
    *,
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 10819,
    username: str = "",
    password: str = "",
    exit_ipv4: str = "",
    timeout_sec: float = 4.5,
    probe_fn: Callable[[str], Awaitable[ProbeSnapshot]] | None = None,
    now_epoch: float | None = None,
) -> HoneypotAuditReport:
    """
    اجرای ۳ آزمون فعال ضداطلاعاتی روی یک پراکسی:
    1) تله NXDOMAIN Sinkhole (ارسال دامنه غیرموجود تصادفی `<rand>.nxcanary.invalid`)
    2) بررسی هدرهای تزریقی و انحراف ساعت سرور (`Date` Clock-Skew)
    3) مقایسه رفتار و تأخیر مقصد خنثی در برابر مقصد حساس (تشخیص سانسور انتخابی / DPI-Echo)
    """
    async def _do_probe(url: str) -> ProbeSnapshot:
        try:
            if probe_fn is not None:
                return await probe_fn(url)
            return await _raw_http_via_local_proxy(
                proxy_host, proxy_port, url, username=username, password=password, timeout_sec=timeout_sec
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return ProbeSnapshot(ok=False, error=f"{type(exc).__name__}: {exc}")

    canary_domain = f"chk-{secrets.token_hex(6)}.nxcanary.invalid"
    nx_url = f"http://{canary_domain}/"
    neutral_url = "http://cp.cloudflare.com/generate_204"
    sensitive_url = "http://www.gstatic.com/generate_204"

    nx_res, neu_res, sen_res = await asyncio.gather(
        _do_probe(nx_url),
        _do_probe(neutral_url),
        _do_probe(sensitive_url),
    )

    score = 100
    flags: list[str] = []
    nx_sinkholed = False
    sinkhole_sig = ""
    sel_censored = False
    hdr_tampered = False

    # 1) آزمون NXDOMAIN Sinkhole: دامنه .invalid هرگز نباید HTTP 200/301/302 یا بدنه HTML برگرداند!
    if nx_res.ok and nx_res.status in {200, 301, 302, 303, 307, 308}:
        nx_sinkholed = True
        score -= 48
        flags.append(f"NXDOMAIN_SINKHOLE:HTTP_{nx_res.status}")
        raw_sig = f"{nx_res.status}|{nx_res.headers.get('server', '')}|{nx_res.headers.get('location', '')}|{len(nx_res.body)}"
        sinkhole_sig = hashlib.sha256(raw_sig.encode("utf-8", errors="ignore")).hexdigest()[:12]
    elif nx_res.ok and nx_res.status == 403 and b"<html" in nx_res.body.lower()[:512]:
        nx_sinkholed = True
        score -= 32
        flags.append("NXDOMAIN_BLOCKPAGE_INJECTION")
        sinkhole_sig = hashlib.sha256(nx_res.body[:256]).hexdigest()[:12]

    # 2) بررسی هدرهای تزریقی و انحراف ساعت سرور
    combined_hdrs = {**neu_res.headers, **sen_res.headers}
    bad_hdrs = sorted(h for h in combined_hdrs if h.lower() in _SUSPICIOUS_PROXY_HDRS)
    if bad_hdrs:
        hdr_tampered = True
        score -= 22
        flags.append("HEADER_INJECTION:" + ",".join(bad_hdrs[:3]))

    date_hdr = next((v for k, v in neu_res.headers.items() if k.lower() == "date"), "")
    skew = compute_http_date_clock_skew_sec(date_hdr, now_epoch=now_epoch)
    if skew is not None and abs(skew) >= 300.0:
        score -= 14
        flags.append(f"CLOCK_SKEW:{int(skew)}s")

    # 3) آزمون سانسور انتخابی و تأخیر مشکوک (DPI-Echo Timing)
    neu_ok = neu_res.ok and neu_res.status in {200, 204}
    sen_ok = sen_res.ok and sen_res.status in {200, 204}
    if neu_ok and not sen_ok:
        sel_censored = True
        score -= 30
        flags.append(f"SELECTIVE_CENSORSHIP:{sen_res.status or sen_res.error[:24]}")
    elif neu_ok and sen_ok and neu_res.latency_ms > 0:
        if sen_res.latency_ms >= max(650.0, neu_res.latency_ms * 4.5):
            score -= 15
            flags.append(f"DPI_ECHO_DELAY:{int(neu_res.latency_ms)}ms_vs_{int(sen_res.latency_ms)}ms")

    score = max(0, min(100, score))
    verdict = "Trap" if (nx_sinkholed or score < 55) else ("Caution" if score < 80 else "Clean")

    return HoneypotAuditReport(
        node_id=node_id,
        exit_ipv4=exit_ipv4,
        trust_score=score,
        verdict=verdict,
        nxdomain_sinkholed=nx_sinkholed,
        selective_censored=sel_censored,
        header_tampered=hdr_tampered,
        clock_skew_sec=skew,
        neutral_ms=neu_res.latency_ms if neu_res.ok else None,
        sensitive_ms=sen_res.latency_ms if sen_res.ok else None,
        sinkhole_signature=sinkhole_sig,
        flags=flags,
        details={
            "canary_domain": canary_domain,
            "nx_status": nx_res.status,
            "neutral_status": neu_res.status,
            "sensitive_status": sen_res.status,
        },
    )


def cluster_honeypot_farms(
    reports: list[HoneypotAuditReport],
    *,
    min_cluster_size: int = 3,
) -> dict[str, list[str]]:
    """
    خوشه‌بندی خودکار مزارع تله‌عسل (Honeypot Farm Clustering):
    اگر ۳ یا چند نود ظاهراً مجزا امضای Sinkhole یکسان یا (انحراف ساعت غیرعادی یکسان + دستکاری هدر) داشته باشند،
    تمام آن‌ها به عنوان یک مزرعه هماهنگ علامت‌گذاری و جریمه می‌شوند.
    """
    buckets: dict[str, list[HoneypotAuditReport]] = defaultdict(list)
    for rep in reports:
        if rep.sinkhole_signature:
            buckets[f"sink:{rep.sinkhole_signature}"].append(rep)
        elif rep.header_tampered and rep.clock_skew_sec is not None and abs(rep.clock_skew_sec) >= 120.0:
            skew_bucket = int(round(rep.clock_skew_sec / 30.0) * 30)
            buckets[f"skew:{skew_bucket}:{','.join(rep.flags[:2])}"].append(rep)

    detected_farms: dict[str, list[str]] = {}
    for raw_k, members in buckets.items():
        if len(members) < max(2, int(min_cluster_size)):
            continue
        cid = "FARM-" + hashlib.sha256(raw_k.encode("utf-8")).hexdigest()[:8].upper()
        detected_farms[cid] = [m.node_id for m in members]
        for m in members:
            m.farm_cluster_id = cid
            m.farm_cluster_size = len(members)
            m.trust_score = max(0, min(m.trust_score - 25, 35))
            m.verdict = "Trap"
            tag = f"HONEYPOT_FARM_CLUSTER:{cid}({len(members)}x)"
            if tag not in m.flags:
                m.flags.append(tag)
    return detected_farms
