"""Multi-CDN Clean-IP Discovery & Revival Engine (v85).

Extends Clean-IP discovery beyond Cloudflare to major reverse-proxy CDNs:
Fastly, Gcore, CloudFront, ArvanCloud, and BunnyCDN.
Discovers reachable low-latency edge IPv4 endpoints per CDN using stratified /24
sampling + real TCP+TLS handshake probing, and assigns clean edge IPs to CDN proxies
while preserving original SNI and Host headers.
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from models.schemas import ProxyRecord, TransportLayer
from utils import json_compat as orjson
from utils.cdn_detector import (
    CF_CLEAN_ELIGIBLE_PROTOCOLS,
    CF_CLEAN_ELIGIBLE_TRANSPORTS,
    annotate_cdn_on_proxy_record,
)
from utils.cf_cleaner import build_revived_uri
from utils.io_helpers import atomic_write_bytes
from utils.net_socket import fast_close_writer

SUPPORTED_MULTI_CDNS: tuple[str, ...] = (
    "Fastly",
    "Gcore",
    "CloudFront",
    "ArvanCloud",
    "BunnyCDN",
)

# رنج‌های رسمی و منتخب لبه برای هر CDN + SNI و پورت پیش‌فرض تست TLS
MULTI_CDN_PROFILES: dict[str, dict[str, Any]] = {
    "Fastly": {
        "cidrs": (
            "151.101.0.0/16",
            "146.75.0.0/17",
            "199.232.0.0/16",
            "23.235.32.0/20",
            "167.82.0.0/17",
            "104.156.80.0/20",
        ),
        "probe_sni": "fastly.net",
        "ports": (443,),
    },
    "Gcore": {
        "cidrs": (
            "92.223.64.0/18",
            "92.38.128.0/17",
            "5.188.0.0/16",
            "195.181.160.0/19",
            "2.56.192.0/22",
        ),
        "probe_sni": "gcore.com",
        "ports": (443,),
    },
    "CloudFront": {
        "cidrs": (
            "13.32.0.0/15",
            "13.224.0.0/14",
            "18.64.0.0/14",
            "52.84.0.0/15",
            "54.192.0.0/16",
            "65.8.0.0/16",
            "99.84.0.0/16",
            "108.138.0.0/15",
            "143.204.0.0/16",
        ),
        "probe_sni": "d111111abcdef8.cloudfront.net",
        "ports": (443,),
    },
    "ArvanCloud": {
        "cidrs": (
            "185.143.232.0/22",
            "185.215.232.0/22",
            "94.101.182.0/27",
            "37.32.16.0/25",
            "92.114.16.80/28",
        ),
        "probe_sni": "arvancloud.ir",
        "ports": (443,),
    },
    "BunnyCDN": {
        "cidrs": (
            "89.187.160.0/19",
            "185.93.0.0/22",
            "195.181.170.0/23",
            "169.150.196.0/22",
        ),
        "probe_sni": "bunny.net",
        "ports": (443,),
    },
}


@dataclass(frozen=True, slots=True)
class CleanCdnEndpoint:
    cdn_type: str
    ip: str
    port: int
    latency_ms: float
    tls_ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "cdn_type": self.cdn_type,
            "ip": self.ip,
            "port": self.port,
            "latency_ms": round(float(self.latency_ms), 1),
            "tls_ok": bool(self.tls_ok),
        }


def is_multi_cdn_revivable(rec: ProxyRecord) -> tuple[bool, str]:
    """بررسی اینکه آیا پراکسی پشت یکی از CDNهای غیرکلودفلر پشتیبانی‌شده و قابل جایگزینی با IP تمیز است."""
    if rec.security == "reality":
        return False, ""
    if rec.transport_layer != TransportLayer.TCP:
        return False, ""
    if rec.protocol not in CF_CLEAN_ELIGIBLE_PROTOCOLS or rec.transport not in CF_CLEAN_ELIGIBLE_TRANSPORTS:
        return False, ""
    cls = annotate_cdn_on_proxy_record(rec)
    if cls.is_cdn and cls.cdn_type in MULTI_CDN_PROFILES:
        return True, cls.cdn_type
    return False, ""


def sample_cdn_candidate_ips(cdn_type: str, sample_size: int = 36, *, seed: int | None = None) -> list[str]:
    """نمونه‌برداری طبقه‌بندی‌شده از رنج‌های رسمی یک CDN بدون تکرار ساب‌نت /24."""
    prof = MULTI_CDN_PROFILES.get(cdn_type)
    if not prof:
        return []
    rng = random.Random(seed)
    cidrs: tuple[str, ...] = prof["cidrs"]
    nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    out: list[str] = []
    seen_ips: set[str] = set()
    seen_24: set[tuple[int, int, int]] = set()
    target = max(1, int(sample_size))
    max_attempts = target * 8

    for attempt in range(max_attempts):
        if len(out) >= target:
            break
        net = nets[attempt % len(nets)]
        n_hosts = max(1, net.num_addresses - 2)
        if net.prefixlen >= 31:
            ip_obj = net.network_address
        else:
            offset = rng.randint(1, n_hosts)
            ip_obj = ipaddress.IPv4Address(int(net.network_address) + offset)
        ip_str = str(ip_obj)
        if ip_str in seen_ips:
            continue
        octs = ip_obj.packed
        key24 = (octs[0], octs[1], octs[2])
        if key24 in seen_24 and attempt < target * 4:
            continue
        seen_24.add(key24)
        seen_ips.add(ip_str)
        out.append(ip_str)
    return out


_UNVERIFIED_CDN_TLS_CTX: ssl.SSLContext | None = None


def _make_unverified_tls_ctx() -> ssl.SSLContext:
    global _UNVERIFIED_CDN_TLS_CTX
    if _UNVERIFIED_CDN_TLS_CTX is None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass
        _UNVERIFIED_CDN_TLS_CTX = ctx
    return _UNVERIFIED_CDN_TLS_CTX


async def probe_cdn_edge_ip(
    cdn_type: str,
    ip: str,
    port: int,
    *,
    probe_sni: str = "",
    timeout_sec: float = 2.5,
) -> CleanCdnEndpoint | None:
    """تست واقعی TCP+TLS Handshake روی یک آی‌پی لبه CDN (با اندازه‌گیری دقیق RTT)."""
    sni = (probe_sni or (MULTI_CDN_PROFILES.get(cdn_type) or {}).get("probe_sni") or ip).strip()
    ssl_ctx = _make_unverified_tls_ctx()
    t0 = time.perf_counter()
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, int(port), ssl=ssl_ctx, server_hostname=sni),
            timeout=timeout_sec,
        )
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return CleanCdnEndpoint(cdn_type=cdn_type, ip=ip, port=int(port), latency_ms=rtt_ms, tls_ok=True)
    except Exception:
        return None
    finally:
        if writer is not None:
            fast_close_writer(writer, linger_zero=True)


def load_clean_cdn_file(path: Path | None) -> dict[str, list[CleanCdnEndpoint]]:
    """خواندن آی‌پی‌های تمیز CDN ذخیره‌شده از فایل JSON (اختیاری)."""
    if path is None or not path.is_file():
        return {}
    try:
        raw = orjson.loads(path.read_bytes())
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, list[CleanCdnEndpoint]] = {}
    for cdn_k, items in raw.items():
        if cdn_k not in MULTI_CDN_PROFILES or not isinstance(items, list):
            continue
        eps: list[CleanCdnEndpoint] = []
        for it in items:
            if isinstance(it, dict) and it.get("ip"):
                try:
                    ipaddress.ip_address(str(it["ip"]).strip())
                    eps.append(
                        CleanCdnEndpoint(
                            cdn_type=cdn_k,
                            ip=str(it["ip"]).strip(),
                            port=max(1, min(65535, int(it.get("port") or 443))),
                            latency_ms=float(it.get("latency_ms") or 100.0),
                        )
                    )
                except ValueError:
                    continue
        if eps:
            out[cdn_k] = eps
    return out


async def find_clean_cdn_endpoints(
    cdn_type: str,
    *,
    target_count: int = 6,
    sample_size: int = 36,
    timeout_sec: float = 2.5,
    concurrency: int = 24,
    preset_ips: list[str] | None = None,
) -> list[CleanCdnEndpoint]:
    """کشف موازی سریع‌ترین آی‌پی‌های تمیز لبه برای یک CDN مشخص."""
    prof = MULTI_CDN_PROFILES.get(cdn_type)
    if not prof:
        return []
    candidates = list(preset_ips) if preset_ips else sample_cdn_candidate_ips(cdn_type, sample_size=sample_size)
    if not candidates:
        return []
    port = int(prof["ports"][0])
    sni = str(prof["probe_sni"])
    sem = asyncio.Semaphore(max(2, min(64, int(concurrency))))
    found: list[CleanCdnEndpoint] = []

    async def _one(ip_s: str) -> None:
        if len(found) >= target_count * 2:
            return
        async with sem:
            if len(found) >= target_count * 2:
                return
            ep = await probe_cdn_edge_ip(cdn_type, ip_s, port, probe_sni=sni, timeout_sec=timeout_sec)
            if ep is not None:
                found.append(ep)

    tasks = [asyncio.create_task(_one(ip_s)) for ip_s in candidates]
    await asyncio.gather(*tasks, return_exceptions=True)
    found.sort(key=lambda e: e.latency_ms)
    return found[: max(1, int(target_count))]


async def find_clean_multi_cdn_endpoints(
    cdn_types: list[str] | tuple[str, ...] | set[str],
    *,
    target_count_per_cdn: int = 6,
    sample_size_per_cdn: int = 32,
    timeout_sec: float = 2.5,
    cache_file: Path | None = None,
) -> dict[str, list[CleanCdnEndpoint]]:
    """کشف موازی آی‌پی‌های تمیز برای چند CDN هم‌زمان (فقط CDNهایی که در ورودی واقعاً وجود دارند)."""
    wanted = [c for c in dict.fromkeys(cdn_types) if c in MULTI_CDN_PROFILES]
    if not wanted:
        return {}
    cached = load_clean_cdn_file(cache_file)
    result: dict[str, list[CleanCdnEndpoint]] = {}
    to_scan: list[str] = []
    for c in wanted:
        if cached.get(c):
            result[c] = cached[c][:target_count_per_cdn]
        else:
            to_scan.append(c)

    if to_scan:
        coros = [
            find_clean_cdn_endpoints(
                c,
                target_count=target_count_per_cdn,
                sample_size=sample_size_per_cdn,
                timeout_sec=timeout_sec,
            )
            for c in to_scan
        ]
        scanned = await asyncio.gather(*coros, return_exceptions=True)
        for c, res in zip(to_scan, scanned):
            if isinstance(res, list) and res:
                result[c] = res

    if cache_file is not None and result:
        try:
            payload = {k: [e.to_dict() for e in v] for k, v in result.items()}
            atomic_write_bytes(cache_file, orjson.dumps(payload, option=orjson.OPT_INDENT_2), fsync=False)
        except OSError:
            pass
    return result


def collect_needed_non_cf_cdns(records: list[ProxyRecord]) -> list[str]:
    """استخراج لیست یکتای CDNهای غیرکلودفلر موجود در ورودی برای جلوگیری از اسکن بی‌مورد."""
    needed: list[str] = []
    seen: set[str] = set()
    for rec in records:
        ok, cdn_t = is_multi_cdn_revivable(rec)
        if ok and cdn_t not in seen:
            seen.add(cdn_t)
            needed.append(cdn_t)
    return needed


def apply_clean_cdn_ip_to_records(
    records: list[ProxyRecord],
    endpoints_by_cdn: dict[str, list[CleanCdnEndpoint]],
    *,
    counters: dict[str, int] | None = None,
) -> int:
    """جایگزینی آی‌پی لبه تمیز برای پراکسی‌های Fastly/Gcore/CloudFront/ArvanCloud/BunnyCDN با حفظ کامل SNI/Host."""
    if not records or not endpoints_by_cdn:
        return 0
    rr = counters if counters is not None else {}
    applied = 0
    for rec in records:
        ok, cdn_t = is_multi_cdn_revivable(rec)
        if not ok:
            continue
        eps = endpoints_by_cdn.get(cdn_t)
        if not eps:
            continue
        if rec.runtime_address_override is not None:
            continue
        idx = rr.get(cdn_t, 0) % len(eps)
        rr[cdn_t] = rr.get(cdn_t, 0) + 1
        ep = eps[idx]
        use_port = ep.port if rec.security == "tls" else None
        rec.runtime_address_override = (ep.ip, use_port)
        rec.revived_uri = build_revived_uri(rec.raw_uri, ep.ip, new_port=use_port)
        rec.dpi_profile = f"clean_cdn:{cdn_t}:{ep.ip}:{use_port or rec.server_port}"
        applied += 1
    return applied
