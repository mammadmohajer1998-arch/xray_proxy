from __future__ import annotations

import asyncio
import base64
import ipaddress
import random
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from utils import json_compat as orjson

from parsers.normalizer import safe_b64decode_text
from utils.cloudflare_ips import _CF_IPV4_CIDRS
from utils.async_helpers import gather_or_cancel
from utils.net_socket import get_shared_ssl_context, fast_close_writer


@dataclass(slots=True, frozen=True)
class CleanCfEndpoint:
    ip: str
    port: int = 443
    latency_ms: float = 0.0


def load_clean_cf_file(path: Path) -> list[CleanCfEndpoint]:
    """خواندن آی‌پی‌های تمیز کلودفلر از فایل متنی (فرمت ip یا ip:port در هر خط)."""
    if not path.exists():
        return []
    endpoints: list[CleanCfEndpoint] = []
    seen: set[tuple[str, int]] = set()
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip().split("#", 1)[0].strip()
        if not line:
            continue
        if ":" in line:
            ip_part, _, port_part = line.rpartition(":")
            try:
                port = int(port_part.strip())
            except ValueError:
                continue
        else:
            ip_part, port = line, 443
        try:
            ip_obj = ipaddress.ip_address(ip_part.strip())
            if not isinstance(ip_obj, ipaddress.IPv4Address) or not ip_obj.is_global or ip_obj.is_multicast:
                continue
        except ValueError:
            continue
        if not (1 <= port <= 65535):
            continue
        key = (str(ip_obj), port)
        if key not in seen:
            seen.add(key)
            endpoints.append(CleanCfEndpoint(ip=key[0], port=key[1], latency_ms=0.0))
    return endpoints


def _sample_cf_candidate_ips(sample_count: int, *, scan_mode: str = "normal") -> list[str]:
    """
    نمونه‌برداری هوشمند مبتنی بر ساب‌نت /24 از ۱۵ رنج رسمی IPv4 کلودفلر (الهام از SenPaiScanner/cfray):
    - quick: ۱ آی‌پی از هر /24 منتخب (کمترین تعداد پکت، فوق‌سریع)
    - normal: ۲ آی‌پی متنوع از هر /24 منتخب
    - full: ۳ آی‌پی از هر /24 منتخب با پوشش گسترده‌تر
    """
    mode = (scan_mode or "normal").strip().lower()
    ips_per_24 = 1 if mode == "quick" else (3 if mode == "full" else 2)
    eff_target = max(15, int(sample_count * (0.6 if mode == "quick" else (1.5 if mode == "full" else 1.0))))

    ordered_cidrs = list(_IRAN_PRIORITY_CF_CIDRS) + [c for c in _CF_IPV4_CIDRS if c not in _IRAN_PRIORITY_CF_CIDRS]
    networks = [ipaddress.IPv4Network(c) for c in ordered_cidrs]
    denom = max(1, len(networks) * ips_per_24)
    per_net_blocks = max(1, (eff_target + denom - 1) // denom)
    picked: list[str] = []
    seen: set[str] = set()
    rng = random.Random()

    for net in networks:
        total_24 = max(1, int(net.num_addresses) // 256)
        block_indices = rng.sample(range(total_24), k=min(total_24, per_net_blocks))
        base_int = int(net.network_address)
        for blk_idx in block_indices:
            blk_base = base_int + blk_idx * 256
            hosts = rng.sample(range(1, 255), k=min(ips_per_24, 254))
            for host_oct in hosts:
                cand = str(ipaddress.IPv4Address(blk_base + host_oct))
                if cand not in seen:
                    seen.add(cand)
                    picked.append(cand)
                    if len(picked) >= eff_target:
                        break
            if len(picked) >= eff_target:
                break
        if len(picked) >= eff_target:
            break

    rng.shuffle(picked)
    return picked[:eff_target]


# رنج‌های کلودفلر با نرخ عبور بالاتر در اینترنت ایران (اولویت نمونه‌برداری — v83)
_IRAN_PRIORITY_CF_CIDRS: tuple[str, ...] = (
    "188.114.96.0/20",
    "162.159.192.0/20",
    "172.64.0.0/13",
    "104.16.0.0/13",
)
_CF_ALT_TLS_PORTS: tuple[int, ...] = (8443, 2053, 2083, 2087, 2096)


async def _verify_cf_payload_transfer(
    ip: str,
    port: int,
    ssl_ctx: ssl.SSLContext,
    *,
    payload_bytes: int = 32768,
    timeout: float = 3.5,
) -> bool:
    """تایید مرحله دوم IP تمیز کلودفلر: عبور واقعی ۳۲KB داده بدون برش DPI میانه بدنه (v83)."""
    writer: asyncio.StreamWriter | None = None
    deadline = time.perf_counter() + max(0.8, float(timeout))

    def _rem(cap: float | None = None) -> float:
        r = deadline - time.perf_counter()
        if r <= 0:
            raise asyncio.TimeoutError()
        return min(r, cap) if cap is not None else r

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname="speed.cloudflare.com"),
            timeout=_rem(2.2),
        )
        req = (
            f"GET /__down?bytes={int(payload_bytes)} HTTP/1.1\r\n"
            f"Host: speed.cloudflare.com\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_rem())
        hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
        first_parts = hdr.split(b"\r\n", 1)[0].split(b" ", 2)
        if len(first_parts) < 2 or first_parts[1] not in {b"200", b"206"}:
            return False
        got = 0
        while got < payload_bytes:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(8192), timeout=min(rem, 1.8))
            if not chunk:
                break
            got += len(chunk)
        return got >= payload_bytes
    except Exception:
        return False
    finally:
        fast_close_writer(writer, linger_zero=True)


async def _probe_cf_edge_ip(
    ip: str,
    port: int,
    ssl_ctx: ssl.SSLContext,
    timeout: float,
    *,
    sni_host: str = "www.cloudflare.com",
    verify_payload_bytes: int = 0,
) -> CleanCfEndpoint | None:
    """
    تست واقعی و آگاه از کانفیگ روی لبه کلودفلر (الهام از cfray/SenPaiScanner):
    اتصال TCP + هندشیک TLS با SNI کلودفلر یا SNI واقعی کانفیگ کاربر + دریافت پاسخ از /cdn-cgi/trace.
    """
    eff_sni = (sni_host or "www.cloudflare.com").strip() or "www.cloudflare.com"
    writer: asyncio.StreamWriter | None = None
    t0 = time.perf_counter()
    deadline = t0 + max(0.5, float(timeout))

    def _rem() -> float:
        r = deadline - time.perf_counter()
        if r <= 0:
            raise asyncio.TimeoutError()
        return r

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ip,
                port,
                ssl=ssl_ctx,
                server_hostname=eff_sni,
            ),
            timeout=_rem(),
        )
        req = (
            f"GET /cdn-cgi/trace HTTP/1.1\r\n"
            f"Host: {eff_sni}\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_rem())
        buf = bytearray()
        while len(buf) < 4096:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(2048), timeout=rem)
            if not chunk:
                break
            buf.extend(chunk)
            if b"colo=" in buf:
                break
        raw = bytes(buf)
        st_parts = raw.split(b"\r\n", 1)[0].split(b" ", 2)
        if len(st_parts) >= 2 and st_parts[1] == b"200" and b"colo=" in raw:
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if verify_payload_bytes > 0:
                fast_close_writer(writer, linger_zero=True)
                writer = None
                if not await _verify_cf_payload_transfer(
                    ip, port, ssl_ctx, payload_bytes=verify_payload_bytes, timeout=max(2.5, timeout + 1.0)
                ):
                    return None
            return CleanCfEndpoint(ip=ip, port=port, latency_ms=ms)
    except Exception:
        return None
    finally:
        fast_close_writer(writer, linger_zero=True)
    return None


async def find_clean_cloudflare_ips(
    *,
    clean_ip_file: Path,
    target_count: int = 8,
    sample_size: int = 120,
    concurrency: int = 40,
    timeout_sec: float = 2.5,
    include_alt_port_8443: bool = True,
    scan_mode: str = "normal",
    sni_host: str = "www.cloudflare.com",
    verify_payload_bytes: int = 0,
) -> list[CleanCfEndpoint]:
    """
    یافتن سریع‌ترین آی‌پی‌های تمیز کلودفلر روی اینترنت فعلی کاربر (ایران):
    1) اگر فایل clean_cf_ips.txt وجود داشته باشد، آی‌پی‌های آن را سریع راستی‌آزمایی می‌کند.
    2) در غیر این صورت نمونه‌ای از رنج‌های رسمی کلودفلر (پورت 443 و در صورت نیاز 8443) را تست می‌کند.
    """
    ssl_ctx = get_shared_ssl_context()
    file_candidates = load_clean_cf_file(clean_ip_file)
    candidates: list[tuple[str, int]] = []

    if file_candidates:
        candidates.extend((c.ip, c.port) for c in file_candidates[: max(target_count * 4, 40)])
    else:
        sampled_ips = _sample_cf_candidate_ips(sample_size, scan_mode=scan_mode)
        candidates.extend((ip, 443) for ip in sampled_ips)
        if include_alt_port_8443:
            alt_n = max(20, sample_size // 3)
            for idx_a, ip in enumerate(sampled_ips[:alt_n]):
                candidates.append((ip, _CF_ALT_TLS_PORTS[idx_a % len(_CF_ALT_TLS_PORTS)]))

    sem = asyncio.Semaphore(max(8, concurrency))
    found: list[CleanCfEndpoint] = []

    async def _one(ip: str, port: int) -> None:
        if len(found) >= target_count * 2:
            return
        async with sem:
            if len(found) >= target_count * 2:
                return
            if verify_payload_bytes > 0 or sni_host != "www.cloudflare.com":
                res = await _probe_cf_edge_ip(
                    ip, port, ssl_ctx, timeout_sec, sni_host=sni_host, verify_payload_bytes=verify_payload_bytes
                )
            else:
                res = await _probe_cf_edge_ip(ip, port, ssl_ctx, timeout_sec)
            if res is not None:
                found.append(res)

    tasks = [asyncio.create_task(_one(ip, p)) for ip, p in candidates]
    await gather_or_cancel(tasks)
    found.sort(key=lambda e: e.latency_ms)
    # تنوع‌بخشی /24 روی آی‌پی‌های تمیز کلودفلر (v85): جلوگیری از افت هم‌زمان همه نودها هنگام مسدودسازی یک ساب‌نت /24
    diverse: list[CleanCfEndpoint] = []
    used_24: set[str] = set()
    used_ep: set[tuple[str, int]] = set()
    for ep in found:
        if len(diverse) >= target_count:
            break
        parts = ep.ip.split('.')
        k24 = f'{parts[0]}.{parts[1]}.{parts[2]}' if len(parts) == 4 else ep.ip
        if k24 in used_24 or (ep.ip, ep.port) in used_ep:
            continue
        used_24.add(k24)
        used_ep.add((ep.ip, ep.port))
        diverse.append(ep)
    for ep in found:
        if len(diverse) >= target_count:
            break
        if (ep.ip, ep.port) not in used_ep:
            used_ep.add((ep.ip, ep.port))
            diverse.append(ep)
    return diverse


def build_revived_uri(raw_uri: str, new_ip: str, new_port: int | None = None) -> str:
    """
    تولید لینک جدید و آماده استفاده (revived_uri) با جایگزینی IP تمیز کلودفلر
    و حفظ دقیق SNI، هدر Host، UUID/Password و Remark اصلی.
    """
    low = raw_uri.lower()
    if low.startswith("vmess://"):
        body = raw_uri[8:].strip()
        if "@" not in body or body.startswith("ey"):
            b64_part, _, frag_part = body.partition("#")
            try:
                data = orjson.loads(safe_b64decode_text(b64_part))
                if isinstance(data, dict):
                    orig_add = str(data.get("add") or "").strip()
                    if orig_add and not data.get("sni"):
                        data["sni"] = str(data.get("host") or orig_add)
                    if orig_add and not data.get("host"):
                        data["host"] = orig_add
                    data["add"] = new_ip
                    if new_port is not None:
                        data["port"] = new_port
                    encoded = base64.b64encode(orjson.dumps(data)).decode("ascii")
                    return f"vmess://{encoded}" + (f"#{frag_part}" if frag_part else "")
            except Exception:
                return raw_uri

    # فرمت استاندارد URI (vless://, trojan://, vmess://uuid@host:port)
    try:
        parsed = urlsplit(raw_uri)
        host = parsed.hostname or ""
        port = new_port if new_port is not None else parsed.port
        if not host:
            return raw_uri
        userinfo = ""
        if parsed.username is not None:
            userinfo = parsed.username
            if parsed.password is not None:
                userinfo = f"{userinfo}:{parsed.password}"
            userinfo += "@"
        # باگ پنهان رفع‌شده: اگر لینک استاندارد دامنه داشت ولی پارامتر صریح sni/host نداشت،
        # پس از جایگزینی آدرس سرور با IP، باید دامنه اصلی به صورت صریح در sni= و host= حفظ شود!
        is_domain_host = False
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            is_domain_host = True

        new_query = parsed.query
        q_parts = [p for p in parsed.query.split("&") if p] if parsed.query else []
        q_kv = {p.partition("=")[0].strip().lower(): p.partition("=")[2].strip() for p in q_parts}
        scheme_low = parsed.scheme.lower()
        sec_val = q_kv.get("security", "").lower()
        # رفع BUG-M2 و BUG-C1: تزریق sni= صرفاً برای اتصالات TLS/REALITY (نه security=none) و استفاده از host= در لینک‌های IP-based
        is_tls_like = (
            scheme_low in {"trojan", "hysteria2", "hy2", "tuic", "anytls", "https", "naive", "naive+https", "naive+quic"}
            or sec_val in {"tls", "reality", "xtls"}
        )
        if is_tls_like and "sni" not in q_kv and "servername" not in q_kv and "peer" not in q_kv:
            sni_fallback = q_kv.get("host", "").split(",")[0].strip() or (host if is_domain_host else "")
            if sni_fallback:
                q_parts.append(f"sni={sni_fallback}")
        if is_domain_host and scheme_low in {"vless", "vmess", "trojan"}:
            tr_val = q_kv.get("type", "").lower()
            if tr_val in {"ws", "websocket", "httpupgrade", "xhttp", "splithttp", "h2", "http"} and "host" not in q_kv:
                q_parts.append(f"host={host}")
        new_query = "&".join(q_parts)

        new_host_fmt = f"[{new_ip}]" if ":" in new_ip else new_ip
        new_netloc = f"{userinfo}{new_host_fmt}" + (f":{port}" if port else "")
        return urlunsplit((parsed.scheme, new_netloc, parsed.path, new_query, parsed.fragment))
    except Exception:
        return raw_uri


def inject_pcs_to_uri(uri: str, cert_sha256: str) -> str:
    """
    افزودن پارامتر pcs=<sha256> و حذف allowInsecure/insecure از لینک پراکسی (رفع A1):
    تا لینک خروجی برای Xray-core v26+ دقیقاً مطابق تنظیمات Pin‌شده تست باشد.
    """
    if not uri or not cert_sha256:
        return uri
    low = uri.lower()
    if low.startswith("vmess://"):
        body = uri[8:].strip()
        if "@" not in body or body.startswith("ey"):
            # فرمت JSON قدیمی VMess فیلد استاندارد pcs ندارد؛ همان لینک را برمی‌گردانیم
            return uri
    try:
        parsed = urlsplit(uri)
        q_parts: list[str] = []
        if parsed.query:
            for item in parsed.query.split("&"):
                if not item:
                    continue
                k = item.partition("=")[0].strip().lower()
                if k in {"allowinsecure", "insecure", "pcs", "pinnedpeercertsha256"}:
                    continue
                q_parts.append(item)
        q_parts.append(f"pcs={cert_sha256.strip()}")
        new_query = "&".join(q_parts)
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))
    except Exception:
        return uri
