from __future__ import annotations

from config import ENGINE_USER_AGENT

import asyncio
import ipaddress
import os
import socket
import ssl
import struct
import zlib
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

if TYPE_CHECKING:
    from utils.upstream import UpstreamProxy

# ساختار SO_LINGER(1, 0): در ویندوز دو unsigned short (4 بایت) و در POSIX دو int (8 بایت)
_LINGER_ZERO = struct.pack("HH" if os.name == "nt" else "ii", 1, 0)
SUPPORTS_START_TLS = hasattr(asyncio.AbstractEventLoop, "start_tls")
_SHARED_SSL_CTX: ssl.SSLContext | None = None


def create_ssl_context(*, alpn_protocols: list[str] | tuple[str, ...] | None = None) -> ssl.SSLContext:
    """ساخت SSLContext استاندارد با بارگذاری خودکار CA Bundle اندروید/Termux و سازگاری پایتون ۳.۱۳/۳.۱۴."""
    ctx = ssl.create_default_context()
    try:
        ca_count = int(ctx.cert_store_stats().get("x509_ca", 0))
    except Exception:
        ca_count = 1
    if ca_count == 0:
        ca_candidates: list[str] = []
        prefix = os.environ.get("PREFIX", "").strip()
        if prefix:
            ca_candidates.append(os.path.join(prefix, "etc", "tls", "cert.pem"))
        ca_candidates.extend(
            [
                "/data/data/com.termux/files/usr/etc/tls/cert.pem",
                "/etc/ssl/certs/ca-certificates.crt",
            ]
        )
        try:
            import certifi  # type: ignore[import-not-found]
            ca_candidates.insert(0, certifi.where())
        except ImportError:
            pass
        for ca_file in ca_candidates:
            if os.path.isfile(ca_file):
                try:
                    ctx.load_verify_locations(cafile=ca_file)
                    break
                except Exception:
                    continue
        else:
            # اندروید ۱۴/۱۵/۱۶ مخزن گواهی ریشه را به Conscrypt APEX منتقل کرده‌اند
            for ca_dir in ("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"):
                if os.path.isdir(ca_dir):
                    try:
                        ctx.load_verify_locations(capath=ca_dir)
                        break
                    except Exception:
                        continue
        # پایتون ۳.۱۳/۳.۱۴ به‌طور پیش‌فرض VERIFY_X509_STRICT را فعال می‌کند که روی برخی CAهای سیستمی اندروید/Termux خطای کاذب می‌دهد
        strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
        if strict_flag:
            try:
                ctx.verify_flags &= ~strict_flag
            except Exception:
                pass
    if alpn_protocols:
        try:
            ctx.set_alpn_protocols(list(alpn_protocols))
        except Exception:
            pass
    return ctx


def get_shared_ssl_context() -> ssl.SSLContext:
    """کش یک‌باره SSLContext مشترک با بارگذاری خودکار CA Bundle روی Android/Termux در صورت خالی بودن مخزن گواهی."""
    global _SHARED_SSL_CTX
    if _SHARED_SSL_CTX is None:
        _SHARED_SSL_CTX = create_ssl_context()
    return _SHARED_SSL_CTX

_DEFAULT_HOST_IP_URLS: tuple[str, ...] = (
    "http://1.1.1.1/cdn-cgi/trace",
    "http://api.ipify.org",
    "http://ipv4.icanhazip.com",
    "http://www.cloudflare.com/cdn-cgi/trace",
    "http://checkip.amazonaws.com",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://api64.ipify.org",
)


def set_tcp_nodelay(transport: asyncio.BaseTransport | None) -> None:
    """فعال‌سازی TCP_NODELAY روی سوکت‌های محلی به هسته‌ها برای حذف تأخیر الگوریتم Nagle."""
    if transport is None:
        return
    try:
        sock = transport.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def fast_close_transport(transport: asyncio.BaseTransport | None, linger_zero: bool = True) -> None:
    """بستن فوری Transport سطح پایین با SO_LINGER(1, 0) بدون انباشت TIME_WAIT در ویندوز."""
    if transport is None:
        return
    try:
        if linger_zero:
            sock = transport.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER_ZERO)
                except OSError:
                    pass
        if isinstance(transport, asyncio.WriteTransport):
            transport.abort()
        else:
            transport.close()
    except Exception:
        pass


def fast_close_writer(writer: asyncio.StreamWriter | None, linger_zero: bool = True) -> None:
    """بستن فوری StreamWriter با SO_LINGER(1, 0)."""
    if writer is None:
        return
    try:
        if linger_zero:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER_ZERO)
                except OSError:
                    pass
        writer.close()
    except Exception:
        pass


def decode_chunked_body(raw_body: bytes) -> tuple[bytes, bool]:
    """دیکد استاندارد Transfer-Encoding: chunked برای جلوگیری از شکستن IP بین قطعات."""
    out = bytearray()
    pos = 0
    n = len(raw_body)
    while pos < n:
        crlf = raw_body.find(b"\r\n", pos)
        if crlf == -1:
            return bytes(out), False
        size_line = raw_body[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return bytes(out), False
        pos = crlf + 2
        if chunk_size == 0:
            return bytes(out), True
        if pos + chunk_size + 2 > n:
            return bytes(out), False
        out.extend(raw_body[pos : pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out), False


def count_chunked_payload_bytes(raw_body: bytes | bytearray) -> int:
    """شمارش دقیق و کم‌هزینه بایت‌های واقعی دریافت‌شده در بدنه chunked از جمله قطعه ناتمام جاری (رفع BUG-01)."""
    total = 0
    pos = 0
    n = len(raw_body)
    while pos < n:
        crlf = raw_body.find(b"\r\n", pos)
        if crlf == -1:
            return total
        size_line = bytes(raw_body[pos:crlf]).split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return total
        pos = crlf + 2
        if chunk_size == 0:
            return total
        avail = n - pos
        if avail <= 0:
            return total
        if avail < chunk_size + 2:
            return total + min(chunk_size, avail)
        total += chunk_size
        pos += chunk_size + 2
    return total


def extract_valid_ip(text: str) -> str | None:
    """استخراج و اعتبارسنجی دقیق IP عمومی (IPv4 یا IPv6) برای گارد ضدنشت میزبان."""
    stripped = text.strip()
    if not stripped:
        return None
    candidate = stripped.splitlines()[0].strip()
    if not candidate or len(candidate) > 64:
        return None
    try:
        ip_obj = ipaddress.ip_address(candidate)
        if ip_obj.is_global and not ip_obj.is_multicast:
            return str(ip_obj)
    except ValueError:
        return None
    return None


def extract_valid_ipv6(text: str) -> str | None:
    """استخراج و اعتبارسنجی دقیق IPv6 عمومی (Global) جهت جلوگیری از پذیرش IP خصوصی/CGNAT به جای IPv6 (رفع N-13)."""
    stripped = text.strip()
    if not stripped:
        return None
    candidate = stripped.splitlines()[0].strip()
    if not candidate or len(candidate) > 64:
        return None
    try:
        ip_obj = ipaddress.ip_address(candidate)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.is_global and not ip_obj.is_multicast:
            return str(ip_obj)
    except ValueError:
        return None
    return None


def extract_valid_ipv4(text: str) -> str | None:
    """استخراج و اعتبارسنجی دقیق IPv4 عمومی (رد کردن HTML خطا یا IP خصوصی)."""
    stripped = text.strip()
    if not stripped:
        return None
    candidate = stripped.splitlines()[0].strip()
    if not candidate or len(candidate) > 45:
        return None
    try:
        ip_obj = ipaddress.ip_address(candidate)
        # رفع BUG-V31-01: در پایتون 224.0.0.0/4 دارای is_global=True است و باید صریحاً رد شود
        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj.is_global and not ip_obj.is_multicast:
            return str(ip_obj)
    except ValueError:
        return None
    return None


def parse_cf_trace(body: str) -> tuple[str, str, str]:
    """پارس خروجی کلید=مقدار اندپوینت cdn-cgi/trace -> (ip, country_code, colo)."""
    ip_val = ""
    loc_val = ""
    colo_val = ""
    for line in body.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "ip":
            ip_val = v
        elif k == "loc":
            loc_val = v
        elif k == "colo":
            colo_val = v
    return ip_val, loc_val, colo_val


async def _fetch_ip_url(
    url: str,
    timeout: float,
    upstream: UpstreamProxy | None = None,
) -> str | None:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    is_https = parsed.scheme == "https"
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    writer: asyncio.StreamWriter | None = None
    try:
        if upstream is not None:
            from utils.upstream import open_stream_via_upstream

            reader, writer = await open_stream_via_upstream(
                upstream, host, port, use_tls=is_https, timeout=timeout
            )
        else:
            ssl_ctx = get_shared_ssl_context() if is_https else None
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_ctx),
                timeout=timeout,
            )

        host_hdr = f"[{host}]" if ":" in host else host
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await writer.drain()
        # رفع O-6: خوانش کامل پاسخ تا EOF یا 8KB (جلوگیری از ناقص ماندن در پاسخ‌های چندسگمنتی)
        buf = bytearray()
        deadline = asyncio.get_running_loop().time() + timeout
        while len(buf) < 8192:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
            if not chunk:
                break
            buf.extend(chunk)
        hdr_b, sep, body_b = bytes(buf).partition(b"\r\n\r\n")
        if not sep:
            return None
        if b"transfer-encoding: chunked" in hdr_b.lower():
            decoded_b, _ = decode_chunked_body(body_b)
            body_b = decoded_b or body_b
        body = body_b.decode("utf-8", errors="ignore")
        if "cdn-cgi/trace" in path:
            raw_ip, _, _ = parse_cf_trace(body)
            return extract_valid_ip(raw_ip)
        return extract_valid_ip(body)
    except Exception:
        return None
    finally:
        fast_close_writer(writer, linger_zero=True)


async def detect_host_public_ips(
    timeout: float = 3.0,
    upstream: UpstreamProxy | None = None,
) -> frozenset[str]:
    """
    کشف خودکار IP عمومی سیستم میزبان (و در صورت تنظیم --upstream، کشف IP خروجی سرور بالادستی)
    جهت مسدودسازی نشت IP (host_ip_leak) در هر دو حالت مستقیم و زنجیره‌ای.
    """
    ips: set[str] = set()
    for attempt in range(2):
        eff_t = timeout + (1.5 * attempt)
        tasks = [asyncio.create_task(_fetch_ip_url(u, eff_t, upstream=None)) for u in _DEFAULT_HOST_IP_URLS]
        if upstream is not None:
            tasks.extend(
                asyncio.create_task(_fetch_ip_url(u, eff_t + 1.5, upstream=upstream))
                for u in (_DEFAULT_HOST_IP_URLS[0], _DEFAULT_HOST_IP_URLS[2], _DEFAULT_HOST_IP_URLS[5])
            )
        # بهینه‌سازی v83: بازگشت فوری پس از دریافت IP معتبر (+ پنجره کوتاه 0.25s برای جمع‌آوری IP دوم/upstream)
        # به‌جای انتظار کامل 3.0s برای دامنه‌های فیلترشده در ایران (با Cancel/Drain قطعی تسک‌های باقی‌مانده)
        pending_t: set[asyncio.Task[str | None]] = set(tasks)
        got_direct = False
        got_up = upstream is None
        direct_set = set(tasks[: len(_DEFAULT_HOST_IP_URLS)])
        try:
            while pending_t:
                wait_to = 0.25 if (got_direct and got_up) else None
                done_now, pending_t = await asyncio.wait(
                    pending_t,
                    timeout=wait_to,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done_now:
                    break
                for dt in done_now:
                    if dt.cancelled():
                        continue
                    try:
                        res = dt.result()
                    except Exception:
                        res = None
                    if isinstance(res, str) and res:
                        ips.add(res)
                        if dt in direct_set:
                            got_direct = True
                        else:
                            got_up = True
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if ips:
            break
    return frozenset(ips)


def decompress_body_safely(
    raw_body: bytes,
    content_encoding: str,
    max_bytes: int,
) -> tuple[bytes, str | None]:
    """
    باز کردن ایمن gzip/deflate با سقف سخت max_bytes (محافظ ضد Zip/Gzip-Bomb).
    خروجی: (decompressed_bytes, error_status | None)
    """
    enc = (content_encoding or "").strip().lower()
    if not enc or enc == "identity" or not raw_body:
        if len(raw_body) > max_bytes:
            return b"", "too_large"
        return raw_body, None

    if "gzip" in enc:
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = d.decompress(raw_body, max_bytes + 1)
            if len(out) > max_bytes or d.unconsumed_tail:
                return b"", "too_large"
            tail = d.flush(max_bytes + 1 - len(out))
            out += tail
            if len(out) > max_bytes:
                return b"", "too_large"
            if not d.eof:
                return b"", "truncated"
            return out, None
        except Exception:
            return b"", "decompress_error"

    if "deflate" in enc:
        saw_incomplete = False
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                d = zlib.decompressobj(wbits)
                out = d.decompress(raw_body, max_bytes + 1)
                if len(out) > max_bytes or d.unconsumed_tail:
                    return b"", "too_large"
                tail = d.flush(max_bytes + 1 - len(out))
                out += tail
                if len(out) > max_bytes:
                    return b"", "too_large"
                if not d.eof:
                    saw_incomplete = True
                    continue
                return out, None
            except Exception:
                continue
        return b"", ("truncated" if saw_incomplete else "decompress_error")

    if len(raw_body) > max_bytes:
        return b"", "too_large"
    return raw_body, None


_WIN_BENIGN_PROACTOR_ERRORS = frozenset({995, 10053, 10054})  # OPERATION_ABORTED / CONN_ABORTED / CONN_RESET


def install_windows_proactor_exception_filter(loop: asyncio.AbstractEventLoop | None = None) -> None:
    """
    فیلتر ایمن خطاهای بی‌خطر teardown سوکت در ProactorEventLoop ویندوز ۱۱ (WinError 10054/995):
    هنگام بستن هزاران سوکت با SO_LINGER(1, 0)، ProactorEventLoop گاهی ConnectionResetError در callback
    داخلی _ProactorBasePipeTransport چاپ می‌کند؛ این فیلتر فقط همان موارد بی‌خطر را سرکوب می‌کند.
    """
    if os.name != "nt":
        return
    try:
        ev_loop = loop or asyncio.get_running_loop()
    except RuntimeError:
        return
    if getattr(ev_loop, "_xray_proactor_filter_installed", False):
        return
    prev_handler = ev_loop.get_exception_handler()

    def _filtered_handler(active_loop: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        msg = str(context.get("message") or "")
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, OSError)):
            win_err = getattr(exc, "winerror", None)
            if win_err in _WIN_BENIGN_PROACTOR_ERRORS and (
                "Proactor" in msg
                or "_call_connection_lost" in msg
                or "transport" in context
                or isinstance(exc, ConnectionResetError)
            ):
                return
        if prev_handler is not None:
            prev_handler(active_loop, context)
        else:
            active_loop.default_exception_handler(context)

    ev_loop.set_exception_handler(_filtered_handler)
    setattr(ev_loop, "_xray_proactor_filter_installed", True)


def parse_http_status_and_headers(raw_header_bytes: bytes) -> tuple[int, dict[str, str]]:
    """پارس واحد و استاندارد خط وضعیت و هدرهای پاسخ HTTP/1.1 (جلوگیری از تکرار در ماژول‌های شبکه)."""
    trimmed = raw_header_bytes[:-4] if raw_header_bytes.endswith(b"\r\n\r\n") else raw_header_bytes
    lines = trimmed.split(b"\r\n")
    status = 0
    if lines:
        parts = lines[0].decode("ascii", errors="ignore").split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    hdrs: dict[str, str] = {}
    for hl in lines[1:]:
        k, sep, v = hl.partition(b":")
        if sep:
            hdrs[k.strip().lower().decode("ascii", errors="ignore")] = v.strip().decode("latin-1", errors="ignore")
    return status, hdrs


async def http_fetch_raw(
    method: str,
    url: str,
    *,
    body: bytes = b"",
    content_type: str = "",
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    max_bytes: int = 4 * 1024 * 1024,
    upstream: object | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    max_redirects: int = 0,
) -> tuple[int, dict[str, str], bytes, str]:
    """
    کلاینت سبک، امن و یکپارچه pure-asyncio HTTP/HTTPS با پشتیبانی کامل از:
    - پراکسی بالادستی (`--upstream`) و پیگیری اختیاری ریدایرکت‌ها (`max_redirects`)
    - `Transfer-Encoding: chunked` و `Content-Encoding: gzip/deflate` با سقف ضد Zip-Bomb
    خروجی: (status_code, headers_lower, body_bytes, error_str)
    """
    import time as _time
    from utils.upstream import open_stream_via_upstream

    ctx = ssl_ctx or get_shared_ssl_context()
    cur_url = url
    visited: set[str] = {url}
    hops = max(0, int(max_redirects))

    for hop in range(hops + 1):
        parsed = urlsplit(cur_url)
        host = (parsed.hostname or "").strip()
        if not host:
            return 0, {}, b"", "invalid_url"
        is_https = parsed.scheme.lower() == "https"
        port = parsed.port or (443 if is_https else 80)
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        h_fmt = f"[{host}]" if ":" in host else host
        host_hdr = h_fmt if port in (80, 443) else f"{h_fmt}:{port}"

        req_hdrs: dict[str, str] = {
            "Host": host_hdr,
            "User-Agent": ENGINE_USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, identity",
            "Connection": "close",
        }
        if content_type:
            req_hdrs["Content-Type"] = content_type
        if body or method.upper() in {"POST", "PUT", "PATCH"}:
            req_hdrs["Content-Length"] = str(len(body))
        if headers:
            req_hdrs.update(headers)

        hdr_bytes = (
            "\r\n".join([f"{method.upper()} {path} HTTP/1.1", *(f"{k}: {v}" for k, v in req_hdrs.items())])
            + "\r\n\r\n"
        ).encode("ascii", errors="ignore")

        writer: asyncio.StreamWriter | None = None
        try:
            if upstream is not None:
                reader, writer = await open_stream_via_upstream(
                    upstream, host, port, use_tls=is_https, ssl_ctx=ctx, server_hostname=host, timeout=timeout  # type: ignore[arg-type]
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ctx if is_https else None),
                    timeout=timeout,
                )
            writer.write(hdr_bytes)
            if body:
                writer.write(body)
            await writer.drain()

            deadline = _time.monotonic() + max(1.0, timeout)
            raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=max(0.5, deadline - _time.monotonic()))
            status, resp_hdrs = parse_http_status_and_headers(raw_hdr)

            if hop < hops and status in {301, 302, 303, 307, 308} and resp_hdrs.get("location"):
                next_url = urljoin(cur_url, resp_hdrs["location"].strip())
                if next_url in visited:
                    return status, resp_hdrs, b"", "redirect_loop"
                visited.add(next_url)
                cur_url = next_url
                continue

            cl_raw = resp_hdrs.get("content-length", "").strip()
            is_chunked = "chunked" in resp_hdrs.get("transfer-encoding", "").lower()
            target_cl = int(cl_raw) if (not is_chunked and cl_raw.isdigit()) else None

            buf = bytearray()
            while len(buf) < max_bytes:
                if target_cl is not None and len(buf) >= target_cl:
                    break
                rem = deadline - _time.monotonic()
                if rem <= 0:
                    break
                want = 32768 if target_cl is None else min(32768, max(1, target_cl - len(buf)))
                chunk = await asyncio.wait_for(reader.read(want), timeout=rem)
                if not chunk:
                    break
                buf.extend(chunk)
        except Exception as exc:
            return 0, {}, b"", f"{type(exc).__name__}: {exc}"
        finally:
            fast_close_writer(writer, linger_zero=True)

        b_raw = bytes(buf)
        if "chunked" in resp_hdrs.get("transfer-encoding", "").lower():
            dec, _ = decode_chunked_body(b_raw)
            b_raw = dec or b_raw
        b_raw, dec_err = decompress_body_safely(b_raw, resp_hdrs.get("content-encoding", ""), max_bytes)
        if dec_err is not None:
            return status, resp_hdrs, b"", f"decompress_error:{dec_err}"
        return status, resp_hdrs, b_raw, ""
    return 0, {}, b"", "too_many_redirects"


async def http_fetch_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 6.0,
    max_bytes: int = 512 * 1024,
    upstream: object | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    max_redirects: int = 3,
) -> tuple[int, dict[str, Any] | None]:
    """دریافت یکپارچه JSON با ریدایرکت، chunked، gzip و --upstream -> (status_code, dict | None)."""
    from utils import json_compat as _orjson

    req_hdrs = {"Accept": "application/json, application/rdap+json, application/dns-json, */*"}
    if headers:
        req_hdrs.update(headers)
    status, _, body_b, err = await http_fetch_raw(
        "GET",
        url,
        headers=req_hdrs,
        timeout=timeout,
        max_bytes=max_bytes,
        upstream=upstream,
        ssl_ctx=ssl_ctx,
        max_redirects=max_redirects,
    )
    if err or not body_b:
        return status, None
    try:
        obj = _orjson.loads(body_b)
        return status, (obj if isinstance(obj, dict) else None)
    except Exception:
        return status, None
