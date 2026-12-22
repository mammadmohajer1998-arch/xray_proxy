from __future__ import annotations

import asyncio
import inspect
import base64
import ipaddress
import socket
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

from parsers.normalizer import clean_raw_line, safe_b64decode_text
from parsers.sub_formats import (
    extract_uris_from_clash_yaml,
    extract_uris_from_json_config,
    extract_uris_from_messy_text,
)
from utils.net_socket import decode_chunked_body, decompress_body_safely, fast_close_writer, get_shared_ssl_context
from utils.upstream import UpstreamProxy, open_stream_via_upstream

_DIRECT_PROXY_SCHEMES: tuple[str, ...] = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "wireguard://",
    "wg://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "anytls://",
    "naive://",
    "naive+https://",
    "naive+quic://",
    "socks://",
    "socks4://",
    "socks5://",
    "socks5h://",
    "http2://",
    "shadowtls://",
    "juicity://",
    "mieru://",
    "ssh://",
    "amneziawg://",
    "awg://",
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_PERMANENT_4XX = frozenset({400, 401, 403, 404, 405, 410, 451})
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")
_BULLET_PREFIX_RE = re.compile(r"^[-*•]\s+")


@dataclass(slots=True)
class SubscriptionLoadResult:
    urls: list[str] = field(default_factory=list)
    duplicate_urls_skipped: int = 0
    invalid_lines_skipped: int = 0
    total_nonempty_lines: int = 0


@dataclass(slots=True)
class SubscriptionFetchItem:
    url: str
    final_url: str
    ok: bool
    proxy_count: int
    status: str
    elapsed_ms: float
    extracted_uris: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SubscriptionFetchSummary:
    extracted_lines: list[str] = field(default_factory=list)
    items: list[SubscriptionFetchItem] = field(default_factory=list)
    total_urls: int = 0
    succeeded_urls: int = 0
    failed_urls: int = 0
    via_upstream: bool = False
    upstream_label: str = ""
    quarantined_skipped: int = 0
    uri_to_source_urls: dict[str, list[str]] = field(default_factory=dict)


def is_likely_subscription_url(uri: str) -> bool:
    """
    تشخیص لینک اشتراک (Subscription URL) از پراکسی واقعی HTTP/HTTPS (رفع M-2):
    - لینک http/https بدون نام‌کاربری/رمز که دارای مسیر غیر از '/' یا کوئری غیرپراکسی است،
      تقریباً همیشه آدرس Subscription است نه یک پراکسی HTTP/HTTPS.
    """
    low = uri.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return False
    parsed = urlsplit(uri)
    path = (parsed.path or "").strip()
    has_nonroot_path = bool(path and path != "/")
    if has_nonroot_path:
        return True
    if parsed.query and not parsed.username and not parsed.password:
        q_low = parsed.query.lower()
        q_keys = {part.partition("=")[0].strip() for part in q_low.split("&") if part}
        if not q_keys.issubset({"sni", "insecure", "allowinsecure"}):
            return True
    return False


def load_subscription_urls_file(path: Path) -> SubscriptionLoadResult:
    """
    خواندن فایل sub.txt (در هر خط یک URL اشتراک):
    - حذف BOM، خطوط خالی، کامنت‌های '#' و '//' و ';' و کامنت‌های انتهای خط پس از فاصله.
    - پذیرش تمام URLهای معتبر http:// و https:// (حتی لینک‌های ریشه بدون path مانند https://sub.example.com/).
    - حذف لینک‌های تکراری با حفظ ترتیب ورودی.
    """
    res = SubscriptionLoadResult()
    seen: set[str] = set()

    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for raw_ln in fh:
            cleaned = clean_raw_line(raw_ln)
            if not cleaned or cleaned.startswith("#") or cleaned.startswith("//") or cleaned.startswith(";"):
                continue
            res.total_nonempty_lines += 1
            # حذف کامنت انتهای خط فقط وقتی پیش از # فاصله وجود دارد (تا #fragment لینک دستکاری نشود)
            candidate = _INLINE_COMMENT_RE.sub("", cleaned).strip()
            candidate = _BULLET_PREFIX_RE.sub("", candidate).strip()
            low = candidate.lower()
            if not (low.startswith("http://") or low.startswith("https://")):
                res.invalid_lines_skipped += 1
                continue
            try:
                parsed = urlsplit(candidate)
                if not parsed.hostname:
                    res.invalid_lines_skipped += 1
                    continue
                _ = parsed.port  # بررسی صحت عدد پورت در صورت وجود
            except ValueError:
                res.invalid_lines_skipped += 1
                continue

            if candidate in seen:
                res.duplicate_urls_skipped += 1
                continue
            seen.add(candidate)
            res.urls.append(candidate)

    return res


def _decompress_body_safely(raw_body: bytes, content_encoding: str, max_bytes: int) -> tuple[bytes, str | None]:
    """باز کردن ایمن gzip/deflate با سقف max_bytes (ارجاع به تابع مشترک net_socket.decompress_body_safely)."""
    return decompress_body_safely(raw_body, content_encoding, max_bytes)


def extract_proxy_uris_from_text(text: str) -> tuple[list[str], str]:
    """
    استخراج لینک‌های پراکسی از متن خام یک Subscription (پشتیبانی از Plaintext، Base64 و Double-Base64):
    خروجی: (proxy_uris, status_code)
    """
    body = text.lstrip("\ufeff").strip()
    if not body:
        return [], "empty"

    def _collect_from_lines(src: str) -> list[str]:
        out: list[str] = []
        for ln in src.splitlines():
            c = clean_raw_line(ln)
            if not c or c.startswith("#") or c.startswith("//"):
                continue
            c = _BULLET_PREFIX_RE.sub("", c).strip()
            low = c.lower()
            if low.startswith(_DIRECT_PROXY_SCHEMES):
                out.append(c)
            elif (low.startswith("http://") or low.startswith("https://")) and not is_likely_subscription_url(c):
                # پراکسی واقعی HTTP/HTTPS درون ساب پذیرفته می‌شود، ولی لینک ساب تودرتو برای جلوگیری از حلقه نادیده گرفته می‌شود
                out.append(c)
        return out

    extracted = _collect_from_lines(body)
    if extracted:
        return extracted, "ok"

    # تلاش برای دیکود Base64 (تا ۲ لایه برای ساب‌های Double-Base64 یا Base64 با خطوط کامنت ابتدایی)
    candidate_b64 = body
    for _ in range(2):
        non_comment = "\n".join(
            ln.strip()
            for ln in candidate_b64.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("//")
        ).strip()
        if not non_comment or "://" in non_comment or len(non_comment) < 16:
            break
        try:
            decoded = safe_b64decode_text(non_comment).lstrip("\ufeff").strip()
        except Exception:
            break
        if not decoded or decoded == candidate_b64:
            break
        extracted = _collect_from_lines(decoded)
        if extracted:
            return extracted, "ok"
        candidate_b64 = decoded

    low_head = body[:1024].lower()
    if low_head.startswith("proxies:") or "\nproxies:" in body[:4096].lower():
        yaml_uris = extract_uris_from_clash_yaml(body)
        if yaml_uris:
            return yaml_uris, "ok"
        return [], "clash_yaml_unsupported"
    if (low_head.startswith("{") or low_head.startswith("[")) and (
        '"outbounds"' in body[:8192] or '"inbounds"' in body[:8192] or '"server_port"' in body[:4096]
    ):
        json_uris = extract_uris_from_json_config(body)
        if json_uris:
            return json_uris, "ok"
        return [], "json_config_unsupported"
    messy_uris = extract_uris_from_messy_text(body)
    if messy_uris:
        return messy_uris, "ok"
    if low_head.startswith("<!doctype") or "<html" in low_head or "<body" in low_head:
        return [], "html_page"
    return [], "no_proxies_found"


def _build_http_target(url: str) -> tuple[bool, str, str, int, str, str, str]:
    """آماده‌سازی امن پارامترهای درخواست HTTP با پشتیبانی IDNA، کاراکترهای غیر-ASCII و Basic Auth."""
    parsed = urlsplit(url)
    is_https = parsed.scheme.lower() == "https"
    raw_host = (parsed.hostname or "").strip()
    if not raw_host:
        raise ValueError("empty_host")
    port = parsed.port or (443 if is_https else 80)

    is_ipv6 = ":" in raw_host
    host_ascii = raw_host if is_ipv6 else raw_host.encode("idna").decode("ascii")
    host_fmt = f"[{host_ascii}]" if is_ipv6 else host_ascii
    host_hdr = host_fmt if port in (80, 443) else f"{host_fmt}:{port}"

    auth_header = ""
    if parsed.username is not None or parsed.password is not None:
        user_s = unquote(parsed.username or "")
        pass_s = unquote(parsed.password or "")
        tok = base64.b64encode(f"{user_s}:{pass_s}".encode("utf-8")).decode("ascii")
        auth_header = f"Authorization: Basic {tok}\r\n"

    raw_path = parsed.path or "/"
    req_path = quote(raw_path, safe="/:@!$&'()*+,;=-._~%")
    if parsed.query:
        req_query = quote(parsed.query, safe="/:@!$&'()*+,;=-._~?%")
        req_target = f"{req_path}?{req_query}"
    else:
        req_target = req_path

    return is_https, raw_host, host_ascii, port, host_hdr, req_target, auth_header


async def _is_private_or_local_host(host: str, *, use_dns: bool = True) -> bool:
    """
    تشخیص آدرس خصوصی/لوپ‌بک/لینک‌لوکال (شامل localhost، IP خصوصی یا دامنه منتهی به IP غیرعمومی).
    در حالت استفاده از پراکسی بالادستی (--upstream)، use_dns=False است تا مسمومیت DNS ایران (10.10.34.34)
    مانع دانلود لینک‌های ساب فیلترشده یا باعث نشت نام دامنه به DNS محلی نشود.
    """
    h = (host or "").strip().strip("[]").rstrip(".").lower()
    if not h or h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        return (not ip_obj.is_global) or ip_obj.is_multicast
    except ValueError:
        pass
    if not use_dns:
        return False
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(loop.getaddrinfo(h, None, type=socket.SOCK_STREAM), timeout=2.0)
        for info in infos:
            addr = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(addr)
                if (not ip_obj.is_global) or ip_obj.is_multicast:
                    return True
            except ValueError:
                continue
    except Exception:
        return False
    return False


async def _fetch_once_with_redirects(
    url: str,
    *,
    upstream: UpstreamProxy | None,
    timeout: float,
    max_bytes: int,
    max_redirects: int,
    allow_private_redirects: bool = False,
) -> tuple[list[str], str, str]:
    """
    یک تلاش کامل دریافت HTTP(S) با پشتیبانی ریدایرکت (تا max_redirects)،
    Content-Length، Transfer-Encoding: chunked و Content-Encoding: gzip/deflate.
    خروجی: (extracted_lines, final_url, status)
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(1.0, timeout)
    current_url = url
    visited: set[str] = {url}
    initial_host = urlsplit(url).hostname or ""
    use_local_dns = upstream is None
    if allow_private_redirects:
        initial_is_private = True
    elif use_local_dns:
        initial_is_private = await _is_private_or_local_host(initial_host)
    else:
        initial_is_private = await _is_private_or_local_host(initial_host, use_dns=False)

    for _hop in range(max_redirects + 1):
        rem_total = deadline - loop.time()
        if rem_total <= 0.1:
            return [], current_url, "timeout"

        try:
            is_https, _raw_host, host_ascii, port, host_hdr, req_target, auth_hdr_line = _build_http_target(current_url)
        except Exception:
            return [], current_url, "invalid_url"

        writer: asyncio.StreamWriter | None = None
        try:
            ssl_ctx = get_shared_ssl_context() if is_https else None
            conn_timeout = min(rem_total, max(3.0, timeout * 0.7))
            if upstream is not None:
                reader, writer = await open_stream_via_upstream(
                    upstream,
                    host_ascii,
                    port,
                    use_tls=is_https,
                    ssl_ctx=ssl_ctx,
                    server_hostname=host_ascii,
                    timeout=conn_timeout,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        host_ascii,
                        port,
                        ssl=ssl_ctx,
                        server_hostname=host_ascii if is_https else None,
                    ),
                    timeout=conn_timeout,
                )

            req = (
                f"GET {req_target} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"{auth_hdr_line}"
                f"User-Agent: v2rayN/7.0\r\n"
                f"Accept: */*\r\n"
                f"Accept-Encoding: gzip, deflate\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            rem_dr = deadline - loop.time()
            if rem_dr <= 0.05:
                return [], current_url, "timeout"
            await asyncio.wait_for(writer.drain(), timeout=rem_dr)

            rem_hdr = deadline - loop.time()
            if rem_hdr <= 0.05:
                return [], current_url, "timeout"
            hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=rem_hdr)
            hdr_lines = hdr_raw[:-4].split(b"\r\n")

            status_code = 0
            if hdr_lines:
                parts = hdr_lines[0].decode("ascii", errors="ignore").split(" ", 2)
                if len(parts) >= 2 and parts[1].isdigit():
                    status_code = int(parts[1])

            content_length: int | None = None
            is_chunked = False
            content_encoding = ""
            location = ""
            for hl in hdr_lines[1:]:
                k, sep, v = hl.partition(b":")
                if not sep:
                    continue
                kl = k.strip().lower()
                v_str = v.strip().decode("latin-1", errors="ignore")
                if kl == b"content-length" and v_str.isdigit():
                    content_length = int(v_str)
                elif kl == b"transfer-encoding" and "chunked" in v_str.lower():
                    is_chunked = True
                elif kl == b"content-encoding":
                    content_encoding = v_str
                elif kl == b"location":
                    location = v_str

            if status_code in _REDIRECT_STATUSES:
                if not location:
                    return [], current_url, f"http_{status_code}_no_location"
                next_url = urljoin(current_url, location)
                next_scheme = urlsplit(next_url).scheme.lower()
                if next_scheme not in {"http", "https"}:
                    return [], current_url, "invalid_redirect_scheme"
                if not allow_private_redirects and not initial_is_private:
                    next_host = urlsplit(next_url).hostname or ""
                    next_is_priv = (
                        await _is_private_or_local_host(next_host)
                        if use_local_dns
                        else await _is_private_or_local_host(next_host, use_dns=False)
                    )
                    if next_is_priv:
                        return [], next_url, "redirect_to_private_host"
                if next_url in visited:
                    return [], next_url, "redirect_loop"
                visited.add(next_url)
                current_url = next_url
                continue

            if status_code != 200:
                return [], current_url, f"http_{status_code}" if status_code > 0 else "invalid_http_response"

            # مطابق RFC 7230: در صورت وجود Transfer-Encoding: chunked، هدر Content-Length باید نادیده گرفته شود
            if is_chunked:
                content_length = None
            elif content_length is not None and content_length > max_bytes:
                return [], current_url, "too_large"

            read_cap = max_bytes + 1
            buf = bytearray()
            hit_deadline = False
            while len(buf) < read_cap:
                if content_length is not None and len(buf) >= content_length:
                    break
                rem_body = deadline - loop.time()
                if rem_body <= 0:
                    hit_deadline = True
                    break
                want = 65536
                if content_length is not None:
                    want = min(want, max(1, content_length - len(buf)))
                try:
                    chunk = await asyncio.wait_for(reader.read(want), timeout=rem_body)
                except ConnectionResetError:
                    # هدر دریافت شده بود ولی اتصال وسط انتقال بدنه قطع شد -> وضعیت صریح truncated
                    return [], current_url, "truncated"
                if not chunk:
                    break
                buf.extend(chunk)
                if is_chunked:
                    tail = buf[-16:]
                    if b"0\r\n\r\n" in tail or b"\r\n0\r\n" in tail:
                        _, done_ck = decode_chunked_body(bytes(buf))
                        if done_ck:
                            break

            # رفع M-03: تشخیص صریح دانلود بیش‌ازحد (too_large) یا ناقص (truncated) بدون پذیرش بی‌علامت
            if len(buf) > max_bytes:
                return [], current_url, "too_large"
            if hit_deadline:
                return [], current_url, "truncated"
            if content_length is not None and len(buf) < content_length:
                return [], current_url, "truncated"

            raw_body = bytes(buf[:content_length]) if content_length is not None else bytes(buf)
            if is_chunked:
                decoded_body, chunk_done = decode_chunked_body(raw_body)
                if not chunk_done:
                    return [], current_url, "truncated"
                raw_body = decoded_body

            raw_body, decomp_err = _decompress_body_safely(raw_body, content_encoding, max_bytes)
            if decomp_err is not None:
                return [], current_url, decomp_err
            text = raw_body.decode("utf-8-sig", errors="replace")
            extracted, parse_status = extract_proxy_uris_from_text(text)
            return extracted, current_url, parse_status

        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return [], current_url, "timeout"
        except asyncio.IncompleteReadError:
            return [], current_url, "incomplete_headers"
        except asyncio.LimitOverrunError:
            return [], current_url, "headers_too_large"
        except OSError as exc:
            prefix = "upstream_connect_error" if upstream is not None else "connect_error"
            return [], current_url, f"{prefix}:{type(exc).__name__}"
        except Exception as exc:
            return [], current_url, f"fetch_error:{type(exc).__name__}"
        finally:
            fast_close_writer(writer, linger_zero=True)

    return [], current_url, "too_many_redirects"


async def _fetch_single_subscription_detailed(
    url: str,
    *,
    upstream: UpstreamProxy | None = None,
    timeout: float = 15.0,
    max_bytes: int = 16 * 1024 * 1024,
    max_redirects: int = 5,
    retries: int = 1,
) -> tuple[list[str], SubscriptionFetchItem]:
    t0 = time.perf_counter()
    final_url = url
    last_status = "unknown"
    total_attempts = max(1, 1 + retries)

    for attempt in range(total_attempts):
        lines, final_url, status = await _fetch_once_with_redirects(
            url,
            upstream=upstream,
            timeout=timeout,
            max_bytes=max_bytes,
            max_redirects=max_redirects,
        )
        last_status = status
        if lines:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return lines, SubscriptionFetchItem(
                url=url,
                final_url=final_url,
                ok=True,
                proxy_count=len(lines),
                status="ok",
                elapsed_ms=ms,
                extracted_uris=list(lines),
            )

        if status in {
            "empty",
            "html_page",
            "clash_yaml_unsupported",
            "json_config_unsupported",
            "too_large",
            "no_proxies_found",
            "invalid_url",
            "redirect_loop",
            "too_many_redirects",
            "invalid_redirect_scheme",
        }:
            break
        if status.startswith("http_"):
            code_part = status[5:].split("_", 1)[0]
            if code_part.isdigit() and int(code_part) in _PERMANENT_4XX:
                break

        if attempt + 1 < total_attempts:
            await asyncio.sleep(0.4)

    ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return [], SubscriptionFetchItem(
        url=url,
        final_url=final_url,
        ok=False,
        proxy_count=0,
        status=last_status,
        elapsed_ms=ms,
    )


async def fetch_subscriptions_detailed(
    urls: list[str],
    *,
    upstream: UpstreamProxy | None = None,
    concurrency: int = 8,
    timeout: float = 15.0,
    max_bytes: int = 16 * 1024 * 1024,
    max_redirects: int = 5,
    retries: int = 1,
    progress_callback: Callable[[int, int, int, int, int], None] | None = None,
    on_item_fetched: Callable[[int, list[str], SubscriptionFetchItem], Awaitable[None] | None] | None = None,
    skip_quarantined_urls: set[str] | None = None,
) -> SubscriptionFetchSummary:
    """
    دانلود موازی لینک‌های Subscription با حفظ ترتیب قطعی، گزارش دقیق وضعیت هر لینک
    و مدیریت کامل Cancel/Drain در صورت وقفه کاربر.
    """
    summary = SubscriptionFetchSummary(
        total_urls=len(urls),
        via_upstream=(upstream is not None),
        upstream_label=(upstream.display_label() if upstream is not None else ""),
    )
    if not urls:
        return summary

    worker_count = min(max(1, concurrency), len(urls))
    work_q: asyncio.Queue[tuple[int, str] | None] = asyncio.Queue(maxsize=max(16, worker_count * 4))
    results: list[tuple[list[str], SubscriptionFetchItem] | None] = [None] * len(urls)
    done_cnt = 0
    ok_cnt = 0
    fail_cnt = 0
    proxy_total = 0

    async def _worker() -> None:
        nonlocal done_cnt, ok_cnt, fail_cnt, proxy_total
        while True:
            job = await work_q.get()
            if job is None:
                work_q.task_done()
                return
            idx, u = job
            try:
                if skip_quarantined_urls and u in skip_quarantined_urls:
                    lines = []
                    item = SubscriptionFetchItem(
                        url=u, final_url=u, ok=False, proxy_count=0, status="quarantined", elapsed_ms=0.0
                    )
                else:
                    lines, item = await _fetch_single_subscription_detailed(
                        u,
                    upstream=upstream,
                    timeout=timeout,
                    max_bytes=max_bytes,
                        max_redirects=max_redirects,
                        retries=retries,
                    )
                results[idx] = (lines, item)
                done_cnt += 1
                if item.ok:
                    ok_cnt += 1
                    proxy_total += item.proxy_count
                    if on_item_fetched is not None and lines:
                        cb_r = on_item_fetched(idx, lines, item)
                        if inspect.isawaitable(cb_r):
                            await cb_r
                else:
                    fail_cnt += 1
                if progress_callback is not None:
                    progress_callback(done_cnt, len(urls), ok_cnt, fail_cnt, proxy_total)
            finally:
                work_q.task_done()

    async def _producer() -> None:
        for i, u in enumerate(urls):
            await work_q.put((i, u))
        for _ in range(worker_count):
            await work_q.put(None)

    tasks = [asyncio.create_task(_worker()) for _ in range(worker_count)]
    prod_task = asyncio.create_task(_producer())
    try:
        await asyncio.gather(prod_task, *tasks)
    except BaseException:
        for t in (prod_task, *tasks):
            if not t.done():
                t.cancel()
        await asyncio.gather(prod_task, *tasks, return_exceptions=True)
        raise

    for entry in results:
        if entry is None:
            continue
        lines, item = entry
        summary.items.append(item)
        if item.ok:
            summary.succeeded_urls += 1
            summary.extracted_lines.extend(lines)
            for raw_u in lines:
                src_list = summary.uri_to_source_urls.setdefault(raw_u, [])
                if item.url not in src_list:
                    src_list.append(item.url)
        elif item.status == "quarantined":
            summary.quarantined_skipped += 1
        else:
            summary.failed_urls += 1

    return summary

