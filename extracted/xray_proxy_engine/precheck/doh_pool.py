"""DoH HTTP/2 Multiplexing & HTTP/1.1 Keep-Alive Endpoint Pool + DNS IP Sanitization.

Extracted from precheck/dns_resolver.py to separate transport/connection pooling,
bootstrap IP rotation, circuit-breaking, and answer filtering from high-level DNS
orchestration and streaming emission.
"""
from __future__ import annotations

import asyncio
import ipaddress
import ssl
import time
from collections.abc import Iterable
from urllib.parse import quote, urlsplit

from utils import json_compat as orjson
from utils.h2_lite import H2ClientConnection
from utils.net_socket import (
    create_ssl_context,
    decode_chunked_body,
    fast_close_writer,
    get_shared_ssl_context,
)
from utils.upstream import UpstreamProxy, open_stream_via_upstream

# آی‌پی‌های شناخته‌شده DNS Poisoning ایران (هرگز نباید به‌عنوان NXDOMAIN حذف شوند)
_IRAN_POISON_IPS: frozenset[str] = frozenset(
    {
        "10.10.34.34",
        "10.10.34.35",
        "10.10.34.36",
    }
)

# نقشه IPهای Bootstrap مستقیم سرورهای DoH شناخته‌شده (حذف وابستگی به DNS مسموم ISP ایران)
DOH_BOOTSTRAP_IP_POOLS: dict[str, tuple[str, ...]] = {
    "cloudflare-dns.com": ("1.1.1.1", "1.0.0.1"),
    "mozilla.cloudflare-dns.com": ("1.1.1.1", "1.0.0.1"),
    "dns.google": ("8.8.8.8", "8.8.4.4"),
    "dns.quad9.net": ("9.9.9.9", "149.112.112.112"),
    "dns.alidns.com": ("223.5.5.5", "223.6.6.6"),
    "doh.opendns.com": ("208.67.222.222", "208.67.220.220"),
    "doh.dns.sb": ("45.11.45.11", "185.222.222.222"),
    "dns.adguard-dns.com": ("94.140.14.14", "94.140.15.15"),
}
DOH_BOOTSTRAP_IPS: dict[str, str] = {k: v[0] for k, v in DOH_BOOTSTRAP_IP_POOLS.items()}


class _AsyncRateLimiter:
    """محدودکننده نرخ QPS دقیق برای جلوگیری از Rate-Limit سرورهای DNS/DoH."""

    def __init__(self, rate_per_sec: int) -> None:
        self._interval = 1.0 / max(1, rate_per_sec)
        self._lock = asyncio.Lock()
        self._next_slot = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if now < self._next_slot:
                wait_time = self._next_slot - now
                self._next_slot += self._interval
            else:
                wait_time = 0.0
                self._next_slot = now + self._interval
        if wait_time > 0.0:
            await asyncio.sleep(wait_time)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_public_routable_ip(ip_str: str) -> bool:
    """بررسی صریح Global بودن IP (رد کردن CGNAT 100.64.0.0/10 و تمام رنج‌های غیرعمومی)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global and not ip_obj.is_multicast
    except ValueError:
        return False


def _is_poisoned_ip(ip_str: str) -> bool:
    s = (ip_str or "").strip()
    if not s or s in _IRAN_POISON_IPS or s.startswith("10.10.34."):
        return True
    return not _is_public_routable_ip(s)


def filter_dns_ip_answers(
    answers: Iterable[tuple[str, int | None]],
    *,
    max_ips: int = 3,
) -> tuple[tuple[str, ...], int | None, bool]:
    """
    پالایش و یکتاسازی یکپارچه پاسخ‌های IP از DoH و UDP (حذف تکرار بین _DohEndpointPool و _query_udp_resolver):
    خروجی: (valid_ips_tuple, min_ttl_or_none, saw_poisoned)
    """
    saw_poisoned = False
    valid_ips: list[str] = []
    seen_ips: set[str] = set()
    min_ttl: int | None = None

    for raw_ip, ans_ttl in answers:
        ip_val = (raw_ip or "").strip()
        if not ip_val:
            continue
        if _is_poisoned_ip(ip_val):
            saw_poisoned = True
            continue
        if ip_val not in seen_ips:
            seen_ips.add(ip_val)
            valid_ips.append(ip_val)
            if ans_ttl is not None and ans_ttl >= 0:
                t_int = int(ans_ttl)
                min_ttl = t_int if min_ttl is None else min(min_ttl, t_int)
            if len(valid_ips) >= max_ips:
                break

    return tuple(valid_ips), min_ttl, saw_poisoned


class _DohEndpointPool:
    """
    استخر اتصالات پایدار DoH (HTTP/2 Multiplexing با Fallback خودکار به HTTP/1.1 Keep-Alive):
    - استخراج حداکثر ۳ IP معتبر + TTL واقعی رکورد
    - استفاده از SSLContext سازگار با CA اندروید ۱۶ در مسیر HTTP/2
    - چرخش خودکار IP Bootstrap و Circuit-Breaker هنگام مسدودیت یا خطاهای پیاپی
    """

    def __init__(
        self,
        url: str,
        *,
        pool_size: int,
        qps: int,
        timeout: float,
        upstream: UpstreamProxy | None = None,
        ssl_ctx: ssl.SSLContext | None = None,
        use_bootstrap_ip: bool = True,
        enable_circuit_breaker: bool = True,
    ) -> None:
        parsed = urlsplit(url)
        self.url = url
        self.is_https = parsed.scheme.lower() == "https"
        self.host = parsed.hostname or ""
        self._bootstrap_ips: tuple[str, ...] = (
            DOH_BOOTSTRAP_IP_POOLS.get(self.host.lower(), (self.host,))
            if (use_bootstrap_ip and upstream is None)
            else (self.host,)
        )
        self._bootstrap_idx: int = 0
        self.connect_host = self._bootstrap_ips[0]
        self.bootstrap_rotations: int = 0
        self.port = parsed.port or (443 if self.is_https else 80)
        self.path = parsed.path or "/dns-query"
        h_fmt = f"[{self.host}]" if ":" in self.host else self.host
        self.host_hdr = h_fmt if self.port in (80, 443) else f"{h_fmt}:{self.port}"
        self._timeout = timeout
        self._upstream = upstream
        self._ssl_ctx = ssl_ctx or get_shared_ssl_context()
        self._limiter = _AsyncRateLimiter(qps)
        self._pool: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter] | None] = asyncio.Queue()
        for _ in range(max(1, pool_size)):
            self._pool.put_nowait(None)
        self._h2_supported: bool = bool(self.is_https and upstream is None)
        self._h2_fail_streak: int = 0
        self._h2_conn: H2ClientConnection | None = None
        self._h2_lock = asyncio.Lock()
        self._h2_ssl_ctx: ssl.SSLContext | None = None
        self.h2_queries_served: int = 0
        self._cb_enabled: bool = bool(enable_circuit_breaker)
        self._cb_fail_streak: int = 0
        self._cb_open_until: float = 0.0
        self.cb_trips: int = 0
        self._closed: bool = False

    @property
    def circuit_open(self) -> bool:
        return self._cb_enabled and time.monotonic() < self._cb_open_until

    def _record_cb_ok(self) -> None:
        self._cb_fail_streak = 0
        self._cb_open_until = 0.0

    def _rotate_bootstrap_ip(self) -> None:
        if len(self._bootstrap_ips) >= 2:
            self._bootstrap_idx = (self._bootstrap_idx + 1) % len(self._bootstrap_ips)
            self.connect_host = self._bootstrap_ips[self._bootstrap_idx]
            self.bootstrap_rotations += 1

    def _record_cb_transient_fail(self) -> None:
        self._rotate_bootstrap_ip()
        if not self._cb_enabled:
            return
        self._cb_fail_streak += 1
        if self._cb_fail_streak >= 3:
            self.cb_trips += 1
            self._cb_open_until = time.monotonic() + min(120.0, 60.0 * self.cb_trips)
            self._cb_fail_streak = 0

    async def _open_conn(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._upstream is not None:
            return await open_stream_via_upstream(
                self._upstream,
                self.host,
                self.port,
                use_tls=self.is_https,
                ssl_ctx=self._ssl_ctx,
                server_hostname=self.host,
                timeout=self._timeout,
            )
        return await asyncio.wait_for(
            asyncio.open_connection(
                self.connect_host,
                self.port,
                ssl=self._ssl_ctx if self.is_https else None,
                server_hostname=self.host if self.is_https else None,
            ),
            timeout=self._timeout,
        )

    @staticmethod
    async def _read_http_response(
        reader: asyncio.StreamReader,
        timeout: float,
    ) -> tuple[int, bytes, bool]:
        deadline = time.monotonic() + max(0.2, timeout)

        def _rem() -> float:
            r = deadline - time.monotonic()
            if r <= 0:
                raise asyncio.TimeoutError()
            return r

        hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
        lines = hdr_raw[:-4].split(b"\r\n")
        status_code = 0
        if lines:
            parts = lines[0].decode("ascii", errors="ignore").split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

        content_length: int | None = None
        is_chunked = False
        keep_alive = True
        for hline in lines[1:]:
            k, sep, v = hline.partition(b":")
            if not sep:
                continue
            kl = k.strip().lower()
            vl = v.strip().lower()
            if kl == b"content-length" and vl.isdigit():
                content_length = int(vl)
            elif kl == b"transfer-encoding" and b"chunked" in vl:
                is_chunked = True
            elif kl == b"connection" and b"close" in vl:
                keep_alive = False

        if status_code in (204, 304):
            return status_code, b"", keep_alive

        # طبق RFC 7230 در حضور chunked هدر Content-Length نادیده گرفته می‌شود + سقف ۶۴KB ضد پرشدن RAM
        if is_chunked:
            content_length = None

        if content_length is not None:
            if content_length > 65536:
                return 0, b"", False
            body = await asyncio.wait_for(reader.readexactly(content_length), timeout=_rem())
            return status_code, body, keep_alive

        if is_chunked:
            buf = bytearray()
            while len(buf) < 65536:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=_rem())
                if not chunk:
                    keep_alive = False
                    break
                buf.extend(chunk)
                # پشتیبانی کامل از پایان عادی (0\r\n\r\n)، chunk-extension و trailerهای انتهایی HTTP
                if buf.endswith(b"\r\n\r\n") or b"0\r\n\r\n" in buf[-32:] or b"\r\n0\r\n" in buf[-32:]:
                    decoded, done = decode_chunked_body(bytes(buf))
                    if done:
                        return status_code, decoded, keep_alive
            decoded, _ = decode_chunked_body(bytes(buf))
            return status_code, decoded, False

        buf = bytearray()
        while len(buf) < 65536:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
            if not chunk:
                break
            buf.extend(chunk)
        return status_code, bytes(buf), False

    async def _get_h2_conn(self) -> H2ClientConnection | None:
        if self._closed or not self._h2_supported or not self.is_https or self._upstream is not None:
            return None
        if self._h2_conn is not None and not self._h2_conn.closed:
            return self._h2_conn
        async with self._h2_lock:
            if not self._h2_supported:
                return None
            if self._h2_conn is not None and not self._h2_conn.closed:
                return self._h2_conn
            try:
                if self._h2_ssl_ctx is None:
                    # استفاده از create_ssl_context با CA Bundle اندروید ۱۶/Termux به‌جای ssl.create_default_context خام
                    ctx = create_ssl_context(alpn_protocols=["h2", "http/1.1"])
                    if self._ssl_ctx.verify_mode == ssl.CERT_NONE:
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                    self._h2_ssl_ctx = ctx
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        self.connect_host, self.port, ssl=self._h2_ssl_ctx, server_hostname=self.host
                    ),
                    timeout=self._timeout,
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
                if alpn != "h2":
                    fast_close_writer(writer, linger_zero=True)
                    self._h2_supported = False
                    return None
                conn = H2ClientConnection(reader, writer, max_concurrent_streams=64)
                await conn.start()
                self._h2_conn = conn
                self._h2_fail_streak = 0
                return conn
            except asyncio.CancelledError:
                raise
            except Exception:
                self._h2_fail_streak += 1
                self._rotate_bootstrap_ip()
                if self._h2_fail_streak >= 2:
                    self._h2_supported = False
                return None

    def _build_query_path(self, domain: str, qtype: str) -> str:
        sep = "&" if "?" in self.path else "?"
        return f"{self.path}{sep}name={quote(domain.strip(), safe='')}&type={qtype}"

    async def _query_via_h2(self, domain: str, qtype: str) -> tuple[str, int, bytes] | None:
        conn = await self._get_h2_conn()
        if conn is None:
            return None
        try:
            st, _hdrs, body = await conn.request(
                method="GET",
                path=self._build_query_path(domain, qtype),
                authority=self.host_hdr,
                scheme="https",
                headers=[
                    ("accept", "application/dns-json"),
                    ("user-agent", "Mozilla/5.0"),
                ],
                timeout=self._timeout,
            )
            self.h2_queries_served += 1
            return "ok", st, body
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            # تایم‌اوت یک استریم نباید اتصال اشتراکی ۶۴-استریمی HTTP/2 را برای بقیه کوئری‌ها قطع کند!
            if conn.closed and self._h2_conn is conn:
                self._h2_conn = None
            return "timeout", 0, b""
        except Exception:
            await conn.close()
            if self._h2_conn is conn:
                self._h2_conn = None
            return None

    def _parse_doh_json_payload(
        self,
        status_code: int,
        body: bytes,
        qtype: str,
    ) -> tuple[str, tuple[str, ...], int | None, str]:
        if status_code != 200:
            if status_code in (403, 429) or status_code >= 500:
                self._record_cb_transient_fail()
            return "transient", (), None, f"doh_http_{status_code}:{self.host}"

        data = orjson.loads(body)
        if not isinstance(data, dict):
            return "transient", (), None, "doh_invalid_json"

        raw_status = data.get("Status", -1)
        try:
            rcode = int(raw_status)
        except (TypeError, ValueError):
            self._record_cb_transient_fail()
            return "transient", (), None, f"doh_bad_status:{self.host}"
        if rcode in (0, 3):
            self._record_cb_ok()
        if rcode == 3:
            return "nxdomain", (), None, f"DOH_NXDOMAIN:{self.host}"
        if rcode != 0:
            if rcode in (2, 5):
                self._record_cb_transient_fail()
            return "transient", (), None, f"doh_rcode_{rcode}:{self.host}"

        expected_type = 1 if qtype == "A" else 28
        raw_answers = data.get("Answer") or []
        extracted: list[tuple[str, int | None]] = []
        if isinstance(raw_answers, list):
            for ans in raw_answers:
                if not isinstance(ans, dict):
                    continue
                try:
                    ans_type = int(ans.get("type", 0))
                except (TypeError, ValueError):
                    continue
                if ans_type != expected_type:
                    continue
                ttl_raw = ans.get("TTL")
                ttl_v = int(ttl_raw) if isinstance(ttl_raw, (int, float)) and ttl_raw >= 0 else None
                extracted.append((str(ans.get("data", "")).strip(), ttl_v))
        valid_ips, min_ttl, saw_poisoned = filter_dns_ip_answers(extracted, max_ips=3)
        if valid_ips:
            return "ok", valid_ips, min_ttl, ("poisoned_partial" if saw_poisoned else "")
        if saw_poisoned:
            return "poisoned", (), None, f"poisoned_private_ip:{self.host}"
        return "nodata", (), None, f"DOH_NODATA:{self.host}"

    async def query(self, domain: str, qtype: str = "A") -> tuple[str, tuple[str, ...], int | None, str]:
        """
        خروجی: (status, ips_tuple, min_ttl_sec, message)
        status یکی از: 'ok' | 'nxdomain' | 'nodata' | 'poisoned' | 'transient'
        """
        await self._limiter.acquire()
        if self._closed:
            return "transient", (), None, f"doh_pool_closed:{self.host}"
        h2_res = await self._query_via_h2(domain, qtype) if self._h2_supported else None
        conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        reuse_conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None

        if h2_res is not None:
            h2_state, status_code, body = h2_res
            if h2_state == "timeout":
                self._record_cb_transient_fail()
                return "transient", (), None, f"doh_h2_timeout:{self.host}"
            try:
                return self._parse_doh_json_payload(status_code, body, qtype)
            except Exception as exc:
                self._record_cb_transient_fail()
                return "transient", (), None, f"doh_err:{type(exc).__name__}:{exc}"

        conn = await self._pool.get()
        req = (
            f"GET {self._build_query_path(domain, qtype)} HTTP/1.1\r\n"
            f"Host: {self.host_hdr}\r\n"
            f"Accept: application/dns-json\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii")

        try:
            for conn_try in range(2):
                if conn is None or conn[1].is_closing():
                    if conn is not None:
                        fast_close_writer(conn[1], linger_zero=True)
                    conn = await self._open_conn()
                reader, writer = conn
                try:
                    writer.write(req)
                    await writer.drain()
                    status_code, body, keep_alive = await self._read_http_response(reader, self._timeout)
                    if keep_alive and not writer.is_closing():
                        reuse_conn = conn
                    else:
                        fast_close_writer(writer, linger_zero=True)
                    break
                except BaseException as io_exc:
                    fast_close_writer(writer, linger_zero=True)
                    conn = None
                    if isinstance(io_exc, asyncio.CancelledError):
                        raise
                    if conn_try == 1:
                        self._record_cb_transient_fail()
                        return "transient", (), None, f"doh_io_err:{self.host}"
            else:
                return "transient", (), None, f"doh_conn_failed:{self.host}"

            return self._parse_doh_json_payload(status_code, body, qtype)
        except asyncio.TimeoutError:
            self._record_cb_transient_fail()
            return "transient", (), None, f"doh_timeout:{self.host}"
        except Exception as exc:
            self._record_cb_transient_fail()
            return "transient", (), None, f"doh_err:{type(exc).__name__}:{exc}"
        finally:
            if self._closed:
                if reuse_conn is not None:
                    fast_close_writer(reuse_conn[1], linger_zero=True)
            else:
                self._pool.put_nowait(reuse_conn)

    async def close_all(self) -> None:
        self._closed = True
        async with self._h2_lock:
            if self._h2_conn is not None:
                try:
                    await self._h2_conn.close()
                except Exception:
                    pass
                self._h2_conn = None
        while not self._pool.empty():
            item = self._pool.get_nowait()
            if item is not None:
                fast_close_writer(item[1], linger_zero=True)
