"""Low-level HTTP/HTTPS proxy probe protocols, target health tracker & chunked counter.

Extracted from scanner/ip_prober.py so transport protocols, target scoring, and HTTP
header helpers are cleanly decoupled from high-level probe/benchmark orchestration.
All symbols are re-exported in scanner/ip_prober.py for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import base64
import secrets
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from models.schemas import TriageClass
from utils.net_socket import (
    decode_chunked_body,
    fast_close_transport,
    set_tcp_nodelay,
)


def _require_write_transport(transport: asyncio.BaseTransport | None) -> asyncio.WriteTransport:
    """تضمین تایپ WriteTransport بدون اتکا به assert (ایمن در حالت python -O)."""
    if not isinstance(transport, asyncio.WriteTransport):
        raise TypeError(f"Expected asyncio.WriteTransport, got {type(transport).__name__}")
    return transport


# هدرهایی که فقط از سرور مقصد واقعی (یا CDN) می‌آیند و در پاسخ‌های ساختگی Xray/sing-box وجود ندارند
_ORIGIN_SIGNATURE_HEADERS = frozenset({b"server", b"cf-ray", b"date", b"via", b"x-amzn-requestid", b"alt-svc"})


@dataclass(slots=True)
class ProbeOutcome:
    triage: TriageClass
    exit_ipv4: str = ""
    country_code: str = ""
    colo: str = ""
    ping_ms: float = 0.0
    ping_type: str = "unknown"      # gate_http | trace_http | ipv4_http | rescue_https | fallback_204
    probe_source: str = ""
    error_message: str = ""
    is_cloudflare: bool = False
    warm_ping_ms: float | None = None


class ParsedTarget:
    """هدف تست پیش‌پارس‌شده برای HTTP Proxy تک‌پاکتی و تونل HTTPS CONNECT."""

    __slots__ = (
        "url",
        "is_https",
        "is_trace",
        "is_204",
        "host",
        "port",
        "host_hdr",
        "path",
        "method",
        "origin_req_bytes",
        "_range_req_cache",
    )

    def __init__(self, url: str, *, is_204: bool = False) -> None:
        self.url = url
        parsed = urlsplit(url)
        self.is_https = parsed.scheme.lower() == "https"
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.is_https else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        self.path = path
        self.is_trace = "cdn-cgi/trace" in path
        self.is_204 = is_204 or ("generate_204" in path)
        self.method = "HEAD" if self.is_204 else "GET"
        h_fmt = f"[{self.host}]" if ":" in self.host else self.host
        self.host_hdr = h_fmt if self.port in (80, 443) else f"{h_fmt}:{self.port}"
        self.origin_req_bytes = (
            f"{self.method} {self.path} HTTP/1.1\r\n"
            f"Host: {self.host_hdr}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        self._range_req_cache: dict[int, bytes] = {}

    def build_range_get_req(self, range_end: int) -> bytes:
        """ساخت و کش کردن هدر ثابت HTTP GET Range جهت حذف قالب‌بندی تکراری در تست ۶۴KB (v77)."""
        cached = self._range_req_cache.get(range_end)
        if cached is not None:
            return cached
        scheme_str = "https" if self.is_https else "http"
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host_hdr}\r\n"
            f"Referer: {scheme_str}://{self.host_hdr}/\r\n"
            f"Accept: */*\r\n"
            f"Range: bytes=0-{range_end}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        self._range_req_cache[range_end] = req
        return req

    def build_single_packet_http_proxy_req(self, proxy_auth_header: str, *, cache_buster: bool = False) -> bytes:
        auth_line = f"Proxy-Authorization: {proxy_auth_header}\r\n" if proxy_auth_header else ""
        req_url = self.url
        if cache_buster and self.is_204:
            sep = "&" if "?" in req_url else "?"
            req_url = f"{req_url}{sep}t={secrets.token_hex(3)}"
        return (
            f"{self.method} {req_url} HTTP/1.1\r\n"
            f"Host: {self.host_hdr}\r\n"
            f"{auth_line}"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            f"Accept: */*\r\n"
            f"Proxy-Connection: close\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")

    def build_connect_req(self, proxy_auth_header: str) -> bytes:
        auth_line = f"Proxy-Authorization: {proxy_auth_header}\r\n" if proxy_auth_header else ""
        h_fmt = f"[{self.host}]" if ":" in self.host else self.host
        authority = f"{h_fmt}:{self.port}"
        return (
            f"CONNECT {authority} HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            f"{auth_line}"
            f"Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("ascii")


class TargetHealthTracker:
    """ردیاب سلامت و سرعت EWMA سایت‌های پروب و آینه‌های 64KB برای انتخاب سریع‌ترین هدف سالم و دور زدن 429/5xx."""

    def __init__(self, targets: list[ParsedTarget] | tuple[ParsedTarget, ...], cooldown_sec: float = 30.0) -> None:
        self._targets = list(targets)
        self._cooldown_sec = cooldown_sec
        n = len(self._targets)
        self._fail_streaks = [0] * n
        self._cooldown_hits = [0] * n
        self._cooldown_until = [0.0] * n
        self._ewma_ms: list[float | None] = [None] * n
        self._success_ewma: list[float] = [1.0] * n
        self._rr_cursor = 0

    def expected_completion_ms(self, idx: int) -> float:
        """محاسبه زمان تکمیل مورد انتظار (Expected Completion Time — v80): EWMA_ms / max(0.15, success_rate)^2."""
        base_ms = self._ewma_ms[idx] if self._ewma_ms[idx] is not None else (350.0 + idx * 20.0)
        sr = max(0.15, min(1.0, self._success_ewma[idx]))
        return base_ms / (sr * sr)

    def ordered_indices(
        self,
        exclude_indices: set[int] | None = None,
        exclude_urls: set[str] | None = None,
    ) -> list[int]:
        """مرتب‌سازی هوشمند اندیس آینه‌ها بر مبنای کمترین زمان تکمیل مورد انتظار (ECT)، سپس آینه‌های در Cooldown."""
        n = len(self._targets)
        now = time.monotonic()
        excluded_idx = exclude_indices or set()
        excluded_url = exclude_urls or set()
        healthy: list[tuple[float, int]] = []
        cooling: list[tuple[float, int]] = []
        for i in range(n):
            if i in excluded_idx or self._targets[i].url in excluded_url:
                continue
            if now >= self._cooldown_until[i]:
                healthy.append((self.expected_completion_ms(i), i))
            else:
                cooling.append((self._cooldown_until[i], i))
        healthy.sort(key=lambda x: x[0])
        cooling.sort(key=lambda x: x[0])
        return [i for _, i in healthy] + [i for _, i in cooling]

    def pick_target(
        self,
        exclude_indices: set[int] | None = None,
        exclude_urls: set[str] | None = None,
        prefer_primary: bool = False,
    ) -> tuple[int, ParsedTarget]:
        n = len(self._targets)
        now = time.monotonic()
        excluded_idx = exclude_indices or set()
        excluded_url = exclude_urls or set()

        # رفع A5: برای همسانی معیار ping_ms، در حالت Trace-first هدف اصلی (index 0) تا وقتی سالم است ثابت می‌ماند
        if prefer_primary and 0 not in excluded_idx and self._targets[0].url not in excluded_url:
            if now >= self._cooldown_until[0]:
                return 0, self._targets[0]

        ordered = self.ordered_indices(exclude_indices=excluded_idx, exclude_urls=excluded_url)
        if ordered:
            best_idx = ordered[0]
            if self._ewma_ms[best_idx] is not None and now >= self._cooldown_until[best_idx]:
                return best_idx, self._targets[best_idx]

        for _ in range(n):
            idx = self._rr_cursor % n
            self._rr_cursor += 1
            if idx in excluded_idx or self._targets[idx].url in excluded_url:
                continue
            if now >= self._cooldown_until[idx]:
                return idx, self._targets[idx]

        for i in range(n):
            if i not in excluded_idx and self._targets[i].url not in excluded_url:
                return i, self._targets[i]
        return 0, self._targets[0]

    def report_ok(self, idx: int, latency_ms: float | None = None) -> None:
        if 0 <= idx < len(self._fail_streaks):
            self._fail_streaks[idx] = 0
            self._cooldown_hits[idx] = 0
            self._cooldown_until[idx] = 0.0
            self._success_ewma[idx] = self._success_ewma[idx] * 0.80 + 0.20
            if latency_ms is not None and latency_ms > 0:
                prev = self._ewma_ms[idx]
                self._ewma_ms[idx] = float(latency_ms) if prev is None else (prev * 0.75 + float(latency_ms) * 0.25)

    def report_server_error(self, idx: int) -> None:
        if 0 <= idx < len(self._fail_streaks):
            self._success_ewma[idx] = self._success_ewma[idx] * 0.75
            self._fail_streaks[idx] += 1
            if self._fail_streaks[idx] >= 3:
                self._cooldown_hits[idx] = min(4, self._cooldown_hits[idx] + 1)
                backoff_mult = 2 ** (self._cooldown_hits[idx] - 1)
                self._cooldown_until[idx] = time.monotonic() + (self._cooldown_sec * backoff_mult)
                self._fail_streaks[idx] = 0

    def report_timeout(self, idx: int, elapsed_ms: float = 2500.0) -> None:
        """جریمه نرم EWMA و نرخ موفقیت برای آینه‌های کند یا تایم‌اوت‌شده تا آینه‌های سریع‌تر فوراً در اولویت قرار گیرند (v80)."""
        if 0 <= idx < len(self._ewma_ms):
            self._success_ewma[idx] = self._success_ewma[idx] * 0.80
            penalty_ms = max(800.0, float(elapsed_ms))
            prev = self._ewma_ms[idx]
            self._ewma_ms[idx] = penalty_ms if prev is None else (prev * 0.80 + penalty_ms * 0.20)


class _IncrementalChunkedCounter:
    """شمارنده خطی O(N) برای محاسبه دقیق بایت‌های بدنه Chunked بدون بازخوانی از ابتدای بافر در هر پکت (v77)."""

    __slots__ = ("_pos", "_state", "_chunk_rem", "payload_bytes", "done")

    def __init__(self) -> None:
        self._pos = 0
        self._state = 0  # 0=read_size, 1=read_data, 2=read_data_crlf
        self._chunk_rem = 0
        self.payload_bytes = 0
        self.done = False

    def feed(self, buf: bytearray | bytes) -> int:
        n = len(buf)
        while not self.done and self._pos < n:
            if self._state == 0:
                crlf = buf.find(b"\r\n", self._pos)
                if crlf == -1:
                    break
                sz_part = bytes(buf[self._pos:crlf]).split(b";", 1)[0].strip()
                self._pos = crlf + 2
                try:
                    csize = int(sz_part, 16)
                except ValueError:
                    self.done = True
                    break
                if csize <= 0:
                    self.done = True
                    break
                self._chunk_rem = csize
                self._state = 1
            elif self._state == 1:
                avail = n - self._pos
                take = avail if avail < self._chunk_rem else self._chunk_rem
                self.payload_bytes += take
                self._pos += take
                self._chunk_rem -= take
                if self._chunk_rem == 0:
                    self._state = 2
            else:
                if n - self._pos < 2:
                    break
                self._pos += 2
                self._state = 0
        return self.payload_bytes


def _make_basic_auth_header(username: str, password: str) -> str:
    if not username:
        return ""
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _parse_http_status_and_headers(header_bytes: bytes) -> tuple[int, int | None, bool, bool]:
    """
    پارس هدر HTTP/1.1 -> (status_code, content_length, is_chunked, has_origin_signature)
    has_origin_signature=True یعنی پاسخ واقعاً از سرور مقصد/CDN آمده نه پاسخ ساختگی محلی Xray/sing-box.
    """
    lines = header_bytes.split(b"\r\n")
    status_code = 0
    if lines:
        parts = lines[0].decode("ascii", errors="ignore").split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status_code = int(parts[1])
    content_length: int | None = None
    is_chunked = False
    has_origin_sig = False
    for hline in lines[1:]:
        hname, hsep, hval = hline.partition(b":")
        if not hsep:
            continue
        hname_l = hname.strip().lower()
        if hname_l in _ORIGIN_SIGNATURE_HEADERS:
            has_origin_sig = True
        if hname_l == b"content-length":
            val_s = hval.strip()
            if val_s.isdigit():
                content_length = int(val_s)
        elif hname_l == b"transfer-encoding" and b"chunked" in hval.lower():
            is_chunked = True
    return status_code, content_length, is_chunked, has_origin_sig


def _is_local_core_synthetic_error(status_code: int, has_origin_sig: bool, body_len: int) -> bool:
    """تفکیک 502/503 ساختگی هسته Xray/sing-box از خطای واقعی سرور مقصد (رفع #3)."""
    return status_code in {502, 503} and not has_origin_sig and body_len == 0


class _SinglePacketHttpProtocol(asyncio.Protocol):
    __slots__ = (
        "_req_bytes",
        "_is_204",
        "_future",
        "_transport",
        "_buf",
        "_header_end",
        "_status_code",
        "_content_length",
        "_is_chunked",
        "_has_origin_sig",
    )

    def __init__(
        self,
        req_bytes: bytes,
        is_204: bool,
        future: asyncio.Future[tuple[int, bytes, str, bool]],
    ) -> None:
        self._req_bytes = req_bytes
        self._is_204 = is_204
        self._future = future
        self._transport: asyncio.BaseTransport | None = None
        self._buf = bytearray()
        self._header_end = -1
        self._status_code = 0
        self._content_length: int | None = None
        self._is_chunked = False
        self._has_origin_sig = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport
        set_tcp_nodelay(transport)
        _require_write_transport(transport).write(self._req_bytes)

    def data_received(self, data: bytes) -> None:
        if self._future.done():
            return
        self._buf.extend(data)

        if self._header_end == -1:
            idx = self._buf.find(b"\r\n\r\n")
            if idx != -1:
                self._header_end = idx + 4
                (
                    self._status_code,
                    self._content_length,
                    self._is_chunked,
                    self._has_origin_sig,
                ) = _parse_http_status_and_headers(bytes(self._buf[:idx]))
                if self._is_204 or self._status_code != 200:
                    raw_tail = bytes(self._buf[self._header_end :])
                    # رفع N-02: اگر سرور مبدأ Content-Length > 0 یا Chunked اعلام کرده باشد، پاسخ ساختگی خالی هسته نیست
                    has_origin_or_body = (
                        self._has_origin_sig
                        or self._is_chunked
                        or (self._content_length is not None and self._content_length > 0)
                    )
                    self._finish(self._status_code, raw_tail, "", has_origin_or_body)
                    return

        if self._header_end != -1 and self._status_code == 200:
            raw_body = bytes(self._buf[self._header_end :])
            if self._is_chunked:
                body, complete = decode_chunked_body(raw_body)
                if complete:
                    self._finish(200, body, "", self._has_origin_sig)
                    return
            elif self._content_length is not None and len(raw_body) >= self._content_length:
                self._finish(200, raw_body[: self._content_length], "", self._has_origin_sig)
                return

        if len(self._buf) >= 8192:
            raw_body = bytes(self._buf[self._header_end :]) if self._header_end != -1 else b""
            self._finish(
                self._status_code,
                raw_body,
                "" if self._header_end != -1 else "eof",
                self._has_origin_sig,
            )

    def eof_received(self) -> bool:
        self._finalize_on_close()
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        if self._future.done():
            return
        if self._header_end != -1:
            self._finalize_on_close()
            return
        if isinstance(exc, ConnectionResetError):
            self._future.set_result((0, b"", "connection_reset", False))
        elif isinstance(exc, BrokenPipeError):
            self._future.set_result((0, b"", "broken_pipe", False))
        elif isinstance(exc, ssl.SSLError):
            self._future.set_result((0, b"", "tunnel_tls_broken", False))
        elif exc is not None:
            self._future.set_result((0, b"", "os_error", False))
        else:
            self._future.set_result((0, b"", "eof", False))

    def _finalize_on_close(self) -> None:
        if self._future.done():
            return
        if self._header_end == -1:
            self._future.set_result((0, b"", "eof", False))
            return
        raw_body = bytes(self._buf[self._header_end :])
        if self._is_chunked:
            decoded, _ = decode_chunked_body(raw_body)
            raw_body = decoded or raw_body
        self._future.set_result((self._status_code, raw_body, "", self._has_origin_sig))

    def _finish(self, status: int, body: bytes, err: str, has_origin_sig: bool) -> None:
        if not self._future.done():
            self._future.set_result((status, body, err, has_origin_sig))
        fast_close_transport(self._transport, linger_zero=True)


class _BufferedTunnelProtocol(asyncio.Protocol):
    __slots__ = ("_buf", "_waiter", "_closed", "_exc", "_seq", "transport")

    def __init__(self) -> None:
        self._buf = bytearray()
        self._waiter: asyncio.Future[None] | None = None
        self._closed = False
        self._exc: Exception | None = None
        self._seq = 0
        self.transport: asyncio.BaseTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport
        set_tcp_nodelay(transport)

    def data_received(self, data: bytes) -> None:
        self._buf.extend(data)
        self._seq += 1
        if self._waiter is not None and not self._waiter.done():
            self._waiter.set_result(None)

    def eof_received(self) -> bool:
        self._closed = True
        self._seq += 1
        if self._waiter is not None and not self._waiter.done():
            self._waiter.set_result(None)
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        self._closed = True
        self._exc = exc
        self._seq += 1
        if self._waiter is not None and not self._waiter.done():
            self._waiter.set_result(None)

    async def _wait_more(self, timeout: float, seen_seq: int | None = None) -> None:
        if self._closed or (seen_seq is not None and self._seq != seen_seq):
            return
        loop = asyncio.get_running_loop()
        self._waiter = loop.create_future()
        try:
            await asyncio.wait_for(self._waiter, timeout=timeout)
        finally:
            self._waiter = None

    async def read_headers(self, deadline: float) -> bytes | None:
        while True:
            seq = self._seq
            idx = self._buf.find(b"\r\n\r\n")
            if idx != -1:
                hdr = bytes(self._buf[:idx])
                del self._buf[: idx + 4]
                return hdr
            if self._closed or len(self._buf) >= 8192:
                return None
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise asyncio.TimeoutError()
            await self._wait_more(rem, seen_seq=seq)

    async def read_http_body(
        self,
        content_length: int | None,
        is_chunked: bool,
        deadline: float,
    ) -> bytes:
        while True:
            seq = self._seq
            raw = bytes(self._buf)
            if is_chunked:
                decoded, complete = decode_chunked_body(raw)
                if complete:
                    return decoded
            elif content_length is not None and len(raw) >= content_length:
                return raw[:content_length]
            if self._closed or len(self._buf) >= 8192:
                if is_chunked:
                    decoded, _ = decode_chunked_body(raw)
                    return decoded or raw
                return raw
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise asyncio.TimeoutError()
            await self._wait_more(rem, seen_seq=seq)
