"""Low-level TCP/TLS probe protocols, SYN rate pacer, and /24+/16 subnet quarantine tracker.

Extracted from precheck/tcp_precheck.py to eliminate Win32/POSIX error-classification
duplication and unify /24 + /16 quarantine tracking into a single source of truth.
"""
from __future__ import annotations

import asyncio
import errno
import time
from collections import defaultdict

from models.schemas import ProxyRecord
from utils.cloudflare_ips import is_cloudflare_ip
from utils.net_socket import fast_close_transport


class _TcpConnectProbeProtocol(asyncio.Protocol):
    """پروتکل فوق‌سبک بدون StreamReader/Writer: به محض اتصال، سوکت را با SO_LINGER می‌بندد."""

    __slots__ = ()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        fast_close_transport(transport, linger_zero=True)


def _ipv4_slash16(ip_str: str) -> str | None:
    """استخراج فوق‌سریع ساب‌نت /16 برای تشخیص بلک‌هول رنج‌های دیتاسنتری در ایران."""
    if ":" in ip_str:
        return None
    parts = ip_str.split(".")
    if len(parts) != 4:
        return None
    for p in parts:
        if not p.isdigit() or len(p) > 3 or int(p) > 255:
            return None
    return f"{parts[0]}.{parts[1]}.0.0/16"


def _ipv4_slash24(ip_str: str) -> str | None:
    """استخراج فوق‌سریع ساب‌نت /24 بدون ساخت شیء ipaddress در حلقه داغ TCP."""
    if ":" in ip_str:
        return None
    parts = ip_str.split(".")
    if len(parts) != 4:
        return None
    for p in parts:
        if not p.isdigit() or len(p) > 3 or int(p) > 255:
            return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


class _SynRatePacer:
    """محدودکننده نرم نرخ ارسال بسته‌های TCP SYN جهت جلوگیری از فعال‌سازی Anti-Flood و پرشدن جدول NAT مودم/CGNAT."""

    __slots__ = ("_interval", "_burst", "_tokens", "_last_ts", "_lock")

    def __init__(self, rate_per_sec: float, *, burst: int = 24) -> None:
        rate = float(rate_per_sec)
        self._interval = (1.0 / rate) if rate > 0 else 0.0
        self._burst = float(max(1, min(64, int(burst))))
        self._tokens = self._burst
        self._last_ts = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        if self._interval <= 0.0:
            return
        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = max(0.0, now - self._last_ts)
                self._last_ts = now
                self._tokens = min(self._burst, self._tokens + elapsed / self._interval)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_s = (1.0 - self._tokens) * self._interval
            await asyncio.sleep(min(0.05, wait_s))


def _classify_tcp_os_error(exc: OSError) -> tuple[str, str]:
    """
    طبقه‌بندی واحد خطاهای OSError سوکت TCP روی ویندوز ۱۱ و POSIX/Android 16:
    - فقط 10061 / ECONNREFUSED به‌عنوان refused علامت می‌خورد.
    - 10048/10055/10024 و EMFILE/ENFILE/ENOBUFS/ENOMEM/EADDRNOTAVAIL به‌عنوان local_err.
    - Host/Network Unreachable قابل بازتست (timeout).
    """
    win_err = getattr(exc, "winerror", None)
    if win_err in {10048, 10055, 10024}:
        return "local_err", f"win_local_socket_err_{win_err}"
    if win_err == 10061:
        return "refused", "connection_refused_10061"
    if win_err in {10065, 10051}:
        return "timeout", f"os_unreachable_{win_err}"
    err_no = getattr(exc, "errno", None)
    if err_no in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL}:
        return "local_err", f"posix_local_socket_err_{err_no}"
    if err_no == errno.ECONNREFUSED:
        return "refused", "connection_refused"
    if err_no in {errno.EHOSTUNREACH, errno.ENETUNREACH}:
        return "timeout", f"posix_unreachable_{err_no}"
    return "timeout", f"os_error: {exc}"


async def probe_tcp_once(ip: str, port: int, timeout: float) -> tuple[str, float | None, str]:
    """تست اتصال TCP سطح پایین با loop.create_connection + SO_LINGER(1, 0)."""
    loop = asyncio.get_running_loop()
    t0 = time.perf_counter()
    transport: asyncio.BaseTransport | None = None
    try:
        transport, _ = await asyncio.wait_for(
            loop.create_connection(_TcpConnectProbeProtocol, ip, port),
            timeout=timeout,
        )
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return "alive", rtt_ms, ""
    except asyncio.TimeoutError:
        return "timeout", None, f"tcp_timeout_{timeout}s"
    except ConnectionRefusedError:
        return "refused", None, "connection_refused"
    except OSError as exc:
        st, err = _classify_tcp_os_error(exc)
        return st, None, err
    except Exception as exc:
        return "timeout", None, f"{type(exc).__name__}: {exc}"
    finally:
        if transport is not None:
            fast_close_transport(transport, linger_zero=True)


class _FusedTcpTlsPeekProtocol(asyncio.Protocol):
    """
    پروتکل هم‌جوشی تک‌سوکتی TCP + TLS ClientHello Peek:
    - بلافاصله پس از برقراری TCP، روی همان سوکتِ از قبل باز ClientHello با SNI واقعی می‌فرستد.
    - اولین بایت پاسخ را خوانده و بلافاصله با SO_LINGER(1,0) می‌بندد (صفر اتصال TCP اضافه!).
    """

    __slots__ = ("_hello", "_t0", "_tcp_ms", "_fut", "_transport", "_buf")

    def __init__(self, hello_bytes: bytes, t0: float, fut: asyncio.Future[tuple[float, str, float | None]]) -> None:
        self._hello = hello_bytes
        self._t0 = t0
        self._tcp_ms = 0.0
        self._fut = fut
        self._transport: asyncio.BaseTransport | None = None
        self._buf = bytearray()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport
        self._tcp_ms = round((time.perf_counter() - self._t0) * 1000.0, 2)
        if isinstance(transport, asyncio.WriteTransport):
            transport.write(self._hello)
        elif not self._fut.done():
            self._fut.set_result((self._tcp_ms, "ambiguous", None))

    def data_received(self, data: bytes) -> None:
        if self._fut.done():
            return
        self._buf.extend(data)
        if len(self._buf) >= 1:
            b0 = self._buf[0]
            tls_ms = round((time.perf_counter() - self._t0) * 1000.0, 2)
            if b0 == 0x16:
                self._fut.set_result((self._tcp_ms, "ok", tls_ms))
            elif b0 == 0x15:
                self._fut.set_result((self._tcp_ms, "tls_alert", tls_ms))
            else:
                self._fut.set_result((self._tcp_ms, "ambiguous", tls_ms))
            fast_close_transport(self._transport, linger_zero=True)

    def eof_received(self) -> bool:
        if not self._fut.done():
            self._fut.set_result((self._tcp_ms, "reset", None))
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._fut.done():
            self._fut.set_result((self._tcp_ms, "reset", None))


def _pick_tls_peek_sni(recs: list[ProxyRecord]) -> str:
    """اگر رکوردهای این (ip, port) از TLS با SNI معتبر استفاده می‌کنند، SNI نماینده را برمی‌گرداند."""
    for r in recs:
        if r.security == "tls":
            sni = (r.sni or r.server_host or "").strip()
            if sni and "." in sni and not sni.replace(".", "").isdigit():
                return sni
    return ""


async def probe_tcp_and_tls_peek(
    ip: str,
    port: int,
    timeout: float,
    *,
    sni: str = "",
) -> tuple[str, float | None, str, str, float | None]:
    """
    تلفیق تک‌سوکتی TCP + TLS ClientHello Peek:
    خروجی: (tcp_status, tcp_rtt_ms, err, tls_peek_state, tls_rtt_ms)
    """
    if not sni:
        st, rtt, err = await probe_tcp_once(ip, port, timeout)
        return st, rtt, err, "", None

    from scanner.saturation_oracle import build_minimal_tls_client_hello

    loop = asyncio.get_running_loop()
    t0 = time.perf_counter()
    hello = build_minimal_tls_client_hello(sni)
    fut: asyncio.Future[tuple[float, str, float | None]] = loop.create_future()
    transport: asyncio.BaseTransport | None = None
    try:
        transport, proto = await asyncio.wait_for(
            loop.create_connection(lambda: _FusedTcpTlsPeekProtocol(hello, t0, fut), ip, port),
            timeout=timeout,
        )
        rem_tls = min(1.8, max(0.35, timeout - (time.perf_counter() - t0)))
        try:
            tcp_ms, tls_st, tls_ms = await asyncio.wait_for(fut, timeout=rem_tls)
            return "alive", tcp_ms, "", tls_st, tls_ms
        except asyncio.TimeoutError:
            tcp_ms = proto._tcp_ms or round((time.perf_counter() - t0) * 1000.0, 2)
            return "alive", tcp_ms, "", "ambiguous", None
    except asyncio.TimeoutError:
        return "timeout", None, f"tcp_timeout_{timeout}s", "", None
    except ConnectionRefusedError:
        return "refused", None, "connection_refused", "", None
    except OSError as exc:
        st, err = _classify_tcp_os_error(exc)
        return st, None, err, "", None
    except Exception as exc:
        return "timeout", None, f"{type(exc).__name__}: {exc}", "", None
    finally:
        if transport is not None:
            fast_close_transport(transport, linger_zero=True)


class _SubnetQuarantineTracker:
    """
    ردیاب یکپارچه قرنطینه ساب‌نت‌های /24 و /16 (منبع واحد با رفع باگ ناهماهنگی شمارنده زنده /16):
    - کلیدهای `/24` و `/16` هر دو در یک دیکشنری یکپارچه `alive_ips` ثبت می‌شوند تا پس از Pass 1
      هر ساب‌نت /16 که حتی ۱ IP زنده داشته، دقیقاً به‌عنوان قرنطینه کاذب بازصف‌گذاری شود.
    - رنج‌های Cloudflare به‌طور کامل از قرنطینه معاف هستند.
    """

    def __init__(
        self,
        *,
        enabled: bool,
        slash24_threshold: int = 8,
        enable_slash16: bool = True,
        slash16_threshold: int = 24,
    ) -> None:
        self.enabled = bool(enabled)
        self.q24_threshold = max(3, int(slash24_threshold))
        self.use_s16 = self.enabled and bool(enable_slash16)
        self.s16_threshold = max(12, int(slash16_threshold))

        self.alive_ips: dict[str, int] = defaultdict(int)
        self._timeout_ips_24: dict[str, set[str]] = defaultdict(set)
        self._timeout_ips_16: dict[str, set[str]] = defaultdict(set)
        self._dead_24s_in_16: dict[str, set[str]] = defaultdict(set)
        self.quarantined_subnets: set[str] = set()
        self.quarantined_eps: dict[tuple[str, int], str] = {}
        self.quarantined_by_subnet: dict[str, list[tuple[str, int]]] = defaultdict(list)

    def subnets_for_ip(self, ip_str: str) -> tuple[str | None, str | None]:
        if not self.enabled or is_cloudflare_ip(ip_str):
            return None, None
        s24 = _ipv4_slash24(ip_str)
        s16 = _ipv4_slash16(ip_str) if (self.use_s16 and s24 is not None) else None
        return s24, s16

    def check_and_quarantine(self, ep: tuple[str, int], s24: str | None, s16: str | None) -> bool:
        """اگر اندپوینت متعلق به یک ساب‌نت /24 یا /16 قرنطینه‌شده بدون IP زنده است، ثبت کرده و True برمی‌گرداند."""
        if s24 is not None and s24 in self.quarantined_subnets and self.alive_ips[s24] == 0:
            self.quarantined_eps[ep] = f"subnet_24_quarantined:{s24}"
            self.quarantined_by_subnet[s24].append(ep)
            return True
        if s16 is not None and s16 in self.quarantined_subnets and self.alive_ips[s16] == 0:
            self.quarantined_eps[ep] = f"subnet_16_quarantined:{s16}"
            self.quarantined_by_subnet[s16].append(ep)
            return True
        return False

    def record_alive(self, ip_str: str, s24: str | None = None, s16: str | None = None) -> None:
        if s24 is None and s16 is None:
            s24, s16 = self.subnets_for_ip(ip_str)
        if s24 is not None:
            self.alive_ips[s24] += 1
            self.quarantined_subnets.discard(s24)
        if s16 is not None:
            self.alive_ips[s16] += 1
            self.quarantined_subnets.discard(s16)

    def record_timeout(self, ip_str: str, s24: str | None, s16: str | None) -> None:
        if s24 is None or self.alive_ips[s24] > 0:
            return
        self._timeout_ips_24[s24].add(ip_str)
        if len(self._timeout_ips_24[s24]) >= self.q24_threshold:
            self.quarantined_subnets.add(s24)
            if s16 is not None:
                self._dead_24s_in_16[s16].add(s24)
        if s16 is not None and self.alive_ips[s16] == 0:
            self._timeout_ips_16[s16].add(ip_str)
            if len(self._dead_24s_in_16[s16]) >= 3 or len(self._timeout_ips_16[s16]) >= self.s16_threshold:
                self.quarantined_subnets.add(s16)

    def partition_after_pass1(
        self,
        rescue_candidates: list[tuple[str, int]],
        alive_rtt: dict[tuple[str, int], float],
        hard_dead: dict[tuple[str, int], str],
    ) -> tuple[list[tuple[str, int]], dict[str, list[tuple[str, int]]]]:
        """تفکیک قرنطینه‌های کاذب (دارای IP زنده در /24 یا /16) از ساب‌نت‌های مشکوک نیازمند راستی‌آزمایی."""
        requeued: list[tuple[str, int]] = []
        suspect_by_subnet: dict[str, list[tuple[str, int]]] = defaultdict(list)

        for subnet, q_eps in list(self.quarantined_by_subnet.items()):
            if self.alive_ips[subnet] > 0:
                self.quarantined_subnets.discard(subnet)
                for ep in q_eps:
                    self.quarantined_eps.pop(ep, None)
                    if ep not in alive_rtt and ep not in hard_dead:
                        requeued.append(ep)
            else:
                suspect_by_subnet[subnet].extend(q_eps)

        if self.enabled:
            for ep in rescue_candidates:
                s24, s16 = self.subnets_for_ip(ep[0])
                if s24 is not None and s24 in self.quarantined_subnets and self.alive_ips[s24] == 0:
                    self.quarantined_eps[ep] = f"subnet_24_quarantined:{s24}"
                    if ep not in suspect_by_subnet[s24]:
                        suspect_by_subnet[s24].append(ep)
                elif s16 is not None and s16 in self.quarantined_subnets and self.alive_ips[s16] == 0:
                    self.quarantined_eps[ep] = f"subnet_16_quarantined:{s16}"
                    if ep not in suspect_by_subnet[s16]:
                        suspect_by_subnet[s16].append(ep)

        return requeued, suspect_by_subnet
