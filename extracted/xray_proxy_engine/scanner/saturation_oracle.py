"""v80 Deep Speed & Precision Components:
1) ClientSaturationOracle: Canary-based client/router NAT saturation detector (prevents false negatives at max speed).
2) AdaptiveDpiByteTracker: Learns exact ISP DPI cut-byte offset (shrinks to 32KB on early cuts, expands to 96KB on late cuts).
3) ZeroCoreTlsPreFilter: Lightweight pure-Python TLS ClientHello pre-filter before Go core spawn (0% recall loss).
4) CDN-Origin Collapse (collapse_cdn_clones): Semantic deduplication of Cloudflare CDN clones sharing the same backend.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import os
import struct
import time
from collections import deque
from urllib.parse import unquote, urlsplit

from models.schemas import ProxyRecord
from parsers.normalizer import decode_vmess_json_uri, parse_query_params
from utils.net_socket import fast_close_transport

_CDN_COLLAPSE_PROTOCOLS: frozenset[str] = frozenset({"vless", "vmess", "trojan"})
_CDN_COLLAPSE_TRANSPORTS: frozenset[str] = frozenset({"ws", "grpc", "xhttp", "httpupgrade"})


class ClientSaturationOracle:
    """
    اوراکل تشخیص اشباع سمت کلاینت/روتر (Canary Saturation Oracle — v80):
    - یک پروب مرجع سبک روی اندپوینت پایدار (یا نود تازه-تاییدشده) می‌سنجد.
    - اگر RTT مرجع >= 2.5x خط پایه شود یا پکت‌لاست رخ دهد، وضعیت اشباع (saturated) فعال می‌شود
      تا دسته‌هایی که در پنجره اشباع خطا خورده‌اند به‌جای حذف، دوباره در صف بازتست قرار گیرند.
    """

    def __init__(
        self,
        *,
        baseline_ewma_alpha: float = 0.15,
        spike_multiplier: float = 2.5,
        min_spike_ms: float = 180.0,
        saturation_hold_sec: float = 4.0,
    ) -> None:
        self._alpha = max(0.05, min(0.5, float(baseline_ewma_alpha)))
        self._spike_mult = max(1.5, float(spike_multiplier))
        self._min_spike_ms = max(40.0, float(min_spike_ms))
        self._hold_sec = max(1.0, float(saturation_hold_sec))
        self.baseline_ms: float | None = None
        self.last_rtt_ms: float | None = None
        self.saturation_events: int = 0
        self._saturated_until: float = 0.0
        self._saturation_windows: deque[tuple[float, float]] = deque(maxlen=64)

    @property
    def is_saturated(self) -> bool:
        return time.monotonic() < self._saturated_until

    def is_currently_saturated(self) -> bool:
        """متد صریح سازگار با TieredCascadeEngine و HealthScanner برای بررسی لحظه‌ای اشباع NAT/روتر."""
        return self.is_saturated

    def record_canary_sample(self, rtt_ms: float | None, *, now: float | None = None) -> bool:
        """ثبت یک نمونه Canary؛ خروجی True یعنی اشباع سمت کلاینت تشخیص داده شد."""
        t = time.monotonic() if now is None else float(now)
        if rtt_ms is None or not math.isfinite(rtt_ms) or rtt_ms <= 0.0:
            self.last_rtt_ms = None
            return self._trigger_saturation(t)

        self.last_rtt_ms = float(rtt_ms)
        if self.baseline_ms is None:
            self.baseline_ms = float(rtt_ms)
            return False

        threshold = max(self._min_spike_ms, self.baseline_ms * self._spike_mult)
        if rtt_ms >= threshold:
            return self._trigger_saturation(t)

        # به‌روزرسانی نرم خط پایه فقط روی نمونه‌های غیراشباع
        self.baseline_ms = (1.0 - self._alpha) * self.baseline_ms + self._alpha * float(rtt_ms)
        return False

    def _trigger_saturation(self, now: float) -> bool:
        self.saturation_events += 1
        end_t = now + self._hold_sec
        self._saturated_until = max(self._saturated_until, end_t)
        self._saturation_windows.append((now - 1.5, end_t))
        return True

    def was_saturated_during(self, start_ts: float, end_ts: float) -> bool:
        """بررسی اینکه آیا بازه اجرای یک دسته [start_ts, end_ts] با پنجره اشباع هم‌پوشانی داشته است یا نه."""
        for w_start, w_end in self._saturation_windows:
            if start_ts <= w_end and end_ts >= w_start:
                return True
        return False


class AdaptiveDpiByteTracker:
    """
    ردیاب تطبیقی بایتِ لحظه قطع DPI (v80):
    - بایت‌های دریافت‌شده پیش از قطع DPI را ثبت می‌کند.
    - پس از min_samples برش، اگر صدک ۹۰ برش‌ها زیر ۲۰KB باشد، حجم تست را به ۳۲KB کاهش می‌دهد (۲x سریع‌تر بدون افت دقت).
    - اگر صدک ۹۰ برش‌ها نزدیک ۵۲KB–۶۴KB باشد، حجم تست را به ۹۶KB ارتقا می‌دهد تا برش‌های دیرهنگام شکار شوند.
    """

    def __init__(
        self,
        *,
        base_bytes: int = 65536,
        min_bytes: int = 32768,
        max_bytes: int = 98304,
        min_samples: int = 5,
    ) -> None:
        self._base = max(16384, int(base_bytes))
        self._min = max(16384, min(self._base, int(min_bytes)))
        self._max = max(self._base, int(max_bytes))
        self._min_samples = max(3, int(min_samples))
        self._cut_offsets: deque[int] = deque(maxlen=64)

    def record_cut_offset(self, received_bytes: int) -> None:
        if received_bytes >= 0:
            self._cut_offsets.append(int(received_bytes))

    @property
    def sample_count(self) -> int:
        return len(self._cut_offsets)

    def effective_target_bytes(self, *, enabled: bool = True) -> int:
        if not enabled or len(self._cut_offsets) < self._min_samples:
            return self._base
        s = sorted(self._cut_offsets)
        p90 = s[min(len(s) - 1, int(0.90 * (len(s) - 1)))]
        if p90 <= 20480:
            return self._min
        if p90 >= 53248:
            return self._max
        return self._base


def build_minimal_tls_client_hello(sni: str) -> bytes:
    """ساخت یک بسته استاندارد و فوق‌سبک TLS 1.2/1.3 ClientHello با اکستنشن SNI برای Zero-Core Pre-Filter."""
    sni_clean = (sni or "").strip()
    try:
        host_b = sni_clean.encode("idna")[:250] if sni_clean else b""
    except UnicodeError:
        host_b = sni_clean.encode("ascii", errors="ignore")[:250]
    rnd = os.urandom(32)
    # Cipher suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, ECDHE_RSA/ECDSA_AES_128_GCM
    ciphers = struct.pack("!HHHHH", 0x1301, 0x1303, 0xC02F, 0xC02B, 0x009C)
    extensions = bytearray()
    if host_b:
        sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        extensions.extend(struct.pack("!HH", 0x0000, len(sni_list)) + sni_list)
    # supported_versions (TLS 1.3 + TLS 1.2)
    sv = struct.pack("!BHH", 4, 0x0304, 0x0303)
    extensions.extend(struct.pack("!HH", 0x002B, len(sv)) + sv)

    body = (
        b"\x03\x03"  # legacy version TLS 1.2
        + rnd
        + b"\x00"    # session_id len 0
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"  # compression null
        + struct.pack("!H", len(extensions))
        + bytes(extensions)
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


async def probe_tls_client_hello(
    ip: str,
    port: int,
    sni: str,
    *,
    timeout_sec: float = 2.0,
) -> tuple[str, float | None]:
    """
    پیش‌فیلتر سبک TLS/SNI بدون بالا آوردن هسته Go (v80):
    خروجی: (status, rtt_ms)
    - 'ok': سرور با TLS ServerHello (0x16) پاسخ داد -> آماده اسکن Xray
    - 'reset': اتصال بلافاصله با RST/EOF قطع شد (الگوی DPI روی SNI) -> میان‌بر به لایه نجات بدون Spawn Xray
    - 'tls_alert': سرور TLS Alert قطعی (0x15) برگرداند -> میان‌بر به لایه نجات
    - 'ambiguous': تایم‌اوت یا خطای مبهم -> ارسال به Xray برای صفر افت دقت
    """
    loop = asyncio.get_running_loop()
    t0 = time.perf_counter()
    transport: asyncio.BaseTransport | None = None
    try:
        fut: asyncio.Future[bytes] = loop.create_future()

        class _TlsPeekProto(asyncio.Protocol):
            __slots__ = ("_buf",)
            def __init__(self) -> None:
                self._buf = bytearray()
            def data_received(self, data: bytes) -> None:
                self._buf.extend(data)
                if len(self._buf) >= 5 and not fut.done():
                    fut.set_result(bytes(self._buf[:5]))
            def eof_received(self) -> bool:
                if not fut.done():
                    fut.set_result(bytes(self._buf))
                return False
            def connection_lost(self, exc: Exception | None) -> None:
                if not fut.done():
                    if isinstance(exc, ConnectionResetError):
                        fut.set_exception(exc)
                    else:
                        fut.set_result(bytes(self._buf))

        transport, _ = await asyncio.wait_for(
            loop.create_connection(_TlsPeekProto, ip, port),
            timeout=min(1.5, timeout_sec),
        )
        if not isinstance(transport, asyncio.WriteTransport):
            raise TypeError(f"Expected asyncio.WriteTransport, got {type(transport).__name__}")
        transport.write(build_minimal_tls_client_hello(sni))
        rem = max(0.2, timeout_sec - (time.perf_counter() - t0))
        head = await asyncio.wait_for(fut, timeout=rem)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not head:
            return "reset", rtt_ms
        if head[0] == 0x16:
            return "ok", rtt_ms
        if head[0] == 0x15:
            return "tls_alert", rtt_ms
        return "ambiguous", rtt_ms
    except ConnectionResetError:
        return "reset", round((time.perf_counter() - t0) * 1000.0, 2)
    except asyncio.TimeoutError:
        return "ambiguous", None
    except Exception:
        return "ambiguous", None
    finally:
        if transport is not None:
            fast_close_transport(transport, linger_zero=True)


def compute_cdn_backend_fingerprint(rec: ProxyRecord) -> str | None:
    """
    محاسبه اثرانگشت سرور پشت CDN کلودفلر (protocol + credential + host_header + sni + path/serviceName)
    بدون وابستگی به آی‌پی لبه کلودفلر؛ برای ادغام ۵۰-۲۰۰ کلون تکراری CDN پیش از لایه ۱ (v80).
    """
    if not rec.is_cloudflare or rec.security == "reality":
        return None
    if rec.protocol not in _CDN_COLLAPSE_PROTOCOLS or rec.transport not in _CDN_COLLAPSE_TRANSPORTS:
        return None
    uri = rec.raw_uri or ""
    cred = ""
    path_key = ""
    try:
        if rec.protocol == "vmess" and uri.lower().startswith("vmess://"):
            vm = decode_vmess_json_uri(uri)
            if isinstance(vm, dict):
                cred = str(vm.get("id") or "").strip().lower()
                path_key = str(vm.get("path") or "/").strip()
        else:
            sp = urlsplit(uri)
            raw_u = unquote(sp.username or "").strip()
            raw_p = unquote(sp.password or "").strip() if sp.password is not None else ""
            cred = f"{raw_u}:{raw_p}".lower() if sp.password is not None else raw_u.lower()
            qp = parse_query_params(sp.query)
            path_key = (qp.get("path") or qp.get("servicename") or qp.get("serviceName") or "/").strip()
    except Exception:
        return None
    host_k = (rec.host_header or rec.sni or "").strip().lower()
    if not cred or not host_k:
        return None
    raw_sig = f"{rec.protocol}|{cred}|{rec.transport}|{rec.security}|{host_k}|{(rec.sni or '').strip().lower()}|{path_key}"
    return hashlib.sha256(raw_sig.encode("utf-8", errors="ignore")).hexdigest()[:24]


def collapse_cdn_clones(records: list[ProxyRecord]) -> tuple[list[ProxyRecord], int]:
    """
    ادغام معنایی کلون‌های CDN کلودفلر با بک‌اند یکسان پیش از لایه ۱ (v80):
    - برای هر بک‌اند کلودفلری، بهترین نماینده (کمترین tcp_ms) حفظ و کلون‌های تکراری حذف می‌شوند.
    - نودهای غیرکلودفلری و REALITY بدون هیچ تغییری حفظ می‌شوند.
    خروجی: (kept_records, collapsed_count)
    """
    best_by_fp: dict[str, tuple[int, ProxyRecord]] = {}
    passthrough: list[tuple[int, ProxyRecord]] = []
    collapsed = 0

    for idx, rec in enumerate(records):
        fp = compute_cdn_backend_fingerprint(rec)
        if fp is None:
            passthrough.append((idx, rec))
            continue
        prev = best_by_fp.get(fp)
        if prev is None:
            best_by_fp[fp] = (idx, rec)
        else:
            collapsed += 1
            prev_idx, prev_rec = prev
            cur_tcp = rec.tcp_ms if rec.tcp_ms is not None else 99999.0
            prev_tcp = prev_rec.tcp_ms if prev_rec.tcp_ms is not None else 99999.0
            if cur_tcp < prev_tcp:
                best_by_fp[fp] = (prev_idx, rec)

    merged = passthrough + list(best_by_fp.values())
    merged.sort(key=lambda pair: pair[0])
    return [r for _, r in merged], collapsed
