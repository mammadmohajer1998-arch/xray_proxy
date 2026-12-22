from __future__ import annotations

import asyncio
import hashlib
import ssl
import time
from typing import TYPE_CHECKING

from utils.net_socket import fast_close_writer, set_tcp_nodelay

if TYPE_CHECKING:
    from utils.upstream import UpstreamProxy

_PINNER_SSL_CTX: ssl.SSLContext | None = None


def _get_pinner_ssl_context() -> ssl.SSLContext:
    """کش یک‌باره SSLContext مخصوص پین گواهی به‌جای ساخت مجدد برای هر پراکسی (رفع BUG-06)."""
    global _PINNER_SSL_CTX
    if _PINNER_SSL_CTX is None:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        try:
            c.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass
        _PINNER_SSL_CTX = c
    return _PINNER_SSL_CTX


async def _fetch_cert_fragmented_bio(
    host_or_ip: str,
    port: int,
    sni: str,
    ctx: ssl.SSLContext,
    *,
    timeout: float = 4.0,
    chunk_size: int = 24,
    chunk_delay_sec: float = 0.005,
    upstream: UpstreamProxy | None = None,
) -> str | None:
    """
    دریافت SHA-256 گواهی TLS با ارسال تکه‌تکه ClientHello روی MemoryBIO (v83):
    - در اینترنت ایران، فایروال SNI هندشیک خام OpenSSL را ریست می‌کند؛
      با برش ۲۰-۲۴ بایتی ClientHello پیش از ارسال، DPI فریب خورده و گواهی سرور بدون ریست دریافت می‌شود.
    """
    writer: asyncio.StreamWriter | None = None
    deadline = time.monotonic() + max(0.8, timeout)
    try:
        if upstream is not None:
            from utils.upstream import open_stream_via_upstream

            reader, writer = await open_stream_via_upstream(
                upstream, host_or_ip, port, use_tls=False, timeout=min(timeout, 3.0)
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host_or_ip, port),
                timeout=min(timeout, 2.5),
            )
        set_tcp_nodelay(writer.transport)
        in_bio = ssl.MemoryBIO()
        out_bio = ssl.MemoryBIO()
        ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_side=False, server_hostname=sni or host_or_ip)

        first_flight = True
        steps = 0
        total_read = 0
        while steps < 64 and total_read < 262_144:
            steps += 1
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            try:
                ssl_obj.do_handshake()
                # استخراج گواهی پیش از ارسال بایت‌های پایانی تا در صورت بستن زودهنگام سرور، گواهی معتبر از دست نرود
                der_cert = ssl_obj.getpeercert(binary_form=True)
                tail_out = out_bio.read()
                if tail_out:
                    try:
                        writer.write(tail_out)
                        await asyncio.wait_for(writer.drain(), timeout=min(0.4, max(0.05, rem)))
                    except Exception:
                        pass
                if der_cert:
                    return hashlib.sha256(der_cert).hexdigest()
                return None
            except ssl.SSLWantReadError:
                out_data = out_bio.read()
                if out_data:
                    if first_flight and upstream is None and chunk_size > 0 and len(out_data) > chunk_size:
                        first_flight = False
                        for off in range(0, len(out_data), chunk_size):
                            rem_w = deadline - time.monotonic()
                            if rem_w <= 0:
                                return None
                            writer.write(out_data[off : off + chunk_size])
                            await asyncio.wait_for(writer.drain(), timeout=rem_w)
                            if chunk_delay_sec > 0 and off + chunk_size < len(out_data):
                                await asyncio.sleep(min(chunk_delay_sec, max(0.0, deadline - time.monotonic())))
                    else:
                        first_flight = False
                        rem_w = deadline - time.monotonic()
                        if rem_w <= 0:
                            return None
                        writer.write(out_data)
                        await asyncio.wait_for(writer.drain(), timeout=rem_w)
                rem_r = deadline - time.monotonic()
                if rem_r <= 0:
                    return None
                raw_in = await asyncio.wait_for(reader.read(8192), timeout=rem_r)
                if not raw_in:
                    in_bio.write_eof()
                    return None
                total_read += len(raw_in)
                in_bio.write(raw_in)
            except ssl.SSLWantWriteError:
                out_data = out_bio.read()
                if out_data:
                    rem_w = deadline - time.monotonic()
                    if rem_w <= 0:
                        return None
                    writer.write(out_data)
                    await asyncio.wait_for(writer.drain(), timeout=rem_w)
        return None
    except Exception:
        return None
    finally:
        fast_close_writer(writer, linger_zero=True)


async def fetch_peer_cert_sha256_with_attempts(
    host_or_ip: str,
    port: int,
    sni: str,
    timeout: float = 4.0,
    retries: int = 1,
    *,
    fragment_client_hello: bool = True,
    upstream: UpstreamProxy | None = None,
) -> tuple[str | None, int]:
    """
    دریافت SHA-256 گواهی TLS سرور با ALPN استاندارد، ClientHello تکه‌تکه ضد-DPI (v83) و یک تلاش مجدد:
    خروجی: (sha256_hex | None, attempts_used)
    """
    ctx = _get_pinner_ssl_context()

    attempts_used = 0
    total_tries = max(1, 1 + retries)
    for attempt in range(total_tries):
        attempts_used += 1
        if fragment_client_hello:
            sha = await _fetch_cert_fragmented_bio(
                host_or_ip,
                port,
                sni,
                ctx,
                timeout=timeout,
                chunk_size=24 if attempt == 0 else 12,
                chunk_delay_sec=0.005,
                upstream=upstream if (upstream is not None and (attempt > 0 or total_tries == 1)) else None,
            )
            if sha:
                return sha, attempts_used
        else:
            writer: asyncio.StreamWriter | None = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        host_or_ip,
                        port,
                        ssl=ctx,
                        server_hostname=sni or host_or_ip,
                    ),
                    timeout=timeout,
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is not None:
                    der_cert = ssl_obj.getpeercert(binary_form=True)
                    if der_cert:
                        return hashlib.sha256(der_cert).hexdigest(), attempts_used
            except Exception:
                pass
            finally:
                fast_close_writer(writer, linger_zero=True)
        if attempt + 1 < total_tries:
            await asyncio.sleep(0.25)

    return None, attempts_used
