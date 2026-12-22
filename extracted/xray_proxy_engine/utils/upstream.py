from __future__ import annotations

import asyncio
import base64
import ipaddress
import ssl
import struct
import time
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from utils.net_socket import get_shared_ssl_context, SUPPORTS_START_TLS, fast_close_writer

UPSTREAM_OUTBOUND_TAG = "__upstream__"


@dataclass(slots=True, frozen=True)
class UpstreamProxy:
    scheme: str       # "socks5" | "http" | "https"
    host: str
    port: int
    username: str = ""
    password: str = ""
    raw_url: str = ""

    def display_label(self) -> str:
        auth = f"{self.username}:***@" if self.username else ""
        return f"{self.scheme}://{auth}{self.host}:{self.port}"


def parse_upstream_url(raw: str | None) -> UpstreamProxy | None:
    """پارس آدرس پراکسی بالادستی مانند socks5://127.0.0.1:10808 یا http://127.0.0.1:10809."""
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    if "://" not in text:
        text = f"socks5://{text}"
    parsed = urlsplit(text)
    scheme_raw = (parsed.scheme or "socks5").lower()
    if scheme_raw in {"socks", "socks5", "socks5h"}:
        scheme = "socks5"
    elif scheme_raw == "http":
        scheme = "http"
    elif scheme_raw == "https":
        # رفع M-07: حفظ طرح https:// برای برقراری اتصال TLS واقعی به پراکسی بالادستی
        scheme = "https"
    else:
        raise ValueError(f"Unsupported upstream scheme: {scheme_raw} (use socks5://, http:// or https://)")

    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError(f"Invalid upstream host in: {raw}")
    default_port = 10808 if scheme == "socks5" else (443 if scheme == "https" else 10809)
    port = parsed.port if parsed.port is not None else default_port
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid upstream port: {port}")

    return UpstreamProxy(
        scheme=scheme,
        host=host,
        port=port,
        username=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
        raw_url=text,
    )


def build_xray_upstream_outbound(
    upstream: UpstreamProxy,
    tag: str = UPSTREAM_OUTBOUND_TAG,
) -> dict:
    """ساخت Outbound بالادستی Xray-core برای استفاده با streamSettings.sockopt.dialerProxy."""
    server_obj: dict = {"address": upstream.host, "port": upstream.port}
    if upstream.username or upstream.password:
        server_obj["users"] = [{"user": upstream.username, "pass": upstream.password}]
    protocol = "socks" if upstream.scheme == "socks5" else "http"
    ob: dict = {
        "tag": tag,
        "protocol": protocol,
        "settings": {"servers": [server_obj]},
    }
    if upstream.scheme == "https":
        ob["streamSettings"] = {
            "network": "raw",
            "security": "tls",
            "tlsSettings": {"serverName": upstream.host, "fingerprint": "chrome"},
        }
    return ob


def build_singbox_upstream_outbound(
    upstream: UpstreamProxy,
    tag: str = UPSTREAM_OUTBOUND_TAG,
) -> dict:
    """ساخت Outbound بالادستی sing-box 1.13–1.14+ برای استفاده با فیلد detour."""
    ob: dict = {
        "type": "socks" if upstream.scheme == "socks5" else "http",
        "tag": tag,
        "server": upstream.host,
        "server_port": upstream.port,
    }
    if upstream.scheme == "socks5":
        ob["version"] = "5"
    if upstream.username:
        ob["username"] = upstream.username
    if upstream.password:
        ob["password"] = upstream.password
    if upstream.scheme == "https":
        ob["tls"] = {"enabled": True, "server_name": upstream.host}
    return ob


def _build_socks5_connect_pkt(dest_host: str, dest_port: int) -> bytes:
    try:
        ip_obj = ipaddress.ip_address(dest_host)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            addr = b"\x01" + ip_obj.packed
        else:
            addr = b"\x04" + ip_obj.packed
    except ValueError:
        hb = dest_host.encode("idna")
        if len(hb) > 255:
            raise ValueError(f"SOCKS5 hostname exceeds 255 bytes: {dest_host[:40]}")
        addr = b"\x03" + bytes([len(hb)]) + hb
    return b"\x05\x01\x00" + addr + struct.pack("!H", dest_port)


async def open_stream_via_upstream(
    upstream: UpstreamProxy,
    dest_host: str,
    dest_port: int,
    *,
    use_tls: bool = False,
    ssl_ctx: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
    timeout: float = 5.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """باز کردن اتصال TCP/TLS از طریق پراکسی بالادستی با Deadline واحد و پشتیبانی IPv6."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.5, timeout)

    def _rem() -> float:
        r = deadline - loop.time()
        if r <= 0:
            raise asyncio.TimeoutError("upstream_connect_deadline_exceeded")
        return r

    upstream_ssl = get_shared_ssl_context() if upstream.scheme == "https" else None
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            upstream.host,
            upstream.port,
            ssl=upstream_ssl,
            server_hostname=upstream.host if upstream_ssl is not None else None,
        ),
        timeout=_rem(),
    )
    try:
        if upstream.scheme == "socks5":
            if upstream.username:
                writer.write(b"\x05\x01\x02")
                await writer.drain()
                greet = await asyncio.wait_for(reader.readexactly(2), timeout=_rem())
                if greet != b"\x05\x02":
                    raise ConnectionError("Upstream SOCKS5 rejected auth method")
                ub = upstream.username.encode("utf-8")[:255]
                pb = upstream.password.encode("utf-8")[:255]
                writer.write(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                await writer.drain()
                auth_rep = await asyncio.wait_for(reader.readexactly(2), timeout=_rem())
                if len(auth_rep) != 2 or auth_rep[1] != 0:
                    raise ConnectionError("Upstream SOCKS5 authentication failed")
            else:
                writer.write(b"\x05\x01\x00")
                await writer.drain()
                greet = await asyncio.wait_for(reader.readexactly(2), timeout=_rem())
                if greet != b"\x05\x00":
                    raise ConnectionError("Upstream SOCKS5 handshake failed")

            writer.write(_build_socks5_connect_pkt(dest_host, dest_port))
            await writer.drain()
            rep = await asyncio.wait_for(reader.readexactly(4), timeout=_rem())
            if rep[0] != 5 or rep[1] != 0:
                raise ConnectionError(f"Upstream SOCKS5 CONNECT failed (rep={rep[1]})")
            atyp = rep[3]
            if atyp == 1:
                await asyncio.wait_for(reader.readexactly(6), timeout=_rem())
            elif atyp == 3:
                ln = (await asyncio.wait_for(reader.readexactly(1), timeout=_rem()))[0]
                await asyncio.wait_for(reader.readexactly(ln + 2), timeout=_rem())
            elif atyp == 4:
                await asyncio.wait_for(reader.readexactly(18), timeout=_rem())
        else:
            auth_line = ""
            if upstream.username:
                tok = base64.b64encode(f"{upstream.username}:{upstream.password}".encode("utf-8")).decode("ascii")
                auth_line = f"Proxy-Authorization: Basic {tok}\r\n"
            host_fmt = f"[{dest_host}]" if ":" in dest_host else dest_host
            authority = f"{host_fmt}:{dest_port}"
            req = (
                f"CONNECT {authority} HTTP/1.1\r\n"
                f"Host: {authority}\r\n"
                f"{auth_line}"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await writer.drain()
            hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
            first_line = hdr.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            if " 200 " not in first_line:
                raise ConnectionError(f"Upstream HTTP CONNECT failed: {first_line}")

        if use_tls:
            if not SUPPORTS_START_TLS:
                raise RuntimeError("asyncio start_tls not supported in this Python build")
            ctx = ssl_ctx or get_shared_ssl_context()
            await asyncio.wait_for(
                writer.start_tls(ctx, server_hostname=server_hostname or dest_host),
                timeout=_rem(),
            )

        return reader, writer
    except BaseException:
        # رفع L-03: بستن قطعی سوکت بالادستی حتی در صورت CancelledError حین Handshake یا start_tls
        fast_close_writer(writer, linger_zero=True)
        raise


@dataclass(slots=True)
class UpstreamProbeResult:
    """نتیجه تست زنده پراکسی بالادستی (--upstream) همراه با IP خروجی، کشور، شهر، ISP و پینگ."""

    ok: bool = False
    upstream_label: str = ""
    scheme: str = ""
    exit_ip: str = ""
    country_code: str = ""
    country_name: str = ""
    country_flag: str = ""
    city: str = ""
    isp: str = ""
    colo: str = ""
    ping_ms: float = 0.0
    probe_source: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DEFAULT_UPSTREAM_TRACE_URLS: tuple[str, ...] = (
    "https://www.cloudflare.com/cdn-cgi/trace",
    "http://www.cloudflare.com/cdn-cgi/trace",
    "http://1.1.1.1/cdn-cgi/trace",
)

DEFAULT_UPSTREAM_GEO_URLS: tuple[str, ...] = (
    "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,org,query",
    "https://ipwho.is/",
)


async def probe_upstream_proxy(
    upstream: UpstreamProxy,
    *,
    timeout: float = 8.0,
    trace_urls: tuple[str, ...] = DEFAULT_UPSTREAM_TRACE_URLS,
    geo_urls: tuple[str, ...] = DEFAULT_UPSTREAM_GEO_URLS,
) -> UpstreamProbeResult:
    """
    تست واقعی اتصال، آی‌پی خروجی، نام کشور و پینگ از طریق پراکسی بالادستی (SOCKS5 / HTTP / HTTPS):
    ۱. ارسال درخواست Cloudflare Trace از طریق تونل پراکسی بالادستی برای سنجش واقعی اتصال، Exit-IP، کشور و RTT.
    ۲. غنی‌سازی (یا Fallback) نام کامل کشور، شهر و ISP از طریق GeoIP رایگان عبورداده‌شده از همان پراکسی بالادستی.
    """
    from utils import json_compat as orjson
    from utils.country_meta import country_code_to_flag, get_country_full_name
    from utils.net_socket import extract_valid_ip, http_fetch_raw, parse_cf_trace

    res = UpstreamProbeResult(
        ok=False,
        upstream_label=upstream.display_label(),
        scheme=upstream.scheme,
    )
    last_err = ""
    per_try_timeout = max(2.0, min(timeout, 6.0))

    for t_url in trace_urls:
        t0 = time.perf_counter()
        st, _, body_b, err = await http_fetch_raw(
            "GET", t_url, timeout=per_try_timeout, max_bytes=32768, upstream=upstream
        )
        if not err and st == 200 and body_b:
            raw_ip, loc_cc, colo = parse_cf_trace(body_b.decode("utf-8", errors="ignore"))
            valid_ip = extract_valid_ip(raw_ip)
            if valid_ip:
                res.ok = True
                res.exit_ip = valid_ip
                res.country_code = (loc_cc or "").strip().upper()
                res.colo = (colo or "").strip().upper()
                res.ping_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                res.probe_source = t_url
                break
            last_err = "invalid_trace_ip"
        else:
            last_err = err or f"http_{st}"

    # غنی‌سازی شهر/ISP/کشور (یا Fallback اگر Cloudflare Trace در دسترس نبود)
    geo_timeout = max(2.0, min(4.5, timeout))
    for g_url in geo_urls:
        t_geo = time.perf_counter()
        st_g, _, body_g, err_g = await http_fetch_raw(
            "GET", g_url, timeout=geo_timeout, max_bytes=65536, upstream=upstream
        )
        if err_g or st_g != 200 or not body_g:
            if not res.ok:
                last_err = err_g or f"http_{st_g}"
            continue
        try:
            obj = orjson.loads(body_g)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("status") == "fail" or obj.get("success") is False:
            continue

        g_ip = extract_valid_ip(str(obj.get("query") or obj.get("ip") or ""))
        g_cc = str(obj.get("countryCode") or obj.get("country_code") or "").strip().upper()
        g_cname = str(obj.get("country") or "").strip()
        g_city = str(obj.get("city") or "").strip()
        conn_obj = obj.get("connection") if isinstance(obj.get("connection"), dict) else {}
        g_isp = str(obj.get("isp") or conn_obj.get("isp") or obj.get("org") or conn_obj.get("org") or "").strip()

        if not res.ok and g_ip:
            res.ok = True
            res.exit_ip = g_ip
            res.ping_ms = round((time.perf_counter() - t_geo) * 1000.0, 1)
            res.probe_source = g_url
        if g_cc and not res.country_code:
            res.country_code = g_cc
        if g_cname:
            res.country_name = g_cname
        if g_city:
            res.city = g_city
        if g_isp:
            res.isp = g_isp
        if res.ok and (res.country_name or res.isp or res.city):
            break

    if res.country_code:
        if not res.country_name:
            res.country_name = get_country_full_name(res.country_code)
        res.country_flag = country_code_to_flag(res.country_code)

    if not res.ok:
        res.error = last_err or "upstream_unreachable"
    return res
