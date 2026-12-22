from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

from scanner.ip_prober import _make_basic_auth_header
from utils import json_compat as orjson
from utils.async_helpers import gather_or_cancel
from utils.net_socket import (
    decode_chunked_body,
    decompress_body_safely,
    extract_valid_ipv4,
    fast_close_writer,
    get_shared_ssl_context,
    parse_http_status_and_headers,
)

# صادرکنندگان معتبر شناخته‌شده برای کلودفلر / گوگل (جهت تشخیص فوری MITM و گواهی جعلی)
_EXPECTED_TLS_ISSUERS: dict[str, tuple[str, ...]] = {
    "www.cloudflare.com": ("google trust services", "digicert", "sectigo", "let's encrypt", "cloudflare", "globalsign"),
    "1.1.1.1": ("digicert", "google trust services", "sectigo", "cloudflare"),
    "www.google.com": ("google trust services", "globalsign"),
}

_TAMPER_SIGNATURES: tuple[str, ...] = (
    "<script",
    "<iframe",
    "document.write(",
    "window.location",
    "adservice",
    "popunder",
    "captive portal",
)


@dataclass(slots=True)
class SecurityAuditReport:
    """گزارش ممیزی امنیتی درون‌تونل (ضد-MITM، ضدتزریق تبلیغ/هانی‌پات و کشف نشت DNS)."""

    status: str = "clean"              # clean | warn | mitm | tampered | dns_leak | error
    score: int = 100
    tls_mitm_ok: bool | None = None
    tls_issuer: str = ""
    tls_subject: str = ""
    tls_error: str = ""
    content_integrity_ok: bool | None = None
    tamper_detail: str = ""
    dns_leak_checked: bool = False
    dns_resolver_ip: str = ""
    dns_resolver_country: str = ""
    dns_geo_match: bool | None = None
    flags: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PreLoginGuardReport:
    """گزارش گارد ۳ثانیه‌ای پیش از ورود به حساب‌های حساس (PayPal / Bank / KYC) روی درگاه محلی."""

    verdict: str = "BLOCK"             # READY | CAUTION | BLOCK
    ready: bool = False
    exit_ip_round1: str = ""
    exit_ip_round2: str = ""
    sticky_ip_ok: bool = False
    country_code: str = ""
    timezone: str = ""
    security_status: str = ""
    dns_resolver_ip: str = ""
    dns_resolver_country: str = ""
    paypal_clean: bool | None = None
    turnstile_clean: bool | None = None
    checks: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def _open_connect_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    *,
    auth_header: str = "",
    timeout_sec: float = 5.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    r, w = await asyncio.wait_for(asyncio.open_connection(proxy_host, proxy_port), timeout=timeout_sec)
    try:
        h_fmt = f"[{target_host}]" if ":" in target_host else target_host
        authority = f"{h_fmt}:{target_port}"
        auth_line = f"Proxy-Authorization: {auth_header}\r\n" if auth_header else ""
        req = (
            f"CONNECT {authority} HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            f"{auth_line}"
            "Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        w.write(req)
        await w.drain()
        raw_hdr = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=timeout_sec)
        first = raw_hdr.split(b"\r\n", 1)[0]
        parts = first.decode("ascii", errors="ignore").split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            raise ConnectionError(f"CONNECT rejected: {first.decode('ascii', errors='ignore')}")
        return r, w
    except BaseException:
        fast_close_writer(w, linger_zero=True)
        raise


async def _http_get_through_proxy(
    proxy_host: str,
    proxy_port: int,
    url: str,
    *,
    auth_header: str = "",
    timeout_sec: float = 5.0,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes, str]:
    """ارسال GET استاندارد HTTP یا HTTPS از طریق پراکسی محلی (HTTP/CONNECT)."""
    p = urlsplit(url)
    host = (p.hostname or "").strip()
    if not host:
        return 0, {}, b"", "invalid_url"
    is_https = p.scheme.lower() == "https"
    port = p.port or (443 if is_https else 80)
    path = (p.path or "/") + (f"?{p.query}" if p.query else "")
    h_fmt = f"[{host}]" if ":" in host else host
    host_hdr = h_fmt if port in (80, 443) else f"{h_fmt}:{port}"
    w: asyncio.StreamWriter | None = None
    deadline = time.monotonic() + max(1.0, float(timeout_sec))

    def _rem() -> float:
        rem_t = deadline - time.monotonic()
        if rem_t <= 0:
            raise asyncio.TimeoutError()
        return rem_t

    try:
        if is_https:
            r, w = await _open_connect_tunnel(
                proxy_host, proxy_port, host, port, auth_header=auth_header, timeout_sec=_rem()
            )
            ctx = ssl_ctx or get_shared_ssl_context()
            await asyncio.wait_for(w.start_tls(ctx, server_hostname=host), timeout=_rem())
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\n"
                "Accept: */*\r\n"
                "Accept-Encoding: gzip, identity\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        else:
            r, w = await asyncio.wait_for(asyncio.open_connection(proxy_host, proxy_port), timeout=_rem())
            auth_line = f"Proxy-Authorization: {auth_header}\r\n" if auth_header else ""
            req = (
                f"GET {url} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                "User-Agent: Mozilla/5.0\r\n"
                f"{auth_line}"
                "Accept-Encoding: gzip, identity\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")

        w.write(req)
        await asyncio.wait_for(w.drain(), timeout=_rem())
        raw_hdr = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=_rem())
        status, hdrs = parse_http_status_and_headers(raw_hdr)

        is_chunked = "chunked" in hdrs.get("transfer-encoding", "").lower()
        cl_raw = hdrs.get("content-length", "").strip()
        cl_val = None if is_chunked else (int(cl_raw) if cl_raw.isdigit() else None)

        buf = bytearray()
        if status not in {204, 304} and cl_val != 0:
            max_cap = min(256 * 1024, cl_val) if cl_val is not None else (256 * 1024)
            while len(buf) < max_cap:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                chunk = await asyncio.wait_for(r.read(min(16384, max_cap - len(buf))), timeout=rem)
                if not chunk:
                    break
                buf.extend(chunk)
    except Exception as exc:
        return 0, {}, b"", f"{type(exc).__name__}: {exc}"
    finally:
        fast_close_writer(w, linger_zero=True)

    raw_b = bytes(buf)
    if "chunked" in hdrs.get("transfer-encoding", "").lower():
        dec, _ = decode_chunked_body(raw_b)
        raw_b = dec or raw_b
    raw_b, _ = decompress_body_safely(raw_b, hdrs.get("content-encoding", ""), 256 * 1024)
    return status, hdrs, raw_b, ""


def _extract_x509_name_field(entries: Any, key: str) -> str:
    if not isinstance(entries, (tuple, list)):
        return ""
    for rdn in entries:
        if isinstance(rdn, (tuple, list)):
            for pair in rdn:
                if isinstance(pair, (tuple, list)) and len(pair) == 2 and str(pair[0]).lower() == key.lower():
                    return str(pair[1])
    return ""


async def check_tls_mitm_through_proxy(
    proxy_host: str,
    proxy_port: int,
    *,
    auth_header: str = "",
    target_host: str = "www.cloudflare.com",
    target_port: int = 443,
    timeout_sec: float = 5.0,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[bool | None, str, str, str]:
    """
    بررسی واقعی جعل گواهی TLS (MITM / SSL-Stripping) درون تونل پراکسی:
    - اتصال CONNECT به مقصد شناخته‌شده HTTPS و تأیید کامل زنجیره CA + بررسی Issuer.
    خروجی: (ok_or_none, issuer_str, subject_str, error_str)
    """
    w: asyncio.StreamWriter | None = None
    try:
        _, w = await _open_connect_tunnel(
            proxy_host, proxy_port, target_host, target_port, auth_header=auth_header, timeout_sec=timeout_sec
        )
        ctx = ssl_ctx or get_shared_ssl_context()
        await asyncio.wait_for(w.start_tls(ctx, server_hostname=target_host), timeout=timeout_sec)
        ssl_obj = w.get_extra_info("ssl_object")
        cert = ssl_obj.getpeercert() if ssl_obj is not None else {}
        issuer_o = _extract_x509_name_field(cert.get("issuer"), "organizationName")
        issuer_cn = _extract_x509_name_field(cert.get("issuer"), "commonName")
        subj_cn = _extract_x509_name_field(cert.get("subject"), "commonName")
        issuer_full = f"{issuer_o} ({issuer_cn})".strip(" ()")
        expected = _EXPECTED_TLS_ISSUERS.get(target_host.lower())
        if expected and issuer_full:
            low_iss = issuer_full.lower()
            if not any(tok in low_iss for tok in expected):
                return False, issuer_full, subj_cn, f"unexpected_issuer:{issuer_full}"
        return True, issuer_full, subj_cn, ""
    except ssl.SSLCertVerificationError as exc:
        return False, "", "", f"ssl_cert_verify_failed:{exc.verify_message}"
    except ssl.SSLError as exc:
        return False, "", "", f"ssl_error:{exc}"
    except Exception as exc:
        return None, "", "", f"{type(exc).__name__}: {exc}"
    finally:
        fast_close_writer(w, linger_zero=True)


async def check_content_integrity_through_proxy(
    proxy_host: str,
    proxy_port: int,
    *,
    auth_header: str = "",
    probe_url: str = "http://cp.cloudflare.com/generate_204",
    timeout_sec: float = 4.5,
) -> tuple[bool | None, str]:
    """
    بررسی عدم دستکاری محتوای HTTP و عدم تزریق اسکریپت/تبلیغ/کپتیو-پورتال توسط پراکسی رایگان:
    - مقصد `generate_204` باید دقیقاً کد `204` و بدنه خالی برگرداند؛ اگر HTML یا `<script>` تزریق شود، هانی‌پات/دستکاری است!
    """
    st, hdrs, body, err = await _http_get_through_proxy(
        proxy_host, proxy_port, probe_url, auth_header=auth_header, timeout_sec=timeout_sec
    )
    if err or st == 0:
        return None, err or "no_response"
    body_txt = body[:4096].decode("utf-8", errors="ignore")
    low = body_txt.lower()
    if any(sig in low for sig in _TAMPER_SIGNATURES):
        return False, f"script_or_ad_injection_detected(status={st})"
    if "generate_204" in probe_url:
        if st == 204 and len(body) == 0:
            return True, "ok_204_clean"
        if st in {301, 302, 307} and hdrs.get("location"):
            return False, f"http_hijack_redirect:{hdrs['location'][:80]}"
        if st == 200 and len(body) > 16:
            return False, f"unexpected_200_body({len(body)}B)"
        return True, f"ok_status_{st}"
    return (200 <= st < 400), f"status_{st}"


async def check_tunnel_dns_leak(
    proxy_host: str,
    proxy_port: int,
    *,
    auth_header: str = "",
    exit_country: str = "",
    edns_url: str = "http://edns.ip-api.com/json",
    timeout_sec: float = 5.0,
) -> tuple[bool, str, str, bool | None]:
    """
    کشف سرور DNS واقعی مورد استفاده در سمت خروج پراکسی:
    - خروجی: (checked, dns_ip, dns_country_or_geo, geo_match_or_none)
    - اگر DNS خروجی در ایران باشد یا با کشور Exit-IP تضاد داشته باشد، پرچم `DNS_LEAK` ثبت می‌شود.
    """
    st, _, body, err = await _http_get_through_proxy(
        proxy_host, proxy_port, edns_url, auth_header=auth_header, timeout_sec=timeout_sec
    )
    if err or st != 200 or not body:
        return False, "", "", None
    try:
        data = orjson.loads(body)
    except Exception:
        return False, "", "", None
    if not isinstance(data, dict):
        return False, "", "", None

    dns_obj = data.get("dns") if isinstance(data.get("dns"), dict) else data
    dns_ip = extract_valid_ipv4(str(dns_obj.get("ip") or "")) or str(dns_obj.get("ip") or "").strip()
    geo_str = str(dns_obj.get("geo") or dns_obj.get("country") or dns_obj.get("countryCode") or "").strip()
    dns_cc = ""
    if len(geo_str) == 2 and geo_str.isalpha():
        dns_cc = geo_str.upper()
    elif " - " in geo_str:
        # فرمت معمول edns.ip-api.com مانند "Germany - Deutsche Telekom AG"
        country_part = geo_str.split(" - ", 1)[0].strip().lower()
        cc_map = {
            "iran": "IR", "germany": "DE", "united states": "US", "netherlands": "NL",
            "united kingdom": "GB", "france": "FR", "canada": "CA", "switzerland": "CH",
            "sweden": "SE", "finland": "FI", "singapore": "SG", "japan": "JP", "turkey": "TR",
            "united arab emirates": "AE", "poland": "PL", "italy": "IT", "spain": "ES",
        }
        dns_cc = cc_map.get(country_part, geo_str.split(" - ", 1)[0].strip()[:24])
    else:
        dns_cc = geo_str[:24]

    geo_match: bool | None = None
    ex_cc = (exit_country or "").strip().upper()
    if dns_cc and ex_cc:
        if dns_cc.upper() == "IR" and ex_cc != "IR":
            geo_match = False
        elif len(dns_cc) == 2 and dns_cc.isalpha():
            geo_match = dns_cc.upper() == ex_cc
    return bool(dns_ip or dns_cc), dns_ip, dns_cc, geo_match


async def run_proxy_security_audit(
    proxy_host: str,
    proxy_port: int,
    *,
    username: str = "",
    password: str = "",
    exit_country: str = "",
    timeout_sec: float = 5.0,
    tls_target_host: str = "www.cloudflare.com",
    tls_target_port: int = 443,
    integrity_url: str = "http://cp.cloudflare.com/generate_204",
    edns_url: str = "http://edns.ip-api.com/json",
    ssl_ctx: ssl.SSLContext | None = None,
    check_tls_mitm: bool = True,
) -> SecurityAuditReport:
    """اجرای هم‌زمان آزمون‌های امنیتی درون‌تونل (MITM + Tampering + DNS Leak) و امتیازدهی ۰ تا ۱۰۰."""
    t0 = time.perf_counter()
    auth_hdr = _make_basic_auth_header(username, password) if (username or password) else ""

    if check_tls_mitm:
        tls_task: asyncio.Task[tuple[bool | None, str, str, str]] = asyncio.create_task(
            check_tls_mitm_through_proxy(
                proxy_host, proxy_port, auth_header=auth_hdr, target_host=tls_target_host, target_port=tls_target_port,
                timeout_sec=timeout_sec, ssl_ctx=ssl_ctx,
            )
        )
    else:
        tls_task = asyncio.create_task(asyncio.sleep(0, result=(None, "", "", "")))
    int_task = asyncio.create_task(
        check_content_integrity_through_proxy(
            proxy_host, proxy_port, auth_header=auth_hdr, probe_url=integrity_url, timeout_sec=timeout_sec
        )
    )
    dns_task = asyncio.create_task(
        check_tunnel_dns_leak(
            proxy_host, proxy_port, auth_header=auth_hdr, exit_country=exit_country, edns_url=edns_url, timeout_sec=timeout_sec
        )
    )

    (tls_ok, tls_iss, tls_sub, tls_err), (int_ok, int_det), (dns_chk, dns_ip, dns_cc, dns_match) = await gather_or_cancel(
        [tls_task, int_task, dns_task]
    )

    rep = SecurityAuditReport(
        tls_mitm_ok=tls_ok,
        tls_issuer=tls_iss,
        tls_subject=tls_sub,
        tls_error=tls_err,
        content_integrity_ok=int_ok,
        tamper_detail=int_det,
        dns_leak_checked=dns_chk,
        dns_resolver_ip=dns_ip,
        dns_resolver_country=dns_cc,
        dns_geo_match=dns_match,
    )

    score = 100
    if tls_ok is False:
        rep.flags.append("TLS_MITM_DETECTED")
        score -= 70
    if int_ok is False:
        rep.flags.append("HTTP_CONTENT_TAMPERED")
        score -= 55
    if dns_cc.upper() == "IR" and (exit_country or "").upper() != "IR":
        rep.flags.append("DNS_IRAN_LEAK")
        score -= 40
    elif dns_match is False:
        rep.flags.append("DNS_COUNTRY_MISMATCH")
        score -= 15

    rep.score = max(0, min(100, score))
    if tls_ok is False:
        rep.status = "mitm"
    elif int_ok is False:
        rep.status = "tampered"
    elif "DNS_IRAN_LEAK" in rep.flags:
        rep.status = "dns_leak"
    elif rep.flags:
        rep.status = "warn"
    elif tls_ok is None and int_ok is None and not dns_chk:
        rep.status = "error"
    else:
        rep.status = "clean"
    rep.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return rep


async def run_prelogin_kyc_guard(
    proxy_host: str,
    proxy_port: int,
    *,
    username: str = "",
    password: str = "",
    expected_country: str = "",
    timeout_sec: float = 5.0,
    trace_url: str = "http://www.cloudflare.com/cdn-cgi/trace",
    integrity_url: str = "http://cp.cloudflare.com/generate_204",
    edns_url: str = "http://edns.ip-api.com/json",
    paypal_url: str = "https://www.paypal.com/signin",
    check_tls_mitm: bool = True,
) -> PreLoginGuardReport:
    """
    گارد سریع پیش از ورود بانکی / PayPal روی درگاه محلی (127.0.0.1:10888):
    ۱. بررسی دوگانه ثبات Exit-IP (صفر چرخش IP بین ۲ درخواست متوالی)
    ۲. ممیزی امنیتی MITM / دستکاری محتوا / نشت DNS درون تانل
    ۳. بررسی دسترسی تمیز به PayPal و هم‌خوانی IANA Timezone با کشور خروج
    """
    from scanner.unlock_checker import UnlockProbeResponse, evaluate_paypal_surface
    from utils.antidetect_exporter import COUNTRY_DEFAULT_TIMEZONE

    t0 = time.perf_counter()
    auth_hdr = _make_basic_auth_header(username, password) if (username or password) else ""
    rep = PreLoginGuardReport()

    async def _get_trace() -> tuple[str, str]:
        st, _, b, err = await _http_get_through_proxy(
            proxy_host, proxy_port, trace_url, auth_header=auth_hdr, timeout_sec=timeout_sec
        )
        if err or st != 200:
            return "", ""
        txt = b.decode("utf-8", errors="ignore")
        ip_v, loc_v = "", ""
        for ln in txt.splitlines():
            if ln.startswith("ip="):
                ip_v = extract_valid_ipv4(ln[3:].strip()) or ln[3:].strip()
            elif ln.startswith("loc="):
                loc_v = ln[4:].strip().upper()
        return ip_v, loc_v

    ip1, cc1 = await _get_trace()
    await asyncio.sleep(0.25)
    ip2, cc2 = await _get_trace()
    rep.exit_ip_round1 = ip1
    rep.exit_ip_round2 = ip2
    rep.country_code = cc1 or cc2 or expected_country.upper()
    rep.timezone = COUNTRY_DEFAULT_TIMEZONE.get(rep.country_code, "UTC")
    rep.sticky_ip_ok = bool(ip1 and ip2 and ip1 == ip2)

    rep.checks.append(
        {
            "name": "Sticky Exit-IP (صفر تغییر آی‌پی)",
            "ok": rep.sticky_ip_ok,
            "detail": f"{ip1 or '-'} -> {ip2 or '-'} ({rep.country_code or '--'})",
        }
    )
    if not ip1:
        rep.warnings.append("درگاه محلی به اینترنت پاسخ نداد (نود قطع است)")
    elif not rep.sticky_ip_ok:
        rep.warnings.append(f"تغییر ناگهانی Exit-IP تشخیص داده شد ({ip1} -> {ip2}) — برای PayPal/KYC خطرناک است!")

    if expected_country and rep.country_code and rep.country_code != expected_country.upper():
        rep.warnings.append(f"تغییر کشور خروجی ({expected_country.upper()} -> {rep.country_code})")

    # ممیزی یکپارچه MITM + Tampering + DNS Leak (مسیر واحد برای هر دو حالت check_tls_mitm=True/False)
    sec_rep = await run_proxy_security_audit(
        proxy_host,
        proxy_port,
        username=username,
        password=password,
        exit_country=rep.country_code,
        timeout_sec=timeout_sec,
        integrity_url=integrity_url,
        edns_url=edns_url,
        check_tls_mitm=check_tls_mitm,
    )

    rep.security_status = sec_rep.status
    rep.dns_resolver_ip = sec_rep.dns_resolver_ip
    rep.dns_resolver_country = sec_rep.dns_resolver_country
    rep.checks.append(
        {
            "name": "امنیت تونل (MITM / تزریق محتوا / نشت DNS)",
            "ok": sec_rep.status == "clean",
            "detail": f"status={sec_rep.status} | DNS={sec_rep.dns_resolver_ip or '-'} ({sec_rep.dns_resolver_country or '-'})",
        }
    )
    if sec_rep.status in {"mitm", "tampered", "dns_leak"}:
        rep.warnings.append(f"هشدار امنیتی تونل: {sec_rep.status} ({', '.join(sec_rep.flags) or sec_rep.tamper_detail})")
    elif sec_rep.status in {"warn", "error"}:
        rep.warnings.append(f"بررسی امنیتی تونل کامل/پاک نبود: {sec_rep.status} ({', '.join(sec_rep.flags) or sec_rep.tls_error or 'check_incomplete'})")

    # تست سطح دسترسی PayPal
    if paypal_url:
        st_pp, h_pp, b_pp, e_pp = await _http_get_through_proxy(
            proxy_host, proxy_port, paypal_url, auth_header=auth_hdr, timeout_sec=timeout_sec
        )
        pp_tag = evaluate_paypal_surface(UnlockProbeResponse(st_pp, h_pp, b_pp.decode("utf-8", errors="ignore"), e_pp))
        rep.paypal_clean = bool(pp_tag)
        rep.turnstile_clean = None if (e_pp or st_pp == 0) else (h_pp.get("cf-mitigated", "").lower() != "challenge")
        rep.checks.append(
            {
                "name": "دسترسی تمیز PayPal / WAF",
                "ok": rep.paypal_clean,
                "detail": f"HTTP {st_pp} ({'پاک' if rep.paypal_clean else (e_pp or 'چالش/بلاک')})",
            }
        )
        if not rep.paypal_clean:
            rep.warnings.append("صفحه ورود PayPal روی این نود با خطا یا چالش WAF مواجه شد")

    blocking_fail = (not ip1) or (not rep.sticky_ip_ok) or (sec_rep.status in {"mitm", "tampered", "dns_leak"})
    if blocking_fail:
        rep.verdict = "BLOCK"
        rep.ready = False
    elif rep.warnings:
        rep.verdict = "CAUTION"
        rep.ready = False
    else:
        rep.verdict = "READY"
        rep.ready = True

    rep.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return rep
