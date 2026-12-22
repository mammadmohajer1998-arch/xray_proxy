"""Live API Key Validator for IP Intelligence (4 providers), GitHub Token & Telegram Bot Token.

Pure-asyncio, zero external dependencies, upstream-proxy aware, and strictly secret-safe
(never returns or logs raw API keys/tokens).
"""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import quote

from config import ENGINE_USER_AGENT
from utils import json_compat as orjson
from utils.net_socket import http_fetch_raw
from utils.upstream import UpstreamProxy
from utils.web_security import mask_secret_value as mask_secret

VALID_KEY_TEST_TARGETS: tuple[str, ...] = (
    "ip2location",
    "proxycheck",
    "ipapi_is",
    "abuseipdb",
    "github",
    "telegram",
)

SERVICE_META: dict[str, dict[str, str]] = {
    "ip2location": {
        "label": "IP2Location.io",
        "setting_key": "ip2location_key",
        "category": "ip",
    },
    "proxycheck": {
        "label": "proxycheck.io",
        "setting_key": "proxycheck_key",
        "category": "ip",
    },
    "ipapi_is": {
        "label": "ipapi.is",
        "setting_key": "ipapi_key",
        "category": "ip",
    },
    "abuseipdb": {
        "label": "AbuseIPDB",
        "setting_key": "abuseipdb_key",
        "category": "ip",
    },
    "github": {
        "label": "GitHub Token",
        "setting_key": "github_token",
        "category": "service",
    },
    "telegram": {
        "label": "Telegram Bot Token",
        "setting_key": "telegram_bot_token",
        "category": "service",
    },
}

DEFAULT_ENDPOINTS: dict[str, str] = {
    "ip2location": "https://api.ip2location.io/",
    "proxycheck": "https://proxycheck.io/v3",
    "ipapi_is": "https://api.ipapi.is",
    "abuseipdb": "https://api.abuseipdb.com/api/v2/check",
    "github": "https://api.github.com/rate_limit",
    "telegram": "https://api.telegram.org",
}

FetchRawFn = Callable[..., Awaitable[tuple[int, dict[str, str], bytes, str]]]


@dataclass(slots=True)
class ApiKeyTestResult:
    service: str
    label: str
    category: str
    configured: bool
    ok: bool
    status: str  # ok | invalid | quota | not_configured | network_error | error
    masked_key: str = ""
    http_status: int = 0
    latency_ms: float = 0.0
    detail: str = ""
    quota_info: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _safe_json_loads(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return orjson.loads(raw)
    except Exception:
        return None


def _sanitize_detail(text: str, secret: str) -> str:
    """تضمین عدم نشت کلید خام حتی اگر سرور مقصد آن را در پیام خطا تکرار کند."""
    out = (text or "").strip()
    if secret and secret in out:
        out = out.replace(secret, mask_secret(secret) or "***")
    return out[:220]


async def _do_fetch(
    fetch_fn: FetchRawFn,
    url: str,
    *,
    headers: dict[str, str],
    timeout_sec: float,
    upstream: UpstreamProxy | None,
) -> tuple[int, dict[str, str], bytes, str, float]:
    t0 = time.perf_counter()
    status, resp_hdrs, body, err = await fetch_fn(
        "GET",
        url,
        headers=headers,
        timeout=timeout_sec,
        max_bytes=256 * 1024,
        upstream=upstream,
        max_redirects=2,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return int(status or 0), dict(resp_hdrs or {}), bytes(body or b""), str(err or ""), elapsed_ms


async def _test_ip2location(
    api_key: str,
    *,
    base_url: str,
    timeout_sec: float,
    upstream: UpstreamProxy | None,
    fetch_fn: FetchRawFn,
) -> ApiKeyTestResult:
    meta = SERVICE_META["ip2location"]
    if not api_key:
        return ApiKeyTestResult(
            service="ip2location",
            label=meta["label"],
            category=meta["category"],
            configured=False,
            ok=False,
            status="not_configured",
            detail="کلیدی تنظیم نشده است",
        )
    url = f"{base_url.rstrip('/')}/?key={quote(api_key)}&ip=1.1.1.1"
    st, _, body, err, ms = await _do_fetch(
        fetch_fn,
        url,
        headers={"Accept": "application/json", "User-Agent": ENGINE_USER_AGENT},
        timeout_sec=timeout_sec,
        upstream=upstream,
    )
    if err and st == 0:
        return ApiKeyTestResult(
            service="ip2location",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="network_error",
            masked_key=mask_secret(api_key),
            latency_ms=ms,
            detail=_sanitize_detail(f"خطای شبکه: {err}", api_key),
        )
    data = _safe_json_loads(body)
    err_obj = data.get("error") if isinstance(data, dict) else None
    if isinstance(err_obj, dict):
        e_code = err_obj.get("error_code")
        e_msg = str(err_obj.get("error_message") or "api_error")
        low = e_msg.lower()
        is_quota = st == 429 or e_code in {10001} or "credit" in low or "quota" in low or "limit" in low
        return ApiKeyTestResult(
            service="ip2location",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="quota" if is_quota else "invalid",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            detail=_sanitize_detail(f"کد {e_code}: {e_msg}", api_key),
        )
    if st == 200 and isinstance(data, dict) and data.get("ip"):
        cc = str(data.get("country_code") or "--")
        has_proxy = isinstance(data.get("proxy"), dict)
        plan = "پلن کامل (Proxy/Threat)" if has_proxy else "پلن پایه (Geo/ASN)"
        return ApiKeyTestResult(
            service="ip2location",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=True,
            status="ok",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            detail=f"معتبر ({plan} · تست 1.1.1.1={cc})",
        )
    return ApiKeyTestResult(
        service="ip2location",
        label=meta["label"],
        category=meta["category"],
        configured=True,
        ok=False,
        status="quota" if st == 429 else ("invalid" if st in {400, 401, 403} else "error"),
        masked_key=mask_secret(api_key),
        http_status=st,
        latency_ms=ms,
        detail=_sanitize_detail(f"HTTP {st}", api_key),
    )


async def _test_proxycheck(
    api_key: str,
    *,
    base_url: str,
    timeout_sec: float,
    upstream: UpstreamProxy | None,
    fetch_fn: FetchRawFn,
) -> ApiKeyTestResult:
    meta = SERVICE_META["proxycheck"]
    if not api_key:
        return ApiKeyTestResult(
            service="proxycheck",
            label=meta["label"],
            category=meta["category"],
            configured=False,
            ok=False,
            status="not_configured",
            detail="کلیدی تنظیم نشده است",
        )
    url = f"{base_url.rstrip('/')}/1.1.1.1?key={quote(api_key)}"
    st, _, body, err, ms = await _do_fetch(
        fetch_fn,
        url,
        headers={"Accept": "application/json", "User-Agent": ENGINE_USER_AGENT},
        timeout_sec=timeout_sec,
        upstream=upstream,
    )
    if err and st == 0:
        return ApiKeyTestResult(
            service="proxycheck",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="network_error",
            masked_key=mask_secret(api_key),
            latency_ms=ms,
            detail=_sanitize_detail(f"خطای شبکه: {err}", api_key),
        )
    data = _safe_json_loads(body)
    st_str = str(data.get("status") or "").lower() if isinstance(data, dict) else ""
    msg_str = str(data.get("message") or "") if isinstance(data, dict) else ""
    low_msg = msg_str.lower()
    if st in {401, 403, 429} or st_str in {"denied", "error"}:
        is_quota = st == 429 or "limit" in low_msg or "exhausted" in low_msg or "queries" in low_msg
        return ApiKeyTestResult(
            service="proxycheck",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="quota" if is_quota else "invalid",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            detail=_sanitize_detail(msg_str or f"HTTP {st} ({st_str or 'denied'})", api_key),
        )
    if st == 200 and isinstance(data, dict) and st_str in {"ok", "warning"}:
        note = f"معتبر (status={st_str})"
        if msg_str:
            note += f" · {msg_str}"
        return ApiKeyTestResult(
            service="proxycheck",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=True,
            status="ok",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            detail=_sanitize_detail(note, api_key),
        )
    return ApiKeyTestResult(
        service="proxycheck",
        label=meta["label"],
        category=meta["category"],
        configured=True,
        ok=False,
        status="error",
        masked_key=mask_secret(api_key),
        http_status=st,
        latency_ms=ms,
        detail=_sanitize_detail(f"پاسخ نامعتبر (HTTP {st})", api_key),
    )


async def _test_ipapi_is(
    api_key: str,
    *,
    base_url: str,
    timeout_sec: float,
    upstream: UpstreamProxy | None,
    fetch_fn: FetchRawFn,
) -> ApiKeyTestResult:
    meta = SERVICE_META["ipapi_is"]
    if not api_key:
        return ApiKeyTestResult(
            service="ipapi_is",
            label=meta["label"],
            category=meta["category"],
            configured=False,
            ok=False,
            status="not_configured",
            detail="کلیدی تنظیم نشده است",
        )
    url = f"{base_url.rstrip('/')}/?q=1.1.1.1"
    st, _, body, err, ms = await _do_fetch(
        fetch_fn,
        url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": ENGINE_USER_AGENT,
        },
        timeout_sec=timeout_sec,
        upstream=upstream,
    )
    if err and st == 0:
        return ApiKeyTestResult(
            service="ipapi_is",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="network_error",
            masked_key=mask_secret(api_key),
            latency_ms=ms,
            detail=_sanitize_detail(f"خطای شبکه: {err}", api_key),
        )
    data = _safe_json_loads(body)
    err_code = str(data.get("error_code") or "") if isinstance(data, dict) else ""
    err_msg = str(data.get("error") or "") if isinstance(data, dict) else ""
    if st in {401, 403, 429} or err_code or err_msg:
        is_quota = st == 429 or "QUOTA" in err_code.upper() or "EXHAUSTED" in err_code.upper() or "limit" in err_msg.lower()
        return ApiKeyTestResult(
            service="ipapi_is",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="quota" if is_quota else "invalid",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            detail=_sanitize_detail(err_msg or err_code or f"HTTP {st}", api_key),
        )
    if st == 200 and isinstance(data, dict) and data.get("ip"):
        elapsed = data.get("elapsed_ms")
        extra = f" · سرور {elapsed}ms" if elapsed is not None else ""
        return ApiKeyTestResult(
            service="ipapi_is",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=True,
            status="ok",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            detail=f"معتبر (Bearer Auth فعال{extra})",
        )
    return ApiKeyTestResult(
        service="ipapi_is",
        label=meta["label"],
        category=meta["category"],
        configured=True,
        ok=False,
        status="error",
        masked_key=mask_secret(api_key),
        http_status=st,
        latency_ms=ms,
        detail=_sanitize_detail(f"پاسخ نامعتبر (HTTP {st})", api_key),
    )


async def _test_abuseipdb(
    api_key: str,
    *,
    base_url: str,
    timeout_sec: float,
    upstream: UpstreamProxy | None,
    fetch_fn: FetchRawFn,
) -> ApiKeyTestResult:
    meta = SERVICE_META["abuseipdb"]
    if not api_key:
        return ApiKeyTestResult(
            service="abuseipdb",
            label=meta["label"],
            category=meta["category"],
            configured=False,
            ok=False,
            status="not_configured",
            detail="کلیدی تنظیم نشده است",
        )
    url = f"{base_url.rstrip('/')}?ipAddress=1.1.1.1&maxAgeInDays=90"
    st, resp_hdrs, body, err, ms = await _do_fetch(
        fetch_fn,
        url,
        headers={
            "Key": api_key,
            "Accept": "application/json",
            "User-Agent": ENGINE_USER_AGENT,
        },
        timeout_sec=timeout_sec,
        upstream=upstream,
    )
    if err and st == 0:
        return ApiKeyTestResult(
            service="abuseipdb",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="network_error",
            masked_key=mask_secret(api_key),
            latency_ms=ms,
            detail=_sanitize_detail(f"خطای شبکه: {err}", api_key),
        )
    data = _safe_json_loads(body)
    rem = resp_hdrs.get("x-ratelimit-remaining", "")
    lim = resp_hdrs.get("x-ratelimit-limit", "")
    quota_str = f"{rem}/{lim}" if (rem and lim) else (f"باقی‌مانده {rem}" if rem else "")

    if st in {401, 402, 403, 429}:
        e_detail = ""
        if isinstance(data, dict) and isinstance(data.get("errors"), list) and data["errors"]:
            first = data["errors"][0]
            if isinstance(first, dict):
                e_detail = str(first.get("detail") or "")
        return ApiKeyTestResult(
            service="abuseipdb",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="quota" if st in {402, 429} else "invalid",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            quota_info=quota_str,
            detail=_sanitize_detail(e_detail or f"HTTP {st}", api_key),
        )
    if st == 200 and isinstance(data, dict) and isinstance(data.get("data"), dict):
        q_note = f" · سهمیه روزانه: {quota_str}" if quota_str else ""
        return ApiKeyTestResult(
            service="abuseipdb",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=True,
            status="ok",
            masked_key=mask_secret(api_key),
            http_status=st,
            latency_ms=ms,
            quota_info=quota_str,
            detail=f"معتبر (API v2 فعال{q_note})",
        )
    return ApiKeyTestResult(
        service="abuseipdb",
        label=meta["label"],
        category=meta["category"],
        configured=True,
        ok=False,
        status="error",
        masked_key=mask_secret(api_key),
        http_status=st,
        latency_ms=ms,
        quota_info=quota_str,
        detail=_sanitize_detail(f"پاسخ نامعتبر (HTTP {st})", api_key),
    )


async def _test_github(
    token: str,
    *,
    base_url: str,
    timeout_sec: float,
    upstream: UpstreamProxy | None,
    fetch_fn: FetchRawFn,
) -> ApiKeyTestResult:
    meta = SERVICE_META["github"]
    if not token:
        return ApiKeyTestResult(
            service="github",
            label=meta["label"],
            category=meta["category"],
            configured=False,
            ok=False,
            status="not_configured",
            detail="توکنی تنظیم نشده است",
        )
    st, resp_hdrs, body, err, ms = await _do_fetch(
        fetch_fn,
        base_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": ENGINE_USER_AGENT,
        },
        timeout_sec=timeout_sec,
        upstream=upstream,
    )
    if err and st == 0:
        return ApiKeyTestResult(
            service="github",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="network_error",
            masked_key=mask_secret(token),
            latency_ms=ms,
            detail=_sanitize_detail(f"خطای شبکه: {err}", token),
        )
    data = _safe_json_loads(body)
    if st in {401, 403}:
        msg = str(data.get("message") or "") if isinstance(data, dict) else ""
        is_quota = st == 403 and "rate limit" in msg.lower()
        return ApiKeyTestResult(
            service="github",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="quota" if is_quota else "invalid",
            masked_key=mask_secret(token),
            http_status=st,
            latency_ms=ms,
            detail=_sanitize_detail(msg or f"HTTP {st}", token),
        )
    if st == 200 and isinstance(data, dict):
        core = (data.get("resources") or {}).get("core") or data.get("rate") or {}
        search = (data.get("resources") or {}).get("search") or {}
        c_rem = core.get("remaining")
        c_lim = core.get("limit")
        s_rem = search.get("remaining")
        s_lim = search.get("limit")
        quota_parts = []
        if c_rem is not None and c_lim is not None:
            quota_parts.append(f"Core {c_rem}/{c_lim}")
        if s_rem is not None and s_lim is not None:
            quota_parts.append(f"Search {s_rem}/{s_lim}")
        quota_str = " · ".join(quota_parts)
        scopes = resp_hdrs.get("x-oauth-scopes", "").strip()
        sc_txt = f" · scopes: {scopes}" if scopes else ""
        return ApiKeyTestResult(
            service="github",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=True,
            status="ok",
            masked_key=mask_secret(token),
            http_status=st,
            latency_ms=ms,
            quota_info=quota_str,
            detail=f"معتبر ({quota_str or 'احراز هویت موفق'}{sc_txt})",
        )
    return ApiKeyTestResult(
        service="github",
        label=meta["label"],
        category=meta["category"],
        configured=True,
        ok=False,
        status="error",
        masked_key=mask_secret(token),
        http_status=st,
        latency_ms=ms,
        detail=_sanitize_detail(f"پاسخ نامعتبر (HTTP {st})", token),
    )


async def _test_telegram(
    bot_token: str,
    *,
    base_url: str,
    timeout_sec: float,
    upstream: UpstreamProxy | None,
    fetch_fn: FetchRawFn,
) -> ApiKeyTestResult:
    meta = SERVICE_META["telegram"]
    if not bot_token:
        return ApiKeyTestResult(
            service="telegram",
            label=meta["label"],
            category=meta["category"],
            configured=False,
            ok=False,
            status="not_configured",
            detail="توکن ربات تنظیم نشده است",
        )
    url = f"{base_url.rstrip('/')}/bot{quote(bot_token, safe=':')}/getMe"
    st, _, body, err, ms = await _do_fetch(
        fetch_fn,
        url,
        headers={"Accept": "application/json", "User-Agent": ENGINE_USER_AGENT},
        timeout_sec=timeout_sec,
        upstream=upstream,
    )
    if err and st == 0:
        return ApiKeyTestResult(
            service="telegram",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=False,
            status="network_error",
            masked_key=mask_secret(bot_token),
            latency_ms=ms,
            detail=_sanitize_detail(f"خطای شبکه: {err}", bot_token),
        )
    data = _safe_json_loads(body)
    if st == 200 and isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("result"), dict):
        bot = data["result"]
        uname = str(bot.get("username") or "").strip()
        fname = str(bot.get("first_name") or "").strip()
        ident = f"@{uname}" if uname else (fname or f"id={bot.get('id', '')}")
        return ApiKeyTestResult(
            service="telegram",
            label=meta["label"],
            category=meta["category"],
            configured=True,
            ok=True,
            status="ok",
            masked_key=mask_secret(bot_token),
            http_status=st,
            latency_ms=ms,
            detail=f"معتبر (ربات {ident})",
        )
    desc = str(data.get("description") or "") if isinstance(data, dict) else ""
    return ApiKeyTestResult(
        service="telegram",
        label=meta["label"],
        category=meta["category"],
        configured=True,
        ok=False,
        status="quota" if st == 429 else ("invalid" if st in {401, 403, 404} else "error"),
        masked_key=mask_secret(bot_token),
        http_status=st,
        latency_ms=ms,
        detail=_sanitize_detail(desc or f"HTTP {st}", bot_token),
    )


async def test_api_keys_live(
    keys_map: dict[str, str],
    *,
    targets: list[str] | tuple[str, ...] | None = None,
    upstream: UpstreamProxy | None = None,
    timeout_sec: float = 8.0,
    endpoints: dict[str, str] | None = None,
    fetch_fn: FetchRawFn | None = None,
) -> dict[str, Any]:
    """
    تست زنده و موازی اعتبار کلیدهای API (چهار سرویس IP + GitHub Token + Telegram Bot Token):
    - کلیدهای خام هرگز در خروجی بازگردانده نمی‌شوند (فقط نسخه ماسک‌شده).
    - در صورت تنظیم پراکسی بالادستی (`upstream`) همه درخواست‌ها از طریق آن ارسال می‌شوند.
    """
    eff_fetch = fetch_fn or http_fetch_raw
    eff_eps = dict(DEFAULT_ENDPOINTS)
    if endpoints:
        eff_eps.update(endpoints)
    eff_to = max(2.0, min(20.0, float(timeout_sec or 8.0)))

    if targets:
        req_targets = [t for t in targets if t in SERVICE_META]
        if not req_targets:
            req_targets = list(VALID_KEY_TEST_TARGETS)
    else:
        req_targets = list(VALID_KEY_TEST_TARGETS)

    def _get_key(svc: str) -> str:
        skey = SERVICE_META[svc]["setting_key"]
        return str(keys_map.get(skey) or keys_map.get(svc) or "").strip()

    tasks: list[Awaitable[ApiKeyTestResult]] = []
    for svc in req_targets:
        val = _get_key(svc)
        if svc == "ip2location":
            tasks.append(_test_ip2location(val, base_url=eff_eps[svc], timeout_sec=eff_to, upstream=upstream, fetch_fn=eff_fetch))
        elif svc == "proxycheck":
            tasks.append(_test_proxycheck(val, base_url=eff_eps[svc], timeout_sec=eff_to, upstream=upstream, fetch_fn=eff_fetch))
        elif svc == "ipapi_is":
            tasks.append(_test_ipapi_is(val, base_url=eff_eps[svc], timeout_sec=eff_to, upstream=upstream, fetch_fn=eff_fetch))
        elif svc == "abuseipdb":
            tasks.append(_test_abuseipdb(val, base_url=eff_eps[svc], timeout_sec=eff_to, upstream=upstream, fetch_fn=eff_fetch))
        elif svc == "github":
            tasks.append(_test_github(val, base_url=eff_eps[svc], timeout_sec=eff_to, upstream=upstream, fetch_fn=eff_fetch))
        elif svc == "telegram":
            tasks.append(_test_telegram(val, base_url=eff_eps[svc], timeout_sec=eff_to, upstream=upstream, fetch_fn=eff_fetch))

    results: list[ApiKeyTestResult] = list(await asyncio.gather(*tasks))
    configured_cnt = sum(1 for r in results if r.configured)
    valid_cnt = sum(1 for r in results if r.ok)
    invalid_cnt = sum(1 for r in results if r.configured and not r.ok)

    return {
        "ok": True,
        "tested_total": len(results),
        "configured_count": configured_cnt,
        "valid_count": valid_cnt,
        "failed_count": invalid_cnt,
        "used_upstream": upstream.label if upstream is not None else "",
        "results": [r.to_dict() for r in results],
    }
