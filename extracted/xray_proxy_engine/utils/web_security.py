from __future__ import annotations

import hmac
import os
import secrets
from typing import Any
from urllib.parse import urlsplit

# فهرست جامع فیلدهای محرمانه تنظیمات که هرگز نباید به‌صورت متن خام به مرورگر برگردانده شوند
SECRET_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "ip2location_key",
        "proxycheck_key",
        "ipapi_key",
        "abuseipdb_key",
        "ipqs_key",
        "scamalytics_key",
        "github_token",
        "warp_private_key",
        "telegram_bot_token",
        "webhook_url",
    }
)

_LOCAL_HOSTNAMES: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def mask_secret_value(raw: Any) -> str:
    """ماسک‌کردن امن کلید API برای نمایش در رابط وب (فقط ۴ کاراکتر آخر در صورت طول > 4)."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if len(s) <= 4:
        return "••••"
    return f"••••{s[-4:]}"


def sanitize_settings_for_browser(
    settings: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """
    پاک‌سازی دیکشنری تنظیمات پیش از ارسال به مرورگر:
    - تمام فیلدهای SECRET_SETTING_KEYS در پاسخ به "" تبدیل می‌شوند تا کلید خام هرگز در شبکه یا DOM نشت نکند.
    - متادیتای secrets_meta وضعیت پیکربندی و نسخه ماسک‌شده هر کلید را برای نمایش UI برمی‌گرداند.
    """
    safe: dict[str, Any] = dict(settings)
    secrets_meta: dict[str, dict[str, Any]] = {}
    for k in sorted(SECRET_SETTING_KEYS):
        raw_val = str(settings.get(k) or "").strip()
        secrets_meta[k] = {
            "configured": bool(raw_val),
            "masked": mask_secret_value(raw_val),
            "length": len(raw_val),
        }
        if k in safe:
            safe[k] = ""
    return safe, secrets_meta


def prepare_web_settings_update(
    incoming: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    """
    سیاست امن به‌روزرسانی کلیدهای محرمانه از رابط وب:
    - اگر کلیدی در `clear_secrets` باشد -> به "" تنظیم می‌شود تا از web_settings.json و .env حذف گردد.
    - اگر کلید محرمانه‌ای از مرورگر خالی ("") یا ماسک‌شده ("••••...") ارسال شود، کلید ذخیره‌شده فعلی حفظ می‌گردد
      تا ذخیره سایر تنظیمات باعث پاک شدن تصادفی کلیدهای API نشود.
    - اگر کاربر مقدار جدید و غیرماسک‌شده تایپ کند، همان مقدار ذخیره می‌شود.
    """
    out: dict[str, Any] = {}
    clear_list = incoming.get("clear_secrets")
    to_clear: set[str] = (
        {str(k).strip() for k in clear_list if str(k).strip() in SECRET_SETTING_KEYS}
        if isinstance(clear_list, list)
        else set()
    )

    for k, v in incoming.items():
        if k == "clear_secrets":
            continue
        if k in SECRET_SETTING_KEYS:
            if k in to_clear:
                out[k] = ""
                continue
            s_val = str(v or "").strip()
            if not s_val or s_val.startswith("••••"):
                # حفظ کلید فعلی روی سرور بدون بازنویسی
                continue
            out[k] = s_val
        else:
            out[k] = v

    for ck in to_clear:
        if ck not in out and str(current.get(ck) or "").strip():
            out[ck] = ""
        elif ck not in out:
            out[ck] = ""
    return out


def resolve_web_auth_token(cli_token: str | None = None) -> tuple[str, bool]:
    """
    تعیین توکن احراز هویت داشبورد وب:
    - cli_token == "auto" -> تولید توکن تصادفی امن (۳۲ کاراکتر URL-safe)
    - مقدار صریح CLI > متغیر محیطی WEB_AUTH_TOKEN > خالی (حالت آزاد محلی روی 127.0.0.1)
    خروجی: (token, was_auto_generated)
    """
    raw_cli = (cli_token or "").strip()
    if raw_cli.lower() == "auto":
        return secrets.token_urlsafe(24), True
    if raw_cli:
        return raw_cli, False
    env_tok = os.environ.get("WEB_AUTH_TOKEN", "").strip()
    if env_tok.lower() == "auto":
        return secrets.token_urlsafe(24), True
    return env_tok, False


def extract_request_token(headers: dict[str, str], query: dict[str, list[str]]) -> str:
    """استخراج توکن احراز هویت از هدر X-Auth-Token، هدر Authorization: Bearer یا پارامتر query (?token=)."""
    h_tok = (headers.get("x-auth-token") or "").strip()
    if h_tok:
        return h_tok
    auth_hdr = (headers.get("authorization") or "").strip()
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    q_vals = query.get("token")
    if q_vals and q_vals[0]:
        return str(q_vals[0]).strip()
    return ""


def is_request_authorized(
    expected_token: str,
    *,
    headers: dict[str, str],
    query: dict[str, list[str]],
) -> bool:
    """مقایسه زمان-ثابت (Constant-Time) توکن درخواست جهت جلوگیری از حملات Timing Attack."""
    exp = (expected_token or "").strip()
    if not exp:
        return True
    provided = extract_request_token(headers, query)
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), exp.encode("utf-8"))


def resolve_cors_origin(
    origin_header: str,
    *,
    server_host: str = "127.0.0.1",
    bound_port: int = 8765,
    allow_origins: tuple[str, ...] = (),
) -> str | None:
    """
    سیاست سخت‌گیرانه CORS (حذف کامل Access-Control-Allow-Origin: *):
    - فقط مبداهای محلی (127.0.0.1 / localhost / ::1)، هاست بایندشده سرور (مثلاً آی‌پی Tailscale)
      یا مبداهای صریح allow_origins مجاز هستند.
    """
    origin = (origin_header or "").strip()
    if not origin or origin.lower() == "null" or "\r" in origin or "\n" in origin:
        return None
    if origin in allow_origins:
        return origin
    try:
        parsed = urlsplit(origin)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    allowed_hosts = set(_LOCAL_HOSTNAMES)
    sh = (server_host or "").strip().lower().strip("[]")
    if sh and sh not in {"0.0.0.0", "::"}:
        allowed_hosts.add(sh)
    if host in allowed_hosts:
        if parsed.port is None or parsed.port == bound_port or host in _LOCAL_HOSTNAMES:
            return origin
    return None


def build_security_headers(
    origin_header: str,
    *,
    server_host: str = "127.0.0.1",
    bound_port: int = 8765,
    allow_origins: tuple[str, ...] = (),
) -> list[str]:
    """تولید هدرهای استاندارد امنیتی HTTP + CORS محدودشده به مبداهای مجاز."""
    hdrs = [
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: SAMEORIGIN",
        "Referrer-Policy: no-referrer",
        "Vary: Origin",
    ]
    allowed = resolve_cors_origin(
        origin_header,
        server_host=server_host,
        bound_port=bound_port,
        allow_origins=allow_origins,
    )
    if allowed:
        hdrs.extend(
            [
                f"Access-Control-Allow-Origin: {allowed}",
                "Access-Control-Allow-Methods: GET, POST, OPTIONS",
                "Access-Control-Allow-Headers: Content-Type, X-Filename, X-Auth-Token, Authorization",
            ]
        )
    return hdrs
