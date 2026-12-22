from __future__ import annotations

import base64
import hashlib
import re
from urllib.parse import unquote

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\ufeff\u200e\u200f]+")
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://")


def clean_raw_line(line: str) -> str:
    """حذف BOM، فاصله‌های اضافی و کاراکترهای کنترلی مخرب از خط ورودی."""
    cleaned = line.strip()
    if cleaned.startswith("\ufeff"):
        cleaned = cleaned.lstrip("\ufeff").strip()
    return cleaned


def detect_scheme(uri: str) -> str:
    """تشخیص سریع پروتکل ابتدای لینک بدون نیاز به پارس کامل."""
    match = _SCHEME_RE.match(uri)
    return match.group(1).lower() if match else "unknown"


def clean_remark(raw_remark: str | None) -> str:
    """دیکود ایمن Remark شامل حروف فارسی، چینی و ایموجی بدون خراب کردن UTF-8."""
    if not raw_remark:
        return ""
    try:
        decoded = unquote(raw_remark, encoding="utf-8", errors="replace")
    except Exception:
        decoded = raw_remark
    decoded = _CONTROL_CHARS_RE.sub(" ", decoded).strip()
    return decoded[:256]


def safe_b64decode(data: str) -> bytes:
    """دیکود مقاوم Base64 (پشتیبانی از URL-safe، نبود padding و فاصله‌های ناخواسته)."""
    s = data.strip().replace("\n", "").replace("\r", "").replace(" ", "")
    s = s.replace("-", "+").replace("_", "/")
    pad_len = (-len(s)) % 4
    if pad_len:
        s += "=" * pad_len
    return base64.b64decode(s, validate=False)


def safe_b64decode_text(data: str) -> str:
    """دیکود Base64 به رشته UTF-8 با پشتیبانی از متن‌های فارسی/چینی."""
    raw = safe_b64decode(data)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def parse_query_params(query_str: str) -> dict[str, str]:
    """
    استخراج یکدست پارامترهای کوئری مطابق RFC 3986 (رفع M-04):
    - برخلاف parse_qs، علامت '+' خام در مقادیر Base64 (مانند pbk/publicKey/pcs/ech/pqv)
      را به فاصله تبدیل نمی‌کند و هم‌زمان %2B و %20 را دقیق دیکود می‌کند.
    """
    if not query_str:
        return {}
    result: dict[str, str] = {}
    for part in query_str.split("&"):
        if not part:
            continue
        raw_k, sep, raw_v = part.partition("=")
        key = unquote(raw_k, encoding="utf-8", errors="replace").strip().lower()
        if not key:
            continue
        if sep:
            val = unquote(raw_v, encoding="utf-8", errors="replace").strip()
        else:
            val = ""
        if key not in result:
            result[key] = val
    return result


def parse_bool_flag(val: str | bool | int | None) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if not val:
        return False
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def parse_int_safe(val: str | int | None, default: int = 0) -> int:
    if val is None or val == "":
        return default
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return default


def format_endpoint(host: str, port: int) -> str:
    """ساخت صحیح host:port با براکت‌گذاری برای آدرس‌های IPv6."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def build_canonical_hash(identity_parts: dict[str, object]) -> str:
    """
    تولید هش کانونی SHA-256 بر اساس هویت عملکردی پراکسی (مستقل از Remark).
    جلوگیری از حذف اشتباهی کانفیگ‌های متفاوت روی یک IP:Port مشترک.
    """
    normalized_items: list[str] = []
    for k in sorted(identity_parts.keys()):
        v = identity_parts[k]
        if v is None:
            sval = ""
        elif isinstance(v, bool):
            sval = "1" if v else "0"
        elif isinstance(v, (list, tuple)):
            sval = ",".join(str(x).strip() for x in v)
        else:
            sval = str(v).strip()
        normalized_items.append(f"{k}={sval}")
    payload = "|".join(normalized_items).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def make_outbound_tag(canonical_hash: str) -> str:
    """ساخت تگ کاملاً ASCII و یکتا برای مسیریابی بدون خطا در Xray و sing-box."""
    return f"p_{canonical_hash[:16]}"


def decode_vmess_json_uri(uri: str) -> dict | None:
    """دیکود یکپارچه لینک `vmess://<base64-json>` به دیکشنری معتبر (منبع واحد برای تمامی صادرکننده‌ها)."""
    from utils import json_compat as _orjson

    if not uri or not uri.lower().startswith("vmess://"):
        return None
    try:
        raw_json = safe_b64decode_text(uri[8:].split("#", 1)[0].strip())
        obj = _orjson.loads(raw_json)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def decode_ss_userinfo_uri(uri: str) -> tuple[str, str] | None:
    """استخراج یکپارچه `(cipher, password)` از لینک `ss://...` (پشتیبانی از SIP002 Base64 و متن ساده)."""
    if not uri or not uri.lower().startswith("ss://"):
        return None
    raw_body = uri[5:].split("#", 1)[0].split("?", 1)[0]
    if "@" not in raw_body:
        return None
    uinfo, _ = raw_body.rsplit("@", 1)
    try:
        unq = unquote(uinfo)
        dec = unq if ":" in unq else safe_b64decode_text(uinfo)
        if ":" in dec:
            method, pw = dec.split(":", 1)
            if method.strip() and pw.strip():
                return method.strip(), pw.strip()
    except Exception:
        return None
    return None
