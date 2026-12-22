from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# استخر وزن‌دار اثرانگشت‌های واقعی مرورگرها (مقاوم در برابر خوشه‌بندی JA3/JA4 در DPI ایران)
UTLS_BROWSER_POOL: tuple[str, ...] = (
    "chrome",
    "firefox",
    "safari",
    "edge",
    "ios",
    "chrome",
    "randomized",
)

VALID_UTLS_FINGERPRINTS: frozenset[str] = frozenset(
    {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
)


def pick_utls_fingerprint(
    seed_key: str,
    *,
    attempt: int = 0,
    exclude: str = "",
    pool: tuple[str, ...] = UTLS_BROWSER_POOL,
) -> str:
    """
    انتخاب قطعی اما متنوع اثرانگشت uTLS بر اساس هش نود و شماره تلاش (`attempt`):
    - از تکراری شدن یکسان `chrome` در صدها اتصال هم‌زمان جلوگیری می‌کند.
    - در صورت رد شدن `exclude` (اثرانگشت فعلی)، اثرانگشت بعدی متفاوت در استخر را انتخاب می‌کند.
    """
    eff_pool = tuple(fp for fp in pool if fp in VALID_UTLS_FINGERPRINTS) or UTLS_BROWSER_POOL
    digest = hashlib.blake2b(f"{seed_key}:{attempt}".encode("utf-8", errors="ignore"), digest_size=4).digest()
    idx = int.from_bytes(digest, "big") % len(eff_pool)
    chosen = eff_pool[idx]
    ex_low = (exclude or "").strip().lower()
    if ex_low and chosen == ex_low:
        for off in range(1, len(eff_pool)):
            cand = eff_pool[(idx + off) % len(eff_pool)]
            if cand != ex_low:
                return cand
    return chosen


def apply_utls_to_outbound(outbound: dict[str, Any], fingerprint: str) -> dict[str, Any]:
    """اعمال یا چرخش اثرانگشت uTLS روی Outboundهای Xray (tlsSettings/realitySettings) و sing-box (tls.utls)."""
    fp = (fingerprint or "").strip().lower()
    if fp not in VALID_UTLS_FINGERPRINTS:
        return outbound

    # Xray format
    ss = outbound.get("streamSettings")
    if isinstance(ss, dict):
        sec = str(ss.get("security") or "").lower()
        if sec == "tls" and isinstance(ss.get("tlsSettings"), dict):
            ss["tlsSettings"]["fingerprint"] = fp
        elif sec == "reality" and isinstance(ss.get("realitySettings"), dict):
            ss["realitySettings"]["fingerprint"] = fp

    # sing-box format
    tls_sb = outbound.get("tls")
    if isinstance(tls_sb, dict) and tls_sb.get("enabled"):
        tls_sb["utls"] = {"enabled": True, "fingerprint": "random" if fp == "randomized" else fp}

    return outbound


def rewrite_uri_utls(uri: str, fingerprint: str) -> str:
    """به‌روزرسانی ایمن پارامتر `fp=` در لینک‌های vless/trojan/anytls/hysteria2."""
    fp = (fingerprint or "").strip().lower()
    if not uri or "://" not in uri or fp not in VALID_UTLS_FINGERPRINTS:
        return uri
    parsed = urlsplit(uri)
    if parsed.scheme.lower() not in {"vless", "trojan", "anytls", "hysteria2", "hy2"}:
        return uri
    q_items = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() not in {"fp", "fingerprint"}]
    q_items.append(("fp", fp))
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(q_items), parsed.fragment))
