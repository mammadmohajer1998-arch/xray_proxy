from __future__ import annotations

import asyncio

import re
from dataclasses import dataclass
from typing import Callable, Awaitable
from urllib.parse import urlsplit

_YT_CC_RE = re.compile(r'"(?:countryCode|INNERTUBE_CONTEXT_GL|gl)"\s*:\s*"([A-Z]{2})"')
_CHALLENGE_MARKERS = (
    "cf-mitigated",
    "attention required! | cloudflare",
    "just a moment...",
    "sorry, you have been blocked",
    "access denied",
)


@dataclass(frozen=True, slots=True)
class UnlockProbeResponse:
    status: int
    headers_lower: dict[str, str]
    body_text: str
    error: str = ""


def _is_cf_or_geo_blocked(resp: UnlockProbeResponse) -> bool:
    if resp.error or resp.status in {0, 403, 451, 503}:
        return True
    if resp.headers_lower.get("cf-mitigated", "").lower() == "challenge":
        return True
    low = resp.body_text[:4096].lower()
    return any(m in low for m in _CHALLENGE_MARKERS)


def evaluate_openai_unlock(web_resp: UnlockProbeResponse | None, api_resp: UnlockProbeResponse | None) -> str:
    """تفکیک دقیق دسترسی ChatGPT Web از OpenAI API (با رد کردن خطای کشور تحریمی و چالش Cloudflare)."""
    web_ok = False
    api_ok = False
    if web_resp is not None and not _is_cf_or_geo_blocked(web_resp):
        low_w = web_resp.body_text[:4096].lower()
        if 200 <= web_resp.status < 400 and "unsupported_country" not in low_w and "services are not available in your country" not in low_w:
            web_ok = True
    if api_resp is not None and not api_resp.error and api_resp.headers_lower.get("cf-mitigated", "").lower() != "challenge":
        low_a = api_resp.body_text[:2048].lower()
        if "unsupported_country" not in low_a and "request_forbidden" not in low_a and not any(m in low_a for m in _CHALLENGE_MARKERS):
            if api_resp.status in {200, 401} and ("invalid_api_key" in low_a or "didn't provide an api key" in low_a or api_resp.status == 200):
                api_ok = True
            elif api_resp.status == 401 and "cf-mitigated" not in api_resp.headers_lower:
                api_ok = True
    if web_ok and api_ok:
        return "GPT-Web+API"
    if web_ok:
        return "GPT-Web"
    if api_ok:
        return "GPT-API"
    return ""


def evaluate_claude_unlock(resp: UnlockProbeResponse) -> str:
    if _is_cf_or_geo_blocked(resp):
        return ""
    low = resp.body_text[:4096].lower()
    loc = resp.headers_lower.get("location", "").lower()
    if "unavailable" in loc or "app-unavailable" in low or "not available in your" in low:
        return ""
    return "Claude" if 200 <= resp.status < 400 else ""


def evaluate_gemini_unlock(resp: UnlockProbeResponse) -> str:
    if resp.error or resp.status in {0, 403, 451}:
        return ""
    loc = resp.headers_lower.get("location", "").lower()
    low = resp.body_text[:4096].lower()
    if "/faq" in loc or "not available in your country" in low or "isn't currently supported" in low:
        return ""
    return "Gemini" if 200 <= resp.status < 400 else ""


def evaluate_netflix_unlock(licensed_resp: UnlockProbeResponse, original_resp: UnlockProbeResponse) -> str:
    """تفکیک دقیق Netflix Full (عناوین لایسنس‌شده) از Netflix Originals (فقط تولیدات اختصاصی)."""
    if not licensed_resp.error and licensed_resp.status == 200:
        low_l = licensed_resp.body_text[:4096].lower()
        if "not available" not in low_l and "page not found" not in low_l:
            return "NF-Full"
    if not original_resp.error and original_resp.status == 200:
        return "NF-Orig"
    return ""


def evaluate_youtube_unlock(resp: UnlockProbeResponse) -> str:
    if resp.error or not (200 <= resp.status < 400):
        return ""
    m = _YT_CC_RE.search(resp.body_text[:16384])
    if m:
        return f"YT:{m.group(1)}"
    return "YT"


def evaluate_generic_unlock(label: str, resp: UnlockProbeResponse, *, block_keywords: tuple[str, ...] = ()) -> str:
    if _is_cf_or_geo_blocked(resp):
        return ""
    low = resp.body_text[:4096].lower()
    if any(k in low for k in block_keywords):
        return ""
    return label if 200 <= resp.status < 400 else ""



def evaluate_google_captcha(resp: UnlockProbeResponse | None) -> str:
    """تشخیص تمیزی آی‌پی در برابر Google Sorry / reCAPTCHA."""
    if resp is None or resp.error or resp.status == 0:
        return ""
    loc = resp.headers_lower.get("location", "").lower()
    low = resp.body_text[:4096].lower()
    if resp.status == 429 or "/sorry/" in loc or "unusual traffic from your computer network" in low or "g-recaptcha" in low:
        return "G-Captcha"
    if 200 <= resp.status < 400:
        return "G-Clean"
    return ""


def evaluate_cf_turnstile(resp: UnlockProbeResponse | None) -> str:
    """تشخیص عدم برخورد با چالش Cloudflare Turnstile / Managed Challenge."""
    if resp is None or resp.error or resp.status == 0:
        return ""
    if resp.headers_lower.get("cf-mitigated", "").lower() == "challenge":
        return "CF-Challenge"
    low = resp.body_text[:4096].lower()
    if "challenges.cloudflare.com" in low or "just a moment..." in low or "cf-turnstile" in low:
        return "CF-Challenge"
    if resp.status in {200, 301, 302}:
        return "CF-Clean"
    return ""


def evaluate_paypal_surface(resp: UnlockProbeResponse | None) -> str:
    """بررسی دسترسی تمیز به صفحه ورود PayPal (بدون خطای 403/Access Denied/Akamai)."""
    if resp is None or _is_cf_or_geo_blocked(resp):
        return ""
    low = resp.body_text[:4096].lower()
    if any(m in low for m in ("access denied", "reference #", "unusual activity", "security challenge")):
        return ""
    if 200 <= resp.status < 400:
        return "PayPal"
    return ""


def evaluate_stripe_surface(resp: UnlockProbeResponse | None) -> str:
    """بررسی دسترسی تمیز به API Stripe (پاسخ 401/200 JSON بدون بلاک WAF)."""
    if resp is None or resp.error or resp.status in {0, 403, 451, 503}:
        return ""
    if resp.status in {200, 401} and "cf-mitigated" not in resp.headers_lower:
        return "Stripe"
    return ""


def evaluate_wise_surface(resp: UnlockProbeResponse | None) -> str:
    """بررسی دسترسی تمیز به Wise بدون چالش ضدربات."""
    if resp is None or _is_cf_or_geo_blocked(resp):
        return ""
    if 200 <= resp.status < 400:
        return "Wise"
    return ""


def evaluate_binance_surface(resp: UnlockProbeResponse | None) -> str:
    """بررسی دسترسی به Binance API (تشخیص خودکار محدودیت جغرافیایی HTTP 451)."""
    if resp is None or resp.error or resp.status in {0, 403, 451, 503}:
        return ""
    if resp.status == 200 and "{}" in resp.body_text[:128]:
        return "Binance"
    return ""


async def run_deep_unlock_checks(
    targets: tuple[str, ...],
    fetch_fn: Callable[[str], Awaitable[UnlockProbeResponse]],
    *,
    max_concurrency: int = 6,
) -> list[str]:
    """اجرای موازی بررسی‌های عمیق AI، استریمینگ و مالی با حفظ دقیق ترتیب ورودی (v78 — ۵ تا ۱۲ برابر سریع‌تر)."""
    ordered_keys: list[tuple[str, str]] = []
    seen_targets: set[str] = set()
    for raw in targets:
        key = str(raw or "").strip()
        if not key:
            continue
        low = key.lower()
        if low in seen_targets:
            continue
        seen_targets.add(low)
        ordered_keys.append((key, low))

    if not ordered_keys:
        return []

    sem = asyncio.Semaphore(max(1, min(12, int(max_concurrency))))

    async def _safe_probe_one(key: str, low: str) -> str:
        try:
            return await _probe_one(key, low)
        except asyncio.CancelledError:
            raise
        except Exception:
            return ""

    async def _probe_one(key: str, low: str) -> str:
        async with sem:
            if low in {"openai", "chatgpt", "gpt"}:
                web_r, api_r = await asyncio.gather(
                    fetch_fn("https://chatgpt.com/"),
                    fetch_fn("https://api.openai.com/v1/models"),
                )
                return evaluate_openai_unlock(web_r, api_r)
            if low == "claude":
                return evaluate_claude_unlock(await fetch_fn("https://claude.ai/login"))
            if low == "gemini":
                return evaluate_gemini_unlock(await fetch_fn("https://gemini.google.com/app"))
            if low == "netflix":
                r_lic = await fetch_fn("https://www.netflix.com/title/80018499")
                if evaluate_netflix_unlock(r_lic, UnlockProbeResponse(0, {}, "", "skip")) == "NF-Full":
                    return "NF-Full"
                r_orig = await fetch_fn("https://www.netflix.com/title/81280792")
                return evaluate_netflix_unlock(r_lic, r_orig)
            if low == "youtube":
                return evaluate_youtube_unlock(await fetch_fn("https://www.youtube.com/premium"))
            if low in {"disney", "disney+"}:
                return evaluate_generic_unlock(
                    "Disney+",
                    await fetch_fn("https://www.disneyplus.com/"),
                    block_keywords=("not available in your region", "sorry, disney+ is not available"),
                )
            if low == "tiktok":
                return evaluate_generic_unlock(
                    "TikTok",
                    await fetch_fn("https://www.tiktok.com/"),
                    block_keywords=("tiktok is not available", "region not supported"),
                )
            if low == "spotify":
                return evaluate_generic_unlock(
                    "Spotify",
                    await fetch_fn("https://open.spotify.com/"),
                    block_keywords=("not available in your country",),
                )
            if low == "telegram":
                return evaluate_generic_unlock("Telegram", await fetch_fn("https://core.telegram.org/"))
            if low == "github":
                return evaluate_generic_unlock("GitHub", await fetch_fn("https://api.github.com/zen"))
            if low == "google":
                r = await fetch_fn("https://www.google.com/generate_204")
                return "Google" if (not r.error and r.status in {200, 204}) else ""
            if low == "cloudflare":
                r = await fetch_fn("https://www.cloudflare.com/cdn-cgi/trace")
                return "Cloudflare" if (not r.error and r.status == 200 and "ip=" in r.body_text) else ""
            if low in {"google_captcha", "gcaptcha", "captcha"}:
                return evaluate_google_captcha(await fetch_fn("https://www.google.com/search?q=cloudflare"))
            if low in {"cf_turnstile", "turnstile"}:
                return evaluate_cf_turnstile(await fetch_fn("https://dash.cloudflare.com/"))
            if low == "paypal":
                return evaluate_paypal_surface(await fetch_fn("https://www.paypal.com/signin"))
            if low == "stripe":
                return evaluate_stripe_surface(await fetch_fn("https://api.stripe.com/v1/charges"))
            if low == "wise":
                return evaluate_wise_surface(await fetch_fn("https://wise.com/"))
            if low == "binance":
                return evaluate_binance_surface(await fetch_fn("https://api.binance.com/api/v3/ping"))
            url = key if (low.startswith("http://") or low.startswith("https://")) else f"https://{key}"
            lbl = urlsplit(url).hostname or key
            return evaluate_generic_unlock(lbl, await fetch_fn(url))

    results = await asyncio.gather(*(_safe_probe_one(k, l) for k, l in ordered_keys))
    return [tag for tag in results if tag]
