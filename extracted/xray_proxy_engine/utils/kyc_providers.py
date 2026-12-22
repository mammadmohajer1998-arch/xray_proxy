from __future__ import annotations

import asyncio
import ssl
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import quote

from config import AppConfig
from utils import json_compat as orjson
from utils.net_socket import http_fetch_json
from utils.upstream import UpstreamProxy

SHODAN_CRITICAL_TAGS: frozenset[str] = frozenset(
    {"vpn", "proxy", "tor", "compromised", "malware", "honeypot", "botnet"}
)
SHODAN_HOSTING_TAGS: frozenset[str] = frozenset({"cloud", "cdn", "hosting", "datacenter"})
SHODAN_PROXY_PORTS: frozenset[int] = frozenset({1080, 3128, 8080, 8118, 8888, 9050})
SHODAN_ADMIN_PORTS: frozenset[int] = frozenset({22, 23, 3389})


from utils.io_helpers import utc_now_iso as _utc_now


def _parse_opt_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _safe_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes"}
    return False


@dataclass(slots=True)
class ShodanIdbResult:
    """نتیجه رایگان و بدون کلید API از Shodan InternetDB (پورت‌های باز، تگ‌ها و آسیب‌پذیری‌ها)."""

    ip: str
    found: bool = False
    ports: list[int] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    from_cache: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IpqsResult:
    """نتیجه IPQualityScore (پلن رایگان ۱٬۰۰۰ استعلام در ماه — با کش دائمی SQLite)."""

    ip: str
    ok: bool = False
    fraud_score: int | None = None
    is_proxy: bool = False
    is_vpn: bool = False
    active_vpn: bool = False
    is_tor: bool = False
    active_tor: bool = False
    recent_abuse: bool = False
    bot_status: bool = False
    is_crawler: bool = False
    is_mobile: bool = False
    abuse_velocity: str = ""
    connection_type: str = ""
    isp: str = ""
    organization: str = ""
    asn: str = ""
    country_code: str = ""
    city: str = ""
    timezone: str = ""
    from_cache: bool = False
    quota_halted: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScamalyticsResult:
    """نتیجه Scamalytics (پلن رایگان ۵٬۰۰۰ استعلام در ماه — با کش دائمی SQLite)."""

    ip: str
    ok: bool = False
    score: int | None = None
    risk: str = ""  # low | medium | high | very high
    is_datacenter: bool = False
    is_vpn: bool = False
    is_proxy: bool = False
    is_tor: bool = False
    from_cache: bool = False
    quota_halted: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def _http_get_status_json(
    url: str,
    *,
    timeout: float = 6.0,
    upstream: UpstreamProxy | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    max_redirects: int = 2,
) -> tuple[int, dict[str, Any] | None]:
    """درخواست سبک HTTP/HTTPS GET با بازگرداندن (status_code, parsed_json_dict | None)."""
    return await http_fetch_json(
        url,
        timeout=timeout,
        upstream=upstream,
        ssl_ctx=ssl_ctx,
        max_redirects=max_redirects,
    )


# =============================================================================
# 1. Shodan InternetDB (100% رایگان و بدون کلید API)
# =============================================================================
def parse_shodan_idb_payload(ip: str, status: int, data: dict[str, Any] | None) -> ShodanIdbResult | None:
    """تفسیر پاسخ Shodan InternetDB (HTTP 404 = پاک بدون پورت/آسیب‌پذیری ثبت‌شده)."""
    if status == 404:
        return ShodanIdbResult(ip=ip, found=False)
    if status != 200 or not isinstance(data, dict):
        return None
    ports = sorted({int(p) for p in (data.get("ports") or []) if (isinstance(p, int) and not isinstance(p, bool)) or (isinstance(p, str) and p.isdigit())})
    tags = sorted({str(t).strip().lower() for t in (data.get("tags") or []) if str(t).strip()})
    hostnames = [str(h).strip() for h in (data.get("hostnames") or []) if str(h).strip()][:12]
    vulns = [str(v).strip() for v in (data.get("vulns") or []) if str(v).strip()][:32]
    cpes = [str(c).strip() for c in (data.get("cpes") or []) if str(c).strip()][:12]
    return ShodanIdbResult(
        ip=ip,
        found=True,
        ports=ports,
        tags=tags,
        hostnames=hostnames,
        vulns=vulns,
        cpes=cpes,
    )


def shodan_idb_from_db_row(row: dict[str, Any]) -> ShodanIdbResult:
    def _jlist(k: str) -> list[Any]:
        raw = row.get(k) or "[]"
        try:
            val = orjson.loads(raw) if isinstance(raw, (str, bytes)) else raw
            return list(val) if isinstance(val, list) else []
        except Exception:
            return []

    return ShodanIdbResult(
        ip=str(row.get("ip") or ""),
        found=bool(row.get("found", 0)),
        ports=[int(p) for p in _jlist("ports_json") if str(p).isdigit()],
        tags=[str(t) for t in _jlist("tags_json")],
        hostnames=[str(h) for h in _jlist("hostnames_json")],
        vulns=[str(v) for v in _jlist("vulns_json")],
        cpes=[str(c) for c in _jlist("cpes_json")],
        from_cache=True,
    )


def shodan_idb_to_db_row(res: ShodanIdbResult) -> dict[str, Any]:
    return {
        "ip": res.ip,
        "found": 1 if res.found else 0,
        "ports_json": orjson.dumps(res.ports).decode("utf-8"),
        "tags_json": orjson.dumps(res.tags).decode("utf-8"),
        "hostnames_json": orjson.dumps(res.hostnames).decode("utf-8"),
        "vulns_json": orjson.dumps(res.vulns).decode("utf-8"),
        "cpes_json": orjson.dumps(res.cpes).decode("utf-8"),
        "checked_at": _utc_now(),
    }


async def query_shodan_internetdb(
    ip: str,
    *,
    db: Any = None,
    cache_days: int = 0,
    timeout: float = 4.5,
    upstream: UpstreamProxy | None = None,
    base_url: str = "https://internetdb.shodan.io",
) -> ShodanIdbResult | None:
    if db is not None and hasattr(db, "get_provider_record"):
        try:
            cached = await db.get_provider_record("shodan_idb", ip, cache_days=cache_days)
            if cached is not None:
                return shodan_idb_from_db_row(cached)
        except Exception:
            pass

    url = f"{base_url.rstrip('/')}/{quote(ip)}"
    status, data = await _http_get_status_json(url, timeout=timeout, upstream=upstream, max_redirects=1)
    parsed = parse_shodan_idb_payload(ip, status, data)
    if parsed is not None and db is not None and hasattr(db, "save_provider_record"):
        try:
            await db.save_provider_record("shodan_idb", shodan_idb_to_db_row(parsed))
        except Exception:
            pass
    return parsed


# =============================================================================
# 2. IPQualityScore / IPQS (پلن رایگان ۱٬۰۰۰ استعلام ماهانه — کش دائمی SQLite)
# =============================================================================
def parse_ipqs_payload(ip: str, status: int, data: dict[str, Any] | None) -> IpqsResult:
    if status in {402, 403, 429}:
        return IpqsResult(ip=ip, ok=False, quota_halted=True, error=f"ipqs_http_{status}")
    if status != 200 or not isinstance(data, dict):
        return IpqsResult(ip=ip, ok=False, error=f"ipqs_http_{status or 'net'}")
    if data.get("success") is False:
        msg = str(data.get("message") or "ipqs_error")
        low = msg.lower()
        halted = any(w in low for w in ("quota", "limit", "credit", "invalid key", "unauthorized", "exceeded"))
        return IpqsResult(ip=ip, ok=False, quota_halted=halted, error=msg[:160])

    conn_type = str(data.get("connection_type") or "").strip()
    if "premium" in conn_type.lower():
        conn_type = ""
    asn_v = _parse_opt_int(data.get("ASN"))
    return IpqsResult(
        ip=ip,
        ok=True,
        fraud_score=_parse_opt_int(data.get("fraud_score")),
        is_proxy=_safe_bool(data.get("proxy")),
        is_vpn=_safe_bool(data.get("vpn")),
        active_vpn=_safe_bool(data.get("active_vpn")),
        is_tor=_safe_bool(data.get("tor")),
        active_tor=_safe_bool(data.get("active_tor")),
        recent_abuse=_safe_bool(data.get("recent_abuse")),
        bot_status=_safe_bool(data.get("bot_status")),
        is_crawler=_safe_bool(data.get("is_crawler")),
        is_mobile=_safe_bool(data.get("mobile")),
        abuse_velocity=str(data.get("abuse_velocity") or "").strip().lower(),
        connection_type=conn_type,
        isp=str(data.get("ISP") or "").strip(),
        organization=str(data.get("organization") or "").strip(),
        asn=str(asn_v) if asn_v is not None else "",
        country_code=str(data.get("country_code") or "").strip().upper()[:2],
        city=str(data.get("city") or "").strip(),
        timezone=str(data.get("timezone") or "").strip(),
    )


def ipqs_from_db_row(row: dict[str, Any]) -> IpqsResult:
    return IpqsResult(
        ip=str(row.get("ip") or ""),
        ok=True,
        fraud_score=_parse_opt_int(row.get("fraud_score")),
        is_proxy=bool(row.get("is_proxy", 0)),
        is_vpn=bool(row.get("is_vpn", 0)),
        active_vpn=bool(row.get("active_vpn", 0)),
        is_tor=bool(row.get("is_tor", 0)),
        active_tor=bool(row.get("active_tor", 0)),
        recent_abuse=bool(row.get("recent_abuse", 0)),
        bot_status=bool(row.get("bot_status", 0)),
        is_crawler=bool(row.get("is_crawler", 0)),
        is_mobile=bool(row.get("is_mobile", 0)),
        abuse_velocity=str(row.get("abuse_velocity") or ""),
        connection_type=str(row.get("connection_type") or ""),
        isp=str(row.get("isp") or ""),
        organization=str(row.get("organization") or ""),
        asn=str(row.get("asn") or ""),
        country_code=str(row.get("country_code") or ""),
        city=str(row.get("city") or ""),
        timezone=str(row.get("timezone") or ""),
        from_cache=True,
    )


def ipqs_to_db_row(res: IpqsResult) -> dict[str, Any]:
    return {
        "ip": res.ip,
        "fraud_score": res.fraud_score,
        "is_proxy": 1 if res.is_proxy else 0,
        "is_vpn": 1 if res.is_vpn else 0,
        "active_vpn": 1 if res.active_vpn else 0,
        "is_tor": 1 if res.is_tor else 0,
        "active_tor": 1 if res.active_tor else 0,
        "recent_abuse": 1 if res.recent_abuse else 0,
        "bot_status": 1 if res.bot_status else 0,
        "is_crawler": 1 if res.is_crawler else 0,
        "is_mobile": 1 if res.is_mobile else 0,
        "abuse_velocity": res.abuse_velocity[:32],
        "connection_type": res.connection_type[:64],
        "isp": res.isp[:256],
        "organization": res.organization[:256],
        "asn": res.asn[:32],
        "country_code": res.country_code[:8],
        "city": res.city[:128],
        "timezone": res.timezone[:64],
        "checked_at": _utc_now(),
    }


async def query_ipqs_free(
    ip: str,
    api_key: str,
    *,
    db: Any = None,
    cache_days: int = 0,
    timeout: float = 6.5,
    upstream: UpstreamProxy | None = None,
    base_url: str = "https://ipqualityscore.com/api/json/ip",
    halt_state: dict[str, str] | None = None,
) -> IpqsResult | None:
    key = (api_key or "").strip()
    if not key:
        return None
    if db is not None and hasattr(db, "get_provider_record"):
        try:
            cached = await db.get_provider_record("ipqs", ip, cache_days=cache_days)
            if cached is not None:
                return ipqs_from_db_row(cached)
        except Exception:
            pass
    if halt_state is not None and halt_state.get("ipqs"):
        return None

    url = f"{base_url.rstrip('/')}/{quote(key)}/{quote(ip)}?strictness=1&allow_public_access_points=true&fast=true"
    status, data = await _http_get_status_json(url, timeout=timeout, upstream=upstream, max_redirects=1)
    res = parse_ipqs_payload(ip, status, data)
    if res.quota_halted and halt_state is not None:
        halt_state["ipqs"] = res.error or "quota_halted"
    if res.ok and db is not None and hasattr(db, "save_provider_record"):
        try:
            await db.save_provider_record("ipqs", ipqs_to_db_row(res))
        except Exception:
            pass
    return res if res.ok else None


# =============================================================================
# 3. Scamalytics (پلن رایگان ۵٬۰۰۰ استعلام ماهانه — کش دائمی SQLite)
# =============================================================================
def build_scamalytics_url(username: str, api_key: str, ip: str) -> str | None:
    """
    پشتیبانی از هر ۳ فرمت تنظیم Scamalytics:
    1) username + api_key جداگانه -> https://api11.scamalytics.com/v3/{username}/?key={key}&ip={ip}
    2) URL کامل اختصاصی داشبورد Scamalytics در username (مثلاً https://api11.scamalytics.com/v3/myuser/) + key
    3) فرمت فشرده `username:key` در api_key وقتی username خالی باشد.
    """
    u = (username or "").strip()
    k = (api_key or "").strip()
    if not u and ":" in k and not k.lower().startswith(("http://", "https://")):
        u, k = k.split(":", 1)
        u, k = u.strip(), k.strip()
    if not k or not u:
        return None
    if u.lower().startswith(("http://", "https://")):
        base = u.rstrip("/")
        sep = "&" if "?" in base else "?"
        return f"{base}/{sep}key={quote(k)}&ip={quote(ip)}" if "?" not in base else f"{base}&key={quote(k)}&ip={quote(ip)}"
    return f"https://api11.scamalytics.com/v3/{quote(u)}/?key={quote(k)}&ip={quote(ip)}"


def parse_scamalytics_payload(ip: str, status: int, data: dict[str, Any] | None) -> ScamalyticsResult:
    if status in {401, 402, 403, 429}:
        return ScamalyticsResult(ip=ip, ok=False, quota_halted=True, error=f"scamalytics_http_{status}")
    if status != 200 or not isinstance(data, dict):
        return ScamalyticsResult(ip=ip, ok=False, error=f"scamalytics_http_{status or 'net'}")

    top_status = str(data.get("status") or "").strip().lower()
    if top_status == "error":
        err = str(data.get("error") or data.get("message") or "scamalytics_error")
        low = err.lower()
        halted = any(w in low for w in ("credit", "quota", "limit", "key", "unauthorized", "exceeded"))
        return ScamalyticsResult(ip=ip, ok=False, quota_halted=halted, error=err[:160])

    # پشتیبانی یکپارچه از هر دو ساختار Scamalytics v3 (تو در تو) و v2 (مسطح)
    inner = data.get("scamalytics") if isinstance(data.get("scamalytics"), dict) else data
    if str(inner.get("status") or "").strip().lower() == "error":
        err = str(inner.get("error") or inner.get("message") or "scamalytics_inner_error")
        low_in = err.lower()
        halted_in = any(w in low_in for w in ("credit", "quota", "limit", "key", "unauthorized", "exceeded"))
        return ScamalyticsResult(ip=ip, ok=False, quota_halted=halted_in, error=err[:160])

    score = _parse_opt_int(inner.get("scamalytics_score"))
    if score is None:
        score = _parse_opt_int(inner.get("score"))
    risk = str(inner.get("scamalytics_risk") or inner.get("risk") or "").strip().lower()
    if score is None and not risk:
        return ScamalyticsResult(ip=ip, ok=False, error="scamalytics_missing_score")

    px = inner.get("scamalytics_proxy") if isinstance(inner.get("scamalytics_proxy"), dict) else {}
    is_dc = _safe_bool(px.get("is_datacenter")) or _safe_bool(px.get("is_amazon_aws")) or _safe_bool(px.get("is_google"))
    is_vpn = _safe_bool(px.get("is_vpn")) or _safe_bool(px.get("is_apple_icloud_private_relay"))
    is_proxy = _safe_bool(px.get("is_public_proxy")) or _safe_bool(px.get("is_web_proxy"))
    is_tor = _safe_bool(px.get("is_tor"))

    return ScamalyticsResult(
        ip=ip,
        ok=True,
        score=score,
        risk=risk,
        is_datacenter=is_dc,
        is_vpn=is_vpn,
        is_proxy=is_proxy,
        is_tor=is_tor,
    )


def scamalytics_from_db_row(row: dict[str, Any]) -> ScamalyticsResult:
    return ScamalyticsResult(
        ip=str(row.get("ip") or ""),
        ok=True,
        score=_parse_opt_int(row.get("score")),
        risk=str(row.get("risk") or ""),
        is_datacenter=bool(row.get("is_datacenter", 0)),
        is_vpn=bool(row.get("is_vpn", 0)),
        is_proxy=bool(row.get("is_proxy", 0)),
        is_tor=bool(row.get("is_tor", 0)),
        from_cache=True,
    )


def scamalytics_to_db_row(res: ScamalyticsResult) -> dict[str, Any]:
    return {
        "ip": res.ip,
        "score": res.score,
        "risk": res.risk[:32],
        "is_datacenter": 1 if res.is_datacenter else 0,
        "is_vpn": 1 if res.is_vpn else 0,
        "is_proxy": 1 if res.is_proxy else 0,
        "is_tor": 1 if res.is_tor else 0,
        "checked_at": _utc_now(),
    }


async def query_scamalytics_free(
    ip: str,
    username: str,
    api_key: str,
    *,
    db: Any = None,
    cache_days: int = 0,
    timeout: float = 6.5,
    upstream: UpstreamProxy | None = None,
    halt_state: dict[str, str] | None = None,
) -> ScamalyticsResult | None:
    url = build_scamalytics_url(username, api_key, ip)
    if not url:
        return None
    if db is not None and hasattr(db, "get_provider_record"):
        try:
            cached = await db.get_provider_record("scamalytics", ip, cache_days=cache_days)
            if cached is not None:
                return scamalytics_from_db_row(cached)
        except Exception:
            pass
    if halt_state is not None and halt_state.get("scamalytics"):
        return None

    status, data = await _http_get_status_json(url, timeout=timeout, upstream=upstream, max_redirects=2)
    res = parse_scamalytics_payload(ip, status, data)
    if res.quota_halted and halt_state is not None:
        halt_state["scamalytics"] = res.error or "quota_halted"
    if res.ok and db is not None and hasattr(db, "save_provider_record"):
        try:
            await db.save_provider_record("scamalytics", scamalytics_to_db_row(res))
        except Exception:
            pass
    return res if res.ok else None


async def query_all_kyc_enrichment_providers(
    ip: str,
    *,
    config: AppConfig,
    db: Any = None,
    upstream: UpstreamProxy | None = None,
    halt_state: dict[str, str] | None = None,
) -> tuple[ShodanIdbResult | None, IpqsResult | None, ScamalyticsResult | None]:
    """
    استعلام موازی ۳ سرویس مکمل رایگان KYC با کش دائمی SQLite:
    1) Shodan InternetDB (رایگان بدون کلید)
    2) IPQualityScore (در صورت تنظیم کلید رایگان ۱۰۰۰/ماه)
    3) Scamalytics (در صورت تنظیم نام کاربری+کلید رایگان ۵۰۰۰/ماه)
    """
    cache_days = max(0, int(getattr(config, "ip_quality_cache_days", 0) or 0))
    shodan_coro = (
        query_shodan_internetdb(ip, db=db, cache_days=cache_days, upstream=upstream)
        if getattr(config, "enable_shodan_internetdb", True)
        else asyncio.sleep(0, result=None)
    )
    ipqs_coro = query_ipqs_free(
        ip,
        getattr(config, "ipqs_api_key", ""),
        db=db,
        cache_days=cache_days,
        upstream=upstream,
        halt_state=halt_state,
    )
    scam_coro = query_scamalytics_free(
        ip,
        getattr(config, "scamalytics_username", ""),
        getattr(config, "scamalytics_api_key", ""),
        db=db,
        cache_days=cache_days,
        upstream=upstream,
        halt_state=halt_state,
    )
    res_s, res_i, res_c = await asyncio.gather(shodan_coro, ipqs_coro, scam_coro, return_exceptions=True)
    return (
        res_s if isinstance(res_s, ShodanIdbResult) else None,
        res_i if isinstance(res_i, IpqsResult) else None,
        res_c if isinstance(res_c, ScamalyticsResult) else None,
    )
