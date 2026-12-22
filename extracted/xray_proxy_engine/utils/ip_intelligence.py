from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

from utils import json_compat as orjson

from config import DEFAULT_MIN_CLEAN_SCORE, ENGINE_USER_AGENT
from utils.async_helpers import cancel_and_drain
from utils.io_helpers import get_logger
from utils.net_socket import (
    decode_chunked_body,
    decompress_body_safely,
    fast_close_writer,
    get_shared_ssl_context,
)
from utils.upstream import UpstreamProxy, open_stream_via_upstream

if TYPE_CHECKING:
    from config import AppConfig
    from models.schemas import HealthyProxyRecord
    from storage.sqlite_manager import SQLiteManager

_LOG = get_logger("ip_intelligence")
_MAX_API_COMPRESSED_BYTES = 512 * 1024
_MAX_API_DECOMPRESSED_BYTES = 2 * 1024 * 1024


def _compile_keywords_regex(
    keywords: tuple[str, ...],
    word_boundary_keywords: frozenset[str] = frozenset(),
) -> re.Pattern[str]:
    pattern = "|".join(
        rf"\b{re.escape(kw)}\b" if kw in word_boundary_keywords else re.escape(kw)
        for kw in keywords
    )
    return re.compile(pattern, re.IGNORECASE)


ALLOWED_RESIDENTIAL_USAGE: frozenset[str] = frozenset({"ISP", "MOB", "ISP/MOB"})
MODERATE_NON_RES_USAGE: frozenset[str] = frozenset({"COM", "ORG", "EDU", "GOV", "LIB", "MIL"})
HEAVY_DC_USAGE: frozenset[str] = frozenset({"DCH", "CDN", "SES", "RSV", "AIC"})
INVALID_TEXT_VALS_LOWER: frozenset[str] = frozenset({"-", "", "none", "null", "n/a", "unknown"})
EMPTY_VALS: frozenset[Any] = frozenset({"-", None, ""})

BAD_ADS_KEYWORDS: tuple[str, ...] = (
    "hosting",
    "data center",
    "datacenter",
    "server",
    "vpn",
    "proxy",
    "cloud",
)

DATACENTER_AND_VPN_KEYWORDS: tuple[str, ...] = (
    "server",
    "hosting",
    "cloud",
    "datacenter",
    "data center",
    "vps",
    "dedicated",
    "colocation",
    "proxy",
    "vpn",
    "cdn",
    "digitalocean",
    "linode",
    "vultr",
    "hetzner",
    "ovh",
    "choopa",
    "leaseweb",
    "contabo",
    "m247",
    "cogent",
    "amazon",
    "aws",
    "google",
    "gcp",
    "microsoft",
    "azure",
    "cloudflare",
    "akamai",
    "fastly",
    "oracle",
    "fly.io",
    "scaleway",
    "kamatera",
    "hostinger",
    "alibaba",
    "aliyun",
    "tencent",
    "huawei cloud",
    "datacamp",
    "psychz",
    "mullvad",
    "nordvpn",
    "proton",
    "surfshark",
    "expressvpn",
    "ibm",
    "rackspace",
    "softlayer",
    "upcloud",
    "aeza",
    "stark industries",
)

# کلمات کوتاه مستعد False Positive زیررشته‌ای (مانند aws درون نام ISP واقعی مثل Dawson/Shaws)
_WORD_BOUNDARY_KEYWORDS: frozenset[str] = frozenset({"aws", "ovh", "cdn", "vps", "gcp", "ibm"})
_BAD_ADS_RE = _compile_keywords_regex(BAD_ADS_KEYWORDS)
_DATACENTER_RE = _compile_keywords_regex(DATACENTER_AND_VPN_KEYWORDS, _WORD_BOUNDARY_KEYWORDS)

# کدهای خطای واقعی توقف API در IP2Location.io (کد 10001 صرفاً Invalid IP است و نباید کل کلید را متوقف کند)
FATAL_IP2LOCATION_ERROR_CODES: frozenset[int] = frozenset({10000, 10005, 10006, 10007})

PROXY_BOOL_FLAGS: tuple[str, ...] = (
    "is_data_center",
    "is_vpn",
    "is_tor",
    "is_public_proxy",
    "is_web_proxy",
    "is_web_crawler",
    "is_ai_crawler",
    "is_residential_proxy",
    "is_consumer_privacy_network",
    "is_enterprise_private_network",
    "is_spammer",
    "is_scanner",
    "is_botnet",
    "is_bogon",
)

# وزن‌دهی جریمه و سقف حداکثر امتیاز برای هر سیگنال امنیتی (flag -> (penalty, hard_ceiling, short_label))
_FLAG_SCORING_RULES: dict[str, tuple[int, int, str]] = {
    "is_bogon": (55, 10, "BOGON"),
    "is_botnet": (50, 15, "BOTNET"),
    "is_tor": (45, 20, "TOR"),
    "is_public_proxy": (42, 25, "PUB_PROXY"),
    "is_web_proxy": (38, 30, "WEB_PROXY"),
    "is_spammer": (35, 35, "SPAMMER"),
    "is_scanner": (30, 40, "SCANNER"),
    "is_vpn": (32, 45, "VPN"),
    "is_residential_proxy": (32, 45, "RES_PROXY"),
    "is_web_crawler": (25, 50, "BOT_CRAWLER"),
    "is_ai_crawler": (25, 50, "AI_BOT"),
    "is_data_center": (28, 55, "DATACENTER"),
    "is_consumer_privacy_network": (18, 68, "PRIVACY_NET"),
    "is_enterprise_private_network": (12, 75, "ENTERPRISE_NET"),
}

_SEVERE_NON_RESIDENTIAL_FLAGS: frozenset[str] = frozenset(
    {
        "is_bogon",
        "is_botnet",
        "is_tor",
        "is_public_proxy",
        "is_web_proxy",
        "is_spammer",
        "is_scanner",
        "is_vpn",
        "is_residential_proxy",
        "is_web_crawler",
        "is_ai_crawler",
        "is_data_center",
    }
)

_PROXY_TYPE_RULES: dict[str, tuple[int, int, str]] = {
    "PUB": (40, 25, "PUB_PROXY"),
    "WEB": (36, 30, "WEB_PROXY"),
    "TOR": (45, 20, "TOR"),
    "VPN": (32, 45, "VPN"),
    "RES": (32, 45, "RES_PROXY"),
    "DCH": (28, 55, "DATACENTER"),
    "SES": (25, 50, "BOT_CRAWLER"),
    "AIC": (25, 50, "AI_BOT"),
    "CPN": (18, 68, "PRIVACY_NET"),
    "EPN": (12, 75, "ENTERPRISE_NET"),
}

_THREAT_TEXT_RULES: dict[str, tuple[int, int, str]] = {
    "BOTNET": (50, 15, "BOTNET"),
    "BOGON": (55, 10, "BOGON"),
    "SPAM": (35, 35, "SPAMMER"),
    "SCANNER": (30, 40, "SCANNER"),
    "PHISHING": (45, 20, "PHISHING"),
    "MALWARE": (50, 15, "MALWARE"),
}


@lru_cache(maxsize=65536)
def _parse_ip_obj(ip_address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(ip_address).strip())
    except ValueError:
        return None


def normalize_ip(ip_address: str) -> str | None:
    """استانداردسازی فرمت IPv4/IPv6 (رفع ناهماهنگی IPv6 فشرده) همراه با کش سریع در رم."""
    ip_obj = _parse_ip_obj(ip_address)
    if ip_obj is None:
        return None
    return str(ip_obj) if isinstance(ip_obj, ipaddress.IPv4Address) else ip_obj.exploded.lower()


def is_public_routable_ip(ip_address: str) -> bool:
    """بررسی عمومی و قابل مسیریابی بودن IP (رد کردن Loopback، Private، CGNAT و Multicast)."""
    ip_obj = _parse_ip_obj(ip_address)
    return bool(ip_obj is not None and ip_obj.is_global and not ip_obj.is_multicast)


def _clean_text(raw_val: Any) -> str:
    """نرمال‌سازی یکپارچه فیلدهای متنی API و تبدیل مقادیر تهی/نامعتبر (مثل unknown/none/null/n/a/-) به رشته خالی."""
    if raw_val is None:
        return ""
    s = str(raw_val).strip()
    return "" if s.lower() in INVALID_TEXT_VALS_LOWER else s


def _parse_int_or_none(raw_val: Any) -> int | None:
    """تبدیل ایمن مقادیر عددی API به int (با رد کردن inf، -inf، NaN و مقادیر نامعتبر)."""
    if raw_val is None or isinstance(raw_val, bool):
        return None
    s = str(raw_val).strip()
    if not s or s == "-":
        return None
    try:
        fv = float(s)
        if not math.isfinite(fv):
            return None
        return int(fv)
    except (ValueError, OverflowError):
        return None


def score_to_grade(score: int) -> str:
    """تبدیل امتیاز تمیزی ۰ تا ۱۰۰ به رده کیفی خوانا."""
    if score >= 90:
        return "Elite"
    if score >= 75:
        return "Clean"
    if score >= 60:
        return "Acceptable"
    if score >= 40:
        return "Suspicious"
    return "Dirty"


@dataclass(slots=True)
class IpQualityReport:
    """گزارش کامل ارزیابی تمیزی آی‌پی خروجی (امتیاز ۰ تا ۱۰۰ + تمام عوامل ریسک و متادیتای شبکه)."""

    ip: str
    clean_score: int                    # 0..100 (بالاتر = تمیزتر و بهتر)
    clean_grade: str                    # Elite | Clean | Acceptable | Suspicious | Dirty
    is_clean_residential: bool
    fraud_score: int | None
    data_depth: str                     # full | basic
    status_reason: str
    risk_flags: tuple[str, ...] = ()
    penalties: dict[str, int] = field(default_factory=dict)

    # متادیتای کلیدی شبکه و لوکیشن
    country_code: str = ""
    country_name: str = ""
    region_name: str = ""
    city_name: str = ""
    zip_code: str = ""
    idd_code: str = ""
    latitude: float | None = None
    longitude: float | None = None
    timezone_olson: str = ""
    timezone_offset: str = ""
    is_dst: bool = False
    isp: str = ""
    domain: str = ""
    asn: str = ""
    as_cidr: str = ""
    usage_type: str = ""
    as_usage_type: str = ""
    address_type: str = ""
    net_speed: str = ""
    ads_category_name: str = ""
    mcc: str = ""
    mnc: str = ""
    mobile_brand: str = ""

    # سیگنال‌های امنیتی و پراکسی
    is_proxy: bool = False
    proxy_type: str = ""
    proxy_last_seen: int | None = None
    proxy_threat: str = ""
    proxy_provider: str = ""
    bool_flags: dict[str, bool] = field(default_factory=dict)
    checked_at: str = ""

    # متادیتای اجماع ۴ سرویسه (IP2Location + proxycheck + ipapi.is + AbuseIPDB)
    providers_checked: int = 0
    providers_clean: int = 0
    providers_flagged: int = 0
    providers_unknown: int = 0
    providers_used: str = ""
    provider_scores: dict[str, int] = field(default_factory=dict)
    consensus_summary: str = ""

    @property
    def clean_confidence(self) -> str:
        """سطح اطمینان ارزیابی: 'full' (دارای داده‌های امنیتی/Fraud) یا 'basic' (پلن رایگان/پایه)."""
        return self.data_depth

    @property
    def risk_flags_csv(self) -> str:
        return ",".join(self.risk_flags)

    def to_db_dict(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "ip": self.ip,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "region_name": self.region_name,
            "city_name": self.city_name,
            "zip_code": self.zip_code,
            "idd_code": self.idd_code,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "timezone_olson": self.timezone_olson,
            "timezone_offset": self.timezone_offset,
            "is_dst": 1 if self.is_dst else 0,
            "isp": self.isp,
            "domain": self.domain,
            "asn": self.asn,
            "as_cidr": self.as_cidr,
            "usage_type": self.usage_type,
            "as_usage_type": self.as_usage_type,
            "address_type": self.address_type,
            "net_speed": self.net_speed,
            "ads_category_name": self.ads_category_name,
            "mcc": self.mcc,
            "mnc": self.mnc,
            "mobile_brand": self.mobile_brand,
            "fraud_score": self.fraud_score,
            "is_proxy": 1 if self.is_proxy else 0,
            "proxy_type": self.proxy_type,
            "proxy_last_seen": self.proxy_last_seen,
            "proxy_threat": self.proxy_threat,
            "proxy_provider": self.proxy_provider,
            "clean_score": self.clean_score,
            "clean_grade": self.clean_grade,
            "risk_flags": self.risk_flags_csv,
            "data_depth": self.data_depth,
            "is_clean_residential": 1 if self.is_clean_residential else 0,
            "status_reason": self.status_reason,
            "providers_checked": int(self.providers_checked or 0),
            "providers_clean": int(self.providers_clean or 0),
            "providers_flagged": int(self.providers_flagged or 0),
            "providers_used": self.providers_used,
            "ip2location_score": self.provider_scores.get("ip2location"),
            "proxycheck_score": self.provider_scores.get("proxycheck"),
            "ipapi_is_score": self.provider_scores.get("ipapi_is"),
            "abuseipdb_score": self.provider_scores.get("abuseipdb"),
            "consensus_summary": self.consensus_summary[:512],
            "checked_at": self.checked_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        for fl in PROXY_BOOL_FLAGS:
            row[fl] = 1 if self.bool_flags.get(fl, False) else 0
        return row

    @classmethod
    def from_db_row(cls, row: dict[str, Any]) -> IpQualityReport:
        flags_raw = str(row.get("risk_flags") or "").strip()
        flags_tuple = tuple(x.strip() for x in flags_raw.split(",") if x.strip()) if flags_raw else ()
        bool_flags = {fl: bool(row.get(fl, 0)) for fl in PROXY_BOOL_FLAGS}
        score_val = int(row.get("clean_score") if row.get("clean_score") is not None else 0)
        return cls(
            ip=str(row["ip"]),
            clean_score=score_val,
            clean_grade=str(row.get("clean_grade") or score_to_grade(score_val)),
            is_clean_residential=bool(row.get("is_clean_residential", 0)),
            fraud_score=_parse_int_or_none(row.get("fraud_score")),
            data_depth=str(row.get("data_depth") or "full"),
            status_reason=str(row.get("status_reason") or ""),
            risk_flags=flags_tuple,
            country_code=str(row.get("country_code") or ""),
            country_name=str(row.get("country_name") or ""),
            region_name=str(row.get("region_name") or ""),
            city_name=str(row.get("city_name") or ""),
            zip_code=str(row.get("zip_code") or ""),
            idd_code=str(row.get("idd_code") or ""),
            latitude=row.get("latitude"),
            longitude=row.get("longitude"),
            timezone_olson=str(row.get("timezone_olson") or ""),
            timezone_offset=str(row.get("timezone_offset") or ""),
            is_dst=bool(row.get("is_dst", 0)),
            isp=str(row.get("isp") or ""),
            domain=str(row.get("domain") or ""),
            asn=str(row.get("asn") or ""),
            as_cidr=str(row.get("as_cidr") or ""),
            usage_type=str(row.get("usage_type") or ""),
            as_usage_type=str(row.get("as_usage_type") or ""),
            address_type=str(row.get("address_type") or ""),
            net_speed=str(row.get("net_speed") or ""),
            ads_category_name=str(row.get("ads_category_name") or ""),
            mcc=str(row.get("mcc") or ""),
            mnc=str(row.get("mnc") or ""),
            mobile_brand=str(row.get("mobile_brand") or ""),
            is_proxy=bool(row.get("is_proxy", 0)),
            proxy_type=str(row.get("proxy_type") or ""),
            proxy_last_seen=_parse_int_or_none(row.get("proxy_last_seen")),
            proxy_threat=str(row.get("proxy_threat") or ""),
            proxy_provider=str(row.get("proxy_provider") or ""),
            bool_flags=bool_flags,
            checked_at=str(row.get("checked_at") or ""),
            providers_checked=int(row.get("providers_checked") or 0),
            providers_clean=int(row.get("providers_clean") or 0),
            providers_flagged=int(row.get("providers_flagged") or 0),
            providers_unknown=max(
                0,
                int(row.get("providers_checked") or 0)
                - int(row.get("providers_clean") or 0)
                - int(row.get("providers_flagged") or 0),
            ),
            providers_used=str(row.get("providers_used") or ""),
            provider_scores={
                p_name: int(v)
                for p_name, col_k in (
                    ("ip2location", "ip2location_score"),
                    ("proxycheck", "proxycheck_score"),
                    ("ipapi_is", "ipapi_is_score"),
                    ("abuseipdb", "abuseipdb_score"),
                )
                if (v := row.get(col_k)) is not None
            },
            consensus_summary=str(row.get("consensus_summary") or ""),
        )


@dataclass(slots=True)
class _ScoreAcc:
    """انباشتگر خالص امتیازدهی ۹ لایه‌ای (بدون IO و کاملاً مستقل برای تست واحد هر لایه)."""

    score: int = 100
    hard_ceiling: int = 100
    penalties: dict[str, int] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    risk_flags: list[str] = field(default_factory=list)
    seen_flags: set[str] = field(default_factory=set)
    has_severe_flag: bool = False
    has_dc_signal: bool = False
    active_sub_flags: list[str] = field(default_factory=list)
    bool_flags_map: dict[str, bool] = field(default_factory=dict)

    def add_flag(self, lbl: str) -> None:
        if lbl and lbl not in self.seen_flags:
            self.seen_flags.add(lbl)
            self.risk_flags.append(lbl)

    def deduct(self, key: str, pts: int, *, ceiling: int | None = None, reason: str | None = None) -> None:
        if pts > 0:
            self.score -= pts
            self.penalties[key] = self.penalties.get(key, 0) + pts
        if ceiling is not None and ceiling < self.hard_ceiling:
            self.hard_ceiling = ceiling
        if reason:
            self.reasons.append(reason)


def _score_layer1_fraud(acc: _ScoreAcc, fraud_score: int | None) -> None:
    """لایه ۱: ارزیابی نمره تقلب و ریسک IP2Proxy (۰ تا ۱۰۰)."""
    if fraud_score is None:
        acc.deduct("missing_fraud_score", 12, ceiling=75, reason="Basic Plan (unverified security flags)")
        return
    fs = max(0, min(100, fraud_score))
    if fs > 75:
        acc.deduct("fraud_score", 65, ceiling=20, reason=f"Critical Fraud Score ({fs})")
        acc.add_flag(f"FRAUD:{fs}")
    elif fs > 30:
        pts = 26 + int(round((fs - 30) * 0.8))
        acc.deduct("fraud_score", pts, ceiling=45, reason=f"High Fraud Score ({fs})")
        acc.add_flag(f"FRAUD:{fs}")
    elif fs > 10:
        pts = 6 + (fs - 10)
        acc.deduct("fraud_score", pts, ceiling=72, reason=f"Moderate Fraud Score ({fs})")
        acc.add_flag(f"FRAUD:{fs}")
    elif fs > 0:
        pts = max(1, int(round(fs * 0.6)))
        acc.deduct("fraud_score", pts, reason=f"Low Fraud Score ({fs})")


def _score_layer2_3_security_and_proxy(
    acc: _ScoreAcc,
    data: dict[str, Any],
    proxy_data: dict[str, Any],
) -> tuple[bool, str, str, str, int | None]:
    """لایه‌های ۲ و ۳: بررسی ۱۵ پرچم بولین تهدید/ربات/پروکسی/VPN، فیلدهای متنی و تازگی فعالیت."""
    root_is_proxy = bool(data.get("is_proxy", False))
    max_flag_pen = 0
    extra_flag_pen = 0

    for flag in PROXY_BOOL_FLAGS:
        val = bool(proxy_data.get(flag, False))
        acc.bool_flags_map[flag] = val
        if not val:
            continue
        acc.active_sub_flags.append(flag)
        if flag in _SEVERE_NON_RESIDENTIAL_FLAGS:
            acc.has_severe_flag = True
        if flag == "is_data_center":
            acc.has_dc_signal = True
        pen, ceil_val, short_lbl = _FLAG_SCORING_RULES[flag]
        acc.add_flag(short_lbl)
        if ceil_val < acc.hard_ceiling:
            acc.hard_ceiling = ceil_val
        if pen > max_flag_pen:
            if max_flag_pen > 0:
                extra_flag_pen += min(12, max_flag_pen // 3)
            max_flag_pen = pen
        else:
            extra_flag_pen += min(12, pen // 3)

    if acc.active_sub_flags:
        total_flag_pen = min(70, max_flag_pen + extra_flag_pen)
        acc.deduct("security_flags", total_flag_pen, reason=f"Flags: {','.join(acc.active_sub_flags)}")
    elif root_is_proxy:
        acc.has_severe_flag = True
        acc.add_flag("PROXY")
        acc.deduct("is_proxy", 28, ceiling=50, reason="Flagged as Proxy (is_proxy=true)")

    ptype_up = _clean_text(proxy_data.get("proxy_type")).upper()
    if ptype_up:
        rule = _PROXY_TYPE_RULES.get(ptype_up)
        if rule is not None:
            p_pen, p_ceil, p_lbl = rule
            if p_lbl not in acc.seen_flags:
                acc.add_flag(p_lbl)
                acc.deduct("proxy_type", p_pen, ceiling=p_ceil, reason=f"proxy_type={ptype_up}")
                if ptype_up not in {"CPN", "EPN"}:
                    acc.has_severe_flag = True
                if ptype_up == "DCH":
                    acc.has_dc_signal = True
        else:
            acc.add_flag(f"PROXY:{ptype_up}")
            acc.deduct("proxy_type", 22, ceiling=55, reason=f"proxy_type={ptype_up}")
            acc.has_severe_flag = True

    threat_clean = _clean_text(proxy_data.get("threat"))
    if threat_clean:
        acc.has_severe_flag = True
        matched_threat = False
        up_t = threat_clean.upper()
        for kw, (t_pen, t_ceil, t_lbl) in _THREAT_TEXT_RULES.items():
            if kw in up_t:
                matched_threat = True
                if t_lbl not in acc.seen_flags:
                    acc.add_flag(t_lbl)
                    acc.deduct("proxy_threat", t_pen, ceiling=t_ceil, reason=f"threat={threat_clean}")
                elif t_ceil < acc.hard_ceiling:
                    acc.hard_ceiling = t_ceil
        if not matched_threat:
            acc.add_flag(f"THREAT:{up_t[:16]}")
            acc.deduct("proxy_threat", 30, ceiling=40, reason=f"threat={threat_clean}")

    provider_clean = _clean_text(proxy_data.get("provider"))
    if provider_clean:
        acc.add_flag(f"PROVIDER:{provider_clean[:20]}")
        acc.deduct("proxy_provider", 6, ceiling=min(acc.hard_ceiling, 50), reason=f"provider={provider_clean}")
        acc.has_severe_flag = True

    last_seen = _parse_int_or_none(proxy_data.get("last_seen"))
    has_proxy_signal = bool(acc.active_sub_flags or root_is_proxy or ptype_up or threat_clean)
    if has_proxy_signal and last_seen is not None and last_seen > 0:
        if last_seen <= 7:
            acc.deduct("recent_proxy_activity", 5, reason=f"Active {last_seen}d ago")
        elif last_seen > 90 and not (
            acc.bool_flags_map.get("is_botnet")
            or acc.bool_flags_map.get("is_tor")
            or acc.bool_flags_map.get("is_bogon")
        ):
            acc.score += 4

    return root_is_proxy, ptype_up, threat_clean, provider_clean, last_seen


def _score_layer4_usage_and_asn(
    acc: _ScoreAcc,
    data: dict[str, Any],
    as_info: dict[str, Any],
    data_depth: str,
) -> tuple[str, str]:
    """لایه ۴: نوع کاربری IP و ASN (با نرمال‌سازی صحیح مقادیر نامعتبر قبل از .upper())."""
    usage_type = _clean_text(data.get("usage_type")).upper()
    as_usage_type = _clean_text(as_info.get("as_usage_type")).upper()

    if usage_type:
        if usage_type in HEAVY_DC_USAGE:
            acc.has_dc_signal = True
            acc.add_flag(f"USAGE:{usage_type}")
            acc.deduct("usage_type", 26 if not acc.active_sub_flags else 10, ceiling=58, reason=f"DC/Bot Usage ({usage_type})")
        elif usage_type in MODERATE_NON_RES_USAGE:
            acc.add_flag(f"USAGE:{usage_type}")
            acc.deduct("usage_type", 14, ceiling=78, reason=f"Non-Residential Usage ({usage_type})")
        elif usage_type not in ALLOWED_RESIDENTIAL_USAGE:
            acc.add_flag(f"USAGE:{usage_type}")
            acc.deduct("usage_type", 16, ceiling=74, reason=f"Unknown Usage ({usage_type})")
    elif data_depth == "full":
        acc.deduct("usage_type", 10, reason="Missing usage_type")

    if as_usage_type and as_usage_type not in ALLOWED_RESIDENTIAL_USAGE:
        if as_usage_type in HEAVY_DC_USAGE:
            acc.has_dc_signal = True
            acc.add_flag(f"ASN:{as_usage_type}")
            pts_as = 10 if usage_type in ALLOWED_RESIDENTIAL_USAGE else 6
            acc.deduct("as_usage_type", pts_as, ceiling=65, reason=f"ASN Usage ({as_usage_type})")
        elif usage_type in ALLOWED_RESIDENTIAL_USAGE:
            acc.deduct("as_usage_type", 6, reason=f"ASN Mismatch ({usage_type}/{as_usage_type})")

    return usage_type, as_usage_type


def _score_layer5_routing_and_speed(
    acc: _ScoreAcc,
    data: dict[str, Any],
    usage_type: str,
) -> tuple[str, str]:
    """لایه ۵: بررسی مسیریابی Anycast و سرعت خط ترانزیت."""
    address_type = _clean_text(data.get("address_type"))
    if address_type.lower() == "anycast":
        acc.has_dc_signal = True
        acc.add_flag("ANYCAST")
        acc.deduct("anycast", 25, ceiling=55, reason="Anycast IP (CDN/Proxy)")

    net_speed = _clean_text(data.get("net_speed")).upper()
    if net_speed in {"T1", "T3"} and usage_type not in ALLOWED_RESIDENTIAL_USAGE:
        acc.deduct("net_speed", 4, reason=f"Transit Speed ({net_speed})")
    return address_type, net_speed


def _score_layer6_isp_keywords(acc: _ScoreAcc, data: dict[str, Any], as_info: dict[str, Any]) -> None:
    """لایه ۶: تشخیص کلمات کلیدی دیتاسنتر و VPN در ISP/ASN/Domain با Regex مرزکلمه‌ای."""
    network_parts = (
        data.get("isp"),
        data.get("as"),
        as_info.get("as_name"),
        data.get("domain"),
        as_info.get("as_domain"),
    )
    network_text = " ".join(s for p in network_parts if (s := _clean_text(p)))
    if not network_text:
        return
    kw_match = _DATACENTER_RE.search(network_text)
    if kw_match:
        kw_found = kw_match.group(0).lower()
        acc.add_flag(f"ISP_KW:{kw_found}")
        kw_pen = 8 if acc.has_dc_signal else 20
        acc.deduct("isp_keyword", kw_pen, ceiling=62, reason=f"ISP Keyword ({kw_found})")
        acc.has_dc_signal = True


def _score_layer7_to_9_metadata(
    acc: _ScoreAcc,
    data: dict[str, Any],
    tz_info: dict[str, Any],
    usage_type: str,
) -> tuple[str, str, str, str]:
    """لایه‌های ۷، ۸ و ۹: دسته‌بندی تبلیغاتی، یکپارچگی اپراتور موبایل و کامل بودن Geo/Timezone."""
    ads_cat = _clean_text(data.get("ads_category_name"))
    if ads_cat and _BAD_ADS_RE.search(ads_cat):
        acc.deduct("ads_category", 8, reason=f"Ads Category ({ads_cat})")

    mcc = _clean_text(data.get("mcc"))
    mnc = _clean_text(data.get("mnc"))
    mobile_brand = _clean_text(data.get("mobile_brand"))
    if usage_type == "MOB" and not mobile_brand and not mcc:
        acc.deduct("mobile_carrier", 6, reason="Missing Mobile Carrier Info")

    missing_geo = sum(
        1
        for g_val in (data.get("country_code"), data.get("city_name"), data.get("zip_code"), tz_info.get("olson"))
        if g_val in EMPTY_VALS
    )
    if missing_geo > 0:
        acc.deduct("incomplete_geo", missing_geo * 2, reason=f"Incomplete Geo/TZ ({missing_geo} missing)")

    return ads_cat, mcc, mnc, mobile_brand


def evaluate_ip_cleanliness(
    data: dict[str, Any],
    *,
    ip_override: str = "",
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
    accept_basic_clean: bool = False,
) -> IpQualityReport:
    """
    موتور امتیازدهی ۹ لایه‌ای تمیزی آی‌پی (۰ تا ۱۰۰ — بالاتر = تمیزتر و بهتر).
    - در پلن پایه/رایگان (data_depth == 'basic' بدون fraud_score و proxy)، به‌طور پیش‌فرض
      is_clean_residential = False است (مگر با accept_basic_clean=True) تا بدون بررسی پرچم امنیتی ادعای قطعی نشود.
    """
    as_info = data.get("as_info") or {}
    tz_info = data.get("time_zone_info") or {}
    proxy_data = data.get("proxy") or {}

    raw_ip = ip_override or str(data.get("ip") or "")
    norm_ip = normalize_ip(raw_ip) or raw_ip

    fraud_score = _parse_int_or_none(data.get("fraud_score"))
    has_security_obj = isinstance(proxy_data, dict) and bool(proxy_data)
    data_depth = "full" if (fraud_score is not None or has_security_obj) else "basic"

    acc = _ScoreAcc()
    _score_layer1_fraud(acc, fraud_score)
    root_is_proxy, ptype_up, threat_clean, provider_clean, last_seen = _score_layer2_3_security_and_proxy(
        acc, data, proxy_data
    )
    usage_type, as_usage_type = _score_layer4_usage_and_asn(acc, data, as_info, data_depth)
    address_type, net_speed = _score_layer5_routing_and_speed(acc, data, usage_type)
    _score_layer6_isp_keywords(acc, data, as_info)
    ads_cat, mcc, mnc, mobile_brand = _score_layer7_to_9_metadata(acc, data, tz_info, usage_type)

    final_score = max(0, min(100, min(acc.score, acc.hard_ceiling)))
    grade = score_to_grade(final_score)

    depth_allows_clean = (data_depth == "full") or accept_basic_clean
    is_clean_res = (
        depth_allows_clean
        and final_score >= min_clean_score
        and not acc.has_severe_flag
        and not acc.has_dc_signal
        and (usage_type in ALLOWED_RESIDENTIAL_USAGE if usage_type else data_depth == "basic")
        and (not as_usage_type or as_usage_type in ALLOWED_RESIDENTIAL_USAGE)
        and (fraud_score is None or fraud_score <= 15)
    )

    if not acc.reasons:
        status_reason = f"Clean Residential ({final_score}/100 {grade})"
    elif is_clean_res:
        status_reason = f"Clean Residential ({final_score}/100 {grade}) | " + " | ".join(acc.reasons)
    else:
        status_reason = " | ".join(acc.reasons)

    lat_v = data.get("latitude")
    lon_v = data.get("longitude")
    lat_f = float(lat_v) if isinstance(lat_v, (int, float)) and not isinstance(lat_v, bool) and math.isfinite(lat_v) else None
    lon_f = float(lon_v) if isinstance(lon_v, (int, float)) and not isinstance(lon_v, bool) and math.isfinite(lon_v) else None

    return IpQualityReport(
        ip=norm_ip,
        clean_score=final_score,
        clean_grade=grade,
        is_clean_residential=is_clean_res,
        fraud_score=fraud_score,
        data_depth=data_depth,
        status_reason=status_reason[:512],
        risk_flags=tuple(acc.risk_flags),
        penalties=acc.penalties,
        country_code=_clean_text(data.get("country_code")).upper(),
        country_name=_clean_text(data.get("country_name")),
        region_name=_clean_text(data.get("region_name")),
        city_name=_clean_text(data.get("city_name")),
        zip_code=_clean_text(data.get("zip_code")),
        idd_code=_clean_text(data.get("idd_code")),
        latitude=lat_f,
        longitude=lon_f,
        timezone_olson=_clean_text(tz_info.get("olson")),
        timezone_offset=_clean_text(data.get("time_zone")),
        is_dst=bool(tz_info.get("is_dst", False)),
        isp=_clean_text(data.get("isp")),
        domain=_clean_text(data.get("domain")),
        asn=_clean_text(data.get("asn")),
        as_cidr=_clean_text(as_info.get("as_cidr")),
        usage_type=usage_type,
        as_usage_type=as_usage_type,
        address_type=address_type,
        net_speed=net_speed,
        ads_category_name=ads_cat,
        mcc=mcc,
        mnc=mnc,
        mobile_brand=mobile_brand,
        is_proxy=root_is_proxy,
        proxy_type=ptype_up,
        proxy_last_seen=last_seen,
        proxy_threat=threat_clean,
        proxy_provider=provider_clean,
        bool_flags=acc.bool_flags_map,
        checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def apply_ip_report_to_healthy(rec: HealthyProxyRecord, report: IpQualityReport) -> None:
    """اعمال نتایج امتیاز تمیزی و متادیتای IP روی رکورد HealthyProxyRecord."""
    rec.clean_score = report.clean_score
    rec.clean_grade = report.clean_grade
    rec.fraud_score = report.fraud_score
    rec.is_clean_residential = report.is_clean_residential
    rec.ip_isp = report.isp
    rec.ip_usage_type = report.usage_type
    rec.ip_risk_flags = report.risk_flags_csv
    rec.ip_status_reason = report.status_reason
    rec.ip_providers_checked = report.providers_checked
    rec.ip_consensus_summary = report.consensus_summary
    if report.country_code and not rec.country_code:
        rec.country_code = report.country_code
    if report.country_name and not rec.country_name:
        rec.country_name = report.country_name


async def _http_get_json_async(
    url: str,
    *,
    headers: dict[str, str],
    timeout_sec: float = 10.0,
    upstream: UpstreamProxy | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    max_decompressed_bytes: int = _MAX_API_DECOMPRESSED_BYTES,
) -> tuple[int, dict[str, Any] | None]:
    """درخواست HTTP/HTTPS ناهمگام خالص با محافظ ضد Gzip-Bomb، پشتیبانی Upstream و chunked."""
    parsed = urlsplit(url)
    is_https = parsed.scheme.lower() == "https"
    host = parsed.hostname or ""
    if not host:
        return 0, None
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    h_fmt = f"[{host}]" if ":" in host else host
    host_hdr = h_fmt if port in (80, 443) else f"{h_fmt}:{port}"

    ctx = ssl_ctx or get_shared_ssl_context()
    deadline = time.monotonic() + max(1.0, timeout_sec)

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError()
        return r

    writer: asyncio.StreamWriter | None = None
    try:
        if upstream is not None:
            reader, writer = await open_stream_via_upstream(
                upstream,
                host,
                port,
                use_tls=is_https,
                ssl_ctx=ctx,
                server_hostname=host,
                timeout=_rem(),
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx if is_https else None),
                timeout=_rem(),
            )

        hdr_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}",
            "Accept: application/json",
            "Accept-Encoding: gzip, deflate",
            f"User-Agent: {ENGINE_USER_AGENT}",
            "Connection: close",
        ]
        for k, v in headers.items():
            hdr_lines.append(f"{k}: {v}")
        req_bytes = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii", errors="ignore")
        writer.write(req_bytes)
        await asyncio.wait_for(writer.drain(), timeout=_rem())

        hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
        lines = hdr_raw[:-4].split(b"\r\n")
        status_code = 0
        if lines:
            parts = lines[0].decode("ascii", errors="ignore").split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

        content_length: int | None = None
        is_chunked = False
        content_encoding = ""
        for hline in lines[1:]:
            k_b, sep, v_b = hline.partition(b":")
            if not sep:
                continue
            kl = k_b.strip().lower()
            vl = v_b.strip().lower()
            if kl == b"content-length" and vl.isdigit():
                content_length = int(vl)
            elif kl == b"transfer-encoding" and b"chunked" in vl:
                is_chunked = True
            elif kl == b"content-encoding":
                content_encoding = vl.decode("ascii", errors="ignore")

        if is_chunked:
            content_length = None

        if content_length is not None:
            if content_length > _MAX_API_COMPRESSED_BYTES:
                return status_code, None
            body = await asyncio.wait_for(reader.readexactly(content_length), timeout=_rem())
        else:
            buf = bytearray()
            while len(buf) < _MAX_API_COMPRESSED_BYTES:
                chunk = await asyncio.wait_for(reader.read(8192), timeout=_rem())
                if not chunk:
                    break
                buf.extend(chunk)
            body = bytes(buf)
            if is_chunked:
                body, _ = decode_chunked_body(body)

        body, dec_err = decompress_body_safely(body, content_encoding, max_decompressed_bytes)
        if dec_err is not None:
            _LOG.warning("Rejected HTTP JSON response due to decompression error (%s) from %s", dec_err, host)
            return status_code, None

        try:
            parsed_json = orjson.loads(body) if body else None
        except Exception:
            return status_code, None
        return status_code, parsed_json if isinstance(parsed_json, dict) else None
    except asyncio.CancelledError:
        raise
    except Exception:
        return 0, None
    finally:
        fast_close_writer(writer, linger_zero=True)


class RealtimeIpQualityAnalyzer:
    """
    تحلیل‌گر هم‌زمان، موازی و ۴ سرویسه تمیزی آی‌پی (v37):
    - پشتیبانی هم‌زمان از ۴ سرویس: IP2Location.io + proxycheck.io + ipapi.is + AbuseIPDB.
    - ذخیره نتیجه هر سرویس در جدول اختصاصی SQLite (`ip_check_ip2location`، `ip_check_proxycheck`،
      `ip_check_ipapi_is`، `ip_check_abuseipdb`) و ذخیره امتیاز اجماعی نهایی در `ip_intelligence` و `healthy_proxies`.
    - کش مستقل به ازای هر سرویس: هر `(provider, ip)` که قبلاً بررسی شده هرگز دوباره استعلام نمی‌شود؛
      اگر فقط یک سرویس جدید اضافه کنید، صرفاً همان سرویس استعلام شده و اجماع با نتایج کش‌شده قبلی محاسبه می‌شود.
    - جداسازی خطای سهمیه: اگر سهمیه یک سرویس تمام شود، فقط همان سرویس متوقف شده و سایر سرویس‌ها ادامه می‌دهند.
    """

    def __init__(
        self,
        config: AppConfig,
        db: SQLiteManager,
        *,
        upstream: UpstreamProxy | None = None,
        api_base_url: str = "https://api.ip2location.io/",
        provider_base_urls: dict[str, str] | None = None,
        on_analyzed: Callable[[str, IpQualityReport], None] | None = None,
    ) -> None:
        self._config = config
        self._db = db
        self._upstream = upstream
        self._on_analyzed = on_analyzed

        self._api_key = (config.ip2location_api_key or "").strip()
        self._proxycheck_key = (getattr(config, "proxycheck_api_key", "") or "").strip()
        self._ipapi_key = (getattr(config, "ipapi_is_api_key", "") or "").strip()
        self._abuseipdb_key = (getattr(config, "abuseipdb_api_key", "") or "").strip()
        self._abuse_max_age_days = max(1, min(365, int(getattr(config, "abuseipdb_max_age_days", 90))))
        self._keyless = bool(config.ip_quality_keyless)

        base_map = {
            "ip2location": api_base_url.rstrip("/"),
            "proxycheck": "https://proxycheck.io/v3",
            "ipapi_is": "https://api.ipapi.is",
            "abuseipdb": "https://api.abuseipdb.com/api/v2/check",
        }
        if provider_base_urls:
            for k, v in provider_base_urls.items():
                if v:
                    base_map[k] = v.rstrip("/")
        self._base_urls = base_map

        enabled_list: list[str] = []
        if self._api_key or self._keyless:
            enabled_list.append("ip2location")
        if self._proxycheck_key:
            enabled_list.append("proxycheck")
        if self._ipapi_key:
            enabled_list.append("ipapi_is")
        if self._abuseipdb_key:
            enabled_list.append("abuseipdb")
        self._enabled_providers: tuple[str, ...] = tuple(enabled_list)
        self._enabled = bool(config.enable_ip_quality_check and self._enabled_providers)

        self._cache_days = max(0, int(config.ip_quality_cache_days))
        self._api_delay = max(0.0, float(config.ip_quality_api_delay_sec))
        self._concurrency = max(1, min(8, int(config.ip_quality_concurrency)))
        self._timeout_sec = max(2.0, float(config.ip_quality_timeout_sec))
        self._min_clean_score = max(0, min(100, int(config.ip_quality_min_clean_score)))
        self._accept_basic_clean = bool(getattr(config, "ip_quality_accept_basic_clean", False))

        # کش L1 اجماعی + کش L1 مجزا برای هر سرویس (provider -> {norm_ip: ProviderScore})
        self._mem_cache: dict[str, IpQualityReport] = {}
        self._provider_mem_cache: dict[str, dict[str, Any]] = {p: {} for p in self._enabled_providers}
        self._ip_to_hashes: dict[str, set[str]] = {}
        self._ip_to_records: dict[str, list[HealthyProxyRecord]] = {}
        self._enqueued_ips: set[str] = set()
        self._submitted_clean_ips: set[str] = set()
        self._completed_enqueued: int = 0
        self._queue: asyncio.Queue[str | None] = asyncio.Queue()
        self._progress_event = asyncio.Event()
        self._workers: list[asyncio.Task[None]] = []

        # کنترل نرخ و وضعیت توقف مستقل به ازای هر سرویس
        self._rate_locks: dict[str, asyncio.Lock] = {p: asyncio.Lock() for p in self._enabled_providers}
        self._last_api_ts: dict[str, float] = {p: 0.0 for p in self._enabled_providers}
        self._halted_providers: dict[str, str] = {}
        self._started = False

        # آمار و شفافیت خطاها
        self.cache_hits: int = 0
        self.api_fetched: int = 0
        self.api_failed: int = 0
        self.skipped_non_public: int = 0
        self.cache_load_failed: bool = False
        self.db_errors: int = 0
        self.provider_api_fetched: dict[str, int] = {p: 0 for p in self._enabled_providers}
        self.provider_cache_hits: dict[str, int] = {p: 0 for p in self._enabled_providers}

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def enabled_providers(self) -> tuple[str, ...]:
        return self._enabled_providers

    @property
    def halted_providers(self) -> dict[str, str]:
        return dict(self._halted_providers)

    @property
    def halted_reason(self) -> str:
        if not self._halted_providers:
            return ""
        if len(self._halted_providers) == 1 and len(self._enabled_providers) == 1:
            return next(iter(self._halted_providers.values()))
        return " | ".join(f"{k}: {v}" for k, v in self._halted_providers.items())

    @property
    def all_providers_halted(self) -> bool:
        return bool(self._enabled_providers) and all(p in self._halted_providers for p in self._enabled_providers)

    @property
    def analyzed_count(self) -> int:
        return len(self._mem_cache)

    @property
    def clean_residential_count(self) -> int:
        return len(self._submitted_clean_ips)

    @property
    def pending_count(self) -> int:
        return self._queue.qsize()

    @property
    def unique_submitted_count(self) -> int:
        return len(self._ip_to_hashes)

    def _has_full_provider_coverage(self, norm_ip: str) -> bool:
        """بررسی اینکه آیا این آی‌پی در تمام سرویس‌های فعال (غیرمتوقف) از قبل کش شده است یا نه."""
        active_provs = [p for p in self._enabled_providers if p not in self._halted_providers]
        if not active_provs:
            return norm_ip in self._mem_cache
        return all(norm_ip in self._provider_mem_cache.get(p, {}) for p in active_provs)

    async def start(self) -> None:
        """بارگذاری کش معتبر SQLite (هم جدول اجماعی و هم ۴ جدول اختصاصی سرویس‌ها) و شروع Workerها."""
        if not self._enabled or self._started:
            return
        from utils.ip_providers import (
            aggregate_provider_scores,
            provider_score_from_db_row,
            provider_score_from_ip2location_report,
        )

        try:
            cached_rows = await self._db.load_ip_intelligence_cache(self._cache_days)
            for raw_k, row_dict in cached_rows.items():
                norm_k = normalize_ip(raw_k) or raw_k
                rep = IpQualityReport.from_db_row(row_dict)
                self._mem_cache[norm_k] = rep
                # سازگاری با دیتابیس‌های قدیمی که فقط جدول ip_intelligence داشتند (تک‌سرویس IP2Location)
                if "ip2location" in self._provider_mem_cache and (rep.providers_used in {"", "ip2location"}):
                    ps_legacy = provider_score_from_ip2location_report(
                        rep, min_clean_score=self._min_clean_score
                    )
                    # بازمحاسبه is_clean_residential نسبت به آستانه فعلی
                    ps_legacy.is_clean = bool(
                        rep.data_depth == "full"
                        and rep.clean_score >= self._min_clean_score
                        and not ps_legacy.is_dirty
                        and (not rep.usage_type or rep.usage_type in ALLOWED_RESIDENTIAL_USAGE)
                        and (not rep.as_usage_type or rep.as_usage_type in ALLOWED_RESIDENTIAL_USAGE)
                        and (rep.fraud_score is None or rep.fraud_score <= 15)
                    )
                    self._provider_mem_cache["ip2location"][norm_k] = ps_legacy
        except Exception as exc:
            self.cache_load_failed = True
            self.db_errors += 1
            _LOG.warning("Failed to preload ip_intelligence cache from SQLite (API quota may be re-used): %s", exc)

        cached_ip_keys: set[str] = set()
        for prov in self._enabled_providers:
            try:
                p_rows = await self._db.load_provider_cache(prov, self._cache_days)
                bucket = self._provider_mem_cache[prov]
                for raw_k, row_dict in p_rows.items():
                    norm_k = normalize_ip(raw_k) or raw_k
                    bucket[norm_k] = provider_score_from_db_row(prov, row_dict, min_clean_score=self._min_clean_score)
                    cached_ip_keys.add(norm_k)
            except Exception as exc:
                self.cache_load_failed = True
                self.db_errors += 1
                _LOG.warning("Failed to preload %s cache table from SQLite: %s", prov, exc)

        # بازمحاسبه اجماع روی کش بارگذاری‌شده با آستانه فعلی min_clean_score (تضمین برابری warm-cache و cold-cache)
        for norm_k in (cached_ip_keys | set(self._mem_cache.keys())):
            prov_scores = [
                self._provider_mem_cache[p][norm_k]
                for p in self._enabled_providers
                if norm_k in self._provider_mem_cache.get(p, {})
            ]
            if prov_scores:
                base_rep = self._mem_cache.get(norm_k)
                self._mem_cache[norm_k] = aggregate_provider_scores(
                    prov_scores,
                    ip=norm_k,
                    min_clean_score=self._min_clean_score,
                    accept_basic_clean=self._accept_basic_clean,
                    ip2loc_base_report=base_rep,
                )

        self._started = True
        self._workers = [
            asyncio.create_task(self._worker_loop(), name=f"ip-intel-w{i}")
            for i in range(self._concurrency)
        ]

    def submit(
        self,
        canonical_hash: str,
        exit_ip: str,
        *,
        record: HealthyProxyRecord | None = None,
    ) -> IpQualityReport | None:
        """ثبت غیرمسدودکننده یک پراکسی سالم برای تحلیل موازی در تمام سرویس‌های فعال."""
        if not self._enabled:
            return None
        norm_ip = normalize_ip(exit_ip)
        if not norm_ip or not is_public_routable_ip(norm_ip):
            self.skipped_non_public += 1
            return None

        hashes = self._ip_to_hashes.setdefault(norm_ip, set())
        if canonical_hash:
            hashes.add(canonical_hash)

        cached = self._mem_cache.get(norm_ip)
        if cached is not None and self._has_full_provider_coverage(norm_ip):
            self.cache_hits += 1
            if cached.is_clean_residential:
                self._submitted_clean_ips.add(norm_ip)
            if record is not None:
                apply_ip_report_to_healthy(record, cached)
            return cached

        if self._started and not self.all_providers_halted:
            if record is not None:
                if norm_ip not in self._ip_to_records and len(self._ip_to_records) >= 20_000:
                    self._ip_to_records.pop(next(iter(self._ip_to_records)), None)
                self._ip_to_records.setdefault(norm_ip, []).append(record)
            if norm_ip not in self._enqueued_ips:
                self._enqueued_ips.add(norm_ip)
                self._queue.put_nowait(norm_ip)
        return None

    def get_report(self, exit_ip: str) -> IpQualityReport | None:
        norm_ip = normalize_ip(exit_ip)
        return self._mem_cache.get(norm_ip) if norm_ip else None

    async def _acquire_provider_rate_slot(self, provider: str) -> None:
        if self._api_delay <= 0:
            return
        lock = self._rate_locks[provider]
        async with lock:
            now = time.monotonic()
            last_ts = self._last_api_ts.get(provider, 0.0)
            wait = self._api_delay - (now - last_ts)
            if wait > 0 and last_ts > 0:
                await asyncio.sleep(wait)
            self._last_api_ts[provider] = time.monotonic()

    async def _fetch_ip2location_single(self, norm_ip: str) -> tuple[Any, IpQualityReport | None, str]:
        from utils.ip_providers import provider_score_from_ip2location_report

        headers: dict[str, str] = {}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        url = f"{self._base_urls['ip2location']}/?ip={quote(norm_ip)}&format=json"

        for attempt in range(2):
            if "ip2location" in self._halted_providers:
                return None, None, ""
            await self._acquire_provider_rate_slot("ip2location")
            status_code, data = await _http_get_json_async(
                url,
                headers=headers,
                timeout_sec=self._timeout_sec,
                upstream=self._upstream,
            )

            if isinstance(data, dict) and "error" in data:
                err_obj = data["error"]
                err_code = _parse_int_or_none(err_obj.get("error_code") if isinstance(err_obj, dict) else None)
                err_msg = str(
                    err_obj.get("error_message", err_obj) if isinstance(err_obj, dict) else err_obj
                )
                err_low = err_msg.lower()
                if err_code in FATAL_IP2LOCATION_ERROR_CODES or any(
                    kw in err_low for kw in ("invalid api key", "insufficient", "quota", "blocked")
                ):
                    return None, None, f"code={err_code}: {err_msg}"
                return None, None, ""

            if status_code == 200 and isinstance(data, dict) and data.get("ip"):
                rep = evaluate_ip_cleanliness(
                    data,
                    ip_override=norm_ip,
                    min_clean_score=self._min_clean_score,
                    accept_basic_clean=self._accept_basic_clean,
                )
                ps = provider_score_from_ip2location_report(rep, data, min_clean_score=self._min_clean_score)
                return ps, rep, ""

            if status_code in {429, 500, 502, 503, 504} and attempt == 0:
                await asyncio.sleep(1.0)
                continue
            return None, None, ""
        return None, None, ""

    async def _resolve_provider_for_ip(self, provider: str, norm_ip: str) -> tuple[Any, IpQualityReport | None]:
        """گرفتن نتیجه یک سرویس برای آی‌پی: اول کش L1، سپس جدول اختصاصی SQLite، و در نهایت API."""
        from utils.ip_providers import (
            fetch_abuseipdb_async,
            fetch_ipapi_is_async,
            fetch_proxycheck_async,
            provider_score_from_db_row,
        )

        # ۱) کش سریع رم (L1)
        cached_ps = self._provider_mem_cache[provider].get(norm_ip)
        if cached_ps is not None:
            self.provider_cache_hits[provider] += 1
            return cached_ps, None

        # ۲) بررسی دوم روی جدول اختصاصی سرویس در SQLite (L2 — تضمین صفر بازبررسی)
        try:
            db_row = await self._db.get_provider_record(provider, norm_ip, self._cache_days)
            if db_row is not None:
                ps = provider_score_from_db_row(provider, db_row, min_clean_score=self._min_clean_score)
                self._provider_mem_cache[provider][norm_ip] = ps
                self.provider_cache_hits[provider] += 1
                return ps, None
        except Exception as exc:
            self.db_errors += 1
            _LOG.warning("SQLite get_provider_record(%s) failed for %s: %s", provider, norm_ip, exc)

        # ۳) فراخوانی زنده API (فقط اگر سرویس متوقف نشده باشد)
        if provider in self._halted_providers:
            return None, None

        ip2loc_rep: IpQualityReport | None = None
        halt_reason = ""
        ps = None
        if provider == "ip2location":
            ps, ip2loc_rep, halt_reason = await self._fetch_ip2location_single(norm_ip)
        elif provider == "proxycheck":
            await self._acquire_provider_rate_slot("proxycheck")
            ps, halt_reason = await fetch_proxycheck_async(
                norm_ip,
                self._proxycheck_key,
                base_url=self._base_urls["proxycheck"],
                timeout_sec=self._timeout_sec,
                upstream=self._upstream,
                min_clean_score=self._min_clean_score,
            )
        elif provider == "ipapi_is":
            await self._acquire_provider_rate_slot("ipapi_is")
            ps, halt_reason = await fetch_ipapi_is_async(
                norm_ip,
                self._ipapi_key,
                base_url=self._base_urls["ipapi_is"],
                timeout_sec=self._timeout_sec,
                upstream=self._upstream,
                min_clean_score=self._min_clean_score,
            )
        elif provider == "abuseipdb":
            await self._acquire_provider_rate_slot("abuseipdb")
            ps, halt_reason = await fetch_abuseipdb_async(
                norm_ip,
                self._abuseipdb_key,
                base_url=self._base_urls["abuseipdb"],
                max_age_days=self._abuse_max_age_days,
                timeout_sec=self._timeout_sec,
                upstream=self._upstream,
                min_clean_score=self._min_clean_score,
            )

        if halt_reason:
            self._halted_providers[provider] = halt_reason
            _LOG.warning("IP provider '%s' halted: %s", provider, halt_reason)
            return None, None

        if ps is None:
            return None, None

        self._provider_mem_cache[provider][norm_ip] = ps
        self.provider_api_fetched[provider] += 1
        if ps.db_row:
            try:
                await self._db.save_provider_record(provider, ps.db_row)
            except Exception as exc:
                self.db_errors += 1
                _LOG.warning("SQLite save_provider_record(%s) failed for %s: %s", provider, norm_ip, exc)
        return ps, ip2loc_rep

    async def _worker_loop(self) -> None:
        from utils.ip_providers import aggregate_provider_scores

        while True:
            ip_item = await self._queue.get()
            if ip_item is None:
                self._queue.task_done()
                return
            try:
                if ip_item in self._mem_cache and self._has_full_provider_coverage(ip_item):
                    self.cache_hits += 1
                    report = self._mem_cache[ip_item]
                else:
                    # اجرای موازی تمام سرویس‌های فعال برای همین آی‌پی
                    results = await asyncio.gather(
                        *(self._resolve_provider_for_ip(p, ip_item) for p in self._enabled_providers),
                        return_exceptions=True,
                    )
                    collected_scores = []
                    ip2loc_base: IpQualityReport | None = None
                    for res in results:
                        if isinstance(res, BaseException):
                            if isinstance(res, asyncio.CancelledError):
                                raise res
                            _LOG.warning("Provider lookup exception for %s: %s", ip_item, res)
                            continue
                        ps, rep_base = res
                        if ps is not None:
                            collected_scores.append(ps)
                        if rep_base is not None:
                            ip2loc_base = rep_base

                    if not collected_scores:
                        for h_miss in self._ip_to_records.pop(ip_item, ()):
                            if not h_miss.ip_status_reason:
                                h_miss.ip_status_reason = "analysis_unavailable"
                        self.api_failed += 1
                        continue

                    report = aggregate_provider_scores(
                        collected_scores,
                        ip=ip_item,
                        min_clean_score=self._min_clean_score,
                        accept_basic_clean=self._accept_basic_clean,
                        ip2loc_base_report=ip2loc_base or self._mem_cache.get(ip_item),
                    )
                    self._mem_cache[ip_item] = report
                    self.api_fetched += 1
                    try:
                        await self._db.save_ip_intelligence(report.to_db_dict())
                    except Exception as exc:
                        self.db_errors += 1
                        _LOG.warning("SQLite save_ip_intelligence failed for %s: %s", ip_item, exc)

                if report.is_clean_residential:
                    self._submitted_clean_ips.add(ip_item)

                waiting_recs = self._ip_to_records.pop(ip_item, ())
                for h_rec in waiting_recs:
                    apply_ip_report_to_healthy(h_rec, report)
                try:
                    await self._db.update_healthy_ip_quality_for_ip(
                        ip_item,
                        clean_score=report.clean_score,
                        clean_grade=report.clean_grade,
                        fraud_score=report.fraud_score,
                        is_clean_residential=report.is_clean_residential,
                        ip_isp=report.isp,
                        ip_usage_type=report.usage_type,
                        ip_risk_flags=report.risk_flags_csv,
                        ip_status_reason=report.status_reason,
                        ip_providers_checked=report.providers_checked,
                        ip_consensus_summary=report.consensus_summary,
                    )
                except Exception as exc:
                    self.db_errors += 1
                    _LOG.warning("SQLite update_healthy_ip_quality_for_ip failed for %s: %s", ip_item, exc)
                if self._on_analyzed is not None:
                    try:
                        self._on_analyzed(ip_item, report)
                    except Exception as exc:
                        _LOG.warning("IP analyzer on_analyzed callback failed for %s: %s", ip_item, exc)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.api_failed += 1
                _LOG.warning("Unexpected error in IP intelligence worker for %s: %s", ip_item, exc)
            finally:
                self._completed_enqueued += 1
                self._progress_event.set()
                self._queue.task_done()

    async def drain(
        self,
        *,
        progress_callback: Callable[[int, int, int], None] | None = None,
    ) -> dict[str, IpQualityReport]:
        """انتظار رویدادمحور O(1) تا پایان تمام استعلام‌های در صف و بستن تمیز Workerها."""
        if not self._enabled or not self._started:
            return dict(self._mem_cache)

        total_unique = len(self._enqueued_ips)
        if progress_callback is not None and total_unique > 0:
            while self._completed_enqueued < total_unique and not self.all_providers_halted:
                progress_callback(self._completed_enqueued, total_unique, len(self._submitted_clean_ips))
                self._progress_event.clear()
                try:
                    await asyncio.wait_for(self._progress_event.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    if self._queue.empty() and self._completed_enqueued >= total_unique:
                        break

        try:
            for _ in self._workers:
                await self._queue.put(None)
            if self._workers:
                await asyncio.gather(*self._workers, return_exceptions=True)
                self._workers.clear()
        except asyncio.CancelledError:
            if self._workers:
                await cancel_and_drain(self._workers)
                self._workers.clear()
            raise
        finally:
            self._started = False

        if progress_callback is not None and total_unique > 0:
            progress_callback(total_unique, total_unique, len(self._submitted_clean_ips))

        return dict(self._mem_cache)

    async def enrich_healthy_records(self, healthy_records: list[HealthyProxyRecord]) -> int:
        """غنی‌سازی تمام HealthyProxyRecordها و به‌روزرسانی یکجای SQLite با امتیاز اجماعی ۰ تا ۱۰۰."""
        if not healthy_records or not self._mem_cache:
            return 0
        db_updates: list[tuple] = []
        enriched = 0
        for h_rec in healthy_records:
            rep = self.get_report(h_rec.exit_ipv4)
            if rep is None:
                continue
            apply_ip_report_to_healthy(h_rec, rep)
            enriched += 1
            db_updates.append(
                (
                    rep.clean_score,
                    rep.clean_grade,
                    rep.fraud_score,
                    1 if rep.is_clean_residential else 0,
                    rep.isp[:256],
                    rep.usage_type[:32],
                    rep.risk_flags_csv[:512],
                    rep.status_reason[:512],
                    rep.providers_checked,
                    rep.consensus_summary[:512],
                    h_rec.canonical_hash,
                )
            )
        if db_updates:
            await self._db.update_healthy_ip_quality_bulk(db_updates)
        return enriched

    async def stop(self) -> None:
        """توقف اضطراری و پاک‌سازی Workerها هنگام Ctrl-C یا خروج غیرعادی."""
        self._started = False
        if self._workers:
            await cancel_and_drain(self._workers)
            self._workers.clear()
