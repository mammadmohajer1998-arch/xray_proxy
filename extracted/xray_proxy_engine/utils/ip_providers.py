from __future__ import annotations

import asyncio
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from utils import json_compat as orjson

from config import DEFAULT_MIN_CLEAN_SCORE
from utils.io_helpers import get_logger

if TYPE_CHECKING:
    from utils.ip_intelligence import IpQualityReport
    from utils.upstream import UpstreamProxy

_LOG = get_logger("ip_providers")

PROVIDER_ORDER: tuple[str, ...] = ("ip2location", "proxycheck", "ipapi_is", "abuseipdb")

_FLOAT_PREFIX_RE = re.compile(r"^\s*([+-]?\d+(?:\.\d+)?)")


def _clean_str(val: Any) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    return "" if s.lower() in {"-", "", "none", "null", "n/a", "unknown"} else s


def _to_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    s = str(val).strip()
    if not s or s == "-":
        return None
    try:
        fv = float(s)
        return int(fv) if math.isfinite(fv) else None
    except (ValueError, OverflowError):
        return None


def _to_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes", "y"}
    return False


def _parse_abuser_score_float(raw: Any) -> float | None:
    """پارس رشته abuser_score سرویس ipapi.is مانند '0.0117 (Elevated)' یا عدد خام به float بین 0 تا 1."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw) if math.isfinite(raw) else None
    m = _FLOAT_PREFIX_RE.match(str(raw))
    if not m:
        return None
    try:
        fv = float(m.group(1))
        return fv if math.isfinite(fv) else None
    except ValueError:
        return None


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "Elite"
    if score >= 75:
        return "Clean"
    if score >= 60:
        return "Acceptable"
    if score >= 40:
        return "Suspicious"
    return "Dirty"


def _compact_raw_json(data: dict[str, Any], max_chars: int = 12000) -> str:
    """سریال‌سازی فشرده پاسخ خام API به JSON همیشه معتبر (بدون برش میانه رشته که JSON را خراب کند)."""
    try:
        raw = orjson.dumps(data).decode("utf-8", errors="ignore")
        if len(raw) <= max_chars:
            return raw
        head_budget = max(256, max_chars - 128)
        wrapper = {"_truncated": True, "original_len": len(raw), "head": raw[:head_budget]}
        return orjson.dumps(wrapper).decode("utf-8", errors="ignore")
    except Exception:
        return ""


@dataclass(slots=True)
class ProviderScore:
    """خروجی استاندارد و یکسان‌شده هر سرویس تحلیل آی‌پی برای ورود به موتور اجماع ۴ سرویسه."""

    provider: str               # ip2location | proxycheck | ipapi_is | abuseipdb
    ip: str
    score: int                  # 0..100 (بالاتر = تمیزتر)
    grade: str
    is_clean: bool              # آیا این سرویس آی‌پی را تمیز/خانگی تأیید می‌کند؟
    is_dirty: bool              # آیا این سرویس آی‌پی را صریحاً آلوده/VPN/پروکسی/دیتاسنتر می‌داند؟
    data_depth: str             # full | basic
    reliability_weight: float   # وزن پایه اعتبار سرویس در میانگین وزنی اجماع
    has_critical_threat: bool   # Tor / Botnet / Bogon / Compromised / Abuse>=75 / Fraud>75
    has_vpn_proxy: bool         # VPN / Proxy / Residential Proxy / Scraper / Anonymous
    has_datacenter: bool        # Datacenter / Hosting / Anycast / Transit
    risk_flags: tuple[str, ...]
    status_reason: str
    country_code: str = ""
    country_name: str = ""
    city_name: str = ""
    isp: str = ""
    usage_type: str = ""
    fraud_or_risk_score: int | None = None
    checked_at: str = ""
    db_row: dict[str, Any] | None = None

    @property
    def vote(self) -> str:
        """رأی صریح سه‌حالته سرویس: 'dirty' (آلوده) | 'clean' (تایید تمیز) | 'unknown' (نامعلوم/پلن پایه/مرزی)."""
        if self.is_dirty:
            return "dirty"
        if self.is_clean:
            return "clean"
        return "unknown"


def _classify_ip2location_signals(
    *,
    score: int,
    data_depth: str,
    fraud_score: int | None,
    usage_type: str,
    as_usage_type: str,
    address_type: str,
    is_proxy: bool,
    bool_flags: dict[str, bool],
    risk_flags: tuple[str, ...],
    min_clean_score: int,
    explicit_clean_residential: bool | None = None,
) -> tuple[bool, bool, bool, bool, bool]:
    """
    طبقه‌بند خالص و واحد برای IP2Location مشترک بین مسیر ارزیابی تازه و بازسازی از SQLite
    (تضمین برابری ۱۰۰٪ بین داده تازه و داده کش‌شده، شامل پرچم‌های ISP_KW:).
    خروجی: (has_crit, has_vp, has_dc, is_dirty, is_clean)
    """
    bf = bool_flags or {}
    ut_up = (usage_type or "").upper()
    as_ut_up = (as_usage_type or "").upper()
    has_crit = bool(
        bf.get("is_bogon")
        or bf.get("is_botnet")
        or bf.get("is_tor")
        or (fraud_score is not None and fraud_score > 75)
    )
    has_vp = bool(
        is_proxy
        or bf.get("is_vpn")
        or bf.get("is_public_proxy")
        or bf.get("is_web_proxy")
        or bf.get("is_residential_proxy")
        or bf.get("is_web_crawler")
        or bf.get("is_ai_crawler")
        or bf.get("is_spammer")
        or bf.get("is_scanner")
    )
    has_dc = bool(
        bf.get("is_data_center")
        or ut_up in {"DCH", "CDN", "SES", "RSV", "AIC"}
        or as_ut_up in {"DCH", "CDN", "SES", "RSV", "AIC"}
        or (address_type or "").lower() == "anycast"
        or any(fl.startswith("ISP_KW:") for fl in risk_flags)
    )
    is_dirty = bool(has_crit or has_vp or has_dc or score < 60 or (fraud_score is not None and fraud_score > 25))
    if explicit_clean_residential is not None:
        is_clean = bool(explicit_clean_residential and not is_dirty)
    else:
        is_clean = bool(
            data_depth == "full"
            and score >= min_clean_score
            and not is_dirty
            and (not ut_up or ut_up in {"ISP", "MOB", "ISP/MOB"})
            and (not as_ut_up or as_ut_up in {"ISP", "MOB", "ISP/MOB"})
            and (fraud_score is None or fraud_score <= 15)
        )
    return has_crit, has_vp, has_dc, is_dirty, is_clean


def provider_score_from_ip2location_report(
    rep: IpQualityReport,
    raw_data: dict[str, Any] | None = None,
    *,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> ProviderScore:
    """تبدیل گزارش IP2Location به ProviderScore + ساخت ردیف جدول اختصاصی ip_check_ip2location."""
    bf = rep.bool_flags or {}
    has_crit, has_vp, has_dc, is_dirty, is_clean = _classify_ip2location_signals(
        score=rep.clean_score,
        data_depth=rep.data_depth,
        fraud_score=rep.fraud_score,
        usage_type=rep.usage_type,
        as_usage_type=rep.as_usage_type,
        address_type=rep.address_type,
        is_proxy=rep.is_proxy,
        bool_flags=bf,
        risk_flags=rep.risk_flags,
        min_clean_score=min_clean_score,
        explicit_clean_residential=rep.is_clean_residential,
    )
    weight = 1.0 if rep.data_depth == "full" else 0.45
    now_iso = rep.checked_at or datetime.now(timezone.utc).isoformat(timespec="seconds")

    db_row: dict[str, Any] = {
        "ip": rep.ip,
        "provider_score": rep.clean_score,
        "provider_grade": rep.clean_grade,
        "is_clean": 1 if is_clean else 0,
        "data_depth": rep.data_depth,
        "fraud_score": rep.fraud_score,
        "usage_type": rep.usage_type,
        "as_usage_type": rep.as_usage_type,
        "address_type": rep.address_type,
        "country_code": rep.country_code,
        "country_name": rep.country_name,
        "city_name": rep.city_name,
        "isp": rep.isp,
        "asn": rep.asn,
        "is_proxy": 1 if rep.is_proxy else 0,
        "proxy_type": rep.proxy_type,
        "proxy_last_seen": rep.proxy_last_seen,
        "proxy_threat": rep.proxy_threat,
        "proxy_provider": rep.proxy_provider,
        "is_vpn": 1 if bf.get("is_vpn") else 0,
        "is_tor": 1 if bf.get("is_tor") else 0,
        "is_data_center": 1 if bf.get("is_data_center") else 0,
        "is_public_proxy": 1 if bf.get("is_public_proxy") else 0,
        "is_web_proxy": 1 if bf.get("is_web_proxy") else 0,
        "is_web_crawler": 1 if bf.get("is_web_crawler") else 0,
        "is_ai_crawler": 1 if bf.get("is_ai_crawler") else 0,
        "is_residential_proxy": 1 if bf.get("is_residential_proxy") else 0,
        "is_spammer": 1 if bf.get("is_spammer") else 0,
        "is_scanner": 1 if bf.get("is_scanner") else 0,
        "is_botnet": 1 if bf.get("is_botnet") else 0,
        "is_bogon": 1 if bf.get("is_bogon") else 0,
        "risk_flags": rep.risk_flags_csv,
        "status_reason": rep.status_reason[:512],
        "raw_json": _compact_raw_json(raw_data) if raw_data else "",
        "checked_at": now_iso,
    }

    return ProviderScore(
        provider="ip2location",
        ip=rep.ip,
        score=rep.clean_score,
        grade=rep.clean_grade,
        is_clean=is_clean,
        is_dirty=is_dirty,
        data_depth=rep.data_depth,
        reliability_weight=weight,
        has_critical_threat=has_crit,
        has_vpn_proxy=has_vp,
        has_datacenter=has_dc,
        risk_flags=rep.risk_flags,
        status_reason=rep.status_reason,
        country_code=rep.country_code,
        country_name=rep.country_name,
        city_name=rep.city_name,
        isp=rep.isp,
        usage_type=rep.usage_type,
        fraud_or_risk_score=rep.fraud_score,
        checked_at=now_iso,
        db_row=db_row,
    )


def evaluate_proxycheck(
    data: dict[str, Any],
    ip: str,
    *,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> ProviderScore:
    """
    ارزیابی خروجی proxycheck.io (پشتیبانی کامل از هر دو نسخه v3 جدید تو در تو و v2 قدیمی تخت):
    - در v3: بخش‌های detections (proxy, vpn, tor, hosting, compromised, scraper, anonymous, risk, confidence)،
      network (type: Residential/Wireless/Business/Hosting, provider, organisation, asn)، location و operator.
    """
    entry = data.get(ip)
    if not isinstance(entry, dict):
        # ممکن است کلید آی‌پی با فرمت فشرده‌تر IPv6 یا تنها شیء داخل پاسخ باشد
        for k, v in data.items():
            if k not in {"status", "message", "node", "query time", "block", "block_reason"} and isinstance(v, dict):
                entry = v
                break
    if not isinstance(entry, dict):
        entry = {}

    is_v3 = isinstance(entry.get("detections"), dict)
    det = entry.get("detections") if is_v3 else {}
    net = entry.get("network") if isinstance(entry.get("network"), dict) else {}
    loc = entry.get("location") if isinstance(entry.get("location"), dict) else {}
    op = entry.get("operator") if isinstance(entry.get("operator"), dict) else {}

    if is_v3:
        is_proxy = _to_bool(det.get("proxy"))
        is_vpn = _to_bool(det.get("vpn"))
        is_tor = _to_bool(det.get("tor"))
        is_hosting = _to_bool(det.get("hosting"))
        is_compromised = _to_bool(det.get("compromised"))
        is_scraper = _to_bool(det.get("scraper"))
        is_anonymous = _to_bool(det.get("anonymous"))
        risk_score = _to_int(det.get("risk"))
        confidence = _to_int(det.get("confidence"))
        first_seen = _clean_str(det.get("first_seen"))
        last_seen = _clean_str(det.get("last_seen"))
        times_seen = _to_int(det.get("times_seen"))
        network_type = _clean_str(net.get("type"))
        provider_name = _clean_str(net.get("provider"))
        organisation = _clean_str(net.get("organisation"))
        asn = _clean_str(net.get("asn"))
        country_code = _clean_str(loc.get("country_code")).upper()
        country_name = _clean_str(loc.get("country_name"))
        city_name = _clean_str(loc.get("city_name"))
        tz_name = _clean_str(loc.get("timezone"))
        operator_name = _clean_str(op.get("name"))
    else:
        # سازگاری کامل با proxycheck.io v2 legacy
        legacy_type = _clean_str(entry.get("type"))
        lt_low = legacy_type.lower()
        is_proxy = _to_bool(entry.get("proxy")) and lt_low not in {"vpn", "hosting"}
        is_vpn = lt_low == "vpn"
        is_tor = lt_low == "tor"
        is_hosting = lt_low in {"hosting", "datacenter"}
        is_compromised = "compromised" in lt_low
        is_scraper = "scraper" in lt_low
        is_anonymous = _to_bool(entry.get("proxy"))
        risk_score = _to_int(entry.get("risk"))
        confidence = 100
        first_seen = ""
        last_seen = _clean_str(entry.get("last seen human"))
        times_seen = None
        network_type = legacy_type if legacy_type in {"Residential", "Business", "Wireless", "Hosting"} else ""
        provider_name = _clean_str(entry.get("provider"))
        organisation = _clean_str(entry.get("organisation"))
        asn = _clean_str(entry.get("asn"))
        country_code = _clean_str(entry.get("isocode")).upper()
        country_name = _clean_str(entry.get("country"))
        city_name = _clean_str(entry.get("city"))
        tz_name = _clean_str(entry.get("timezone"))
        operator_name = _clean_str(op.get("name"))

    score = 100
    ceiling = 100
    flags: list[str] = []
    reasons: list[str] = []

    def _deduct(pts: int, ceil_v: int | None = None, flag: str = "", reason: str = "") -> None:
        nonlocal score, ceiling
        score -= pts
        if ceil_v is not None and ceil_v < ceiling:
            ceiling = ceil_v
        if flag and flag not in flags:
            flags.append(flag)
        if reason:
            reasons.append(reason)

    conf_factor = 1.0 if confidence is None else (0.5 + 0.5 * (max(0, min(100, confidence)) / 100.0))

    if risk_score is not None:
        rs = max(0, min(100, risk_score))
        if rs >= 75:
            _deduct(int(round(60 * conf_factor)), 20, f"RISK:{rs}", f"Critical risk={rs}")
        elif rs >= 40:
            _deduct(int(round((28 + (rs - 40) * 0.7) * conf_factor)), 45, f"RISK:{rs}", f"High risk={rs}")
        elif rs >= 15:
            _deduct(int(round((10 + (rs - 15) * 0.6) * conf_factor)), 70, f"RISK:{rs}", f"Moderate risk={rs}")
        elif rs > 0:
            _deduct(max(1, int(round(rs * 0.5))), None, "", f"Low risk={rs}")

    if is_tor:
        _deduct(45, 20, "TOR", "Tor exit node")
    if is_compromised:
        _deduct(45, 20, "COMPROMISED", "Compromised host")
    if is_proxy:
        _deduct(38, 30, "PROXY", "Proxy detected")
    if is_vpn:
        _deduct(32, 45, "VPN", "VPN detected")
    if is_scraper:
        _deduct(28, 45, "SCRAPER", "Scraper/bot detected")
    if is_hosting:
        _deduct(28, 55, "HOSTING", "Hosting/datacenter")
    if is_anonymous and not (is_tor or is_compromised or is_proxy or is_vpn or is_scraper):
        _deduct(22, 55, "ANONYMOUS", "Anonymous network")

    nt_low = network_type.lower()
    if nt_low == "hosting" and not is_hosting:
        _deduct(26, 58, "NET:HOSTING", "Network type=Hosting")
    elif nt_low == "business":
        _deduct(10, 82, "NET:BUSINESS", "Network type=Business")

    if operator_name:
        _deduct(8, 45, f"OPERATOR:{operator_name[:20]}", f"Operator={operator_name}")

    final_score = max(0, min(100, min(score, ceiling)))
    grade = _score_to_grade(final_score)
    has_crit = bool(is_tor or is_compromised or (risk_score is not None and risk_score >= 75))
    has_vp = bool(is_proxy or is_vpn or is_scraper or is_anonymous or bool(operator_name))
    has_dc = bool(is_hosting or nt_low == "hosting")
    is_dirty = bool(has_crit or has_vp or has_dc or final_score < 60)
    is_clean = bool(final_score >= min_clean_score and not is_dirty)

    status_reason = (
        f"Clean ({final_score}/100 {grade})" if not reasons else " | ".join(reasons)
    )
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    db_row = {
        "ip": ip,
        "provider_score": final_score,
        "provider_grade": grade,
        "is_clean": 1 if is_clean else 0,
        "risk_score": risk_score,
        "confidence": confidence,
        "is_proxy": 1 if is_proxy else 0,
        "is_vpn": 1 if is_vpn else 0,
        "is_tor": 1 if is_tor else 0,
        "is_hosting": 1 if is_hosting else 0,
        "is_compromised": 1 if is_compromised else 0,
        "is_scraper": 1 if is_scraper else 0,
        "is_anonymous": 1 if is_anonymous else 0,
        "network_type": network_type,
        "provider_name": provider_name,
        "organisation": organisation,
        "asn": asn,
        "operator_name": operator_name,
        "country_code": country_code,
        "country_name": country_name,
        "city_name": city_name,
        "timezone": tz_name,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "times_seen": times_seen,
        "risk_flags": ",".join(flags),
        "status_reason": status_reason[:512],
        "raw_json": _compact_raw_json(data),
        "checked_at": now_iso,
    }

    return ProviderScore(
        provider="proxycheck",
        ip=ip,
        score=final_score,
        grade=grade,
        is_clean=is_clean,
        is_dirty=is_dirty,
        data_depth="full",
        reliability_weight=1.25,
        has_critical_threat=has_crit,
        has_vpn_proxy=has_vp,
        has_datacenter=has_dc,
        risk_flags=tuple(flags),
        status_reason=status_reason,
        country_code=country_code,
        country_name=country_name,
        city_name=city_name,
        isp=provider_name or organisation,
        usage_type=network_type,
        fraud_or_risk_score=risk_score,
        checked_at=now_iso,
        db_row=db_row,
    )


def evaluate_ipapi_is(
    data: dict[str, Any],
    ip: str,
    *,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> ProviderScore:
    """ارزیابی خروجی ipapi.is (تشخیص دقیق دیتاسنتر، VPN، پروکسی، Tor، Abuser، Crawler و abuser_score)."""
    is_anonymous_tier = bool(data.get("docs")) and "is_datacenter" not in data and "is_vpn" not in data
    data_depth = "basic" if is_anonymous_tier else "full"

    is_bogon = _to_bool(data.get("is_bogon"))
    is_mobile = _to_bool(data.get("is_mobile"))
    is_satellite = _to_bool(data.get("is_satellite"))
    is_anycast = _to_bool(data.get("is_anycast"))
    is_crawler = _to_bool(data.get("is_crawler"))
    is_datacenter = _to_bool(data.get("is_datacenter"))
    is_tor = _to_bool(data.get("is_tor"))
    is_proxy = _to_bool(data.get("is_proxy"))
    is_vpn = _to_bool(data.get("is_vpn"))
    is_abuser = _to_bool(data.get("is_abuser"))

    vpn_obj = data.get("vpn") if isinstance(data.get("vpn"), dict) else {}
    dc_obj = data.get("datacenter") if isinstance(data.get("datacenter"), dict) else {}
    comp_obj = data.get("company") if isinstance(data.get("company"), dict) else {}
    asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    loc_obj = data.get("location") if isinstance(data.get("location"), dict) else {}

    vpn_service = _clean_str(vpn_obj.get("service"))
    dc_name = _clean_str(dc_obj.get("datacenter"))
    comp_name = _clean_str(comp_obj.get("name")) or (_clean_str(data.get("company")) if isinstance(data.get("company"), str) else "")
    comp_type = _clean_str(comp_obj.get("type")).lower()
    comp_abuser = _parse_abuser_score_float(comp_obj.get("abuser_score"))
    asn_num = _clean_str(asn_obj.get("asn")) or (_clean_str(data.get("asn")) if isinstance(data.get("asn"), str) else "")
    asn_org = _clean_str(asn_obj.get("org"))
    asn_type = _clean_str(asn_obj.get("type")).lower()
    asn_abuser = _parse_abuser_score_float(asn_obj.get("abuser_score"))

    country_code = _clean_str(loc_obj.get("country_code")).upper()
    country_name = _clean_str(loc_obj.get("country") or data.get("country"))
    city_name = _clean_str(loc_obj.get("city") or data.get("city"))
    tz_name = _clean_str(loc_obj.get("timezone") or data.get("timezone"))

    score = 100
    ceiling = 100
    flags: list[str] = []
    reasons: list[str] = []

    def _deduct(pts: int, ceil_v: int | None = None, flag: str = "", reason: str = "") -> None:
        nonlocal score, ceiling
        score -= pts
        if ceil_v is not None and ceil_v < ceiling:
            ceiling = ceil_v
        if flag and flag not in flags:
            flags.append(flag)
        if reason:
            reasons.append(reason)

    if is_anonymous_tier:
        _deduct(15, 75, "", "Anonymous tier (no security flags)")
    if is_bogon:
        _deduct(55, 10, "BOGON", "Bogon IP")
    if is_tor:
        _deduct(45, 20, "TOR", "Tor exit node")
    if is_proxy:
        _deduct(40, 25, "PROXY", "Proxy detected")
    if is_abuser:
        _deduct(38, 30, "ABUSER", "Known abuser")
    if is_vpn:
        _deduct(32, 45, "VPN", f"VPN ({vpn_service})" if vpn_service else "VPN detected")
    if is_crawler:
        _deduct(25, 50, "CRAWLER", "Crawler/bot")
    if is_datacenter:
        _deduct(28, 55, "DATACENTER", f"Datacenter ({dc_name})" if dc_name else "Datacenter")
    if is_anycast:
        _deduct(25, 55, "ANYCAST", "Anycast IP")

    if comp_type == "hosting" and not is_datacenter:
        _deduct(24, 58, "COMP:HOSTING", "Company type=hosting")
    elif comp_type in {"business", "education", "government", "banking"}:
        _deduct(12, 80, f"COMP:{comp_type.upper()}", f"Company type={comp_type}")

    if asn_type == "hosting" and not is_datacenter and comp_type != "hosting":
        _deduct(16, 65, "ASN:HOSTING", "ASN type=hosting")

    worst_abuser = max(v for v in (comp_abuser, asn_abuser) if v is not None) if (comp_abuser is not None or asn_abuser is not None) else None
    if worst_abuser is not None:
        if worst_abuser >= 0.15:
            _deduct(22, 55, f"ABUSER_NET:{worst_abuser:.2f}", f"High network abuser_score={worst_abuser:.3f}")
        elif worst_abuser >= 0.03:
            _deduct(12, 72, f"ABUSER_NET:{worst_abuser:.2f}", f"Elevated network abuser_score={worst_abuser:.3f}")
        elif worst_abuser >= 0.01:
            _deduct(5, None, "", f"Mild network abuser_score={worst_abuser:.3f}")

    final_score = max(0, min(100, min(score, ceiling)))
    grade = _score_to_grade(final_score)
    has_crit = bool(is_bogon or is_tor or is_abuser)
    has_vp = bool(is_vpn or is_proxy or is_crawler)
    has_dc = bool(is_datacenter or is_anycast or comp_type == "hosting" or asn_type == "hosting")
    is_dirty = bool(has_crit or has_vp or has_dc or final_score < 60)
    is_clean = bool(data_depth == "full" and final_score >= min_clean_score and not is_dirty)

    usage_norm = "MOB" if is_mobile else (comp_type.upper() if comp_type else asn_type.upper())
    status_reason = f"Clean ({final_score}/100 {grade})" if not reasons else " | ".join(reasons)
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    db_row = {
        "ip": ip,
        "provider_score": final_score,
        "provider_grade": grade,
        "is_clean": 1 if is_clean else 0,
        "data_depth": data_depth,
        "is_bogon": 1 if is_bogon else 0,
        "is_mobile": 1 if is_mobile else 0,
        "is_satellite": 1 if is_satellite else 0,
        "is_anycast": 1 if is_anycast else 0,
        "is_crawler": 1 if is_crawler else 0,
        "is_datacenter": 1 if is_datacenter else 0,
        "is_tor": 1 if is_tor else 0,
        "is_proxy": 1 if is_proxy else 0,
        "is_vpn": 1 if is_vpn else 0,
        "is_abuser": 1 if is_abuser else 0,
        "vpn_service": vpn_service,
        "datacenter_name": dc_name,
        "company_name": comp_name,
        "company_type": comp_type,
        "company_abuser_score": comp_abuser,
        "asn": asn_num,
        "asn_org": asn_org,
        "asn_type": asn_type,
        "asn_abuser_score": asn_abuser,
        "country_code": country_code,
        "country_name": country_name,
        "city_name": city_name,
        "timezone": tz_name,
        "risk_flags": ",".join(flags),
        "status_reason": status_reason[:512],
        "raw_json": _compact_raw_json(data),
        "checked_at": now_iso,
    }

    return ProviderScore(
        provider="ipapi_is",
        ip=ip,
        score=final_score,
        grade=grade,
        is_clean=is_clean,
        is_dirty=is_dirty,
        data_depth=data_depth,
        reliability_weight=1.25 if data_depth == "full" else 0.35,
        has_critical_threat=has_crit,
        has_vpn_proxy=has_vp,
        has_datacenter=has_dc,
        risk_flags=tuple(flags),
        status_reason=status_reason,
        country_code=country_code,
        country_name=country_name,
        city_name=city_name,
        isp=comp_name or asn_org,
        usage_type=usage_norm,
        fraud_or_risk_score=int(round(worst_abuser * 100)) if worst_abuser is not None else None,
        checked_at=now_iso,
        db_row=db_row,
    )


def evaluate_abuseipdb(
    data: dict[str, Any],
    ip: str,
    *,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> ProviderScore:
    """ارزیابی خروجی AbuseIPDB API v2 (abuseConfidenceScore، isTor، totalReports، usageType)."""
    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    abuse_score = _to_int(payload.get("abuseConfidenceScore"))
    is_tor = _to_bool(payload.get("isTor"))
    is_whitelisted = _to_bool(payload.get("isWhitelisted"))
    usage_type = _clean_str(payload.get("usageType"))
    isp = _clean_str(payload.get("isp"))
    domain = _clean_str(payload.get("domain"))
    country_code = _clean_str(payload.get("countryCode")).upper()
    total_reports = _to_int(payload.get("totalReports")) or 0
    distinct_users = _to_int(payload.get("numDistinctUsers")) or 0
    last_reported_at = _clean_str(payload.get("lastReportedAt"))

    score = 100
    ceiling = 100
    flags: list[str] = []
    reasons: list[str] = []

    def _deduct(pts: int, ceil_v: int | None = None, flag: str = "", reason: str = "") -> None:
        nonlocal score, ceiling
        score -= pts
        if ceil_v is not None and ceil_v < ceiling:
            ceiling = ceil_v
        if flag and flag not in flags:
            flags.append(flag)
        if reason:
            reasons.append(reason)

    if abuse_score is not None:
        ab = max(0, min(100, abuse_score))
        if ab >= 75:
            _deduct(60, 20, f"ABUSE:{ab}", f"Critical abuseConfidenceScore={ab}")
        elif ab >= 30:
            _deduct(28 + int(round((ab - 30) * 0.6)), 42, f"ABUSE:{ab}", f"High abuseConfidenceScore={ab}")
        elif ab >= 10:
            _deduct(10 + int(round((ab - 10) * 0.8)), 70, f"ABUSE:{ab}", f"Moderate abuseConfidenceScore={ab}")
        elif ab > 0:
            _deduct(max(1, int(round(ab * 0.7))), None, "", f"Low abuseConfidenceScore={ab}")

    if is_tor:
        _deduct(45, 20, "TOR", "Tor exit node")

    if (abuse_score or 0) == 0 and total_reports >= 5 and distinct_users >= 3:
        _deduct(8, None, f"REPORTS:{total_reports}", f"Historical reports={total_reports}")

    ut_low = usage_type.lower()
    has_dc = False
    if any(k in ut_low for k in ("data center", "datacenter", "web hosting", "hosting", "transit", "search engine spider")):
        has_dc = True
        _deduct(26, 58, "DC_USAGE", f"UsageType={usage_type}")
    elif any(k in ut_low for k in ("commercial", "organization", "university", "government", "military", "library")):
        _deduct(10, 82, "NON_RES_USAGE", f"UsageType={usage_type}")

    final_score = max(0, min(100, min(score, ceiling)))
    grade = _score_to_grade(final_score)
    has_crit = bool(is_tor or (abuse_score is not None and abuse_score >= 75))
    has_vp = bool(is_tor)
    is_dirty = bool(has_crit or has_dc or final_score < 60 or (abuse_score is not None and abuse_score >= 25))
    is_clean = bool(final_score >= min_clean_score and not is_dirty)

    status_reason = f"Clean ({final_score}/100 {grade})" if not reasons else " | ".join(reasons)
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    db_row = {
        "ip": ip,
        "provider_score": final_score,
        "provider_grade": grade,
        "is_clean": 1 if is_clean else 0,
        "abuse_confidence_score": abuse_score,
        "is_tor": 1 if is_tor else 0,
        "is_whitelisted": 1 if is_whitelisted else 0,
        "usage_type": usage_type,
        "isp": isp,
        "domain": domain,
        "country_code": country_code,
        "total_reports": total_reports,
        "num_distinct_users": distinct_users,
        "last_reported_at": last_reported_at,
        "risk_flags": ",".join(flags),
        "status_reason": status_reason[:512],
        "raw_json": _compact_raw_json(data),
        "checked_at": now_iso,
    }

    return ProviderScore(
        provider="abuseipdb",
        ip=ip,
        score=final_score,
        grade=grade,
        is_clean=is_clean,
        is_dirty=is_dirty,
        data_depth="full",
        reliability_weight=0.90,
        has_critical_threat=has_crit,
        has_vpn_proxy=has_vp,
        has_datacenter=has_dc,
        risk_flags=tuple(flags),
        status_reason=status_reason,
        country_code=country_code,
        country_name="",
        city_name="",
        isp=isp,
        usage_type=usage_type,
        fraud_or_risk_score=abuse_score,
        checked_at=now_iso,
        db_row=db_row,
    )


def provider_score_from_db_row(
    provider: str,
    row: dict[str, Any],
    *,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> ProviderScore:
    """بازسازی دقیق ProviderScore از ردیف کش‌شده در جدول اختصاصی هر سرویس."""
    ip = str(row.get("ip") or "")
    score = int(row.get("provider_score") if row.get("provider_score") is not None else 0)
    grade = str(row.get("provider_grade") or _score_to_grade(score))
    flags_raw = str(row.get("risk_flags") or "").strip()
    flags = tuple(x.strip() for x in flags_raw.split(",") if x.strip()) if flags_raw else ()
    status_reason = str(row.get("status_reason") or "")
    checked_at = str(row.get("checked_at") or "")

    if provider == "ip2location":
        depth = str(row.get("data_depth") or "full")
        fs = _to_int(row.get("fraud_score"))
        bf_db = {
            k: bool(row.get(k))
            for k in (
                "is_bogon", "is_botnet", "is_tor", "is_vpn", "is_public_proxy",
                "is_web_proxy", "is_residential_proxy", "is_web_crawler",
                "is_ai_crawler", "is_spammer", "is_scanner", "is_data_center",
            )
        }
        has_crit, has_vp, has_dc, is_dirty, is_clean_eval = _classify_ip2location_signals(
            score=score,
            data_depth=depth,
            fraud_score=fs,
            usage_type=str(row.get("usage_type") or ""),
            as_usage_type=str(row.get("as_usage_type") or ""),
            address_type=str(row.get("address_type") or ""),
            is_proxy=bool(row.get("is_proxy")),
            bool_flags=bf_db,
            risk_flags=flags,
            min_clean_score=min_clean_score,
            explicit_clean_residential=None,
        )
        return ProviderScore(
            provider="ip2location",
            ip=ip,
            score=score,
            grade=grade,
            is_clean=is_clean_eval,
            is_dirty=is_dirty,
            data_depth=depth,
            reliability_weight=1.0 if depth == "full" else 0.45,
            has_critical_threat=has_crit,
            has_vpn_proxy=has_vp,
            has_datacenter=has_dc,
            risk_flags=flags,
            status_reason=status_reason,
            country_code=str(row.get("country_code") or ""),
            country_name=str(row.get("country_name") or ""),
            city_name=str(row.get("city_name") or ""),
            isp=str(row.get("isp") or ""),
            usage_type=str(row.get("usage_type") or ""),
            fraud_or_risk_score=fs,
            checked_at=checked_at,
        )

    if provider == "proxycheck":
        rs = _to_int(row.get("risk_score"))
        has_crit = bool(row.get("is_tor") or row.get("is_compromised") or (rs is not None and rs >= 75))
        has_vp = bool(row.get("is_proxy") or row.get("is_vpn") or row.get("is_scraper") or row.get("is_anonymous") or row.get("operator_name"))
        has_dc = bool(row.get("is_hosting") or str(row.get("network_type") or "").lower() == "hosting")
        is_dirty = bool(has_crit or has_vp or has_dc or score < 60)
        is_clean_eval = bool(score >= min_clean_score and not is_dirty)
        return ProviderScore(
            provider="proxycheck",
            ip=ip,
            score=score,
            grade=grade,
            is_clean=is_clean_eval,
            is_dirty=is_dirty,
            data_depth="full",
            reliability_weight=1.25,
            has_critical_threat=has_crit,
            has_vpn_proxy=has_vp,
            has_datacenter=has_dc,
            risk_flags=flags,
            status_reason=status_reason,
            country_code=str(row.get("country_code") or ""),
            country_name=str(row.get("country_name") or ""),
            city_name=str(row.get("city_name") or ""),
            isp=str(row.get("provider_name") or row.get("organisation") or ""),
            usage_type=str(row.get("network_type") or ""),
            fraud_or_risk_score=rs,
            checked_at=checked_at,
        )

    if provider == "ipapi_is":
        depth = str(row.get("data_depth") or "full")
        has_crit = bool(row.get("is_bogon") or row.get("is_tor") or row.get("is_abuser"))
        has_vp = bool(row.get("is_vpn") or row.get("is_proxy") or row.get("is_crawler"))
        has_dc = bool(
            row.get("is_datacenter") or row.get("is_anycast")
            or str(row.get("company_type") or "").lower() == "hosting"
            or str(row.get("asn_type") or "").lower() == "hosting"
        )
        is_dirty = bool(has_crit or has_vp or has_dc or score < 60)
        is_clean_eval = bool(depth == "full" and score >= min_clean_score and not is_dirty)
        return ProviderScore(
            provider="ipapi_is",
            ip=ip,
            score=score,
            grade=grade,
            is_clean=is_clean_eval,
            is_dirty=is_dirty,
            data_depth=depth,
            reliability_weight=1.25 if depth == "full" else 0.35,
            has_critical_threat=has_crit,
            has_vpn_proxy=has_vp,
            has_datacenter=has_dc,
            risk_flags=flags,
            status_reason=status_reason,
            country_code=str(row.get("country_code") or ""),
            country_name=str(row.get("country_name") or ""),
            city_name=str(row.get("city_name") or ""),
            isp=str(row.get("company_name") or row.get("asn_org") or ""),
            usage_type="MOB" if row.get("is_mobile") else str(row.get("company_type") or row.get("asn_type") or "").upper(),
            fraud_or_risk_score=(
                int(round(max(v for v in (row.get("company_abuser_score"), row.get("asn_abuser_score")) if v is not None) * 100))
                if (row.get("company_abuser_score") is not None or row.get("asn_abuser_score") is not None)
                else None
            ),
            checked_at=checked_at,
        )

    # abuseipdb
    ab = _to_int(row.get("abuse_confidence_score"))
    ut_low = str(row.get("usage_type") or "").lower()
    has_crit = bool(row.get("is_tor") or (ab is not None and ab >= 75))
    has_vp = bool(row.get("is_tor"))
    has_dc = any(k in ut_low for k in ("data center", "datacenter", "web hosting", "hosting", "transit", "search engine spider"))
    is_dirty = bool(has_crit or has_dc or score < 60 or (ab is not None and ab >= 25))
    is_clean_eval = bool(score >= min_clean_score and not is_dirty)
    return ProviderScore(
        provider="abuseipdb",
        ip=ip,
        score=score,
        grade=grade,
        is_clean=is_clean_eval,
        is_dirty=is_dirty,
        data_depth="full",
        reliability_weight=0.90,
        has_critical_threat=has_crit,
        has_vpn_proxy=has_vp,
        has_datacenter=has_dc,
        risk_flags=flags,
        status_reason=status_reason,
        country_code=str(row.get("country_code") or ""),
        country_name="",
        city_name="",
        isp=str(row.get("isp") or ""),
        usage_type=str(row.get("usage_type") or ""),
        fraud_or_risk_score=ab,
        checked_at=checked_at,
    )


def aggregate_provider_scores(
    scores: list[ProviderScore],
    *,
    ip: str,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
    accept_basic_clean: bool = False,
    ip2loc_base_report: IpQualityReport | None = None,
) -> IpQualityReport:
    """
    موتور امتیازدهی اجماعی ۴ سرویسه (مقاوم در برابر خطای تک‌سرویس / False Positive):
    - وقتی ۱ سرویس پاسخ داده: دقیقاً رفتار همان سرویس اعمال می‌شود (سازگاری ۱۰۰٪ با تک‌سرویس).
    - وقتی ۳ یا ۴ سرویس پاسخ داده‌اند و فقط ۱ سرویس آی‌پی را کثیف اعلام کرده ولی اکثریت قاطع تمیز است:
      وزن سرویس تک‌رأی (outlier) به ۰.۴۰ کاهش می‌یابد و تنها یک جریمه احتیاطی سبک (-۵) اعمال می‌شود
      تا یک False Positive تکی آی‌پی تمیز خانگی را نسوزاند (همراه با برچسب شفاف SINGLE_DISPUTE:<provider>).
    - وقتی ۲ سرویس یا بیشتر هم‌نظر بر VPN/پروکسی/دیتاسنتر/تهدید بحرانی باشند:
      سقف سخت اجماعی اعمال شده و is_clean_residential = False می‌شود.
    - سرویس‌های پلن پایه (basic) در حضور سرویس‌های کامل (full) وزن کمتری می‌گیرند تا دقت سرویس‌های کامل غالب باشد.
    """
    from utils.ip_intelligence import IpQualityReport

    if not scores:
        raise ValueError("aggregate_provider_scores requires at least one ProviderScore")

    # مرتب‌سازی ثابت برای خروجی قطعی
    order_idx = {name: i for i, name in enumerate(PROVIDER_ORDER)}
    ordered = sorted(scores, key=lambda s: order_idx.get(s.provider, 99))
    k = len(ordered)

    # حالت تک‌سرویس (سازگاری کامل با رفتار قبلی)
    if k == 1:
        s0 = ordered[0]
        ps_map = {s0.provider: s0.score}
        is_clean_single = s0.is_clean or (accept_basic_clean and s0.data_depth == "basic" and s0.score >= min_clean_score and not s0.is_dirty)
        is_unk_single = (not is_clean_single) and (not s0.is_dirty)
        csum_hdr = f"{1 if is_clean_single else 0}/1 clean" + (" (1 unk)" if is_unk_single else "")
        csum = f"{csum_hdr} | {s0.provider}={s0.score}"
        if s0.provider == "ip2location" and ip2loc_base_report is not None:
            ip2loc_base_report.is_clean_residential = is_clean_single
            ip2loc_base_report.providers_checked = 1
            ip2loc_base_report.providers_clean = 1 if is_clean_single else 0
            ip2loc_base_report.providers_flagged = 1 if s0.is_dirty else 0
            ip2loc_base_report.providers_unknown = 1 if is_unk_single else 0
            ip2loc_base_report.providers_used = "ip2location"
            ip2loc_base_report.provider_scores = ps_map
            ip2loc_base_report.consensus_summary = csum
            return ip2loc_base_report
        return IpQualityReport(
            ip=ip,
            clean_score=s0.score,
            clean_grade=s0.grade,
            is_clean_residential=is_clean_single,
            fraud_score=s0.fraud_or_risk_score,
            data_depth=s0.data_depth,
            status_reason=s0.status_reason[:512],
            risk_flags=s0.risk_flags,
            country_code=s0.country_code,
            country_name=s0.country_name,
            city_name=s0.city_name,
            isp=s0.isp,
            usage_type=s0.usage_type,
            checked_at=s0.checked_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            providers_checked=1,
            providers_clean=1 if is_clean_single else 0,
            providers_flagged=1 if s0.is_dirty else 0,
            providers_unknown=1 if is_unk_single else 0,
            providers_used=s0.provider,
            provider_scores=ps_map,
            consensus_summary=csum,
        )

    # حالت چندسرویسه (K = 2..4) با رأی‌گیری صریح سه‌حالته: clean / dirty / unknown
    full_providers = [s for s in ordered if s.data_depth == "full"]
    clean_list = [s for s in ordered if s.vote == "clean"]
    dirty_list = [s for s in ordered if s.vote == "dirty"]
    unknown_list = [s for s in ordered if s.vote == "unknown"]
    full_clean_list = [s for s in full_providers if s.vote == "clean"]

    crit_cnt = sum(1 for s in ordered if s.has_critical_threat)
    vp_cnt = sum(1 for s in ordered if s.has_vpn_proxy)
    dc_cnt = sum(1 for s in ordered if s.has_datacenter)

    # تشخیص تک‌سرویس ناهمساز (Lone Outlier): دقیقاً ۱ سرویس کثیف در برابر حداقل ۲ رأی صریح تمیز (نه unknown!)
    lone_outlier: ProviderScore | None = None
    min_full_clean_for_outlier = max(1, len(full_providers) - 1) if len(full_providers) >= 3 else len(full_providers)
    if (
        k >= 3
        and len(dirty_list) == 1
        and len(clean_list) >= 2
        and len(full_clean_list) >= min_full_clean_for_outlier
    ):
        cand = dirty_list[0]
        clean_scores_sorted = sorted(s.score for s in clean_list)
        med_clean = clean_scores_sorted[len(clean_scores_sorted) // 2]
        if (med_clean - cand.score) >= 18:
            lone_outlier = cand

    # محاسبه میانگین وزنی با کاهش وزن outlier تکی و کاهش وزن پلن basic در حضور سرویس‌های full
    w_sum = 0.0
    score_sum = 0.0
    has_two_full = len(full_providers) >= 2
    for s in ordered:
        w = s.reliability_weight
        if s.data_depth == "basic" and has_two_full and not s.is_dirty:
            w = min(w, 0.25)
        if lone_outlier is not None and s.provider == lone_outlier.provider:
            w *= 0.40
        w_sum += w
        score_sum += w * s.score

    consensus_score = int(round(score_sum / max(0.01, w_sum)))
    hard_ceiling = 100
    merged_flags: list[str] = []
    seen_fl: set[str] = set()

    def _add_fl(tag: str) -> None:
        if tag and tag not in seen_fl:
            seen_fl.add(tag)
            merged_flags.append(tag)

    # اعمال جریمه/سقف بر اساس میزان اجماع بین سرویس‌ها
    if crit_cnt >= 2:
        hard_ceiling = min(hard_ceiling, 15)
        _add_fl("CONSENSUS:CRITICAL_THREAT")
    if vp_cnt >= 2:
        hard_ceiling = min(hard_ceiling, 42)
        _add_fl("CONSENSUS:VPN_PROXY")
    if dc_cnt >= 2:
        hard_ceiling = min(hard_ceiling, 52)
        _add_fl("CONSENSUS:DATACENTER")
    if len(dirty_list) >= 2:
        hard_ceiling = min(hard_ceiling, 55)

    if lone_outlier is not None:
        # یک سرویس از ۳ یا ۴ سرویس مخالفت کرده -> جریمه احتیاطی ملایم بدون نابود کردن آی‌پی تمیز
        consensus_score -= 5
        if lone_outlier.has_critical_threat:
            # حتی اگر تک‌سرویس تهدید بحرانی گزارش داده، سقف احتیاطی ۸۲
            hard_ceiling = min(hard_ceiling, 82)
        _add_fl(f"SINGLE_DISPUTE:{lone_outlier.provider}")
    elif len(dirty_list) == 1:
        # یک سرویس کثیف بدون اکثریت قاطع تمیز (مثل تساوی ۱ به ۱ یا ۱ clean + ۱ unknown + ۱ dirty) -> سقف احتیاطی ۶۸
        hard_ceiling = min(hard_ceiling, 68)
        _add_fl(f"SPLIT_UNCONFIRMED:{dirty_list[0].provider}" if k > 2 else f"SPLIT_1V1:{dirty_list[0].provider}")

    for s in ordered:
        for fl in s.risk_flags:
            _add_fl(f"{s.provider}:{fl}")

    final_score = max(0, min(100, min(consensus_score, hard_ceiling)))
    grade = _score_to_grade(final_score)

    any_full = len(full_providers) > 0
    consensus_depth = "full" if any_full else "basic"

    # شرط نهایی Clean Residential بر اساس حدنصاب صریح آرای clean (unknown هرگز به‌عنوان رأی clean شمرده نمی‌شود)
    if lone_outlier is not None:
        is_clean_res = (
            (any_full or accept_basic_clean)
            and final_score >= min_clean_score
            and len(clean_list) >= 2
            and len(full_clean_list) >= min_full_clean_for_outlier
            and crit_cnt < 2
            and vp_cnt < 2
            and dc_cnt < 2
        )
    else:
        full_clean_quorum = (len(full_providers) // 2 + 1) if any_full else 0
        # اگر سرویس full داریم، دست‌کم اکثریت سرویس‌های full باید صریحاً clean باشند (و unknown به تنهایی کافی نیست)
        explicit_quorum_ok = (len(full_clean_list) >= full_clean_quorum) if any_full else accept_basic_clean
        is_clean_res = (
            (any_full or accept_basic_clean)
            and final_score >= min_clean_score
            and len(dirty_list) == 0
            and explicit_quorum_ok
        )

    # انتخاب بهترین متادیتا (کشور، شهر، ISP، usage_type) از کامل‌ترین سرویس‌ها
    def _pick(attr: str) -> str:
        for pref in ("ip2location", "ipapi_is", "proxycheck", "abuseipdb"):
            for s in ordered:
                if s.provider == pref:
                    val = getattr(s, attr, "")
                    if val:
                        return str(val)
        return ""

    risk_vals = [s.fraud_or_risk_score for s in ordered if s.fraud_or_risk_score is not None]
    eff_fraud = max(risk_vals) if (risk_vals and lone_outlier is None) else (
        min(risk_vals) if (risk_vals and lone_outlier is not None and len(risk_vals) > 1) else (risk_vals[0] if risk_vals else None)
    )

    ps_map = {s.provider: s.score for s in ordered}
    scores_txt = " ".join(f"{s.provider}={s.score}" for s in ordered)
    clean_cnt_display = len(clean_list)
    unk_cnt = len(unknown_list)
    dirty_cnt = len(dirty_list)
    extra_votes: list[str] = []
    if unk_cnt:
        extra_votes.append(f"{unk_cnt} unk")
    if dirty_cnt:
        extra_votes.append(f"{dirty_cnt} dirty")
    vote_detail = f" ({', '.join(extra_votes)})" if extra_votes else ""
    consensus_summary = f"{clean_cnt_display}/{k} clean{vote_detail} | {scores_txt}"
    status_reason = (
        f"Consensus {consensus_summary} -> {final_score}/100 ({grade})"
        + (f" [disputed by {lone_outlier.provider}]" if lone_outlier is not None else "")
    )
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    # حفظ فیلدهای جزئی IP2Location (در صورت موجود بودن) روی رکورد نهایی ip_intelligence
    if ip2loc_base_report is not None:
        ip2loc_base_report.clean_score = final_score
        ip2loc_base_report.clean_grade = grade
        ip2loc_base_report.is_clean_residential = is_clean_res
        ip2loc_base_report.data_depth = consensus_depth
        ip2loc_base_report.fraud_score = ip2loc_base_report.fraud_score if ip2loc_base_report.fraud_score is not None else eff_fraud
        ip2loc_base_report.risk_flags = tuple(merged_flags)
        ip2loc_base_report.status_reason = status_reason[:512]
        ip2loc_base_report.country_code = ip2loc_base_report.country_code or _pick("country_code")
        ip2loc_base_report.country_name = ip2loc_base_report.country_name or _pick("country_name")
        ip2loc_base_report.city_name = ip2loc_base_report.city_name or _pick("city_name")
        ip2loc_base_report.isp = ip2loc_base_report.isp or _pick("isp")
        ip2loc_base_report.usage_type = ip2loc_base_report.usage_type or _pick("usage_type")
        ip2loc_base_report.providers_checked = k
        ip2loc_base_report.providers_clean = clean_cnt_display
        ip2loc_base_report.providers_flagged = len(dirty_list)
        ip2loc_base_report.providers_unknown = unk_cnt
        ip2loc_base_report.providers_used = ",".join(s.provider for s in ordered)
        ip2loc_base_report.provider_scores = ps_map
        ip2loc_base_report.consensus_summary = consensus_summary[:512]
        ip2loc_base_report.checked_at = now_iso
        return ip2loc_base_report

    return IpQualityReport(
        ip=ip,
        clean_score=final_score,
        clean_grade=grade,
        is_clean_residential=is_clean_res,
        fraud_score=eff_fraud,
        data_depth=consensus_depth,
        status_reason=status_reason[:512],
        risk_flags=tuple(merged_flags),
        country_code=_pick("country_code"),
        country_name=_pick("country_name"),
        city_name=_pick("city_name"),
        isp=_pick("isp"),
        usage_type=_pick("usage_type"),
        is_proxy=vp_cnt >= 2,
        bool_flags={
            "is_vpn": vp_cnt >= 2,
            "is_tor": crit_cnt >= 2,
            "is_data_center": dc_cnt >= 2,
        },
        checked_at=now_iso,
        providers_checked=k,
        providers_clean=clean_cnt_display,
        providers_flagged=len(dirty_list),
        providers_unknown=unk_cnt,
        providers_used=",".join(s.provider for s in ordered),
        provider_scores=ps_map,
        consensus_summary=consensus_summary[:512],
    )


# =====================================================================
# توابع ناهمگام استعلام اختصاصی هر ۳ سرویس جدید (خروجی: (ProviderScore | None, fatal_halt_reason))
# =====================================================================
async def fetch_proxycheck_async(
    norm_ip: str,
    api_key: str,
    *,
    base_url: str = "https://proxycheck.io/v3",
    timeout_sec: float = 10.0,
    upstream: UpstreamProxy | None = None,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> tuple[ProviderScore | None, str]:
    """استعلام از proxycheck.io v3 (پشتیبانی از HTTP 401/403/429 و status=denied جهت توقف هوشمند سهمیه)."""
    from utils.ip_intelligence import _http_get_json_async

    url = f"{base_url.rstrip('/')}/{quote(norm_ip)}"
    if api_key:
        url = f"{url}?key={quote(api_key)}"

    for attempt in range(2):
        status_code, data = await _http_get_json_async(
            url, headers={}, timeout_sec=timeout_sec, upstream=upstream
        )
        st_str = str(data.get("status") or "").lower() if isinstance(data, dict) else ""
        msg_str = str(data.get("message") or "") if isinstance(data, dict) else ""

        if status_code in {401, 403, 429} or st_str == "denied":
            return None, f"http={status_code} status={st_str}: {msg_str or 'quota_or_key_denied'}"

        if status_code == 200 and isinstance(data, dict) and st_str in {"ok", "warning"}:
            return evaluate_proxycheck(data, norm_ip, min_clean_score=min_clean_score), ""

        if status_code in {500, 502, 503, 504} and attempt == 0:
            await asyncio.sleep(1.0)
            continue
        return None, ""
    return None, ""


async def fetch_ipapi_is_async(
    norm_ip: str,
    api_key: str,
    *,
    base_url: str = "https://api.ipapi.is",
    timeout_sec: float = 10.0,
    upstream: UpstreamProxy | None = None,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> tuple[ProviderScore | None, str]:
    """استعلام از ipapi.is با هدر استاندارد Authorization: Bearer (توقف فوری روی 401/403/429 بدون retry)."""
    from utils.ip_intelligence import _http_get_json_async

    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    url = f"{base_url.rstrip('/')}/?q={quote(norm_ip)}"

    for attempt in range(2):
        status_code, data = await _http_get_json_async(
            url, headers=headers, timeout_sec=timeout_sec, upstream=upstream
        )
        err_code = str(data.get("error_code") or "") if isinstance(data, dict) else ""
        err_msg = str(data.get("error") or "") if isinstance(data, dict) else ""

        # طبق مستندات رسمی ipapi.is: روی 401/403/429 هرگز retry نکن تا فایروال ۲۴ ساعته بن نکند
        if status_code in {401, 403, 429} or err_code in {
            "ERR_FORBIDDEN_INVALID_API_KEY",
            "ERR_FORBIDDEN_NOT_ALLOWED",
            "ERR_QUOTA_EXCEEDED",
            "ERR_FREE_TIER_EXHAUSTED",
        }:
            return None, f"http={status_code} code={err_code}: {err_msg or 'quota_or_key_error'}"

        if status_code == 200 and isinstance(data, dict) and data.get("ip") and not data.get("error"):
            return evaluate_ipapi_is(data, norm_ip, min_clean_score=min_clean_score), ""

        if status_code in {500, 502, 503, 504} and attempt == 0:
            await asyncio.sleep(1.0)
            continue
        return None, ""
    return None, ""


async def fetch_abuseipdb_async(
    norm_ip: str,
    api_key: str,
    *,
    base_url: str = "https://api.abuseipdb.com/api/v2/check",
    max_age_days: int = 90,
    timeout_sec: float = 10.0,
    upstream: UpstreamProxy | None = None,
    min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE,
) -> tuple[ProviderScore | None, str]:
    """استعلام از AbuseIPDB API v2 با هدر Key و Accept: application/json (توقف فوری روی 401/402/429)."""
    from utils.ip_intelligence import _http_get_json_async

    if not api_key:
        return None, ""
    headers = {"Key": api_key}
    age = max(1, min(365, int(max_age_days)))
    url = f"{base_url.rstrip('/')}?ipAddress={quote(norm_ip)}&maxAgeInDays={age}"

    for attempt in range(2):
        status_code, data = await _http_get_json_async(
            url, headers=headers, timeout_sec=timeout_sec, upstream=upstream
        )
        if status_code in {401, 402, 403, 429}:
            err_detail = ""
            if isinstance(data, dict) and isinstance(data.get("errors"), list) and data["errors"]:
                first_e = data["errors"][0]
                if isinstance(first_e, dict):
                    err_detail = str(first_e.get("detail") or "")
            return None, f"http={status_code}: {err_detail or 'abuseipdb_key_or_quota_limit'}"

        if status_code == 200 and isinstance(data, dict) and isinstance(data.get("data"), dict):
            return evaluate_abuseipdb(data, norm_ip, min_clean_score=min_clean_score), ""

        if status_code in {500, 502, 503, 504} and attempt == 0:
            await asyncio.sleep(1.0)
            continue
        return None, ""
    return None, ""
