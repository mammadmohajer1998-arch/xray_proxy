from __future__ import annotations

import asyncio
import ipaddress
import re
import ssl
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from config import AppConfig
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines
from utils.net_socket import (
    extract_valid_ip,
    extract_valid_ipv4,
    extract_valid_ipv6,
    fast_close_writer,
    http_fetch_json,
    parse_cf_trace,
)
from utils.upstream import UpstreamProxy, open_stream_via_upstream

# لیست‌های سیاه رایگان DNSBL (بدون نیاز به کلید API پولی)
FREE_DNSBL_ZONES: tuple[tuple[str, str], ...] = (
    ("zen.spamhaus.org", "spamhaus_zen"),
    ("bl.spamcop.net", "spamcop"),
    ("b.barracudacentral.org", "barracuda"),
    ("dnsbl.dronebl.org", "dronebl"),
    ("dnsbl-1.uceprotect.net", "uceprotect_l1"),
)

# پورت‌های حساس روی آی‌پی خروجی (پورت‌های پراکسی/Tor و پورت‌های مدیریتی سرور)
PROXY_RISK_PORTS: tuple[int, ...] = (1080, 3128, 8080, 8118, 8888, 9050)
ADMIN_RISK_PORTS: tuple[int, ...] = (22, 23, 3389)

# هدرهایی که لو رفتن آن‌ها یعنی پراکسی در سطح Elite (Level 1) نیست
LEAKING_PROXY_HEADERS: frozenset[str] = frozenset(
    {
        "x-forwarded-for",
        "via",
        "forwarded",
        "x-real-ip",
        "client-ip",
        "x-client-ip",
        "x-proxy-id",
        "proxy-connection",
        "x-bluecoat-via",
    }
)

_DC_RDNS_RE = re.compile(
    r"(?:amazonaws|googleusercontent|digitalocean|hetzner|ovh\.|vultr|linode|akamai(?:technologies)?|"
    r"contabo|scaleway|upcloud|choopa|leaseweb|m247|datacamp|psychz|quadranet|colocrossing|"
    r"vps|cloud|hosting|server|dedi|colo|proxy|vpn|tor[-.]?exit|exit[-.]?node)",
    re.IGNORECASE,
)
_RES_RDNS_RE = re.compile(
    r"(?:dsl|adsl|vdsl|cable|fiber|ftth|fttb|broadband|dynamic|dyn|dhcp|home|res(?:idential)?|"
    r"pool|pppoe|dial|subscriber|customer|t-ipconnect|vodafone|comcast|verizon|charter|spectrum|"
    r"bell\.ca|btcentral|skybroadband|virginm|orange\.fr|free\.fr|telekom|o2online)",
    re.IGNORECASE,
)
_DC_ORG_RE = re.compile(
    r"\b(?:amazon|aws|google\s+cloud|microsoft\s+azure|digitalocean|hetzner|ovh|vultr|linode|"
    r"contabo|m247|datacamp|leaseweb|choopa|hosting|datacenter|data\s+center|cloud\s+services|"
    r"vps|colocation|server\s+hosting|vpn|proxy)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DnsblCheckResult:
    listed_critical: list[str] = field(default_factory=list)
    listed_warn: list[str] = field(default_factory=list)
    spamhaus_pbl_residential: bool = False
    resolver_blocked_zones: list[str] = field(default_factory=list)
    checked_zones: int = 0


@dataclass(slots=True)
class RdnsCheckResult:
    ptr_host: str = ""
    fcrdns_ok: bool | None = None
    rdns_class: str = "unknown"  # residential | datacenter | generic | unknown


@dataclass(slots=True)
class RdapBgpResult:
    rdap_country: str = ""
    rdap_net_name: str = ""
    rdap_org: str = ""
    rdap_is_datacenter: bool = False
    origin_asn: str = ""
    bgp_prefix: str = ""
    rpki_status: str = "unknown"  # valid | invalid | unknown


@dataclass(slots=True)
class MultiGeoIpResult:
    countries_by_source: dict[str, str] = field(default_factory=dict)
    consensus_country: str = ""
    geo_mismatch: bool = False
    timezone: str = ""
    city: str = ""
    region: str = ""
    isp: str = ""
    is_hosting: bool = False
    is_proxy: bool = False
    is_mobile: bool = False


@dataclass(slots=True)
class ProxyTunnelCheckResult:
    elite_anonymity: bool | None = None
    leaked_headers: list[str] = field(default_factory=list)
    sticky_ip_ok: bool | None = None
    observed_exit_ips: list[str] = field(default_factory=list)
    ipv6_exit: str = ""


@dataclass(slots=True)
class KycAuditReport:
    """گزارش کامل و ۱۰۰٪ رایگان آمادگی آی‌پی برای کارهای حساس بانکی (PayPal / KYC)."""

    ip: str
    kyc_score: int                  # 0..100
    kyc_grade: str                  # Bank-Ready | KYC-Caution | High-Risk | Reject
    bank_ready: bool
    consensus_country: str = ""
    timezone: str = ""
    city: str = ""
    isp: str = ""
    origin_asn: str = ""
    rpki_status: str = "unknown"
    rdns_host: str = ""
    rdns_class: str = "unknown"
    fcrdns_ok: bool | None = None
    dnsbl_critical: list[str] = field(default_factory=list)
    dnsbl_warn: list[str] = field(default_factory=list)
    spamhaus_pbl_residential: bool = False
    geo_countries: dict[str, str] = field(default_factory=dict)
    geo_mismatch: bool = False
    open_proxy_ports: list[int] = field(default_factory=list)
    open_admin_ports: list[int] = field(default_factory=list)
    elite_anonymity: bool | None = None
    leaked_headers: list[str] = field(default_factory=list)
    sticky_ip_ok: bool | None = None
    ipv6_exit: str = ""
    shodan_ports: list[int] = field(default_factory=list)
    shodan_tags: list[str] = field(default_factory=list)
    shodan_vulns_count: int = 0
    ipqs_fraud_score: int | None = None
    ipqs_recent_abuse: bool | None = None
    ipqs_vpn_proxy: bool | None = None
    scamalytics_score: int | None = None
    scamalytics_risk: str = ""
    kyc_sources_used: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def reverse_ipv4_for_dns(ip: str) -> str | None:
    try:
        obj = ipaddress.ip_address(ip.strip())
        if isinstance(obj, ipaddress.IPv4Address):
            return ".".join(reversed(str(obj).split(".")))
    except ValueError:
        return None
    return None


def interpret_spamhaus_zen_codes(a_records: list[str]) -> tuple[list[str], list[str], bool, bool]:
    """
    تفسیر دقیق کدهای بازگشتی Spamhaus ZEN:
    - 127.0.0.2 (SBL), 127.0.0.3 (CSS), 127.0.0.4..7 (XBL), 127.0.0.9 (DROP) -> لیست سیاه واقعی (Critical)
    - 127.0.0.10 / 127.0.0.11 (PBL) -> رنج خانگی/پویای ISP (عادی و مثبت برای Residential؛ هرگز تخلف نیست!)
    - 127.255.255.252 / 254 / 255 -> مسدودیت رزولور عمومی DoH (نباید به‌عنوان کثیفی آی‌پی ثبت شود!)
    """
    critical: list[str] = []
    warn: list[str] = []
    is_pbl = False
    resolver_blocked = False
    for raw in a_records:
        code = raw.strip()
        if code.startswith("127.255.255."):
            resolver_blocked = True
        elif code == "127.0.0.2":
            critical.append("SPAMHAUS_SBL")
        elif code == "127.0.0.3":
            warn.append("SPAMHAUS_CSS")
        elif code in {"127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7"}:
            critical.append("SPAMHAUS_XBL")
        elif code == "127.0.0.9":
            critical.append("SPAMHAUS_DROP")
        elif code in {"127.0.0.10", "127.0.0.11"}:
            is_pbl = True
    return critical, warn, is_pbl, resolver_blocked


def classify_rdns_hostname(hostname: str) -> str:
    h = (hostname or "").strip().rstrip(".").lower()
    if not h:
        return "unknown"
    if _DC_RDNS_RE.search(h):
        return "datacenter"
    if _RES_RDNS_RE.search(h):
        return "residential"
    return "generic"


def evaluate_proxy_headers_anonymity(echoed_headers: dict[str, Any]) -> tuple[bool, list[str]]:
    """بررسی سطح ناشناس‌بودن Elite (Level 1): نباید هیچ هدر افشاگر پراکسی در درخواست مقصد دیده شود."""
    leaked: list[str] = []
    for k in echoed_headers:
        kl = str(k).strip().lower()
        if kl in LEAKING_PROXY_HEADERS:
            leaked.append(kl)
    leaked.sort()
    return (len(leaked) == 0), leaked


def evaluate_kyc_readiness(
    *,
    ip: str,
    dnsbl: DnsblCheckResult,
    rdns: RdnsCheckResult,
    rdap_bgp: RdapBgpResult,
    geo: MultiGeoIpResult,
    open_proxy_ports: list[int],
    open_admin_ports: list[int],
    tunnel: ProxyTunnelCheckResult,
    base_clean_score: int | None = None,
    base_is_clean_residential: bool | None = None,
    shodan: Any = None,
    ipqs: Any = None,
    scamalytics: Any = None,
) -> KycAuditReport:
    """
    موتور امتیازدهی قطعی و ۱۰۰٪ رایگان آمادگی بانکی / KYC (۰ تا ۱۰۰):
    - شروع از پایه ۱۰۰ (یا ترکیب وزنی با امتیاز ۴ سرویسه موجود)
    - اعمال جریمه‌ها و سقف‌های سخت (Hard Ceilings) روی خطاهای مهلک PayPal/KYC:
      * Spamhaus SBL/XBL/DROP یا DroneBL
      * چرخش آی‌پی در میانه نشست (ROTATING_IP)
      * نشت هدر پراکسی (PROXY_HEADER_LEAK)
      * پورت باز پراکسی/Tor روی آی‌پی خروجی (OPEN_PROXY_PORT)
      * تضاد کشوری دیتابیس‌های GeoIP (GEO_MISMATCH)
      * مالکیت دیتاسنتر/Hosting در RDAP یا rDNS یا GeoIP
    """
    score = 100.0
    ceiling = 100
    flags: list[str] = []
    critical_fail = False

    # 1. ادغام با امتیاز اجماع فعلی ۴ سرویسه (در صورت وجود)
    if base_clean_score is not None:
        if base_clean_score < 70:
            score -= (70 - base_clean_score) * 0.65
            flags.append(f"BASE_SCORE_LOW:{base_clean_score}")
        elif base_clean_score < 85:
            score -= (85 - base_clean_score) * 0.35
        if base_is_clean_residential is False:
            score -= 20
            ceiling = min(ceiling, 65)
            flags.append("BASE_NOT_CLEAN_RESIDENTIAL")

    # 2. لیست‌های سیاه DNSBL (Spamhaus ZEN, SpamCop, Barracuda, DroneBL, UCEPROTECT)
    if dnsbl.listed_critical:
        score -= 45
        ceiling = min(ceiling, 35)
        critical_fail = True
        flags.extend(dnsbl.listed_critical)
    if dnsbl.listed_warn:
        score -= min(25, 12 * len(dnsbl.listed_warn))
        ceiling = min(ceiling, 68)
        flags.extend(dnsbl.listed_warn)
    if dnsbl.spamhaus_pbl_residential:
        score = min(100.0, score + 3.0)

    # 3. هم‌گرایی GeoIP چندمنبعی + پرچم‌های Hosting/Proxy رایگان
    if geo.geo_mismatch:
        score -= 28
        ceiling = min(ceiling, 55)
        critical_fail = True
        flags.append("GEO_MISMATCH")
    if geo.is_proxy:
        score -= 35
        ceiling = min(ceiling, 40)
        critical_fail = True
        flags.append("GEO_PROXY_FLAG")
    if geo.is_hosting:
        score -= 28
        ceiling = min(ceiling, 50)
        critical_fail = True
        flags.append("GEO_HOSTING_FLAG")

    # 4. RDAP + BGP Origin ASN + RPKI + Reverse DNS
    if rdap_bgp.rdap_is_datacenter:
        score -= 25
        ceiling = min(ceiling, 52)
        flags.append("RDAP_DATACENTER_ORG")
    if rdap_bgp.rpki_status == "invalid":
        score -= 18
        ceiling = min(ceiling, 60)
        flags.append("RPKI_INVALID")
    if rdns.rdns_class == "datacenter":
        score -= 20
        ceiling = min(ceiling, 58)
        flags.append("RDNS_DATACENTER")
    elif rdns.rdns_class == "residential":
        score = min(100.0, score + 3.0)

    # 5. پورت‌های باز روی آی‌پی خروجی
    if open_proxy_ports:
        score -= 40
        ceiling = min(ceiling, 35)
        critical_fail = True
        flags.append("OPEN_PROXY_PORT:" + ",".join(str(p) for p in open_proxy_ports[:4]))
    if open_admin_ports:
        score -= 15
        ceiling = min(ceiling, 72)
        flags.append("OPEN_ADMIN_PORT:" + ",".join(str(p) for p in open_admin_ports[:4]))

    # 6. تست‌های درون تونل پراکسی: هدرهای Elite و ثبات آی‌پی (Sticky)
    if tunnel.elite_anonymity is False:
        score -= 40
        ceiling = min(ceiling, 35)
        critical_fail = True
        flags.append("PROXY_HEADER_LEAK:" + ",".join(tunnel.leaked_headers[:3]))
    if tunnel.sticky_ip_ok is False:
        score -= 45
        ceiling = min(ceiling, 30)
        critical_fail = True
        flags.append("ROTATING_IP")

    # 7. سرویس‌های رایگان مکمل با کش دائمی SQLite: Shodan InternetDB + IPQS + Scamalytics
    sources_used: list[str] = ["dnsbl", "rdap_bgp", "rdns", "multi_geoip", "port_scan"]
    merged_proxy_ports = set(open_proxy_ports)
    merged_admin_ports = set(open_admin_ports)
    shodan_ports_out: list[int] = []
    shodan_tags_out: list[str] = []
    shodan_vulns_n = 0

    if shodan is not None:
        sources_used.append("shodan_idb")
        shodan_ports_out = list(getattr(shodan, "ports", ()) or ())
        shodan_tags_out = list(getattr(shodan, "tags", ()) or ())
        shodan_vulns_n = len(getattr(shodan, "vulns", ()) or ())
        sh_crit_tags = [t for t in shodan_tags_out if t in {"vpn", "proxy", "tor", "compromised", "malware", "honeypot", "botnet"}]
        sh_host_tags = [t for t in shodan_tags_out if t in {"cloud", "cdn", "hosting", "datacenter"}]
        if sh_crit_tags:
            score -= 35
            ceiling = min(ceiling, 40)
            critical_fail = True
            flags.append("SHODAN_TAG:" + ",".join(sh_crit_tags[:3]))
        if sh_host_tags:
            score -= 20
            ceiling = min(ceiling, 58)
            flags.append("SHODAN_CLOUD_TAG:" + ",".join(sh_host_tags[:2]))
        sh_px_ports = sorted(p for p in shodan_ports_out if p in PROXY_RISK_PORTS)
        sh_adm_ports = sorted(p for p in shodan_ports_out if p in ADMIN_RISK_PORTS)
        new_px_ports = [p for p in sh_px_ports if p not in merged_proxy_ports]
        if new_px_ports:
            merged_proxy_ports.update(new_px_ports)
            score -= 35
            ceiling = min(ceiling, 38)
            critical_fail = True
            flags.append("SHODAN_PROXY_PORT:" + ",".join(str(p) for p in new_px_ports[:4]))
        new_adm_ports = [p for p in sh_adm_ports if p not in merged_admin_ports]
        if new_adm_ports:
            merged_admin_ports.update(new_adm_ports)
            if not open_admin_ports:
                score -= 12
                ceiling = min(ceiling, 75)
                flags.append("SHODAN_ADMIN_PORT:" + ",".join(str(p) for p in new_adm_ports[:4]))
        if shodan_vulns_n >= 3:
            score -= 18
            ceiling = min(ceiling, 65)
            flags.append(f"SHODAN_VULNS:{shodan_vulns_n}")
        elif shodan_vulns_n > 0:
            score -= 10
            flags.append(f"SHODAN_VULNS:{shodan_vulns_n}")

    ipqs_fs: int | None = None
    ipqs_ra: bool | None = None
    ipqs_vp: bool | None = None
    if ipqs is not None and getattr(ipqs, "ok", False):
        sources_used.append("ipqs")
        ipqs_fs = getattr(ipqs, "fraud_score", None)
        ipqs_ra = bool(getattr(ipqs, "recent_abuse", False))
        ipqs_is_tor = bool(getattr(ipqs, "is_tor", False) or getattr(ipqs, "active_tor", False))
        ipqs_is_bot = bool(getattr(ipqs, "bot_status", False))
        ipqs_vp = bool(getattr(ipqs, "is_proxy", False) or getattr(ipqs, "is_vpn", False) or getattr(ipqs, "active_vpn", False))
        if ipqs_is_tor:
            score -= 50
            ceiling = min(ceiling, 25)
            critical_fail = True
            flags.append("IPQS_TOR")
        if ipqs_ra:
            score -= 42
            ceiling = min(ceiling, 32)
            critical_fail = True
            flags.append("IPQS_RECENT_ABUSE")
        if ipqs_is_bot:
            score -= 38
            ceiling = min(ceiling, 35)
            critical_fail = True
            flags.append("IPQS_BOT")
        if ipqs_vp:
            score -= 38
            ceiling = min(ceiling, 38)
            critical_fail = True
            flags.append("IPQS_VPN_PROXY")
        if ipqs_fs is not None:
            if ipqs_fs >= 75:
                score -= 40
                ceiling = min(ceiling, 35)
                critical_fail = True
                flags.append(f"IPQS_FRAUD_HIGH:{ipqs_fs}")
            elif ipqs_fs >= 30:
                score -= min(35.0, 18.0 + (ipqs_fs - 30) * 0.35)
                ceiling = min(ceiling, 65)
                flags.append(f"IPQS_FRAUD_MED:{ipqs_fs}")
            elif ipqs_fs >= 15:
                score -= 8
                flags.append(f"IPQS_FRAUD_MILD:{ipqs_fs}")
        if str(getattr(ipqs, "connection_type", "") or "").lower() == "data center":
            score -= 22
            ceiling = min(ceiling, 55)
            flags.append("IPQS_DATACENTER")

    scam_sc: int | None = None
    scam_rk = ""
    if scamalytics is not None and getattr(scamalytics, "ok", False):
        sources_used.append("scamalytics")
        scam_sc = getattr(scamalytics, "score", None)
        scam_rk = str(getattr(scamalytics, "risk", "") or "").lower()
        if getattr(scamalytics, "is_tor", False):
            score -= 50
            ceiling = min(ceiling, 25)
            critical_fail = True
            flags.append("SCAMALYTICS_TOR")
        if getattr(scamalytics, "is_vpn", False) or getattr(scamalytics, "is_proxy", False):
            score -= 35
            ceiling = min(ceiling, 40)
            critical_fail = True
            flags.append("SCAMALYTICS_VPN_PROXY")
        if getattr(scamalytics, "is_datacenter", False):
            score -= 22
            ceiling = min(ceiling, 55)
            flags.append("SCAMALYTICS_DATACENTER")
        if (scam_sc is not None and scam_sc >= 60) or scam_rk in {"high", "very high"}:
            score -= 40
            ceiling = min(ceiling, 35)
            critical_fail = True
            flags.append(f"SCAMALYTICS_HIGH:{scam_sc if scam_sc is not None else scam_rk}")
        elif (scam_sc is not None and scam_sc >= 25) or scam_rk == "medium":
            score -= 22
            ceiling = min(ceiling, 62)
            flags.append(f"SCAMALYTICS_MED:{scam_sc if scam_sc is not None else scam_rk}")
        elif scam_sc is not None and scam_sc >= 15:
            score -= 8
            flags.append(f"SCAMALYTICS_MILD:{scam_sc}")

    final_score = max(0, min(ceiling, int(round(score))))
    dedup_flags = list(dict.fromkeys(flags))

    if final_score >= 85 and not critical_fail:
        grade = "Bank-Ready"
        bank_ready = True
    elif final_score >= 70 and not critical_fail:
        grade = "KYC-Caution"
        bank_ready = False
    elif final_score >= 45:
        grade = "High-Risk"
        bank_ready = False
    else:
        grade = "Reject"
        bank_ready = False

    summary_parts = [
        f"{grade}({final_score}/100)",
        f"CC={geo.consensus_country or rdap_bgp.rdap_country or '--'}",
    ]
    if geo.timezone:
        summary_parts.append(f"TZ={geo.timezone}")
    if rdap_bgp.origin_asn:
        summary_parts.append(f"AS{rdap_bgp.origin_asn}")
    if tunnel.sticky_ip_ok is True:
        summary_parts.append("Sticky=OK")
    elif tunnel.sticky_ip_ok is False:
        summary_parts.append("Sticky=ROTATING")
    if tunnel.elite_anonymity is True:
        summary_parts.append("Elite=OK")
    if ipqs_fs is not None:
        summary_parts.append(f"IPQS={ipqs_fs}")
    if scam_sc is not None:
        summary_parts.append(f"Scam={scam_sc}")
    if shodan_ports_out:
        summary_parts.append(f"ShodanPorts={len(shodan_ports_out)}")
    if dedup_flags:
        summary_parts.append("Flags=" + ",".join(dedup_flags[:4]))

    eff_tz = geo.timezone or (getattr(ipqs, "timezone", "") if ipqs is not None and getattr(ipqs, "ok", False) else "")
    eff_cc = geo.consensus_country or rdap_bgp.rdap_country or (getattr(ipqs, "country_code", "") if ipqs is not None and getattr(ipqs, "ok", False) else "")
    eff_isp = geo.isp or rdap_bgp.rdap_org or (getattr(ipqs, "isp", "") if ipqs is not None and getattr(ipqs, "ok", False) else "")

    return KycAuditReport(
        ip=ip,
        kyc_score=final_score,
        kyc_grade=grade,
        bank_ready=bank_ready,
        consensus_country=eff_cc,
        timezone=eff_tz,
        city=geo.city or (getattr(ipqs, "city", "") if ipqs is not None and getattr(ipqs, "ok", False) else ""),
        isp=eff_isp,
        origin_asn=rdap_bgp.origin_asn or (getattr(ipqs, "asn", "") if ipqs is not None and getattr(ipqs, "ok", False) else ""),
        rpki_status=rdap_bgp.rpki_status,
        rdns_host=rdns.ptr_host,
        rdns_class=rdns.rdns_class,
        fcrdns_ok=rdns.fcrdns_ok,
        dnsbl_critical=list(dnsbl.listed_critical),
        dnsbl_warn=list(dnsbl.listed_warn),
        spamhaus_pbl_residential=dnsbl.spamhaus_pbl_residential,
        geo_countries=dict(geo.countries_by_source),
        geo_mismatch=geo.geo_mismatch,
        open_proxy_ports=sorted(merged_proxy_ports),
        open_admin_ports=sorted(merged_admin_ports),
        elite_anonymity=tunnel.elite_anonymity,
        leaked_headers=list(tunnel.leaked_headers),
        sticky_ip_ok=tunnel.sticky_ip_ok,
        ipv6_exit=tunnel.ipv6_exit,
        shodan_ports=shodan_ports_out,
        shodan_tags=shodan_tags_out,
        shodan_vulns_count=shodan_vulns_n,
        ipqs_fraud_score=ipqs_fs,
        ipqs_recent_abuse=ipqs_ra,
        ipqs_vpn_proxy=ipqs_vp,
        scamalytics_score=scam_sc,
        scamalytics_risk=scam_rk,
        kyc_sources_used=sources_used,
        flags=dedup_flags,
        summary=" | ".join(summary_parts),
    )


async def _http_get_json_free(
    url: str,
    *,
    timeout: float = 6.0,
    upstream: UpstreamProxy | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    extra_headers: dict[str, str] | None = None,
    max_redirects: int = 3,
) -> dict[str, Any] | None:
    """درخواست سبک و رایگان HTTP/HTTPS GET با پشتیبانی ریدایرکت RDAP، gzip/chunked و --upstream."""
    status, obj = await http_fetch_json(
        url,
        headers=extra_headers,
        timeout=timeout,
        upstream=upstream,
        ssl_ctx=ssl_ctx,
        max_redirects=max_redirects,
    )
    return obj if status == 200 else None


async def _doh_query_records(
    name: str,
    qtype: str,
    *,
    doh_url: str = "https://cloudflare-dns.com/dns-query",
    timeout: float = 4.0,
    upstream: UpstreamProxy | None = None,
) -> list[str]:
    """استعلام سبک DoH JSON رایگان برای DNSBL (A) و Reverse DNS (PTR)."""
    url = f"{doh_url}?name={quote(name)}&type={quote(qtype)}"
    data = await _http_get_json_free(
        url,
        timeout=timeout,
        upstream=upstream,
        extra_headers={"Accept": "application/dns-json"},
        max_redirects=1,
    )
    if not isinstance(data, dict):
        return []
    try:
        if int(data.get("Status", -1)) != 0:
            return []
    except (TypeError, ValueError):
        return []
    out: list[str] = []
    for ans in data.get("Answer") or []:
        if isinstance(ans, dict):
            val = str(ans.get("data") or "").strip().rstrip(".")
            if val:
                out.append(val)
    return out


async def run_free_dnsbl_check(
    ip: str,
    *,
    timeout: float = 4.0,
    upstream: UpstreamProxy | None = None,
    doh_url: str = "https://cloudflare-dns.com/dns-query",
) -> DnsblCheckResult:
    """استعلام رایگان و موازی ۵ لیست سیاه DNSBL (شامل Spamhaus ZEN، SpamCop، Barracuda، DroneBL، UCEPROTECT)."""
    res = DnsblCheckResult()
    rev = reverse_ipv4_for_dns(ip)
    if not rev:
        return res

    async def _query_zone(zone: str, label: str) -> tuple[str, list[str]]:
        recs = await _doh_query_records(f"{rev}.{zone}", "A", doh_url=doh_url, timeout=timeout, upstream=upstream)
        return label, recs

    results = await asyncio.gather(*(_query_zone(z, lbl) for z, lbl in FREE_DNSBL_ZONES), return_exceptions=True)
    for item in results:
        if not isinstance(item, tuple):
            continue
        label, recs = item
        res.checked_zones += 1
        if not recs:
            continue
        if label == "spamhaus_zen":
            crit, wrn, is_pbl, blocked = interpret_spamhaus_zen_codes(recs)
            res.listed_critical.extend(crit)
            res.listed_warn.extend(wrn)
            res.spamhaus_pbl_residential = is_pbl
            if blocked:
                res.resolver_blocked_zones.append("spamhaus_zen")
        elif label == "dronebl":
            if any(r.startswith("127.0.0.") for r in recs):
                res.listed_critical.append("DRONEBL_PROXY_BOT")
        elif label == "spamcop":
            if "127.0.0.2" in recs:
                res.listed_warn.append("SPAMCOP_LISTED")
        elif label == "barracuda":
            if "127.0.0.2" in recs:
                res.listed_warn.append("BARRACUDA_LISTED")
        elif label == "uceprotect_l1":
            if "127.0.0.2" in recs:
                res.listed_warn.append("UCEPROTECT_L1")
    return res


async def run_free_rdns_check(
    ip: str,
    *,
    timeout: float = 4.0,
    upstream: UpstreamProxy | None = None,
    doh_url: str = "https://cloudflare-dns.com/dns-query",
) -> RdnsCheckResult:
    """بررسی رایگان Reverse DNS (PTR) و تایید دوطرفه Forward-Confirmed rDNS (FCrDNS)."""
    rev = reverse_ipv4_for_dns(ip)
    if not rev:
        return RdnsCheckResult()
    ptrs = await _doh_query_records(f"{rev}.in-addr.arpa", "PTR", doh_url=doh_url, timeout=timeout, upstream=upstream)
    if not ptrs:
        return RdnsCheckResult(ptr_host="", fcrdns_ok=False, rdns_class="unknown")
    ptr_host = ptrs[0].rstrip(".")
    cls = classify_rdns_hostname(ptr_host)
    fwd_ips = await _doh_query_records(ptr_host, "A", doh_url=doh_url, timeout=timeout, upstream=upstream)
    fcrdns_ok = ip.strip() in set(fwd_ips)
    return RdnsCheckResult(ptr_host=ptr_host, fcrdns_ok=fcrdns_ok, rdns_class=cls)


async def run_free_rdap_bgp_rpki(
    ip: str,
    *,
    timeout: float = 6.0,
    upstream: UpstreamProxy | None = None,
) -> RdapBgpResult:
    """ممیزی رایگان مالکیت (RDAP رسمی RIR) + مسیر BGP Origin ASN و اعتبارسنجی RPKI از RIPEstat."""
    out = RdapBgpResult()

    async def _fetch_rdap() -> dict[str, Any] | None:
        return await _http_get_json_free(f"https://rdap.org/ip/{quote(ip)}", timeout=timeout, upstream=upstream, max_redirects=4)

    async def _fetch_ripe_net() -> dict[str, Any] | None:
        return await _http_get_json_free(
            f"https://stat.ripe.net/data/network-info/data.json?resource={quote(ip)}",
            timeout=timeout,
            upstream=upstream,
            max_redirects=2,
        )

    rdap_j, ripe_j = await asyncio.gather(_fetch_rdap(), _fetch_ripe_net(), return_exceptions=True)

    if isinstance(rdap_j, dict):
        out.rdap_country = str(rdap_j.get("country") or "").strip().upper()[:2]
        out.rdap_net_name = str(rdap_j.get("name") or "").strip()
        org_names: list[str] = []
        for ent in rdap_j.get("entities") or []:
            if not isinstance(ent, dict):
                continue
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "fn":
                        fn_v = str(item[3] or "").strip()
                        if fn_v:
                            org_names.append(fn_v)
        out.rdap_org = org_names[0] if org_names else out.rdap_net_name
        blob = f"{out.rdap_net_name} {' '.join(org_names)} {rdap_j.get('type') or ''}"
        out.rdap_is_datacenter = bool(_DC_ORG_RE.search(blob))

    if isinstance(ripe_j, dict):
        data_d = ripe_j.get("data")
        if isinstance(data_d, dict):
            asns = data_d.get("asns") or []
            if isinstance(asns, list) and asns:
                out.origin_asn = str(asns[0]).strip().lstrip("ASas")
            out.bgp_prefix = str(data_d.get("prefix") or "").strip()

    if out.origin_asn and out.bgp_prefix:
        rpki_j = await _http_get_json_free(
            f"https://stat.ripe.net/data/rpki-validation/data.json?resource={quote(out.origin_asn)}&prefix={quote(out.bgp_prefix)}",
            timeout=timeout,
            upstream=upstream,
            max_redirects=2,
        )
        if isinstance(rpki_j, dict):
            st_r = str((rpki_j.get("data") or {}).get("status") or "").strip().lower()
            if st_r in {"valid", "invalid", "unknown"}:
                out.rpki_status = st_r
    return out


async def run_free_multi_geoip(
    ip: str,
    *,
    cf_country: str = "",
    rdap_country: str = "",
    timeout: float = 5.5,
    upstream: UpstreamProxy | None = None,
) -> MultiGeoIpResult:
    """تطبیق رایگان هم‌گرایی مکان‌یابی در چند منبع مستقل (Cloudflare + ipwho.is + ip-api.com + RDAP) + استخراج Timezone."""
    out = MultiGeoIpResult()
    if cf_country and len(cf_country.strip()) == 2:
        out.countries_by_source["cloudflare"] = cf_country.strip().upper()
    if rdap_country and len(rdap_country.strip()) == 2:
        out.countries_by_source["rdap"] = rdap_country.strip().upper()

    j_who, j_ipapi = await asyncio.gather(
        _http_get_json_free(f"https://ipwho.is/{quote(ip)}", timeout=timeout, upstream=upstream),
        _http_get_json_free(
            f"http://ip-api.com/json/{quote(ip)}?fields=status,countryCode,regionName,city,timezone,isp,org,hosting,proxy,mobile",
            timeout=timeout,
            upstream=upstream,
        ),
        return_exceptions=True,
    )

    if isinstance(j_who, dict) and j_who.get("success") is not False:
        cc = str(j_who.get("country_code") or "").strip().upper()
        if len(cc) == 2:
            out.countries_by_source["ipwhois"] = cc
        tz_obj = j_who.get("timezone")
        if isinstance(tz_obj, dict) and tz_obj.get("id"):
            out.timezone = str(tz_obj["id"]).strip()
        out.city = str(j_who.get("city") or "").strip() or out.city
        out.region = str(j_who.get("region") or "").strip() or out.region
        conn_obj = j_who.get("connection")
        if isinstance(conn_obj, dict):
            out.isp = str(conn_obj.get("isp") or conn_obj.get("org") or "").strip() or out.isp

    if isinstance(j_ipapi, dict) and str(j_ipapi.get("status", "")).lower() == "success":
        cc2 = str(j_ipapi.get("countryCode") or "").strip().upper()
        if len(cc2) == 2:
            out.countries_by_source["ip_api"] = cc2
        if not out.timezone and j_ipapi.get("timezone"):
            out.timezone = str(j_ipapi["timezone"]).strip()
        if not out.city and j_ipapi.get("city"):
            out.city = str(j_ipapi["city"]).strip()
        if not out.region and j_ipapi.get("regionName"):
            out.region = str(j_ipapi["regionName"]).strip()
        if not out.isp:
            out.isp = str(j_ipapi.get("isp") or j_ipapi.get("org") or "").strip()
        out.is_hosting = bool(j_ipapi.get("hosting"))
        out.is_proxy = bool(j_ipapi.get("proxy"))
        out.is_mobile = bool(j_ipapi.get("mobile"))

    # محاسبه اجماع کشوری و تشخیص تضاد GeoIP (بدون احتساب کد منطقه‌ای EU در RDAP)
    non_eu_votes = [cc for cc in out.countries_by_source.values() if cc and cc != "EU"]
    if non_eu_votes:
        counts: dict[str, int] = {}
        for cc in non_eu_votes:
            counts[cc] = counts.get(cc, 0) + 1
        out.consensus_country = max(counts.items(), key=lambda kv: kv[1])[0]
        if len(set(non_eu_votes)) > 1:
            out.geo_mismatch = True
    return out


async def scan_exit_ip_open_ports(
    ip: str,
    *,
    timeout: float = 1.5,
    upstream: UpstreamProxy | None = None,
) -> tuple[list[int], list[int]]:
    """اسکن سبک و سریع پورت‌های پراکسی/Tor و مدیریتی روی آی‌پی خروجی (کاملاً رایگان)."""
    if not extract_valid_ipv4(ip):
        return [], []

    async def _is_open(port: int) -> tuple[int, bool]:
        writer: asyncio.StreamWriter | None = None
        try:
            if upstream is not None:
                _, writer = await open_stream_via_upstream(upstream, ip, port, use_tls=False, timeout=timeout)
            else:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            return port, True
        except Exception:
            return port, False
        finally:
            fast_close_writer(writer, linger_zero=True)

    all_ports = (*PROXY_RISK_PORTS, *ADMIN_RISK_PORTS)
    res = await asyncio.gather(*(_is_open(p) for p in all_ports), return_exceptions=True)
    open_proxy: list[int] = []
    open_admin: list[int] = []
    for item in res:
        if isinstance(item, tuple) and item[1]:
            p_num = item[0]
            if p_num in PROXY_RISK_PORTS:
                open_proxy.append(p_num)
            elif p_num in ADMIN_RISK_PORTS:
                open_admin.append(p_num)
    return sorted(open_proxy), sorted(open_admin)


async def run_proxy_tunnel_kyc_checks(
    prober: Any,
    *,
    port: int,
    username: str,
    password: str,
    expected_ip: str = "",
    timeout_sec: float = 5.0,
    sticky_rounds: int = 3,
    sticky_gap_sec: float = 0.5,
) -> ProxyTunnelCheckResult:
    """
    تست‌های رایگان درون خودِ تونل پراکسی:
    1) بررسی سطح ناشناس‌بودن Elite (نبود X-Forwarded-For / Via / Forwarded در httpbin.org/headers)
    2) تست ثبات آی‌پی در چند درخواست متوالی (Sticky / Zero-Churn)
    3) بررسی وضعیت IPv6 خروجی (Dual-Stack)
    """
    from scanner.ip_prober import _make_basic_auth_header

    out = ProxyTunnelCheckResult()
    auth_hdr = _make_basic_auth_header(username, password)

    # اجرای موازی ۳ بررسی مستقل درون‌تونل (Elite Anonymity || Sticky 3x || IPv6 Exit — v78، صفر افت دقت)
    async def _check_elite() -> tuple[bool | None, list[str]]:
        for hdr_url in ("http://httpbin.org/headers", "https://httpbin.org/headers"):
            resp = await prober._fetch_unlock_response(port=port, auth_header=auth_hdr, url=hdr_url, timeout_sec=timeout_sec)
            if not resp.error and resp.status == 200 and resp.body_text:
                try:
                    j = orjson.loads(resp.body_text)
                    if isinstance(j, dict) and isinstance(j.get("headers"), dict):
                        return evaluate_proxy_headers_anonymity(j["headers"])
                except Exception:
                    continue
        return None, []

    async def _check_sticky() -> tuple[list[str], bool | None]:
        expected_v4 = extract_valid_ipv4(expected_ip) if expected_ip else ""
        seen_ips: list[str] = []
        if expected_v4:
            seen_ips.append(expected_v4)
        for idx in range(max(2, sticky_rounds)):
            if idx > 0 and sticky_gap_sec > 0:
                await asyncio.sleep(sticky_gap_sec)
            r_ip = await prober._fetch_unlock_response(
                port=port, auth_header=auth_hdr, url="http://www.cloudflare.com/cdn-cgi/trace", timeout_sec=timeout_sec
            )
            got_ip = ""
            if not r_ip.error and r_ip.status == 200 and "ip=" in r_ip.body_text:
                raw_i, _, _ = parse_cf_trace(r_ip.body_text)
                got_ip = (extract_valid_ipv4(raw_i) if expected_v4 else extract_valid_ip(raw_i)) or ""
            if not got_ip:
                r_ip2 = await prober._fetch_unlock_response(
                    port=port, auth_header=auth_hdr, url="http://api.ipify.org", timeout_sec=timeout_sec
                )
                if not r_ip2.error and r_ip2.status == 200:
                    got_ip = (extract_valid_ipv4(r_ip2.body_text) if expected_v4 else extract_valid_ip(r_ip2.body_text)) or ""
            if got_ip:
                seen_ips.append(got_ip)
        uniq = list(dict.fromkeys(seen_ips))
        return uniq, (len(set(seen_ips)) == 1 if len(seen_ips) >= 2 else None)

    async def _check_ipv6() -> str:
        r_v6 = await prober._fetch_unlock_response(
            port=port, auth_header=auth_hdr, url="https://api64.ipify.org", timeout_sec=timeout_sec
        )
        if not r_v6.error and r_v6.status == 200:
            v6 = extract_valid_ipv6(r_v6.body_text)
            if v6:
                return v6
        return ""

    (elite_res, leaked_res), (obs_ips, sticky_ok), v6_exit = await asyncio.gather(
        _check_elite(),
        _check_sticky(),
        _check_ipv6(),
    )
    out.elite_anonymity = elite_res
    out.leaked_headers = leaked_res
    out.observed_exit_ips = obs_ips
    out.sticky_ip_ok = sticky_ok
    out.ipv6_exit = v6_exit

    return out


@dataclass(slots=True)
class KycOutsideSignals:
    """سیگنال‌های خارج‌تونلی آی‌پی خروجی (قابل اشتراک برای چند نود با IP یکسان و اجرای موازی امن)."""

    ip: str
    dnsbl: DnsblCheckResult
    rdns: RdnsCheckResult
    rdap_bgp: RdapBgpResult
    geo: MultiGeoIpResult
    open_proxy_ports: list[int]
    open_admin_ports: list[int]
    shodan: Any = None
    ipqs: Any = None
    scamalytics: Any = None


async def fetch_kyc_outside_signals(
    ip: str,
    *,
    config: AppConfig,
    cf_country: str = "",
    upstream: UpstreamProxy | None = None,
    db: Any = None,
    halt_state: dict[str, str] | None = None,
) -> KycOutsideSignals:
    """جمع‌آوری موازی سیگنال‌های خارج‌تونلی رایگان (DNSBL + rDNS + RDAP/BGP/RPKI + پورت باز + Shodan/IPQS/Scamalytics + GeoIP)."""
    from utils.kyc_providers import query_all_kyc_enrichment_providers

    doh_url = config.doh_endpoints[0] if config.doh_endpoints else "https://cloudflare-dns.com/dns-query"
    dnsbl_res, rdns_res, rdap_res, ports_res, enrich_res, geo_res = await asyncio.gather(
        run_free_dnsbl_check(ip, timeout=4.0, upstream=upstream, doh_url=doh_url),
        run_free_rdns_check(ip, timeout=4.0, upstream=upstream, doh_url=doh_url),
        run_free_rdap_bgp_rpki(ip, timeout=6.0, upstream=upstream),
        scan_exit_ip_open_ports(ip, timeout=1.5, upstream=upstream),
        query_all_kyc_enrichment_providers(
            ip, config=config, db=db, upstream=upstream, halt_state=halt_state
        ),
        run_free_multi_geoip(
            ip,
            cf_country=cf_country,
            rdap_country="",
            timeout=5.5,
            upstream=upstream,
        ),
    )
    shodan_res, ipqs_res, scam_res = enrich_res
    # ادغام rdap_country پس از اجرای موازی و بازمحاسبه اجماع کشوری (صرفه‌جویی تا 5.5 ثانیه بدون تغییر نتیجه)
    rdap_cc = (rdap_res.rdap_country or "").strip().upper()
    if len(rdap_cc) == 2 and rdap_cc.isalpha():
        geo_res.countries_by_source["rdap"] = rdap_cc
        non_eu_votes = [cc for cc in geo_res.countries_by_source.values() if cc and cc != "EU"]
        if non_eu_votes:
            counts: dict[str, int] = {}
            for cc in non_eu_votes:
                counts[cc] = counts.get(cc, 0) + 1
            geo_res.consensus_country = max(counts.items(), key=lambda kv: kv[1])[0]
            geo_res.geo_mismatch = len(set(non_eu_votes)) > 1
    open_proxy_p, open_admin_p = ports_res
    return KycOutsideSignals(
        ip=ip,
        dnsbl=dnsbl_res,
        rdns=rdns_res,
        rdap_bgp=rdap_res,
        geo=geo_res,
        open_proxy_ports=open_proxy_p,
        open_admin_ports=open_admin_p,
        shodan=shodan_res,
        ipqs=ipqs_res,
        scamalytics=scam_res,
    )


async def audit_ip_for_kyc_free(
    ip: str,
    *,
    config: AppConfig,
    cf_country: str = "",
    upstream: UpstreamProxy | None = None,
    tunnel_result: ProxyTunnelCheckResult | None = None,
    base_clean_score: int | None = None,
    base_is_clean_residential: bool | None = None,
    db: Any = None,
    halt_state: dict[str, str] | None = None,
    outside_signals: KycOutsideSignals | None = None,
) -> KycAuditReport:
    """اجرای کامل و موازی ممیزی رایگان بانکی/KYC روی آی‌پی خروجی (+ Shodan InternetDB بدون کلید و IPQS/Scamalytics با کش دائمی SQLite)."""
    sig = outside_signals or await fetch_kyc_outside_signals(
        ip,
        config=config,
        cf_country=cf_country,
        upstream=upstream,
        db=db,
        halt_state=halt_state,
    )
    return evaluate_kyc_readiness(
        ip=ip,
        dnsbl=sig.dnsbl,
        rdns=sig.rdns,
        rdap_bgp=sig.rdap_bgp,
        geo=sig.geo,
        open_proxy_ports=sig.open_proxy_ports,
        open_admin_ports=sig.open_admin_ports,
        tunnel=tunnel_result or ProxyTunnelCheckResult(),
        base_clean_score=base_clean_score,
        base_is_clean_residential=base_is_clean_residential,
        shodan=sig.shodan,
        ipqs=sig.ipqs,
        scamalytics=sig.scamalytics,
    )


_DEFAULT_AUDIT_IP_FOR_KYC_FREE = audit_ip_for_kyc_free


def export_kyc_audit_outputs(
    output_dir: Path,
    audited_pairs: list[tuple[Any, KycAuditReport]],
) -> dict[str, int]:
    """ذخیره خروجی اختصاصی `kyc_bank_ready.txt` و گزارش جامع JSON در `kyc_audit_report.json`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    sorted_pairs = sorted(audited_pairs, key=lambda x: (-x[1].kyc_score, float(getattr(x[0], "ping_ms", 9999.0))))
    ready_uris: list[str] = []
    report_items: list[dict[str, Any]] = []
    for rec, rep in sorted_pairs:
        uri = getattr(rec, "working_uri", "") or getattr(rec, "revived_uri", "") or getattr(rec, "raw_uri", "")
        if rep.bank_ready and uri and uri not in ready_uris:
            ready_uris.append(uri)
        report_items.append(
            {
                "uri": uri,
                "protocol": getattr(rec, "protocol", ""),
                "ping_ms": getattr(rec, "ping_ms", None),
                "scan_route": getattr(rec, "scan_route", ""),
                "audit": rep.to_dict(),
            }
        )
    ready_path = output_dir / "kyc_bank_ready.txt"
    if ready_uris:
        atomic_write_lines(ready_path, ready_uris)
    elif ready_path.exists():
        ready_path.unlink(missing_ok=True)
    atomic_write_bytes(
        output_dir / "kyc_audit_report.json",
        orjson.dumps({"audited_count": len(report_items), "bank_ready_count": len(ready_uris), "items": report_items}, option=orjson.OPT_INDENT_2),
        fsync=False,
    )
    return {"audited": len(report_items), "bank_ready": len(ready_uris)}
