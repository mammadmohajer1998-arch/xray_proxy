from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from models.schemas import HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from utils.cf_cleaner import CleanCfEndpoint, build_revived_uri
from utils.cloudflare_ips import is_cloudflare_ip

# پروتکل‌ها و ترنسپورت‌های کلودفلر قابل جایگزینی با آی‌پی تمیز
CF_CLEAN_ELIGIBLE_PROTOCOLS: frozenset[str] = frozenset({"vless", "vmess", "trojan"})
CF_CLEAN_ELIGIBLE_TRANSPORTS: frozenset[str] = frozenset(
    {"ws", "grpc", "xhttp", "httpupgrade", "splithttp", "http"}
)

# پسوندهای دامنه شناخته‌شده CDN (دقیق، بدون خطای کاذب روی دامنه‌های عادی)
_DOMAIN_CDN_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare-Workers", (".workers.dev",)),
    ("Cloudflare-Pages", (".pages.dev",)),
    ("Cloudflare", (".trycloudflare.com", ".cloudflare.net", ".cloudflare.com")),
    ("Fastly", (".fastly.net", ".fastlylb.net", ".freetls.fastly.net")),
    ("CloudFront", (".cloudfront.net",)),
    ("Gcore", (".gcdn.co", ".gcore.lu", ".gcorelabs.com", ".edgecdn.ru")),
    ("ArvanCloud", (".arvancloud.ir", ".arvancloud.com", ".arvanedge.ir")),
    ("Akamai", (".akamaiedge.net", ".akamaized.net", ".akamaihd.net", ".edgekey.net", ".edgesuite.net")),
    ("BunnyCDN", (".b-cdn.net", ".bunnycdn.com")),
    ("Azure-CDN", (".azureedge.net", ".azurefd.net", ".msecnd.net")),
    ("Google-CDN", (".googleusercontent.com", ".appspot.com", ".run.app")),
    ("Imperva", (".incapdns.net", ".impervadns.net")),
    ("Sucuri", (".sucuri.net",)),
    ("CDN77", (".cdn77.org", ".rsc.cdn77.org")),
)

# رنج‌های رسمی IPv4 سایر CDNهای اصلی (کلودفلر از utils/cloudflare_ips.py خوانده می‌شود)
_OTHER_CDN_IPV4_CIDRS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Fastly",
        (
            "23.235.32.0/20",
            "43.249.72.0/22",
            "103.244.50.0/24",
            "103.245.222.0/23",
            "103.245.224.0/24",
            "104.156.80.0/20",
            "140.248.64.0/18",
            "140.248.128.0/17",
            "146.75.0.0/17",
            "151.101.0.0/16",
            "157.52.64.0/18",
            "167.82.0.0/17",
            "167.82.128.0/20",
            "167.82.160.0/20",
            "167.82.224.0/20",
            "172.111.64.0/18",
            "185.31.16.0/22",
            "199.27.72.0/21",
            "199.232.0.0/16",
        ),
    ),
    (
        "Gcore",
        (
            "92.223.64.0/18",
            "92.38.128.0/17",
            "5.188.0.0/16",
            "2.56.192.0/22",
            "45.134.252.0/22",
            "195.181.160.0/19",
        ),
    ),
    (
        "ArvanCloud",
        (
            "185.143.232.0/22",
            "185.215.232.0/22",
            "92.114.16.80/28",
            "2.146.0.0/28",
            "46.224.2.32/29",
            "188.229.116.16/29",
            "94.101.182.0/27",
            "37.32.16.0/25",
            "2.144.3.128/28",
            "89.45.48.64/28",
            "185.228.238.0/28",
        ),
    ),
    (
        "CloudFront",
        (
            "13.32.0.0/15",
            "13.35.0.0/16",
            "13.224.0.0/14",
            "13.249.0.0/16",
            "18.64.0.0/14",
            "18.154.0.0/15",
            "18.160.0.0/15",
            "18.164.0.0/15",
            "18.172.0.0/15",
            "18.238.0.0/15",
            "18.244.0.0/15",
            "52.84.0.0/15",
            "54.182.0.0/16",
            "54.192.0.0/16",
            "54.230.0.0/16",
            "54.239.128.0/18",
            "64.252.64.0/18",
            "65.8.0.0/16",
            "65.9.0.0/17",
            "99.84.0.0/16",
            "99.86.0.0/16",
            "108.138.0.0/15",
            "108.156.0.0/14",
            "130.176.0.0/16",
            "143.204.0.0/16",
            "144.220.0.0/16",
            "204.246.164.0/22",
            "204.246.168.0/22",
            "205.251.192.0/19",
            "216.137.32.0/19",
        ),
    ),
    (
        "Akamai",
        (
            "23.0.0.0/12",
            "23.32.0.0/11",
            "23.64.0.0/14",
            "23.192.0.0/11",
            "104.64.0.0/10",
            "184.24.0.0/13",
            "184.50.0.0/15",
            "184.84.0.0/14",
        ),
    ),
    (
        "BunnyCDN",
        (
            "89.187.160.0/19",
            "185.93.0.0/22",
            "169.150.196.0/22",
            "143.244.32.0/19",
            "138.199.0.0/18",
        ),
    ),
    (
        "Imperva",
        (
            "199.83.128.0/21",
            "198.143.32.0/19",
            "149.126.72.0/21",
            "103.28.248.0/22",
            "45.64.64.0/22",
            "185.11.124.0/22",
            "192.230.64.0/18",
            "107.154.0.0/16",
        ),
    ),
    (
        "Sucuri",
        (
            "192.88.134.0/23",
            "185.93.228.0/22",
            "66.248.200.0/22",
            "208.109.0.0/22",
        ),
    ),
    (
        "CDN77",
        (
            "185.152.64.0/22",
            "185.229.226.0/23",
        ),
    ),
)

_COMPILED_OTHER_CDN_V4: tuple[tuple[str, tuple[tuple[int, int], ...]], ...] = tuple(
    (
        provider,
        tuple((int(net.network_address), int(net.netmask)) for net in (ipaddress.IPv4Network(c) for c in cidrs)),
    )
    for provider, cidrs in _OTHER_CDN_IPV4_CIDRS
)

_ISP_CDN_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare", ("cloudflare",)),
    ("Fastly", ("fastly",)),
    ("Gcore", ("g-core", "gcore")),
    ("ArvanCloud", ("arvancloud", "arvan cloud", "abr arvan")),
    ("CloudFront", ("cloudfront",)),
    ("Akamai", ("akamai",)),
    ("BunnyCDN", ("bunnyway", "bunnycdn", "bunny.net")),
    ("Azure-CDN", ("azure front door", "azure cdn")),
    ("Imperva", ("imperva", "incapsula")),
    ("Sucuri", ("sucuri",)),
    ("CDN77", ("cdn77", "datacamp limited")),
    ("CacheFly", ("cachefly",)),
    ("StackPath", ("stackpath", "highwinds")),
    ("Edgio", ("edgio", "limelight networks", "verizon digital media")),
    ("KeyCDN", ("keycdn",)),
)


@dataclass(frozen=True, slots=True)
class CdnClassification:
    is_cdn: bool
    cdn_type: str       # e.g. "Cloudflare" | "Cloudflare-Workers" | "Cloudflare-Pages" | "Fastly" | ... | "Direct"
    matched_by: str     # domain | ip | route | isp | usage_type | none


def detect_cdn_by_ip(ip_str: str | None) -> str:
    """تشخیص O(1) نام ارائه‌دهنده CDN از روی IPv4/IPv6؛ در صورت غیر-CDN رشته خالی برمی‌گرداند."""
    if not ip_str:
        return ""
    s = ip_str.strip().strip("[]")
    if not s:
        return ""
    if is_cloudflare_ip(s):
        return "Cloudflare"
    try:
        ip_obj = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return ""
    ip_int = int(ip_obj)
    for provider, masks in _COMPILED_OTHER_CDN_V4:
        for net_int, mask_int in masks:
            if (ip_int & mask_int) == net_int:
                return provider
    return ""


def detect_cdn_by_domain(*hosts: str | None) -> str:
    """تشخیص نوع CDN از روی دامنه سرور، SNI یا هدر Host (با تفکیک دقیق Workers/Pages)."""
    for raw in hosts:
        h = (raw or "").strip().lower().rstrip(".")
        if not h or "." not in h:
            continue
        for provider, suffixes in _DOMAIN_CDN_RULES:
            for suf in suffixes:
                if h.endswith(suf) or h == suf.lstrip("."):
                    return provider
    return ""


def detect_cdn_by_isp(isp: str | None, usage_type: str | None = "") -> str:
    """تشخیص نوع CDN از روی نام ISP یا نوع کاربری IP Intelligence."""
    low = (isp or "").strip().lower()
    if low:
        for provider, kws in _ISP_CDN_KEYWORDS:
            if any(k in low for k in kws):
                return provider
    if (usage_type or "").strip().upper() == "CDN":
        return "Other-CDN"
    return ""


def detect_cdn_for_proxy(
    *,
    protocol: str = "",
    transport: str = "",
    transport_layer: str = "tcp",
    security: str = "",
    server_host: str = "",
    resolved_ip: str = "",
    exit_ipv4: str = "",
    sni: str = "",
    host_header: str = "",
    is_cloudflare: bool = False,
    scan_route: str = "",
    dpi_profile: str = "",
    ip_isp: str = "",
    ip_usage_type: str = "",
) -> CdnClassification:
    """
    تشخیص دقیق و چندلایه اینکه آیا یک پراکسی از نوع CDN است و دقیقاً چه نوع CDNی دارد:
    - گارد ضد خطای کاذب: کانفیگ‌های REALITY (که SNI جعلی دارند) و WireGuard/AmneziaWG هرگز CDN تلقی نمی‌شوند.
    - اولویت تفکیک: Workers/Pages -> دامنه CDN -> IP/CIDR CDN -> مسیر CleanCF -> ISP/UsageType.
    """
    proto_l = (protocol or "").strip().lower()
    sec_l = (security or "").strip().lower()
    tl_l = (transport_layer or "tcp").strip().lower()

    # XTLS-REALITY همیشه روی سرور مستقیم است و SNI آن یک دامنه عاریتی است (هرگز CDN نیست)
    if sec_l == "reality":
        return CdnClassification(is_cdn=False, cdn_type="Direct", matched_by="none")

    # WireGuard / AmneziaWG روی رنج‌های کلودفلر در واقع WARP هستند نه CDN معکوس HTTP/WS
    if proto_l in {"wireguard", "amneziawg"} or (tl_l == "udp" and proto_l not in {"hysteria2", "tuic"}):
        return CdnClassification(is_cdn=False, cdn_type="Direct", matched_by="none")

    # ۱) بررسی پسوند دامنه (تفکیک دقیق Cloudflare-Workers / Cloudflare-Pages / Fastly / CloudFront / ...)
    dom_cdn = detect_cdn_by_domain(sni, host_header, server_host)
    if dom_cdn:
        return CdnClassification(is_cdn=True, cdn_type=dom_cdn, matched_by="domain")

    # ۲) بررسی مسیر CleanCF یا پرچم صریح کلودفلر
    if scan_route == ScanRoute.IRAN_CLEAN_CF.value or (dpi_profile or "").startswith("clean_cf:"):
        return CdnClassification(is_cdn=True, cdn_type="Cloudflare", matched_by="route")

    # ۳) بررسی رنج رسمی IPv4/IPv6 روی resolved_ip، server_host و exit_ipv4
    for cand_ip in (resolved_ip, server_host, exit_ipv4):
        ip_cdn = detect_cdn_by_ip(cand_ip)
        if ip_cdn:
            return CdnClassification(is_cdn=True, cdn_type=ip_cdn, matched_by="ip")

    if is_cloudflare:
        return CdnClassification(is_cdn=True, cdn_type="Cloudflare", matched_by="ip")

    # ۴) بررسی نام ISP و UsageType حاصل از تحلیل‌گر ۴ سرویسه IP
    isp_cdn = detect_cdn_by_isp(ip_isp, ip_usage_type)
    if isp_cdn:
        return CdnClassification(
            is_cdn=True,
            cdn_type=isp_cdn,
            matched_by="usage_type" if isp_cdn == "Other-CDN" else "isp",
        )

    return CdnClassification(is_cdn=False, cdn_type="Direct", matched_by="none")


def is_cloudflare_proxy_record(rec: ProxyRecord) -> bool:
    """بررسی اینکه آیا این ProxyRecord کلودفلری است (IP کلودفلر، Workers/Pages یا پرچم is_cloudflare)."""
    if rec.security == "reality":
        return False
    if rec.protocol in {"wireguard", "amneziawg"} or rec.transport_layer == TransportLayer.UDP:
        return False
    if rec.is_cloudflare:
        return True
    dom_cdn = detect_cdn_by_domain(rec.sni, rec.host_header, rec.server_host)
    if dom_cdn.startswith("Cloudflare"):
        return True
    if is_cloudflare_ip(rec.resolved_ip) or is_cloudflare_ip(rec.server_host):
        return True
    return False


def is_cloudflare_clean_ip_eligible(rec: ProxyRecord) -> bool:
    """بررسی صلاحیت کامل یک پراکسی کلودفلری برای اسکن مستقیم با آی‌پی تمیز کلودفلر."""
    return (
        is_cloudflare_proxy_record(rec)
        and rec.protocol in CF_CLEAN_ELIGIBLE_PROTOCOLS
        and rec.transport in CF_CLEAN_ELIGIBLE_TRANSPORTS
        and rec.security != "reality"
    )


def annotate_cdn_on_proxy_record(rec: ProxyRecord) -> CdnClassification:
    """برچسب‌گذاری is_cdn و cdn_type (و is_cloudflare) روی ProxyRecord."""
    cls = detect_cdn_for_proxy(
        protocol=rec.protocol,
        transport=rec.transport,
        transport_layer=rec.transport_layer.value,
        security=rec.security,
        server_host=rec.server_host,
        resolved_ip=rec.resolved_ip,
        sni=rec.sni,
        host_header=rec.host_header,
        is_cloudflare=rec.is_cloudflare,
        dpi_profile=rec.dpi_profile,
    )
    rec.is_cdn = cls.is_cdn
    rec.cdn_type = cls.cdn_type
    if cls.cdn_type.startswith("Cloudflare"):
        rec.is_cloudflare = True
    return cls


def annotate_cdn_on_healthy(rec: HealthyProxyRecord) -> CdnClassification:
    """برچسب‌گذاری دقیق is_cdn و cdn_type روی HealthyProxyRecord (قابل اجرا در زمان کشف و پس از IP Intelligence)."""
    cls = detect_cdn_for_proxy(
        protocol=rec.protocol,
        transport=rec.transport,
        transport_layer=rec.transport_layer,
        security=rec.security,
        server_host=rec.server_host,
        resolved_ip=rec.resolved_ip,
        exit_ipv4=rec.exit_ipv4,
        sni=rec.sni,
        host_header=rec.host_header,
        is_cloudflare=rec.is_cloudflare,
        scan_route=rec.scan_route,
        dpi_profile=rec.dpi_profile,
        ip_isp=rec.ip_isp,
        ip_usage_type=rec.ip_usage_type,
    )
    rec.is_cdn = cls.is_cdn
    rec.cdn_type = cls.cdn_type
    if cls.cdn_type.startswith("Cloudflare"):
        rec.is_cloudflare = True
    return cls


def format_cdn_tag(is_cdn: bool, cdn_type: str) -> str:
    """تولید تگ خوانا و استاندارد برای Remark و نمایش در خروجی‌ها (مثلاً [CDN:Cloudflare-Workers] یا [Direct])."""
    if is_cdn and cdn_type and cdn_type != "Direct":
        return f"[CDN:{cdn_type}]"
    return "[Direct]"


def apply_clean_cf_ip_to_records(
    records: list[ProxyRecord],
    clean_cf_endpoints: list[CleanCfEndpoint],
    *,
    counter_box: list[int] | None = None,
) -> int:
    """
    تزریق مستقیم آی‌پی تمیز کلودفلر روی تمام پراکسی‌های کلودفلری پیش از مرحله TCP/لایه ۱ (v84):
    - به‌جای اتلاف تایم‌اوت روی IPهای فیلترشده کلودفلر، از همان ابتدا همه نودهای کلودفلری با آی‌پی تمیز اسکن می‌شوند.
    - SNI و هدر Host اصلی حفظ شده و لینک آماده استفاده در revived_uri تولید می‌شود.
    خروجی: تعداد پراکسی‌های کلودفلری تنظیم‌شده با آی‌پی تمیز.
    """
    if not records or not clean_cf_endpoints:
        return 0
    n_clean = len(clean_cf_endpoints)
    applied = 0
    idx_ref = counter_box if counter_box is not None else [0]

    for rec in records:
        annotate_cdn_on_proxy_record(rec)
        if not is_cloudflare_clean_ip_eligible(rec):
            continue
        if rec.runtime_address_override is not None:
            continue
        ep = clean_cf_endpoints[idx_ref[0] % n_clean]
        idx_ref[0] += 1
        use_port = ep.port if rec.security == "tls" else None
        rec.is_cloudflare = True
        rec.is_cdn = True
        if not rec.cdn_type or rec.cdn_type == "Direct":
            rec.cdn_type = "Cloudflare"
        rec.runtime_address_override = (ep.ip, use_port)
        rec.revived_uri = build_revived_uri(rec.raw_uri, ep.ip, new_port=use_port)
        rec.dpi_profile = f"clean_cf:{ep.ip}:{use_port or rec.server_port}"
        applied += 1
    return applied
