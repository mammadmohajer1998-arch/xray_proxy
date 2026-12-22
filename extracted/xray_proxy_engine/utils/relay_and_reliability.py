from __future__ import annotations

import ipaddress
from models.schemas import HealthyProxyRecord
from utils.country_meta import country_code_to_flag

# رنج‌های شناخته‌شده دیتاسنترهای بزرگ ایران جهت تشخیص سریع و بدون نیاز به API نودهای تانل IR->Foreign
_IRAN_COMMON_PREFIXES: tuple[str, ...] = (
    "5.160.", "5.200.", "5.201.", "5.202.", "5.253.",
    "37.152.", "37.32.", "78.157.", "79.127.", "80.191.",
    "85.185.", "87.107.", "89.165.", "91.98.", "91.99.",
    "94.182.", "94.183.", "185.110.", "185.141.", "185.143.",
    "185.204.", "185.231.", "185.235.", "185.252.", "185.4.",
    "185.51.", "185.55.", "185.8.", "185.81.", "185.94.",
    "194.5.", "217.218.", "217.219.",
)


def infer_entry_country_hint(server_host: str, resolved_ip: str = "", remark: str = "") -> str:
    """تشخیص سبک و سریع کشور سرور ورودی (به‌ویژه سرورهای تانل ایران) بدون مصرف سهمیه API."""
    host_l = (server_host or "").strip().lower()
    if host_l.endswith(".ir"):
        return "IR"
    ip_s = (resolved_ip or server_host or "").strip()
    try:
        ip_obj = ipaddress.ip_address(ip_s)
        if ip_obj.version == 4 and ip_s.startswith(_IRAN_COMMON_PREFIXES):
            return "IR"
    except ValueError:
        pass
    rm_u = (remark or "").upper()
    if any(tok in rm_u for tok in ("🇮🇷", "IRAN-TUNNEL", "IR-TUNNEL", "IR→", "IR->")):
        return "IR"
    return ""


def detect_relay_status(
    rec: HealthyProxyRecord,
    *,
    entry_country_override: str = "",
) -> tuple[bool, str, str]:
    """
    تشخیص نودهای تانل‌شده / Relay:
    - اگر سرور ورودی و IP خروجی متفاوت باشند و کشور ورودی با کشور خروج فرق کند (به‌ویژه `IR -> DE/NL`) -> `is_relay=True`
    - یا اگر سرور ورودی یک IPv4 واقعی غیر-Cloudflare باشد که در ساب‌نت `/16` متفاوت از `exit_ipv4` قرار دارد -> تانل/رله.
    خروجی: (is_relay, entry_country, relay_badge)
    """
    exit_cc = (rec.country_code or "").strip().upper()
    entry_cc = (entry_country_override or rec.entry_country or infer_entry_country_hint(rec.server_host, rec.resolved_ip, rec.remark)).strip().upper()

    if entry_cc and exit_cc and entry_cc != exit_cc:
        flg_in = country_code_to_flag(entry_cc)
        flg_out = country_code_to_flag(exit_cc)
        badge = f"{flg_in}{entry_cc}→{flg_out}{exit_cc}".strip()
        return True, entry_cc, badge

    # اگر هر دو IPv4 معتبر و غیرکلودفلر هستند و /16 آن‌ها متفاوت است، نود رله/تانل محسوب می‌شود
    if not rec.is_cloudflare:
        in_ip = (rec.resolved_ip or rec.server_host or "").strip()
        out_ip = (rec.exit_ipv4 or "").strip()
        if in_ip and out_ip and in_ip != out_ip and out_ip != "204_ok_ip_blocked":
            try:
                ip_a = ipaddress.ip_address(in_ip)
                ip_b = ipaddress.ip_address(out_ip)
                if ip_a.version == 4 and ip_b.version == 4:
                    if in_ip.split(".")[:2] != out_ip.split(".")[:2]:
                        badge = f"Relay→{exit_cc}" if exit_cc else "Relay"
                        return True, entry_cc, badge
            except ValueError:
                pass

    return False, entry_cc, ""


def annotate_relay_records(records: list[HealthyProxyRecord]) -> int:
    """به‌روزرسانی فیلدهای `entry_country` و `is_relay` روی کل لیست پراکسی‌های سالم."""
    relay_cnt = 0
    for h in records:
        is_rel, en_cc, _ = detect_relay_status(h)
        h.is_relay = is_rel
        if en_cc:
            h.entry_country = en_cc
        if is_rel:
            relay_cnt += 1
    return relay_cnt


def deduplicate_by_exit_ip(records: list[HealthyProxyRecord]) -> list[HealthyProxyRecord]:
    """
    حذف تکراری هوشمند بر اساس `exit_ipv4` (نگهداری فقط بهترین و سریع‌ترین نود به ازای هر IP خروجی یکتا):
    - نودهای بدون `exit_ipv4` واقعی حفظ می‌شوند تا داده‌ای از دست نرود.
    """
    out: list[HealthyProxyRecord] = []
    seen_ips: set[str] = set()
    for h in records:
        ip_k = (h.exit_ipv4 or "").strip()
        if ip_k and ip_k != "204_ok_ip_blocked":
            if ip_k in seen_ips:
                continue
            seen_ips.add(ip_k)
        out.append(h)
    return out

