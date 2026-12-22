from __future__ import annotations

import ipaddress

# رنج‌های رسمی IPv4 کلودفلر (https://www.cloudflare.com/ips-v4)
_CF_IPV4_CIDRS: tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

# رنج‌های رسمی IPv6 کلودفلر (https://www.cloudflare.com/ips-v6)
_CF_IPV6_CIDRS: tuple[str, ...] = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)

# پیش‌کامپایل به صورت (network_int, netmask_int) برای بررسی O(1) بدون ساخت شیء شبکه
_CF_MASKS: tuple[tuple[int, int], ...] = tuple(
    (int(net.network_address), int(net.netmask))
    for net in (ipaddress.IPv4Network(c) for c in _CF_IPV4_CIDRS)
)

_CF_V6_MASKS: tuple[tuple[int, int], ...] = tuple(
    (int(net.network_address), int(net.netmask))
    for net in (ipaddress.IPv6Network(c) for c in _CF_IPV6_CIDRS)
)


def is_cloudflare_ip(ip_str: str | None) -> bool:
    """تشخیص فوق‌سریع آفلاین IP کلودفلر (IPv4 و IPv6) بدون هیچ درخواست شبکه‌ای."""
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    ip_int = int(ip_obj)
    masks = _CF_MASKS if isinstance(ip_obj, ipaddress.IPv4Address) else _CF_V6_MASKS
    for net_int, mask_int in masks:
        if (ip_int & mask_int) == net_int:
            return True
    return False
