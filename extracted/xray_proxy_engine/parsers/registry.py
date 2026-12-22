from __future__ import annotations

from collections.abc import Callable

from models.schemas import CoreEngine, ProxyRecord
from parsers.extra_protocols import parse_amneziawg, parse_juicity, parse_mieru, parse_shadowtls, parse_ssh_proxy
from parsers.normalizer import clean_raw_line, detect_scheme
from parsers.trojan_ss import parse_shadowsocks, parse_trojan
from parsers.udp_and_misc import (
    parse_anytls,
    parse_http_proxy,
    parse_hysteria2,
    parse_naive,
    parse_socks,
    parse_tuic,
    parse_wireguard,
)
from parsers.validators import ValidationError
from parsers.vless_vmess import parse_vless, parse_vmess

ParserFn = Callable[[str, str, bool, CoreEngine | None], tuple[ProxyRecord, dict]]

_PROTOCOL_REGISTRY: dict[str, ParserFn] = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "trojan": parse_trojan,
    "ss": parse_shadowsocks,
    "wireguard": parse_wireguard,
    "wg": parse_wireguard,
    "hysteria2": parse_hysteria2,
    "hy2": parse_hysteria2,
    "tuic": parse_tuic,
    "anytls": parse_anytls,
    "naive": parse_naive,
    "naive+https": parse_naive,
    "naive+quic": parse_naive,
    "http2": parse_naive,
    "socks": parse_socks,
    "socks4": parse_socks,
    "socks5": parse_socks,
    "socks5h": parse_socks,
    "http": parse_http_proxy,
    "https": parse_http_proxy,
    "shadowtls": parse_shadowtls,
    "juicity": parse_juicity,
    "mieru": parse_mieru,
    "ssh": parse_ssh_proxy,
    "awg": parse_amneziawg,
    "amneziawg": parse_amneziawg,
}


def parse_uri(
    raw_line: str,
    json_filename: str = "all_proxies.json",
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    """نقطه ورود واحد برای تبدیل هر لینک پراکسی به ProxyRecord + دیکشنری Outbound."""
    uri = clean_raw_line(raw_line)
    if not uri:
        raise ValidationError("empty_line", "Line is empty")

    scheme = detect_scheme(uri)
    parser = _PROTOCOL_REGISTRY.get(scheme)
    if parser is None:
        raise ValidationError("unsupported_protocol", f"Unsupported or unknown scheme: {scheme}")

    if "\x00" in uri:
        raise ValidationError("invalid_url", "URI contains null byte")

    try:
        return parser(uri, json_filename, enable_dual_core, force_core)
    except ValidationError:
        raise
    except ValueError as exc:
        # رفع P-04: تبدیل ValueError خام urlsplit/parsed.port (IPv6 یا پورت خراب) به ValidationError ساختاریافته
        msg = str(exc)
        cat = "invalid_port" if "port" in msg.lower() else "invalid_url"
        raise ValidationError(cat, msg) from exc
