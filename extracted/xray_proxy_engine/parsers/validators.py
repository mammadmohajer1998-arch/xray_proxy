from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote

from utils import json_compat as orjson

from models.schemas import CoreEngine, TransportLayer
from parsers.normalizer import safe_b64decode

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_ALLOWED_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?$")

# پروتکل‌ها و ترنسپورت‌هایی که روی UDP/QUIC کار می‌کنند و نباید وارد tcp_precheck شوند
UDP_PROTOCOLS: frozenset[str] = frozenset({"wireguard", "amneziawg", "hysteria2", "tuic", "juicity"})
UDP_TRANSPORTS: frozenset[str] = frozenset({"quic", "kcp", "mkcp", "udp", "hysteria"})

# پروتکل‌هایی که فقط در sing-box پشتیبانی کامل دارند
SINGBOX_ONLY_PROTOCOLS: frozenset[str] = frozenset({"tuic", "anytls", "naive", "socks4", "shadowtls", "juicity", "mieru", "ssh"})

# ترنسپورت‌های حذف‌شده از Xray-core v26 (در حالت دوهسته‌ای http به sing-box روت می‌شود)
DEPRECATED_XRAY_V26_TRANSPORTS: frozenset[str] = frozenset({"quic", "http"})

# فهرست مجاز ترنسپورت‌ها و امنیت برای پروتکل‌های V2Ray (رفع M-12 و H-07)
ALLOWED_V2RAY_TRANSPORTS: frozenset[str] = frozenset({"tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "http", "quic"})
REALITY_ALLOWED_TRANSPORTS: frozenset[str] = frozenset({"tcp", "raw", "xhttp", "grpc"})
ALLOWED_V2RAY_SECURITIES: frozenset[str] = frozenset({"none", "tls", "reality"})
ALLOWED_VMESS_SECURITIES: frozenset[str] = frozenset({"none", "tls"})
ALLOWED_VMESS_CIPHERS: frozenset[str] = frozenset(
    {"auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "none", "zero", "aes-128-cfb"}
)

# پلاگین‌های معتبر Shadowsocks در sing-box و نگاشت نام‌های معادل (رفع M-14)
SINGBOX_ALLOWED_SS_PLUGINS: frozenset[str] = frozenset({"obfs-local", "v2ray-plugin"})
SS_PLUGIN_ALIASES: dict[str, str] = {
    "obfs-local": "obfs-local",
    "simple-obfs": "obfs-local",
    "obfs": "obfs-local",
    "v2ray-plugin": "v2ray-plugin",
}

# گزینه‌های معتبر Hysteria2 و TUIC (رفع M-18)
ALLOWED_HY2_OBFS: frozenset[str] = frozenset({"", "none", "salamander"})
ALLOWED_TUIC_CC: frozenset[str] = frozenset({"cubic", "new_reno", "bbr"})
ALLOWED_TUIC_UDP_MODES: frozenset[str] = frozenset({"native", "quic"})

# جدول مرکزی قابلیت‌های دو هسته هدف (Xray-core v26.11.9+ و sing-box 1.14+)
CORE_CAPABILITIES: dict[str, dict[str, bool]] = {
    "vless": {"xray": True, "singbox": True},
    "vmess": {"xray": True, "singbox": True},
    "trojan": {"xray": True, "singbox": True},
    "shadowsocks": {"xray": True, "singbox": True},
    "wireguard": {"xray": True, "singbox": False},
    "amneziawg": {"xray": True, "singbox": False},
    "hysteria2": {"xray": True, "singbox": True},
    "tuic": {"xray": False, "singbox": True},
    "anytls": {"xray": False, "singbox": True},
    "naive": {"xray": False, "singbox": True},
    "socks4": {"xray": False, "singbox": True},
    "socks5": {"xray": True, "singbox": True},
    "socks": {"xray": True, "singbox": True},
    "http": {"xray": True, "singbox": True},
    "https": {"xray": True, "singbox": True},
    "shadowtls": {"xray": False, "singbox": True},
    "juicity": {"xray": False, "singbox": True},
    "mieru": {"xray": False, "singbox": True},
    "ssh": {"xray": False, "singbox": True},
}

# طول دقیق بایتی کلیدهای Shadowsocks-2022
SS_2022_KEY_BYTES: dict[str, int] = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}


class ValidationError(ValueError):
    """خطای اعتبارسنجی نحوی با دسته‌بندی مشخص برای جدول parse_errors."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.message = message


def parse_strict_json_object_param(raw: str, category: str, param_name: str) -> dict | None:
    """
    پارس سخت‌گیرانه پارامترهای JSON مانند fm/finalmask و extra (رفع M-08 و P-21):
    - رشته خالی -> None
    - مقدار غیرخالی نامعتبر یا غیر-Object -> ValidationError صریح (بدون حذف بی‌صدا)
    """
    if not raw or not raw.strip():
        return None
    text = unquote(raw).strip()
    if not text:
        return None
    try:
        obj = orjson.loads(text)
    except Exception as exc:
        raise ValidationError(category, f"Malformed JSON in '{param_name}': {exc}") from exc
    if not isinstance(obj, dict) or not obj:
        raise ValidationError(category, f"Parameter '{param_name}' must be a non-empty JSON object")
    return obj


def validate_host_and_port(host: str | None, port: int | str | None) -> tuple[str, int]:
    """بررسی صحت آدرس سرور (با پشتیبانی نرمال‌سازی IDNA) و پورت و حذف آدرس‌های خصوصی/لوپ‌بک."""
    if not host:
        raise ValidationError("missing_host", "Server host is empty")

    clean_host = host.strip().strip("[]").rstrip(".").lower()
    if not clean_host or clean_host in {"localhost", "0.0.0.0", "::", "::1"}:
        raise ValidationError("private_or_loopback_host", f"Invalid local host: {clean_host}")

    try:
        port_int = int(str(port).strip())
    except (ValueError, TypeError):
        raise ValidationError("invalid_port", f"Non-numeric port: {port!r}")

    if not (1 <= port_int <= 65535):
        raise ValidationError("invalid_port", f"Port out of range: {port_int}")

    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(clean_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        # بررسی صریح Global بودن IP (رفع H-03: رد کردن CGNAT 100.64.0.0/10 و تمام رنج‌های غیرعمومی)
        if not ip_obj.is_global or ip_obj.is_multicast:
            raise ValidationError("private_or_loopback_host", f"Non-routable/non-global IP: {clean_host}")
    else:
        # پشتیبانی از دامنه‌های بین‌المللی (IDN) پیش از اعتبارسنجی ASCII
        if not clean_host.isascii():
            try:
                clean_host = clean_host.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ValidationError("invalid_host", f"Invalid IDN hostname: {host!r}") from exc

        if len(clean_host) > 253 or "." not in clean_host or not _DOMAIN_ALLOWED_RE.match(clean_host):
            raise ValidationError("invalid_host", f"Malformed hostname: {clean_host}")
        labels = clean_host.split(".")
        if any(not lb or len(lb) > 63 or not _DOMAIN_LABEL_RE.match(lb) for lb in labels):
            raise ValidationError("invalid_host", f"Invalid domain label in hostname: {clean_host}")
        if clean_host.endswith(".local") or clean_host.endswith(".internal"):
            raise ValidationError("private_or_loopback_host", f"Local domain: {clean_host}")

    return clean_host, port_int


def validate_transport_and_security(protocol: str, transport: str, security: str) -> None:
    """اعتبارسنجی مقادیر مجاز Transport و Security برای پروتکل‌های V2Ray (رفع M-12)."""
    if transport not in ALLOWED_V2RAY_TRANSPORTS:
        raise ValidationError(
            "invalid_transport",
            f"Unsupported transport '{transport}' for protocol '{protocol}'",
        )
    allowed_sec = ALLOWED_VMESS_SECURITIES if protocol == "vmess" else ALLOWED_V2RAY_SECURITIES
    if security not in allowed_sec:
        raise ValidationError(
            "invalid_security",
            f"Unsupported security '{security}' for protocol '{protocol}'",
        )


def validate_reality_params(public_key: str, short_id: str, transport: str | None = None) -> None:
    """اعتبارسنجی دقیق REALITY (طول ۳۲ بایت کلید pbk، طول زوج هگز shortId و ترکیب مجاز Transport | رفع H-07)."""
    if transport is not None and transport not in REALITY_ALLOWED_TRANSPORTS:
        raise ValidationError(
            "invalid_reality_transport",
            f"REALITY only supports tcp/raw, xhttp, or grpc transport, got: {transport!r}",
        )
    if not public_key:
        raise ValidationError("invalid_reality_pbk", "Missing REALITY publicKey (pbk)")
    try:
        raw_pbk = safe_b64decode(public_key)
    except Exception:
        raise ValidationError("invalid_reality_pbk", "Malformed Base64 REALITY publicKey (pbk)")
    if len(raw_pbk) != 32:
        raise ValidationError(
            "invalid_reality_pbk",
            f"REALITY publicKey must decode to 32 bytes, got {len(raw_pbk)}",
        )
    if short_id:
        if len(short_id) > 16 or (len(short_id) % 2 != 0) or not _HEX_RE.match(short_id):
            raise ValidationError(
                "invalid_reality_sid",
                f"REALITY shortId must be even-length hex <= 16 chars, got: {short_id!r}",
            )


def validate_vless_flow(flow: str, security: str, transport: str) -> None:
    """جلوگیری از کرش Xray روی ترکیب نامعتبر flow=xtls-rprx-vision با WS/gRPC یا بدون TLS/REALITY."""
    fl = (flow or "").strip().lower()
    if fl and "vision" in fl:
        if security not in {"tls", "reality"} or transport not in {"tcp", "raw"}:
            raise ValidationError(
                "invalid_vless_flow",
                f"VLESS flow '{flow}' requires security=tls|reality and transport=tcp, got {security}/{transport}",
            )


def validate_ss_2022_password(method: str, password: str) -> None:
    """پیش‌اعتبارسنجی طول دقیق بایتی کلیدهای SS-2022 (پشتیبانی از کلید تکی و چندکاربره key1:key2)."""
    expected_len = SS_2022_KEY_BYTES.get(method.lower())
    if expected_len is None:
        return
    parts = [p.strip() for p in password.split(":") if p.strip()]
    if not parts:
        raise ValidationError("invalid_ss2022_key", f"Empty key for {method}")
    for part in parts:
        try:
            decoded = safe_b64decode(part)
        except Exception:
            raise ValidationError("invalid_ss2022_key", f"Invalid Base64 key for {method}")
        if len(decoded) != expected_len:
            raise ValidationError(
                "invalid_ss2022_key",
                f"{method} requires {expected_len}-byte Base64 key(s), got {len(decoded)} bytes",
            )


def determine_transport_layer(protocol: str, transport: str) -> TransportLayer:
    """تعیین لایه انتقال (TCP یا UDP) جهت Bypass هوشمند در مرحله tcp_precheck."""
    if protocol in UDP_PROTOCOLS or transport in UDP_TRANSPORTS:
        return TransportLayer.UDP
    return TransportLayer.TCP


def select_core_engine(
    protocol: str,
    security: str,
    allow_insecure: bool,
    transport: str,
    has_finalmask: bool,
    enable_dual_core: bool,
    force_core: CoreEngine | None = None,
    encryption: str = "none",
    has_plugin: bool = False,
) -> CoreEngine:
    """
    مسیریابی هوشمند و سازگار با جدول قابلیت‌ها بین Xray-core v26+ و sing-box 1.14+
    (رفع C-01، BUG-C4، M-14، M-16، M-17 و M-19).
    """
    proto = protocol.lower()
    has_vless_enc = proto == "vless" and bool(encryption) and encryption.strip().lower() != "none"

    # رفع M-17: کنترل ترنسپورت‌های منسوخ مستقل از وجود FinalMask (FinalMask نمی‌تواند محدودیت Transport را دور بزند)
    if proto in {"vless", "vmess", "trojan"} and transport in DEPRECATED_XRAY_V26_TRANSPORTS:
        if transport == "quic":
            raise ValidationError(
                "deprecated_transport_quic",
                "Legacy V2Ray QUIC transport was removed from Xray-core v26 and sing-box 1.13+",
            )
        if has_finalmask:
            raise ValidationError(
                "incompatible_transport_finalmask",
                "Legacy HTTP/2 (h2) transport requires sing-box and cannot be combined with Xray FinalMask",
            )
        if force_core == CoreEngine.XRAY:
            raise ValidationError(
                "deprecated_transport_h2",
                "Legacy HTTP/2 (h2) transport was removed from Xray-core v26 and cannot use force_core=xray",
            )
        if not enable_dual_core and force_core != CoreEngine.SINGBOX:
            raise ValidationError(
                "deprecated_transport_h2",
                "Legacy HTTP/2 (h2) transport was removed from Xray-core v26 (enable dual-core for sing-box)",
            )
        return CoreEngine.SINGBOX

    # رفع M-19: تطبیق اجباری force_core با جدول قابلیت‌های واقعی هر هسته
    if force_core is not None:
        caps = CORE_CAPABILITIES.get(proto)
        if force_core == CoreEngine.XRAY:
            if (caps is not None and not caps["xray"]) or proto in SINGBOX_ONLY_PROTOCOLS:
                raise ValidationError(
                    "incompatible_forced_core",
                    f"Protocol '{proto}' is not supported by Xray (requires sing-box)",
                )
            if has_plugin:
                raise ValidationError(
                    "unsupported_ss_plugin",
                    "Shadowsocks plugin is not supported by Xray (requires sing-box)",
                )
        elif force_core == CoreEngine.SINGBOX:
            if caps is not None and not caps["singbox"]:
                raise ValidationError(
                    "incompatible_forced_core",
                    f"Protocol '{proto}' is not supported by sing-box outbound builder",
                )
            if has_finalmask or has_vless_enc or security == "reality" or transport in {"xhttp", "kcp"}:
                raise ValidationError(
                    "incompatible_forced_core",
                    f"Feature (finalmask={has_finalmask}, security={security}, transport={transport}, encryption={encryption}) requires Xray-core (REALITY X25519MLKEM768)",
                )
        return force_core

    if proto in SINGBOX_ONLY_PROTOCOLS:
        if not enable_dual_core:
            raise ValidationError(
                "unsupported_by_xray",
                f"Protocol '{proto}' requires sing-box (dual-core is disabled)",
            )
        return CoreEngine.SINGBOX

    # رفع M-14: Shadowsocks دارای Plugin فقط روی sing-box پشتیبانی می‌شود (عدم حذف بی‌صدا)
    if proto == "shadowsocks" and has_plugin:
        if not enable_dual_core:
            raise ValidationError(
                "unsupported_ss_plugin",
                "Shadowsocks plugin requires sing-box (dual-core is disabled)",
            )
        return CoreEngine.SINGBOX

    # رفع C-01: پروتکل Hysteria2 ذاتاً روی QUIC بومی کار می‌کند و نباید با V2Ray legacy QUIC اشتباه شود
    if proto == "hysteria2":
        if has_finalmask or not enable_dual_core:
            return CoreEngine.XRAY
        return CoreEngine.SINGBOX

    # رفع BUG-C4: کانفیگ‌های VLESS Encryption (encryption != 'none') فقط در Xray پشتیبانی می‌شوند
    if has_vless_enc:
        return CoreEngine.XRAY

    if proto in {"wireguard", "amneziawg"} or security == "reality" or transport in {"xhttp", "kcp"} or has_finalmask:
        return CoreEngine.XRAY

    if enable_dual_core and security == "tls" and allow_insecure and proto in {"vless", "vmess", "trojan", "http", "https"}:
        return CoreEngine.SINGBOX

    return CoreEngine.XRAY
