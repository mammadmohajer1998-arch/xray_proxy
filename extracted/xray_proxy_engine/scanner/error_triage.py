from __future__ import annotations

from models.schemas import CoreEngine, ProxyRecord, TransportLayer, TriageClass

_LOCAL_WIN_ERRORS = {10048, 10055, 10024}

RESCUABLE_ERRORS: frozenset[str] = frozenset(
    {
        "timeout",
        "connect_timeout",
        "read_timeout",
        "connection_reset",
        "eof",
        "broken_pipe",
        "os_error",
        "tunnel_tls_broken",
        "invalid_ip_response",
        "proxy_connect_503",
        "proxy_connect_504",
        "budget_exhausted",
        "hard_cap_timeout",
    }
)

# فقط شواهد قطعی مربوط به خود پراکسی/احراز هویت داخلی HARD_FAIL هستند (رفع H-2)
_HARD_ERRORS: frozenset[str] = frozenset(
    {
        "host_ip_leak",
        "proxy_auth_failed",
        "http_407",
        "proxy_connect_407",
    }
)

_CORE_SYNTHETIC_ERRORS: frozenset[str] = frozenset(
    {
        "core_http_502",
        "core_http_503",
        "proxy_connect_502",
    }
)


def classify_probe_code(
    error_code: str,
    record: ProxyRecord,
    *,
    win_error: int | None = None,
    during_congestion: bool = False,
    handshake_progressed: bool = False,
) -> tuple[TriageClass, str]:
    """
    تریاژ دقیق کد خطای کلاینت سطح پایین HTTP Proxy (نسخه v13 — رفع H-2 و A4):
    - هر کد وضعیت HTTP ناشناخته از سایت مقصد (از جمله 301/302/308/401/403/404/405/429/451/5xx)
      مشکل سایت هدف محسوب شده و به جای HARD_FAIL، به عنوان AMBIGUOUS_TIMEOUT به صف نجات می‌رود.
    - فقط 407، نشت IP میزبان، و 502/503 ساختگی فوری هسته (پس از retry بدون پیشرفت هندشیک) HARD_FAIL می‌شوند.
    """
    if win_error in _LOCAL_WIN_ERRORS or error_code.startswith(("win_socket_congestion", "posix_socket_congestion")):
        return TriageClass.LOCAL_CONGESTION, error_code

    if error_code == "host_ip_leak":
        return TriageClass.HARD_FAIL, "host_ip_leak"

    if error_code == "tunnel_tls_broken":
        return TriageClass.AMBIGUOUS_TIMEOUT, "tunnel_tls_broken"

    if (
        record.core_engine == CoreEngine.XRAY
        and record.security == "tls"
        and record.allow_insecure
        and error_code in {
            "core_http_502",
            "core_http_503",
            "http_502",
            "http_503",
            "proxy_connect_502",
            "proxy_connect_503",
            "eof",
            "connection_reset",
            "broken_pipe",
        }
    ):
        return TriageClass.CERT_FAIL, f"xray_tls_allowinsecure_suspected:{error_code}"

    if error_code in _HARD_ERRORS:
        return TriageClass.HARD_FAIL, error_code

    if error_code in _CORE_SYNTHETIC_ERRORS:
        if handshake_progressed or during_congestion or record.transport_layer == TransportLayer.UDP or record.protocol in {"wireguard", "amneziawg", "hysteria2", "tuic", "juicity"}:
            return TriageClass.AMBIGUOUS_TIMEOUT, error_code
        return TriageClass.HARD_FAIL, error_code

    # رفع H-2: هر کد HTTP غیرمنتظره از سرور مقصد (3xx/4xx/5xx به جز 407 و 502 محلی) -> قابل بازتست روی هدف دیگر
    if error_code.startswith("http_") or error_code.startswith("proxy_connect_"):
        return TriageClass.AMBIGUOUS_TIMEOUT, error_code

    if error_code in RESCUABLE_ERRORS:
        return TriageClass.AMBIGUOUS_TIMEOUT, error_code

    if during_congestion:
        return TriageClass.AMBIGUOUS_TIMEOUT, f"congestion:{error_code}"

    if record.transport_layer == TransportLayer.UDP or record.protocol in {"wireguard", "amneziawg", "hysteria2", "tuic", "juicity"}:
        return TriageClass.AMBIGUOUS_TIMEOUT, f"udp_retryable:{error_code}"

    return TriageClass.HARD_FAIL, error_code
