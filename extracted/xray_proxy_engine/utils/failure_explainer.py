from __future__ import annotations


def explain_scan_failure(
    failure_stage: str,
    triage_reason: str,
    last_error: str,
    scan_route: str = "Iran",
) -> str:
    """تولید علت روشن و خوانا برای هر خطای اسکن جهت ثبت در ستون failure_cause دیتابیس."""
    stage = (failure_stage or "").lower()
    reason = (triage_reason or "").lower()
    err = (last_error or "").lower()
    route_txt = "مسیر مستقیم (Iran)" if scan_route == "Iran" else "مسیر پراکسی بالادستی (Proxy)"

    if stage == "dns" or "nxdomain" in reason:
        return "دامنه سرور وجود ندارد یا منقضی شده است (NXDOMAIN)"

    if "subnet_24_quarantined" in reason or "subnet_24_quarantined" in err:
        return f"رنج ساب‌نت /24 این سرور روی اینترنت شما سیاه‌چاله/فیلتر است (قرنطینه سریع برای جلوگیری از تایم‌اوت تکراری - {route_txt})"

    if "dpi_post_handshake_cut" in reason or "dpi_post_handshake_cut" in err:
        return "اتصال پس از هندشیک و ارسال داده توسط DPI قطع یا محدود شد (تست ضدقطع 64KB ناموفق)"

    if stage == "tcp_precheck":
        if "refused" in err:
            return f"پورت سرور بسته است و اتصال TCP را رد کرد (Connection Refused - {route_txt})"
        if "unreachable" in err:
            return f"مسیر شبکه به آی‌پی سرور در دسترس نیست (Unreachable - {route_txt})"
        if "timeout" in err:
            return f"سرور به اتصال TCP پاسخ نداد؛ خاموش است یا فیلتر شده (TCP Timeout - {route_txt})"
        return f"خطای اتصال در مرحله پیش‌چک TCP ({route_txt})"

    if stage == "poison_config" or "config_rejected" in reason:
        return "کانفیگ دارای خطای ساختاری یا پارامتر ناسازگار است و توسط هسته رد شد"

    if "host_ip_leak" in reason or "host_ip_leak" in err:
        return "نشت آی‌پی سیستم میزبان/پراکسی بالادستی؛ ترافیک از سرور هدف عبور نکرد (host_ip_leak)"

    if stage == "cert_error" or "tls_error" in err or "allowinsecure" in err or "cert" in reason:
        return f"خطای گواهی TLS یا مشکل allowInsecure ({route_txt})"

    if "singbox_binary_not_found" in reason:
        return "فایل اجرایی sing-box برای پشتیبانی از این پروتکل در پوشه bin وجود ندارد"

    if "xray_binary_not_found" in reason:
        return "فایل اجرایی xray در پوشه bin وجود ندارد"

    if "proxy_auth_failed" in err or "http_407" in err:
        return "خطای احراز هویت داخلی هسته (HTTP 407)"

    if "http_502" in err or "proxy_connect_502" in err:
        return f"سرور پراکسی تانل را رد کرد یا کلید/UUID نامعتبر است (HTTP 502 - {route_txt})"

    if "http_400" in err or "http_404" in err:
        return f"مسیر یا هدر ترنسپورت (WS/XHTTP/gRPC) با سرور مطابقت ندارد ({last_error})"

    if "http_403" in err or "http_429" in err or "http_503" in err:
        return f"آی‌پی خروجی پراکسی توسط سایت‌های تست مسدود یا محدود شده و پاسخ 204 هم نداد ({last_error})"

    if "connection_reset" in err or "broken_pipe" in err or err == "eof":
        return f"اتصال پس از هندشیک توسط سرور یا DPI قطع شد ({last_error} - {route_txt})"

    if "timeout" in err or "timeout" in reason or stage == "rescue_timeout":
        return f"تایم‌اوت در عبور ترافیک اینترنت حتی پس از فاز نجات ({route_txt})"

    if "win_socket_congestion" in err or "local_congestion" in reason:
        return "ازدحام سوکت محلی ویندوز هنگام تست (پورت/بافر سیستم پر شد)"

    if "untested_after_stall" in reason:
        return f"پراکسی به دلیل توقف مکرر دسته در Stall Watchdog فرصت تست پیدا نکرد ({route_txt})"

    if "batch_watchdog_timeout" in reason or "stuck_transport_watchdog" in err:
        return f"پروسه هسته روی یک ترنسپورت معلق قفل شد و توسط Batch Watchdog قطع گردید ({route_txt})"

    if "outbound_build_error" in reason:
        return f"خطا در بازخوانی یا ساخت Outbound این رکورد ({last_error})"

    if "core_start_failed" in reason or stage == "core_error":
        return "خطا در راه‌اندازی پروسه هسته برای این دسته کانفیگ"

    if stage == "upstream_failed":
        return f"پراکسی هم در مسیر مستقیم ایران و هم از طریق پراکسی بالادستی (Proxy) ناموفق بود ({last_error or reason})"

    return f"عدم موفقیت در تست اتصال ({reason or last_error or stage})"


def explain_parse_error(category: str, message: str) -> str:
    """تولید علت خوانا برای خطاهای تبدیل در جدول parse_errors."""
    cat = (category or "").lower()
    mapping = {
        "unsupported_protocol": "پروتکل ناشناخته یا پشتیبانی‌نشده در خط ورودی",
        "unsupported_by_xray": "پروتکل نیازمند sing-box است (حالت دوهسته‌ای غیرفعال بوده)",
        "missing_host": "آدرس هاست/سرور در لینک پراکسی خالی است",
        "private_or_loopback_host": "آدرس سرور محلی یا خصوصی است و در اینترنت عمومی قابل دسترس نیست",
        "invalid_host": "فرمت نام دامنه یا آی‌پی سرور نامعتبر است",
        "invalid_port": "شماره پورت نامعتبر یا خارج از بازه 1 تا 65535 است",
        "missing_uuid": "شناسه UUID در لینک VLESS/VMess خالی است",
        "missing_password": "رمز عبور در لینک Trojan/AnyTLS خالی است",
        "invalid_reality_pbk": "کلید عمومی REALITY (pbk) نامعتبر یا کوتاه‌تر از ۳۲ بایت است",
        "invalid_reality_sid": "شناسه shortId در REALITY نامعتبر است (باید هگز با طول زوج باشد)",
        "invalid_vless_flow": "ترکیب نامعتبر flow=vision با ترنسپورت غیر-TCP یا بدون TLS/REALITY",
        "invalid_ss2022_key": "طول کلید Base64 در Shadowsocks-2022 با الگوریتم رمزنگاری مطابقت ندارد",
        "invalid_vmess_json": "خطا در دیکود Base64 یا ساختار JSON لینک VMess",
        "deprecated_transport_quic": "ترنسپورت قدیمی QUIC از نسخه‌های جدید Xray v26 و sing-box حذف شده است",
        "deprecated_transport_h2": "ترنسپورت قدیمی HTTP/2 (h2) از Xray v26 حذف شده است",
        "subscription_url_not_proxy": "لینک اشتراک (Subscription URL) است نه پراکسی HTTP/HTTPS؛ برای دانلود از --sub یا --fetch-subs استفاده کنید",
        "invalid_reality_transport": "ترکیب REALITY با این ترنسپورت نامعتبر است (فقط tcp/raw، xhttp و grpc مجاز هستند)",
        "invalid_transport": "نام ترنسپورت در لینک پراکسی ناشناخته یا پشتیبانی‌نشده است",
        "invalid_security": "نوع امنیت (security) در لینک پراکسی ناشناخته یا پشتیبانی‌نشده است",
        "invalid_finalmask_json": "مقدار پارامتر fm/finalmask یک آبجکت JSON معتبر نیست",
        "invalid_xhttp_extra_json": "مقدار پارامتر extra در XHTTP یک آبجکت JSON معتبر نیست",
        "unsupported_ss_plugin": "پلاگین Shadowsocks پشتیبانی نمی‌شود یا نیازمند sing-box است",
        "unsupported_hy2_obfs": "نوع obfs در Hysteria2 (مانند gecko) هنوز پشتیبانی نمی‌شود",
        "incompatible_forced_core": "هسته انتخابی (force_core) با این پروتکل یا ترنسپورت سازگار نیست",
        "incompatible_transport_finalmask": "ترنسپورت منسوخ HTTP/2 با FinalMask Xray سازگار نیست",
        "invalid_wg_key": "کلید خصوصی WireGuard یک کلید Base64 سی‌ودو بایتی معتبر نیست",
        "invalid_wg_pubkey": "کلید عمومی WireGuard یک کلید Base64 سی‌ودو بایتی معتبر نیست",
        "invalid_wg_address": "آدرس رابط داخلی WireGuard باید فرمت CIDR معتبر باشد",
        "invalid_wg_mtu": "مقدار MTU در WireGuard نامعتبر یا خارج از بازه مجاز است",
        "invalid_wg_reserved": "مقدار reserved در WireGuard باید دقیقاً ۳ بایت معتبر (0 تا 255) باشد",
    }
    return mapping.get(cat, f"خطای ساختاری هنگام تبدیل به JSON ({message[:120]})")
