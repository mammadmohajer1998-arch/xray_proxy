from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from config import AppConfig


@dataclass(frozen=True, slots=True)
class ConfigFieldSpec:
    """تعریف واحد برای هر تنظیم پیشرفته AppConfig جهت نمایش در وب‌پنل، ذخیره در SettingsStore و اعمال در main._build_config."""

    key: str            # نام دقیق فیلد در AppConfig (و کلید در settings)
    group: str          # شناسه گروه آکاردئونی در وب‌پنل
    label: str          # برچسب خوانای فارسی
    kind: str           # bool | int | float | str | path | csv_tuple
    min_val: float | None = None
    max_val: float | None = None
    step: float | None = None
    hint: str = ""


ADVANCED_CONFIG_GROUPS: tuple[tuple[str, str], ...] = (
    ("streaming_parse", "⚡ پارس موازی، Streaming و CleanCF"),
    ("dns_doh", "🌐 تنظیمات دقیق DNS و DoH"),
    ("tcp_precheck", "🔌 پیش‌چک TCP، نجات TCP و قرنطینه /24"),
    ("cores_go", "⚙️ هسته‌های Xray/sing-box، پورت‌ها و Go Runtime"),
    ("aimd_probe", "🚀 کنترل‌گر AIMD، پروب، نجات و Warm Ping"),
    ("dpi_speed", "🛡️ تست ضدقطع ۶۴KB، بنچمارک و پایداری"),
    ("upstream_ip", "🧭 پارامترهای پراکسی بالادستی و کیفیت IP"),
    ("sqlite_paths", "🗄️ بهینه‌سازی SQLite و مسیر تمام فایل‌های خروجی"),
)


ADVANCED_CONFIG_SPECS: tuple[ConfigFieldSpec, ...] = (
    # --- 1) streaming_parse ---
    ConfigFieldSpec("parse_workers", "streaming_parse", "تعداد Worker پارس موازی", "int", 1, 60, 1, "روی ویندوز حداکثر ۶۰، روی اندروید ۱ توصیه می‌شود"),
    ConfigFieldSpec("parse_chunk_size", "streaming_parse", "اندازه هر بسته پارس (خط)", "int", 500, 50000, 500),
    ConfigFieldSpec("parse_mp_min_lines", "streaming_parse", "حداقل خط برای فعال‌سازی Multiprocessing", "int", 1000, 500000, 1000),
    ConfigFieldSpec("smart_history_recent_runs", "streaming_parse", "تعداد اجراهای اخیر برای Smart Order", "int", 1, 200, 1),
    ConfigFieldSpec("rescan_last_run", "streaming_parse", "بازاسکن آخرین تست (خالی | healthy | failed | both)", "str", None, None, None, "اجرای اسکن کامل فقط روی پراکسی‌های سالم، خراب یا هر دو از آخرین اجرا در SQLite"),
    ConfigFieldSpec("rescan_run_id", "streaming_parse", "شناسه اجرای هدف بازاسکن (0 = آخرین تست)", "int", 0, 1000000, 1),
    ConfigFieldSpec("rescan_failure_stages", "streaming_parse", "فیلتر مراحل خرابی بازاسکن (جداشده با ویرگول)", "str", None, None, None, "مثلاً tcp_precheck,rescue_timeout,post_handshake_cut (خالی = همه خراب‌ها)"),
    ConfigFieldSpec("streaming_queue_maxsize", "streaming_parse", "ظرفیت صف Streaming (0=خودکار)", "int", 0, 500000, 100),
    ConfigFieldSpec("stream_min_batch_size", "streaming_parse", "حداقل اندازه دسته در Streaming", "int", 1, 100, 1),
    ConfigFieldSpec("stream_fill_max_wait_sec", "streaming_parse", "حداکثر انتظار پر شدن دسته Streaming (ثانیه)", "float", 0.1, 15.0, 0.1),
    ConfigFieldSpec("fallback_cert_pin_if_no_singbox", "streaming_parse", "پین کردن خودکار گواهی TLS در نبود sing-box", "bool"),
    ConfigFieldSpec("clean_cf_target_count", "streaming_parse", "تعداد هدف آی‌پی تمیز کلودفلر", "int", 1, 64, 1),
    ConfigFieldSpec("clean_cf_sample_size", "streaming_parse", "تعداد نمونه اسکن رنج‌های کلودفلر", "int", 10, 2000, 10),
    ConfigFieldSpec("sub_fetch_retries", "streaming_parse", "تعداد تلاش مجدد دانلود ساب روی خطای موقت", "int", 0, 5, 1),
    ConfigFieldSpec("sub_max_bytes_per_url", "streaming_parse", "سقف حجم هر ساب (بایت — ضد Zip-Bomb)", "int", 65536, 134217728, 65536),
    ConfigFieldSpec("sub_max_redirects", "streaming_parse", "حداکثر پرش Redirect لینک ساب", "int", 0, 15, 1),
    # --- 2) dns_doh ---
    ConfigFieldSpec("dns_use_upstream", "dns_doh", "عبور درخواست‌های DoH از پراکسی بالادستی", "bool"),
    ConfigFieldSpec("dns_cache_ttl_hours", "dns_doh", "سقف عمر کش DNS در SQLite (ساعت)", "float", 0.0, 168.0, 0.5),
    ConfigFieldSpec("dns_cache_min_ttl_sec", "dns_doh", "حداقل TTL کش DNS (ثانیه)", "int", 0, 86400, 30),
    ConfigFieldSpec("dns_cache_max_ttl_sec", "dns_doh", "حداکثر TTL کش DNS (ثانیه)", "int", 60, 604800, 60),
    ConfigFieldSpec("doh_workers_per_endpoint", "dns_doh", "تعداد Worker به ازای هر سرور DoH", "int", 1, 128, 1),
    ConfigFieldSpec("doh_qps_per_endpoint", "dns_doh", "سقف QPS به ازای هر سرور DoH", "int", 5, 1000, 5),
    ConfigFieldSpec("doh_timeout_sec", "dns_doh", "تایم‌اوت هر درخواست DoH (ثانیه)", "float", 0.5, 30.0, 0.5),
    ConfigFieldSpec("dns_qps_per_resolver", "dns_doh", "سقف QPS هر سرور DNS UDP", "int", 5, 1000, 5),
    ConfigFieldSpec("dns_timeout_sec", "dns_doh", "تایم‌اوت DNS UDP (ثانیه)", "float", 0.5, 20.0, 0.5),
    ConfigFieldSpec("dns_max_retries", "dns_doh", "تعداد تلاش مجدد DNS روی تایم‌اوت", "int", 0, 6, 1),
    ConfigFieldSpec("doh_endpoints", "dns_doh", "فهرست سرورهای DoH (جداشده با کاما)", "csv_tuple"),
    ConfigFieldSpec("dns_resolvers", "dns_doh", "فهرست سرورهای DNS UDP (جداشده با کاما)", "csv_tuple"),
    # --- 3) tcp_precheck ---
    ConfigFieldSpec("tcp_precheck_timeout_sec", "tcp_precheck", "تایم‌اوت پاس اول TCP (ثانیه)", "float", 0.3, 20.0, 0.1),
    ConfigFieldSpec("tcp_rescue_concurrency", "tcp_precheck", "هم‌زمانی پاس دوم نجات TCP", "int", 10, 1000, 10),
    ConfigFieldSpec("tcp_rescue_timeout_sec", "tcp_precheck", "سقف تایم‌اوت پاس دوم نجات TCP (ثانیه)", "float", 0.5, 30.0, 0.1),
    ConfigFieldSpec("tcp_rescue_min_timeout_sec", "tcp_precheck", "کف تایم‌اوت پاس دوم نجات TCP (ثانیه)", "float", 0.5, 20.0, 0.1),
    ConfigFieldSpec("tcp_rescue_p99_multiplier", "tcp_precheck", "ضریب P99 برای محاسبه تایم‌اوت نجات TCP", "float", 1.0, 5.0, 0.1),
    ConfigFieldSpec("subnet_24_timeout_threshold", "tcp_precheck", "آستانه تایم‌اوت برای قرنطینه ساب‌نت /24", "int", 2, 100, 1),
    # --- 4) cores_go ---
    ConfigFieldSpec("core_startup_timeout_sec", "cores_go", "تایم‌اوت بالا آمدن هسته (ثانیه)", "float", 2.0, 45.0, 0.5),
    ConfigFieldSpec("poison_validate_max_concurrency", "cores_go", "سقف هم‌زمانی xray -test برای ایزوله خطا", "int", 1, 32, 1),
    ConfigFieldSpec("scanner_cache_max_entries", "cores_go", "سقف کش درون‌حافظه HealthScanner", "int", 100, 1000000, 1000),
    ConfigFieldSpec("batch_watchdog_min_sec", "cores_go", "حداقل زمان Watchdog ضدقفل شدن هر دسته (ثانیه)", "float", 5.0, 180.0, 1.0),
    ConfigFieldSpec("core_port_range_start", "cores_go", "شروع رنج پورت محلی هسته‌ها", "int", 1024, 60000, 100),
    ConfigFieldSpec("core_port_range_end", "cores_go", "پایان رنج پورت محلی هسته‌ها", "int", 1025, 65500, 100),
    ConfigFieldSpec("go_gc_percent", "cores_go", "پارامتر GOGC هسته‌های Go", "str"),
    ConfigFieldSpec("go_mem_limit", "cores_go", "سقف رم هر هسته Go (GOMEMLIMIT)", "str"),
    ConfigFieldSpec("go_max_procs", "cores_go", "تعداد ترد هر هسته Go (GOMAXPROCS)", "str"),
    ConfigFieldSpec("below_normal_core_priority", "cores_go", "اولویت BELOW_NORMAL برای پروسه‌های Go (ویندوز)", "bool"),
    ConfigFieldSpec("xray_policy_handshake", "cores_go", "مهلت Handshake داخلی Xray (ثانیه)", "int", 1, 30, 1),
    ConfigFieldSpec("xray_policy_conn_idle", "cores_go", "مهلت Idle اتصال داخلی Xray (ثانیه)", "int", 2, 120, 1),
    ConfigFieldSpec("xray_policy_buffer_tcp_kb", "cores_go", "بافر TCP داخلی Xray (KB)", "int", 1, 512, 1),
    ConfigFieldSpec("xray_policy_buffer_udp_kb", "cores_go", "بافر UDP داخلی Xray (KB)", "int", 1, 512, 1),
    # --- 5) aimd_probe ---
    ConfigFieldSpec("reject_host_ip", "aimd_probe", "رد خودکار پراکسی‌های دارای نشت IP میزبان", "bool"),
    ConfigFieldSpec("host_ip_timeout_sec", "aimd_probe", "تایم‌اوت تشخیص IP عمومی میزبان (ثانیه)", "float", 0.5, 15.0, 0.5),
    ConfigFieldSpec("aimd_initial_concurrency", "aimd_probe", "هم‌زمانی اولیه AIMD پروب", "int", 10, 1500, 10),
    ConfigFieldSpec("aimd_min_concurrency", "aimd_probe", "کف هم‌زمانی AIMD پروب", "int", 4, 1000, 4),
    ConfigFieldSpec("aimd_max_concurrency", "aimd_probe", "سقف هم‌زمانی AIMD پروب", "int", 16, 2000, 10),
    ConfigFieldSpec("aimd_additive_step", "aimd_probe", "گام افزایش خطی AIMD", "int", 1, 100, 1),
    ConfigFieldSpec("aimd_multiplicative_backoff", "aimd_probe", "ضریب کاهش AIMD روی تراکم", "float", 0.25, 0.95, 0.05),
    ConfigFieldSpec("primary_probe_timeout_sec", "aimd_probe", "تایم‌اوت پروب اصلی لایه ۱ (ثانیه)", "float", 1.0, 30.0, 0.5),
    ConfigFieldSpec("rescue_timeout_sec", "aimd_probe", "تایم‌اوت لایه نجات (ثانیه)", "float", 2.0, 45.0, 0.5),
    ConfigFieldSpec("rescue_initial_concurrency", "aimd_probe", "هم‌زمانی اولیه لایه نجات", "int", 4, 500, 4),
    ConfigFieldSpec("rescue_min_concurrency", "aimd_probe", "کف هم‌زمانی لایه نجات", "int", 2, 300, 2),
    ConfigFieldSpec("rescue_max_concurrency", "aimd_probe", "سقف هم‌زمانی لایه نجات", "int", 8, 800, 8),
    ConfigFieldSpec("warm_ping_concurrency", "aimd_probe", "هم‌زمانی سنجش Warm Ping", "int", 1, 128, 1),
    ConfigFieldSpec("warm_ping_samples", "aimd_probe", "تعداد نمونه‌های میانه Warm Ping", "int", 1, 9, 1),
    ConfigFieldSpec("warm_ping_timeout_sec", "aimd_probe", "تایم‌اوت Warm Ping (ثانیه)", "float", 1.0, 30.0, 0.5),
    ConfigFieldSpec("warm_ping_stagger_ms", "aimd_probe", "میکرو-استگر Warm Ping (ms — v79)", "float", 0.0, 200.0, 5.0, "فاصله ۱۵ms بین شروع پروب‌های هم‌زمان جهت حذف نویز صف روتر"),
    ConfigFieldSpec("enable_macro_batching", "cores_runtime", "بسته‌بندی تطبیقی Macro-Batching (v79)", "bool", None, None, None, "افزایش پویای اندازه دسته در Pass 1 به ۳۲/۲۰ (۳ تا ۴ برابر Spawn کمتر؛ بازگشت فوری در صورت کانفیگ مسموم)"),
    ConfigFieldSpec("macro_batch_size_desktop", "cores_runtime", "اندازه Macro-Batch دسکتاپ (v79)", "int", 10, 80, 2),
    ConfigFieldSpec("macro_batch_size_android", "cores_runtime", "اندازه Macro-Batch اندروید ۱۶ (v79)", "int", 10, 48, 2),
    ConfigFieldSpec("enable_dynamic_tcp_p99_timeout", "tcp_precheck", "تایم‌اوت پویا P99 در Pass 1 TCP (v79)", "bool", None, None, None, "کاهش خودکار تایم‌اوت Pass 1 بر مبنای P99 زنده (Pass 2 همچنان ۵ ثانیه کامل است)"),
    ConfigFieldSpec("enable_hedged_doh", "dns_doh", "درخواست موازی Hedged DoH (v79)", "bool", None, None, None, "ارسال نسخه دوم به سرور DoH بعدی در صورت تاخیر سرور اول (کاهش ۶۰-۸۰٪ تاخیر P99 DNS)"),
    ConfigFieldSpec("hedged_doh_delay_ms", "dns_doh", "آستانه ارسال Hedged DoH (ms — v79)", "float", 50.0, 3000.0, 50.0),
    ConfigFieldSpec("enable_isp_fast_track", "aimd_probe", "میان‌بر زنده ISP Fast-Track (v79)", "bool", None, None, None, "هدایت مستقیم کلودفلر مسدود یا IP:Port تکراری به لایه ۲/۳ بدون تایم‌اوت تکراری"),
    ConfigFieldSpec("enable_saturation_oracle", "aimd_probe", "اوراکل تشخیص اشباع روتر/NAT (v80)", "bool", None, None, None, "جلوگیری از منفی کاذب هنگام اشباع لحظه‌ای خط در سرعت‌های بالا"),
    ConfigFieldSpec("enable_adaptive_dpi_bytes", "dpi_speed", "حجم تطبیقی تست ضدقطع DPI (v80)", "bool", None, None, None, "کاهش خودکار به 32KB روی برش‌های زودهنگام و افزایش به 96KB روی برش‌های دیرهنگام"),
    ConfigFieldSpec("enable_early_slope_benchmark", "dpi_speed", "تخمین زودهنگام شیب سرعت بنچمارک (v80)", "bool", None, None, None, "توقف زودهنگام نودهای کند یا تثبیت‌شده در بنچمارک تکی (۳ تا ۵ برابر سریع‌تر)"),
    ConfigFieldSpec("enable_cdn_origin_collapse", "streaming_parse", "ادغام معنایی کلون‌های CDN کلودفلر (v80)", "bool", None, None, None, "حذف ۳۰ تا ۶۵ درصد تست‌های تکراری کلون‌های کلودفلر با بک‌اند یکسان پیش از لایه ۱"),
    ConfigFieldSpec("enable_zero_core_tls_prefilter", "tcp_precheck", "پیش‌فیلتر سبک TLS ClientHello پیش از Xray (v80)", "bool", None, None, None, "تشخیص سریع Reset/Alert روی SNI بدون بالا آوردن هسته Go"),
    ConfigFieldSpec("enable_204_cache_buster", "aimd_probe", "کش‌شکن تصادفی روی generate_204 (v80)", "bool", None, None, None, "افزودن ?t= تصادفی جهت جلوگیری از پاسخ جعلی کش‌شده توسط ISP/پراکسی"),
    ConfigFieldSpec("enable_raw_byte_splicing", "cores_go", "تزریق مستقیم بایتی Outbound بدون Parse (v81)", "bool", None, None, None, "حذف orjson.loads/dumps روی Event Loop در Pass 1 Xray برای کاهش CPU و پینگ دقیق‌تر"),
    ConfigFieldSpec("enable_keepalive_warm_ping", "aimd_probe", "ادغام Warm Ping روی سوکت Keep-Alive (v81)", "bool", None, None, None, "حذف ۱ هندشیک کامل TCP/Proxy به ازای هر پراکسی سالم"),
    ConfigFieldSpec("singbox_use_stdin", "cores_go", "اجرای بدون دیسک sing-box با stdin (v81)", "bool", None, None, None, "حذف نوشتن فایل موقت روی دیسک در sing-box (با fallback خودکار روی نسخه‌های قدیمی)"),
    ConfigFieldSpec("enable_grpc_native_hotswap", "cores_go", "کلاینت بومی HTTP/2 gRPC برای ResidentPool (v82)", "bool", None, None, None, "حذف CreateProcess برای xray api rmo و کاهش زمان جابه‌جایی دسته به زیر ۲ms"),
    ConfigFieldSpec("enable_fused_tcp_tls_peek", "tcp_precheck", "هم‌جوشی تک‌سوکتی TCP + TLS ClientHello Peek (v82)", "bool", None, None, None, "بررسی SNI Reset/Alert روی همان سوکت TCP بدون اتصال اضافه و هدایت مستقیم به لایه ۳"),
    ConfigFieldSpec("enable_doh_http2", "dns_doh", "مالتی‌پلکسینگ HTTP/2 روی DoH (v82)", "bool", None, None, None, "ارسال تا ۶۴ کوئری هم‌زمان DoH روی یک سوکت TLS با fallback خودکار HTTP/1.1"),
    ConfigFieldSpec("enable_tls_session_resumption", "aimd_probe", "ازسرگیری نشست TLS (1-RTT Resumption — v82)", "bool", None, None, None, "کش ssl.SSLSession روی آینه‌های HTTPS برای صرفه‌جویی ۱ RTT کامل در هر پروب"),
    ConfigFieldSpec("enable_dpi_dual_mirror_race", "dpi_speed", "مسابقه تطبیقی دوآینه‌ای ۶۴KB (v82)", "bool", None, None, None, "اجرای موازی آینه دوم با تاخیر ۱۵۰ms هنگام نرخ برش DPI بالای ۳۰٪"),
    ConfigFieldSpec("enable_sqlite_async_writer", "sqlite_paths", "نویسنده پس‌زمینه غیرمسدودکننده SQLite (v82)", "bool", None, None, None, "حذف مکث‌های Commit از حلقه اصلی اسکن با تضمین Flush کامل"),
    ConfigFieldSpec("enable_doh_bootstrap_ip", "dns_doh", "بوت‌استرپ مستقیم IP برای سرورهای DoH (v83)", "bool", None, None, None, "حذف وابستگی به DNS مسموم ISP ایران هنگام اتصال به cloudflare-dns/dns.google/quad9"),
    ConfigFieldSpec("enable_doh_circuit_breaker", "dns_doh", "فیوز قطع خودکار (Circuit Breaker) سرورهای DoH مسدود (v83)", "bool", None, None, None, "جلوگیری از تایم‌اوت تکراری روی سرورهای DoH فیلترشده به مدت ۶۰ ثانیه"),
    ConfigFieldSpec("enable_ipv6_dns_fallback", "dns_doh", "استعلام مکمل AAAA در صورت وجود IPv6 (v83)", "bool", None, None, None, "در خطوط بدون مسیر IPv6 ایران به‌صورت خودکار AAAA حذف می‌شود تا ۸.۲s هدر نرود"),
    ConfigFieldSpec("enable_dynamic_xray_handshake", "cores_go", "تنظیم پویای مهلت Handshake داخلی Xray (v83)", "bool", None, None, None, "افزایش خودکار policy.handshake از ۴s به ۸-۱۲s در لایه‌های Fragment و Upstream"),
    ConfigFieldSpec("enable_cf_worker_non_cf_probe", "aimd_probe", "پرهیز از Error 1000 برای نودهای Cloudflare Worker (v83)", "bool", None, None, None, "تست مستقیم نودهای کلودفلر با ipify/OVH/Hetzner به‌جای cloudflare.com"),
    ConfigFieldSpec("enable_fragmented_cert_pin", "cores_go", "پین گواهی TLS با ClientHello تکه‌تکه (v83)", "bool", None, None, None, "عبور cert_pinner از SNI Reset ایران پیش از ورود به لایه ۳ FinalMask"),
    ConfigFieldSpec("upstream_dpi_concurrency", "upstream_ip", "سقف هم‌زمانی تست ۶۴KB روی پراکسی بالادستی (v83)", "int", 2, 40, 1, "جلوگیری از خفگی تونل تک‌لوله 10808 زیر بار دانلود هم‌زمان ۶۴KB"),
    ConfigFieldSpec("enable_cf_payload_verify", "streaming_parse", "تایید دومرحله‌ای ۳۲KB برای IP تمیز کلودفلر (v83)", "bool", None, None, None, "رد آی‌پی‌های نیمه‌تمیز کلودفلر که ۵۰۰ بایت را رد می‌کنند ولی روی ۱۶KB قطع می‌شوند"),
    ConfigFieldSpec("scan_all_cf_with_clean_ip", "streaming_parse", "اسکن همه پراکسی‌های کلودفلر مستقیم با آی‌پی تمیز (v84)", "bool", None, None, None, "تمام پراکسی‌های کلودفلر از همان ابتدای اسکن با آی‌پی تمیز کلودفلر جایگزین و تست می‌شوند"),
    ConfigFieldSpec("tag_cdn_in_remark", "streaming_parse", "درج برچسب نوع CDN در Remark خروجی (v84)", "bool", None, None, None, "افزودن خودکار [CDN:Cloudflare] / [CDN:Fastly] / [Direct] به نام پراکسی‌های سالم"),
    ConfigFieldSpec("enable_cf_multi_edge_failover", "streaming_parse", "لودبالانسر خودترمیم چند-آی‌پی کلودفلر (Multi-Edge v85)", "bool", None, None, None, "بسته‌بندی هر نود کلودفلری با ۳ تا ۵ آی‌پی تمیز از ساب‌نت‌های /24 مجزا برای Xray/sing-box/Clash"),
    ConfigFieldSpec("cf_multi_edge_max_nodes", "streaming_parse", "حداکثر نود کلودفلری در بسته Multi-Edge (v85)", "int", 1, 50, 1, "تعداد نودهای برتر کلودفلری که برای هرکدام آی‌پی‌های لبه چندگانه ساخته می‌شود"),
    ConfigFieldSpec("cf_multi_edge_count", "streaming_parse", "تعداد آی‌پی لبه /24 مجزا برای هر نود کلودفلر (v85)", "int", 2, 8, 1, "پیش‌فرض ۴ آی‌پی تمیز از ۴ ساب‌نت /24 مستقل برای سوییچ بی‌وقفه در کلاینت"),
    ConfigFieldSpec("enable_isp_survival_profiler", "dpi_speed", "کارنامه زنده فیلترینگ و بقای اپراتور (ISP Profiler v85)", "bool", None, None, None, "تحلیل نرخ بقا، برش DPI و پینگ میانه هر پروتکل/ترنسپورت/پورت/CDN در output/isp_survival_profile.json"),
    ConfigFieldSpec("enable_isp_profile_prioritize", "dpi_speed", "اولویت‌دهی خودکار ترکیب‌های برنده ISP در اسکن بعدی (v85)", "bool", None, None, None, "آوردن پروتکل/ترنسپورت/CDNهای برنده اسکن قبلی به ابتدای صف اسکن بدون حذف هیچ نودی"),
    ConfigFieldSpec("enable_smart_config_healer", "dpi_speed", "درمانگر هوشمند کانفیگ‌های نیمه‌مرده (Auto-Healer v85)", "bool", None, None, None, "تست خودکار جهش‌های uTLS + ALPN + پورت جایگزین TLS کلودفلر (2053/2083/8443) پیش از دور انداختن نود"),
    ConfigFieldSpec("smart_healer_max_candidates", "dpi_speed", "سقف کاندیداهای درمانگر هوشمند (v85)", "int", 10, 600, 10, "حداکثر تعداد نودهای نیمه‌مرده که در مرحله درمان هوشمند جهش‌دهی و بازآزمایی می‌شوند"),
    ConfigFieldSpec("enable_subnet_16_escalation", "aimd_probe", "ارتقای قرنطینه بلک‌هول به /16 در پیش‌چک TCP (v85)", "bool", None, None, None, "قرنطینه سریع رنج‌های دیتاسنتری بلک‌هول‌شده در ایران با بازتست ایمن Pass 2"),
    ConfigFieldSpec("subnet_16_timeout_threshold", "aimd_probe", "آستانه تایم‌اوت قرنطینه /16 (v85)", "int", 12, 120, 4),
    ConfigFieldSpec("tcp_syn_rate_per_sec", "aimd_probe", "محدودکننده نرخ TCP SYN بر ثانیه (0=خودکار، v85)", "float", 0.0, 2000.0, 20.0, "مفید برای مودم‌ها یا CGNATهای حساس به سیل SYN (مثلاً 180 تا 300)"),
    ConfigFieldSpec("enable_xray_tcp_nodelay", "cores_go", "فعال‌سازی TCP_NODELAY روی Outboundهای TCP (v85)", "bool", None, None, None, "حذف تأخیر ۴۰-۲۰۰ms الگوریتم Nagle + Delayed ACK روی لینک‌های پرپینگ ایران"),
    ConfigFieldSpec("enable_http_to_https_pivot", "aimd_probe", "تغییر مسیر هوشمند HTTP:80 به HTTPS:443 (v85)", "bool", None, None, None, "عبور خودکار از ریست/تارپیت پورت ۸۰ در تلاش دوم پروب"),
    # --- قابلیت‌های نسخه v86 ---
    ConfigFieldSpec("enable_multi_cdn_clean_ip", "dpi_speed", "آی‌پی تمیز خودکار Multi-CDN (Fastly/Gcore/CloudFront/Arvan/Bunny v86)", "bool", None, None, None, "کشف و جایگزینی خودکار آی‌پی لبه تمیز برای CDNهای غیرکلودفلر پیش از Pass 1 و در لایه ۲"),
    ConfigFieldSpec("multi_cdn_sample_per_provider", "dpi_speed", "تعداد نمونه آی‌پی برای هر CDN غیرکلودفلر (v86)", "int", 8, 80, 4, "تعداد آی‌پی نمونه در هر رنج /24 جهت تست TLS برای Fastly/Gcore/..."),
    ConfigFieldSpec("clean_cdn_ips_file", "paths_io", "مسیر فایل آی‌پی‌های تمیز Multi-CDN (اختیاری، v86)", "path", None, None, None, "فرمت هر خط: Fastly,151.101.1.1:443 یا Gcore,92.223.80.1:443"),
    ConfigFieldSpec("enable_multi_cdn_edge_failover", "streaming_parse", "بسته Multi-Edge Failover برای Fastly/Gcore/CloudFront (v86)", "bool", None, None, None, "ساخت خودکار بسته چندلبه /24 مجزا برای نودهای غیرکلودفلری در کنار کلودفلر"),
    ConfigFieldSpec("enable_sub_yield_attribution", "streaming_parse", "امتیازدهی بازده واقعی (Yield %) هر لینک ساب در Leaderboard (v86)", "bool", None, None, None, "ثبت دقیق تعداد سالم، آی‌پی تمیز و Bank-Ready استخراج‌شده از هر URL داخل sub.txt"),
    ConfigFieldSpec("enable_sub_backoff_quarantine", "streaming_parse", "قرنطینه تصاعدی ساب‌های با بازده صفر متوالی (v86)", "bool", None, None, None, "رد شدن خودکار از ساب‌های بی‌نتیجه با Exponential Backoff (12h تا 96h)"),
    ConfigFieldSpec("sub_quarantine_zero_streak", "streaming_parse", "آستانه تعداد اجرای صفر-بازده برای قرنطینه ساب (v86)", "int", 1, 10, 1, "پس از این تعداد اجرای متوالی با ۰ سالم، ساب به قرنطینه موقت می‌رود"),
    ConfigFieldSpec("enable_multi_isp_profiles", "dpi_speed", "تفکیک کارنامه بقا به ازای هر اپراتور (Multi-ISP v86)", "bool", None, None, None, "ذخیره و بارگذاری خودکار کارنامه بقا بر اساس ASN/ISP فعلی دستگاه (Wi-Fi <-> دیتای موبایل)"),
    ConfigFieldSpec("enable_resident_prewarm", "cores_go", "پیش‌گرمایش موازی اسلات‌های ResidentCorePool (v86)", "bool", None, None, None, "بالا آوردن هم‌زمان هسته‌های مقیم Xray پیش از شروع اسکن برای کاهش سربار ویندوز دیفندر"),
    ConfigFieldSpec("enable_auto_ech_discovery", "dpi_speed", "کشف خودکار ECH (DNS HTTPS/SVCB) از DoH و تزریق به TLS (v86)", "bool", None, None, None, "دریافت رکورد type=65 و تزریق echConfigList در Xray / sing-box 1.14+"),
    ConfigFieldSpec("export_fragment_client_bundle", "streaming_parse", "خروجی بسته Fragment آماده کلاینت (v2rayNG / sing-box v86)", "bool", None, None, None, "تولید exports/fragment_v2rayng.json و exports/fragment_singbox.json از نودهای لایه ۳ و Healer"),
    # --- قابلیت‌های نسخه v87 ---
    ConfigFieldSpec("elastic_entry_count", "dpi_speed", "تعداد ورودی کشسان هم‌کشور در تونل خروجی منجمد (v87)", "int", 2, 5, 1, "همه ۲ تا ۵ نود ورودی کشسان از یک کشور واحد انتخاب می‌شوند"),
    ConfigFieldSpec("elastic_entry_country", "dpi_speed", "کشور واحد ورودی‌های تونل کشسان (خالی=خودکار، مثلاً DE)", "str", None, None, None, "کد ۲حرفی کشور واحد برای ۵ پروکسی ورودی تونل خروجی منجمد"),
    ConfigFieldSpec("enable_circadian_radar", "dpi_speed", "رادار ساعتی ۲۴×۷ سانسور و پیش‌گرمایش پیش‌بینانه (v87)", "bool", None, None, None, "ثبت تلمتری ساعتی ۰..۲۳ در SQLite و پیش‌بینی الگوی فیلترینگ ساعت آینده"),
    ConfigFieldSpec("enable_edge_harvester", "dpi_speed", "برداشت خودتغذیه آی‌پی‌های لبه CDN تاییدشده ۶۴KB (v87)", "bool", None, None, None, "ذخیره خودکار آی‌پی‌های CDN عبورکرده از تست ۶۴KB برای اسکن‌های بعدی"),
    ConfigFieldSpec("enable_sub_set_cover_report", "streaming_parse", "بهینه‌ساز ریاضی Minimum Set-Cover و حذف اتاق پژواک ساب‌ها (v87)", "bool", None, None, None, "محاسبه کمترین تعداد ساب برای پوشش ۹۸٪ پراکسی‌های سالم و شناسایی آینه‌ها"),
    ConfigFieldSpec("enable_dpi_genome_auto_apply", "dpi_speed", "اعمال خودکار ژنوم برنده ISP DNA در لایه ۳ FinalMask (v87)", "bool", None, None, None, "بارگذاری خودکار بهترین ژنوم کشف‌شده در آزمایشگاه تکامل ژنتیکی DPI برای اپراتور فعلی"),
    ConfigFieldSpec("banking_vault_max_velocity_kmh", "dpi_speed", "سقف سرعت گارد سفر غیرممکن خزانه بانکی (km/h, v87)", "float", 100.0, 1500.0, 50.0, "مسدودسازی خودکار جابه‌جایی غیرممکن بین دو نشست بانکی با فرمول هاورساین"),
    # --- قیف اسکن آبشاری سه‌مرحله‌ای (خیلی سریع -> سریع -> معمولی — v88) ---
    ConfigFieldSpec("enable_tiered_funnel", "aimd_probe", "فعال‌سازی قیف اسکن سه‌مرحله‌ای (خیلی سریع / سریع / معمولی — v88)", "bool"),
    ConfigFieldSpec("scan_speed_mode", "aimd_probe", "مُد سرعت اسکن (ultra_fast | fast | balanced | deep | overdrive | kyc | dual10808)", "str"),
    ConfigFieldSpec("tiered_funnel_mode", "aimd_probe", "حالت قیف سه‌مرحله‌ای (cascade | ultra_fast | fast | normal)", "str"),
    ConfigFieldSpec("tiered_spillover_min_samples", "aimd_probe", "حداقل نمونه پیش از مدارشکن سرریز مرحله ۱ (v88)", "int", 20, 2000),
    ConfigFieldSpec("tiered_spillover_timeout_pct", "aimd_probe", "آستانه درصد تایم‌اوت نرم برای سرریز مرحله ۱ به ۲ (%)", "float", 50.0, 99.5, 1.0),
    ConfigFieldSpec("tier1_tcp_timeout_sec", "tcp_precheck", "مُد ۱ (خیلی سریع): تایم‌اوت TCP (ثانیه)", "float", 0.5, 4.0, 0.1),
    ConfigFieldSpec("tier1_probe_timeout_sec", "aimd_probe", "مُد ۱ (خیلی سریع): تایم‌اوت پروب (ثانیه)", "float", 1.0, 6.0, 0.2),
    ConfigFieldSpec("tier1_xray_instances", "cores_go", "مُد ۱ (خیلی سریع): تعداد هسته Xray", "int", 1, 64),
    ConfigFieldSpec("tier1_singbox_instances", "cores_go", "مُد ۱ (خیلی سریع): تعداد هسته sing-box", "int", 1, 16),
    ConfigFieldSpec("tier1_batch_size", "cores_go", "مُد ۱ (خیلی سریع): تعداد پراکسی در هر Batch", "int", 4, 64),
    ConfigFieldSpec("tier1_aimd_max", "aimd_probe", "مُد ۱ (خیلی سریع): سقف هم‌زمانی پروب AIMD", "int", 20, 600),
    ConfigFieldSpec("tier1_cooldown_sec", "aimd_probe", "مُد ۱ (خیلی سریع): مکث تنفس پس از مرحله (ثانیه)", "float", 0.0, 10.0, 0.5),
    ConfigFieldSpec("tier2_tcp_timeout_sec", "tcp_precheck", "مُد ۲ (سریع): تایم‌اوت TCP (ثانیه)", "float", 1.0, 6.0, 0.2),
    ConfigFieldSpec("tier2_probe_timeout_sec", "aimd_probe", "مُد ۲ (سریع): تایم‌اوت پروب (ثانیه)", "float", 2.0, 12.0, 0.2),
    ConfigFieldSpec("tier2_xray_instances", "cores_go", "مُد ۲ (سریع): تعداد هسته Xray", "int", 1, 48),
    ConfigFieldSpec("tier2_singbox_instances", "cores_go", "مُد ۲ (سریع): تعداد هسته sing-box", "int", 1, 12),
    ConfigFieldSpec("tier2_batch_size", "cores_go", "مُد ۲ (سریع): تعداد پراکسی در هر Batch", "int", 4, 40),
    ConfigFieldSpec("tier2_aimd_max", "aimd_probe", "مُد ۲ (سریع): سقف هم‌زمانی پروب AIMD", "int", 16, 400),
    ConfigFieldSpec("tier2_cooldown_sec", "aimd_probe", "مُد ۲ (سریع): مکث تنفس پس از مرحله (ثانیه)", "float", 0.0, 12.0, 0.5),
    ConfigFieldSpec("tier3_tcp_timeout_sec", "tcp_precheck", "مُد ۳ (معمولی): تایم‌اوت TCP (ثانیه)", "float", 2.0, 10.0, 0.2),
    ConfigFieldSpec("tier3_probe_timeout_sec", "aimd_probe", "مُد ۳ (معمولی): تایم‌اوت پروب (ثانیه)", "float", 4.0, 22.0, 0.5),
    ConfigFieldSpec("tier3_xray_instances", "cores_go", "مُد ۳ (معمولی): تعداد هسته Xray", "int", 1, 32),
    ConfigFieldSpec("tier3_singbox_instances", "cores_go", "مُد ۳ (معمولی): تعداد هسته sing-box", "int", 1, 8),
    ConfigFieldSpec("tier3_batch_size", "cores_go", "مُد ۳ (معمولی): تعداد پراکسی در هر Batch", "int", 2, 24),
    ConfigFieldSpec("tier3_aimd_max", "aimd_probe", "مُد ۳ (معمولی): سقف هم‌زمانی پروب AIMD", "int", 8, 220),
    ConfigFieldSpec("tier3_max_candidates", "aimd_probe", "مُد ۳ (معمولی): سقف تعداد کاندیدا (0=نامحدود)", "int", 0, 50000),
    ConfigFieldSpec("tier3_max_duration_sec", "aimd_probe", "مُد ۳ (معمولی): بودجه زمانی مرحله (ثانیه، 0=نامحدود)", "float", 0.0, 3600.0, 10.0),
    # --- v89: Same-Country / Same-Region 5-Proxy Failover Batch ---
    ConfigFieldSpec("enable_regional_batches", "sqlite_paths", "ساخت خودکار Batch ۵تایی هم‌کشور/هم‌منطقه (v89)", "bool", hint="در پایان اسکن، ۵ پراکسی سالم از یک کشور و ترجیحاً یک منطقه را در کانفیگ Failover قرار می‌دهد"),
    ConfigFieldSpec("regional_batch_size", "sqlite_paths", "تعداد پراکسی در هر Batch منطقه‌ای", "int", 2, 50, 1, "قابل تنظیم از ۲ تا ۵۰ پراکسی سالم در هر Batch (پیش‌فرض ۵)"),
    ConfigFieldSpec("regional_batch_max_batches", "sqlite_paths", "حداکثر تعداد Batchهای خروجی", "int", 1, 64, 1, "تعداد دسته‌های ساخته‌شده در exports/region_batches"),
    ConfigFieldSpec("regional_batch_country", "sqlite_paths", "کشور هدف Batch منطقه‌ای (ISO-2)", "str", hint="مثلاً DE یا NL؛ خالی = انتخاب خودکار کشورهای برتر"),
    ConfigFieldSpec("regional_batch_region", "sqlite_paths", "منطقه/شهر ترجیحی Batch", "str", hint="مثلاً Frankfurt یا Amsterdam؛ خالی = پرجمعیت‌ترین و سریع‌ترین منطقه همان کشور"),
    ConfigFieldSpec("regional_batch_strategy", "sqlite_paths", "استراتژی Failover دسته منطقه‌ای", "str", hint="leastPing: سریع‌ترین نود زنده | fallback: نود اول تا زمان قطعی و سپس نود بعدی"),
    ConfigFieldSpec("regional_batch_direct_iran_only", "sqlite_paths", "فقط نودهای مستقیم ایران در Batch منطقه‌ای", "bool", hint="فقط مسیرهای Iran / CleanCF / Fragment / Noise"),
    ConfigFieldSpec("regional_batch_clean_only", "sqlite_paths", "فقط نودهای Clean Residential در Batch منطقه‌ای", "bool", hint="مناسب کاربری حساس/بانکی"),
    ConfigFieldSpec("trace_probe_urls", "aimd_probe", "آدرس‌های Cloudflare Trace (کاما)", "csv_tuple"),
    ConfigFieldSpec("fast_probe_urls", "aimd_probe", "آدرس‌های پروب سریع IP (کاما)", "csv_tuple"),
    ConfigFieldSpec("rescue_probe_urls", "aimd_probe", "آدرس‌های پروب لایه نجات (کاما)", "csv_tuple"),
    ConfigFieldSpec("connectivity_204_urls", "aimd_probe", "آدرس‌های 204 Gate (کاما)", "csv_tuple"),
    # --- 6) dpi_speed ---
    ConfigFieldSpec("anti_dpi_cut_bytes", "dpi_speed", "حجم تست ضدقطع DPI (بایت، پیش‌فرض 65536)", "int", 16384, 2097152, 4096),
    ConfigFieldSpec("anti_dpi_cut_concurrency", "dpi_speed", "هم‌زمانی تست ۶۴KB ضدقطع DPI", "int", 4, 300, 4),
    ConfigFieldSpec("anti_dpi_cut_timeout_sec", "dpi_speed", "تایم‌اوت کل تست ضدقطع DPI (ثانیه)", "float", 2.0, 45.0, 0.5),
    ConfigFieldSpec("anti_dpi_stall_timeout_sec", "dpi_speed", "آستانه توقف وسط بدنه (Stall) در DPI (ثانیه)", "float", 0.5, 15.0, 0.1),
    ConfigFieldSpec("anti_dpi_confirm_mirrors", "dpi_speed", "تعداد آینه تاییدکننده پیش از برچسب DPI-Cut", "int", 1, 5, 1),
    ConfigFieldSpec("serial_benchmark_timeout_sec", "dpi_speed", "تایم‌اوت بنچمارک واقعی تکی (ثانیه)", "float", 3.0, 60.0, 1.0),
    ConfigFieldSpec("stability_rounds", "dpi_speed", "تعداد دور سنجش پایداری و Jitter", "int", 1, 10, 1),
    ConfigFieldSpec("speed_check_urls", "dpi_speed", "آینه‌های دانلود تست ۶۴KB/سرعت (کاما)", "csv_tuple"),
    # --- 7) upstream_ip ---
    ConfigFieldSpec("upstream_xray_instances", "upstream_ip", "تعداد هسته Xray در لایه Upstream", "int", 1, 64, 1),
    ConfigFieldSpec("upstream_singbox_instances", "upstream_ip", "تعداد هسته sing-box در لایه Upstream", "int", 1, 16, 1),
    ConfigFieldSpec("upstream_batch_size", "upstream_ip", "اندازه دسته در لایه Upstream", "int", 1, 64, 1),
    ConfigFieldSpec("upstream_probe_timeout_sec", "upstream_ip", "تایم‌اوت پروب در لایه Upstream (ثانیه)", "float", 2.0, 45.0, 0.5),
    ConfigFieldSpec("abuseipdb_max_age_days", "upstream_ip", "بازه بررسی گزارش AbuseIPDB (روز)", "int", 1, 365, 1),
    ConfigFieldSpec("ip_quality_timeout_sec", "upstream_ip", "تایم‌اوت استعلام سرویس‌های کیفیت IP (ثانیه)", "float", 2.0, 45.0, 0.5),
    # --- 8) sqlite_paths ---
    ConfigFieldSpec("sqlite_batch_commit_size", "sqlite_paths", "اندازه دسته Commit در SQLite", "int", 100, 20000, 100),
    ConfigFieldSpec("sqlite_healthy_flush_size", "sqlite_paths", "آستانه Flush سریع سالم‌ها در SQLite", "int", 10, 2000, 10),
    ConfigFieldSpec("sqlite_cache_size_kb", "sqlite_paths", "حجم کش SQLite (KB)", "int", 4000, 512000, 4000),
    ConfigFieldSpec("sqlite_mmap_size_bytes", "sqlite_paths", "حجم MMAP دیتابیس SQLite (بایت)", "int", 0, 1073741824, 1048576),
    ConfigFieldSpec("input_file", "sqlite_paths", "مسیر فایل ورودی پراکسی‌ها (proxies.txt)", "path"),
    ConfigFieldSpec("sub_file", "sqlite_paths", "مسیر فایل لینک‌های اشتراک (sub.txt)", "path"),
    ConfigFieldSpec("clean_cf_ips_file", "sqlite_paths", "مسیر فایل آی‌پی‌های تمیز کلودفلر", "path"),
    ConfigFieldSpec("checkpoint_file", "sqlite_paths", "مسیر فایل Checkpoint مرحله‌به‌مرحله", "path"),
    ConfigFieldSpec("live_working_txt", "sqlite_paths", "مسیر خروجی زنده TXT (candidates-live.txt)", "path"),
    ConfigFieldSpec("live_working_jsonl", "sqlite_paths", "مسیر خروجی زنده JSONL", "path"),
    ConfigFieldSpec("verified_working_txt", "sqlite_paths", "مسیر خروجی نهایی verified.txt", "path"),
    ConfigFieldSpec("unverified_64kb_txt", "sqlite_paths", "مسیر خروجی unverified_64kb.txt", "path"),
    ConfigFieldSpec("dpi_cut_txt", "sqlite_paths", "مسیر خروجی dpi_cut.txt", "path"),
    ConfigFieldSpec("finalmask_ready_json", "sqlite_paths", "مسیر خروجی finalmask_ready.json", "path"),
    ConfigFieldSpec("sub_fetched_txt", "sqlite_paths", "مسیر خروجی sub_fetched_proxies.txt", "path"),
    ConfigFieldSpec("clean_residential_txt", "sqlite_paths", "مسیر خروجی clean_residential.txt", "path"),
    ConfigFieldSpec("kyc_bank_ready_txt", "sqlite_paths", "مسیر خروجی kyc_bank_ready.txt", "path"),
    ConfigFieldSpec("kyc_audit_report_json", "sqlite_paths", "مسیر گزارش kyc_audit_report.json", "path"),
)

ADVANCED_SPECS_BY_KEY: dict[str, ConfigFieldSpec] = {s.key: s for s in ADVANCED_CONFIG_SPECS}

# کلیدهایی که در سطح اصلی فرم یا مسیرهای اصلی مدیریت می‌شوند و نباید در پیش‌فرض‌های جداگانه بازنویسی شوند
_TOP_LEVEL_PATH_KEYS: frozenset[str] = frozenset({"input_file", "sub_file", "clean_cf_ips_file"})


def serialize_default_for_spec(cfg: AppConfig, spec: ConfigFieldSpec) -> Any:
    raw = getattr(cfg, spec.key)
    if spec.kind == "bool":
        return bool(raw)
    if spec.kind == "int":
        return int(raw)
    if spec.kind == "float":
        return float(raw)
    if spec.kind == "csv_tuple":
        if isinstance(raw, (tuple, list)):
            return ", ".join(str(x) for x in raw)
        return str(raw or "")
    if spec.kind == "path":
        if raw is None:
            return "sub.txt" if spec.key == "sub_file" else ""
        return str(raw).replace("\\", "/")
    return str(raw or "")


def get_advanced_config_defaults() -> dict[str, Any]:
    """تولید دیکشنری پیش‌فرض همه تنظیمات پیشرفته AppConfig مستقیماً از AppConfig()."""
    base = AppConfig()
    out: dict[str, Any] = {}
    for spec in ADVANCED_CONFIG_SPECS:
        out[spec.key] = serialize_default_for_spec(base, spec)
    return out


def get_advanced_config_schema() -> dict[str, Any]:
    """ساختار JSON آماده برای ارسال در /api/bootstrap و رندر خودکار تب «همه تنظیمات پیشرفته»."""
    base = AppConfig()
    return {
        "groups": [{"id": gid, "title": gtitle} for gid, gtitle in ADVANCED_CONFIG_GROUPS],
        "fields": [
            {
                "key": s.key,
                "group": s.group,
                "label": s.label,
                "kind": s.kind,
                "min": s.min_val,
                "max": s.max_val,
                "step": s.step,
                "hint": s.hint,
                "default": serialize_default_for_spec(base, s),
            }
            for s in ADVANCED_CONFIG_SPECS
        ],
    }


def extract_advanced_overrides_from_settings(settings: dict[str, Any]) -> dict[str, Any]:
    """استخراج ایمن مقادیر تنظیمات پیشرفته از دیکشنری تنظیمات وب جهت انتقال به AppConfig."""
    overrides: dict[str, Any] = {}
    for spec in ADVANCED_CONFIG_SPECS:
        if spec.key in _TOP_LEVEL_PATH_KEYS:
            continue
        if spec.key not in settings:
            continue
        val = settings.get(spec.key)
        if val is None or (spec.kind in {"int", "float", "path"} and str(val).strip() == ""):
            continue
        overrides[spec.key] = val
    return overrides


def apply_advanced_config_overrides(
    cfg: AppConfig,
    overrides: dict[str, Any] | None,
    *,
    project_root: Path | None = None,
) -> int:
    """اعمال ایمن و اعتبارسنجی‌شده تنظیمات پیشرفته وب روی AppConfig؛ خروجی: تعداد فیلدهای اعمال‌شده."""
    if not overrides or not isinstance(overrides, dict):
        return 0
    applied = 0
    base_defaults = AppConfig()
    for key, raw_val in overrides.items():
        spec = ADVANCED_SPECS_BY_KEY.get(key)
        if spec is None or key in _TOP_LEVEL_PATH_KEYS:
            continue
        try:
            if spec.kind == "bool":
                parsed: Any = bool(raw_val)
            elif spec.kind == "int":
                iv = int(float(raw_val))
                if spec.min_val is not None:
                    iv = max(int(spec.min_val), iv)
                if spec.max_val is not None:
                    iv = min(int(spec.max_val), iv)
                parsed = iv
            elif spec.kind == "float":
                fv = float(raw_val)
                if spec.min_val is not None:
                    fv = max(float(spec.min_val), fv)
                if spec.max_val is not None:
                    fv = min(float(spec.max_val), fv)
                parsed = fv
            elif spec.kind == "csv_tuple":
                if isinstance(raw_val, (list, tuple)):
                    items = [str(x).strip() for x in raw_val if str(x).strip()]
                else:
                    items = [x.strip() for x in str(raw_val or "").replace("\n", ",").split(",") if x.strip()]
                if not items:
                    continue
                parsed = tuple(items)
            elif spec.kind == "path":
                s_val = str(raw_val or "").strip()
                if not s_val:
                    continue
                # اگر کاربر مقدار پیش‌فرض را تغییر نداده و output_dir عوض شده، مسیر قبلاً در _apply_output_paths ست شده را نگه دار
                def_s = str(getattr(base_defaults, key) or "").replace("\\", "/")
                if s_val.replace("\\", "/") == def_s and cfg.output_dir.name != "output":
                    continue
                p_obj = Path(s_val)
                if not p_obj.is_absolute() and project_root is not None:
                    p_obj = project_root / p_obj
                parsed = p_obj
            else:
                s_val = str(raw_val or "").strip()
                if not s_val:
                    continue
                parsed = s_val
            setattr(cfg, key, parsed)
            applied += 1
        except (TypeError, ValueError):
            continue
    return applied
