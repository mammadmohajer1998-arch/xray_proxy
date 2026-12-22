from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# منبع واحد پیش‌فرض حداقل امتیاز تمیزی آی‌پی (۰ تا ۱۰۰)
ENGINE_VERSION: str = "v100"
ENGINE_USER_AGENT: str = f"XrayProxyEngine/{ENGINE_VERSION[1:]}"
DEFAULT_MIN_CLEAN_SCORE: int = 70

# کلیدهای API چهار سرویس تشخیص آی‌پی تمیز (می‌توانید مستقیم همین‌جا وارد کنید یا در فایل محلی .env / متغیر محیطی سیستم بگذارید)
# اولویت خواندن: فلگ خط فرمان (CLI) > متغیر محیطی سیستم‌عامل / .env > مقدار تنظیم‌شده در همین فایل
IP2LOCATION_API_KEY: str = ""
PROXYCHECK_API_KEY: str = ""
IPAPI_IS_API_KEY: str = ""
ABUSEIPDB_API_KEY: str = ""
# کلیدهای رایگان اختیاری ممیزی بانکی/KYC (فقط روی Top-N اجرا شده و در SQLite دائمی کش می‌شوند تا سهمیه ماهانه هدر نرود)
IPQS_API_KEY: str = ""            # IPQualityScore (۱٬۰۰۰ استعلام رایگان/ماه)
SCAMALYTICS_USERNAME: str = ""    # نام کاربری یا URL پایه Scamalytics
SCAMALYTICS_API_KEY: str = ""     # کلید Scamalytics (۵٬۰۰۰ استعلام رایگان/ماه)


@dataclass(slots=True)
class AppConfig:
    # --- مسیرهای اصلی پروژه ---
    input_file: Path = field(default_factory=lambda: Path("proxies.txt"))
    sub_file: Path | None = None            # فایل اختیاری لیست لینک‌های ساب (-s / --sub sub.txt)
    read_proxy_input_file: bool = True      # False در حالت فقط-ساب (--sub sub.txt بدون -i)
    output_dir: Path = field(default_factory=lambda: Path("output"))
    db_path: Path = field(default_factory=lambda: Path("output/proxy_scanner.db"))

    # --- پلتفرم تشخیص‌داده‌شده به‌صورت خودکار (windows | android | linux | macos) ---
    platform_name: str = ""
    is_android: bool = False

    # --- مسیر هسته‌های دوگانه (خودکار بر اساس سیستم‌عامل: xray.exe روی ویندوز، xray روی اندروید/لینوکس) ---
    xray_bin: Path = field(default_factory=lambda: Path("bin/xray.exe" if os.name == "nt" else "bin/xray"))
    singbox_bin: Path = field(default_factory=lambda: Path("bin/sing-box.exe" if os.name == "nt" else "bin/sing-box"))
    enable_dual_core: bool = True
    fallback_cert_pin_if_no_singbox: bool = True

    # --- تنظیمات خروجی JSON (ذخیره تمام کانفیگ‌ها در یک فایل واحد با خوانش mmap) ---
    single_json_path: Path = field(default_factory=lambda: Path("output/all_proxies.json"))

    # --- حالت اجرا: Streaming Pipeline، Resume و Smart History Ordering ---
    enable_streaming: bool = True
    enable_parallel_dns: bool = True
    resume_from_db: bool = False
    resume_mode: str = "all"                # "all": رد کردن سالم+خراب قبلی | "healthy-only": فقط سالم‌های قبلی
    resume_ttl_hours: float = 24.0          # محدوده زمانی --resume بر حسب ساعت (0 = بدون محدودیت | رفع A7)
    rescan_last_run: str = ""               # بازاسکن هدفمند آخرین تست: "" | "healthy" | "failed" | "both"
    rescan_run_id: int = 0                  # شناسه run_id مشخص برای بازاسکن (0 = آخرین اجرای دارای داده در SQLite)
    rescan_failure_stages: str = ""         # فیلتر اختیاری مراحل خرابی برای بازاسکن (مثلاً tcp_precheck,rescue_timeout)
    smart_history_recent_runs: int = 10     # تعداد اجراهای اخیر SQLite برای --smart-order
    streaming_queue_maxsize: int = 0        # 0: محاسبه خودکار ظرفیت محدود برای Backpressure
    stream_min_batch_size: int = 10         # حداقل اندازه دسته در Streaming پیش از Spawn هسته (هم‌تراز با batch_size=10)
    stream_fill_max_wait_sec: float = 1.5   # حداکثر انتظار برای پر شدن حداقل دسته در Streaming
    enable_smart_order: bool = False        # اولویت‌بندی بر اساس تاریخچه SQLite (--smart-order)
    enable_anti_hammer_shuffle: bool = True # درهم‌آمیزی ضدحمله روی IP و ساب‌نت /24 داخل سبدهای تاخیر

    # --- مرحله ۰ (ISP Auto-Tuner) و احیای کلودفلر / FinalMask ---
    enable_isp_preflight: bool = True
    enable_clean_cf_revival: bool = True
    scan_all_cf_with_clean_ip: bool = True  # اسکن مستقیم همه پراکسی‌های کلودفلر با آی‌پی تمیز از همان ابتدا (v84)
    tag_cdn_in_remark: bool = True          # درج تگ [CDN:<type>] یا [Direct] در نام (Remark) لینک‌های خروجی (v84)
    clean_cf_ips_file: Path = field(default_factory=lambda: Path("clean_cf_ips.txt"))
    clean_cf_target_count: int = 8
    clean_cf_sample_size: int = 120
    enable_finalmask_rescue: bool = True

    # --- تست ضدقطع پس از هندشیک DPI (۶۴ کیلوبایت + Referer + --speedtest-top + --speed-url) ---
    enable_anti_dpi_cut_check: bool = True
    anti_dpi_cut_bytes: int = 65536
    anti_dpi_cut_concurrency: int = 60
    anti_dpi_cut_timeout_sec: float = 8.0
    anti_dpi_stall_timeout_sec: float = 2.5 # توقف بی‌حرکت >=2.5s وسط بدنه = قطع DPI، پیشرفت پیوسته = slow (رفع A6)
    anti_dpi_confirm_mirrors: int = 2       # نیاز به تأیید مستقل ۲ آینه پیش از حذف قطعی dpi_cut (رفع H-5)
    speedtest_top_n: int = 0                # 0: همه پراکسی‌های سالم | N>0: فقط N پراکسی سریع‌تر
    custom_speed_url: str = ""              # آدرس دلخواه یا Worker اختصاصی (--speed-url)
    speed_check_urls: tuple[str, ...] = (
        "https://speed.cloudflare.com/__down?bytes=65536",
        "https://proof.ovh.net/files/1Mb.dat",
        "https://ash-speed.hetzner.com/100MB.bin",
    )

    # --- زنجیره‌سازی داخلی (--upstream با dialerProxy / detour) برای اینترنت فیلترشده (ایران) ---
    upstream_url: str = ""
    upstream_mode: str = "dual"
    upstream_concurrency: int = 80
    upstream_xray_instances: int = 8
    upstream_singbox_instances: int = 2
    upstream_batch_size: int = 10
    upstream_probe_timeout_sec: float = 9.0

    # --- فاز ۱: پارس موازی (کالیبره برای Core Ultra 7 155H: 6P + 8E Cores) ---
    parse_workers: int = 14
    parse_chunk_size: int = 5000
    parse_mp_min_lines: int = 20000         # زیر ۲۰K خط در ویندوز پارس ترتیبی سریع‌تر از Spawn است (رفع O-6)
    fetch_subscriptions: bool = False       # دانلود خودکار لینک‌های Subscription در ورودی (--fetch-subs | رفع M-2)
    sub_fetch_concurrency: int = 8          # تعداد دانلود هم‌زمان لینک‌های ساب (--sub-concurrency)
    sub_fetch_timeout_sec: float = 15.0     # تایم‌اوت دانلود هر لینک ساب (--sub-timeout)
    sub_fetch_retries: int = 1              # تعداد تلاش مجدد روی خطای موقت شبکه/5xx هنگام دریافت ساب
    sub_max_bytes_per_url: int = 16 * 1024 * 1024  # سقف ۱۶ مگابایت برای هر ساب (محافظت ضد Zip-Bomb)
    sub_max_redirects: int = 5              # حداکثر پرش ریدایرکت HTTP (301/302/307/308)

    # --- فاز ۲: حل نام دامنه با DoH + کش ماندگار ۲۴ ساعته در SQLite ---
    dns_mode: str = "doh"
    dns_use_upstream: bool = True
    dns_cache_ttl_hours: float = 6.0        # سقف کش DNS (با احترام به TTL واقعی رکورد)
    dns_cache_min_ttl_sec: int = 300        # حداقل ۵ دقیقه
    dns_cache_max_ttl_sec: int = 21600      # حداکثر ۶ ساعت
    doh_endpoints: tuple[str, ...] = (
        "https://cloudflare-dns.com/dns-query",
        "https://1.1.1.1/dns-query",
        "https://dns.google/resolve",
        "https://dns.alidns.com/resolve",
        "https://dns.quad9.net:5053/dns-query",
    )
    doh_workers_per_endpoint: int = 24
    doh_qps_per_endpoint: int = 120
    doh_timeout_sec: float = 4.5
    dns_resolvers: tuple[str, ...] = (
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "208.67.222.222",
    )
    dns_qps_per_resolver: int = 150
    dns_timeout_sec: float = 3.0
    dns_max_retries: int = 2

    # --- فاز ۳: پیش‌چک TCP با asyncio.Protocol + قرنطینه هوشمند ساب‌نت /24 ---
    enable_tcp_precheck: bool = True
    tcp_precheck_concurrency: int = 150
    tcp_precheck_timeout_sec: float = 3.2
    tcp_rescue_concurrency: int = 120       # همزمانی ایمن روتر خانگی برای Pass 2 (رفع P1)
    tcp_rescue_timeout_sec: float = 5.0     # سقف تایم‌اوت Pass 2
    tcp_rescue_min_timeout_sec: float = 3.5 # کف تایم‌اوت Pass 2 هرگز از Pass 1 (3.2s) کمتر نمی‌شود (رفع H-3)
    tcp_rescue_p99_multiplier: float = 2.0
    enable_subnet_24_quarantine: bool = True
    subnet_24_timeout_threshold: int = 10

    # --- فاز ۴: استخر هسته‌های دوگانه + Batch Watchdog ضدقفل‌شدن ترنسپورت ---
    xray_instances: int = 24
    singbox_instances: int = 4
    batch_size_per_core: int = 10
    core_startup_timeout_sec: float = 10.0
    poison_validate_max_concurrency: int = 4  # سقف همزمانی پروسه‌های xray -test (رفع P5)
    scanner_cache_max_entries: int = 100_000  # سقف کش‌های درون‌حافظه HealthScanner (کف ۱۰۰ | رفع O-6)
    batch_watchdog_min_sec: float = 24.0    # حداقل سقف زمانی سخت کل یک دسته قبل از قطع پروسه معلق
    core_port_range_start: int = 21000
    core_port_range_end: int = 29999
    go_gc_percent: str = "50"
    go_mem_limit: str = "96MiB"
    go_max_procs: str = "1"
    below_normal_core_priority: bool = True # اولویت BELOW_NORMAL ویندوز برای هسته‌های Go (رفع O-3)
    xray_policy_handshake: int = 4
    xray_policy_conn_idle: int = 12
    xray_policy_buffer_tcp_kb: int = 8
    xray_policy_buffer_udp_kb: int = 24

    # --- فاز ۵: پروب تک‌اتصالی Trace-first + محافظ ضدنشت + AIMD/Gradient2 ---
    reject_host_ip: bool = True
    strict_anti_leak: bool = False          # اگر True باشد و IP میزبان کشف نشود، اسکن متوقف می‌شود (رفع P1)
    require_verified_exit_ip: bool = False  # اگر True باشد، 204 بدون IP تاییدشده ALIVE ثبت نمی‌شود
    host_ip_timeout_sec: float = 3.0
    aimd_initial_concurrency: int = 240
    aimd_min_concurrency: int = 100
    aimd_max_concurrency: int = 360
    aimd_additive_step: int = 16
    aimd_multiplicative_backoff: float = 0.75
    primary_probe_timeout_sec: float = 4.5

    # اندپوینت‌های اولویت‌دار Trace (دریافت هم‌زمان IPv4 + کد کشور + Colo در ۱ پاکت پس از عبور از 204 Gate)
    trace_probe_urls: tuple[str, ...] = (
        "http://www.cloudflare.com/cdn-cgi/trace",
        "http://1.1.1.1/cdn-cgi/trace",
        "http://one.one.one.one/cdn-cgi/trace",
        "http://cp.cloudflare.com/cdn-cgi/trace",
    )
    fast_probe_urls: tuple[str, ...] = (
        "http://www.cloudflare.com/cdn-cgi/trace",
        "http://api.ipify.org",
        "http://ipv4.icanhazip.com",
        "http://v4.ident.me",
        "http://checkip.amazonaws.com",
        "http://ip4.seeip.org",
    )
    # رفع P8: اولویت HTTP در تلاش اول Rescue (کاهش فشار CPU start_tls روی Event Loop) و HTTPS در تلاش دوم
    rescue_probe_urls: tuple[str, ...] = (
        "http://www.cloudflare.com/cdn-cgi/trace",
        "http://api.ipify.org",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
    )
    connectivity_204_urls: tuple[str, ...] = (
        "https://www.gstatic.com/generate_204",
        "http://cp.cloudflare.com/generate_204",
    )

    # --- فاز ۶: موتور نجات ۵ لایه‌ای + Warm Ping ---
    rescue_timeout_sec: float = 11.5
    rescue_initial_concurrency: int = 100
    rescue_min_concurrency: int = 40
    rescue_max_concurrency: int = 180
    failed_retry_passes: int = 2            # تعداد موج‌های بازاسکن روی پراکسی‌های خراب قابل‌تکرار (0..5)
    failed_retry_cooldown_sec: float = 2.0  # مکث تنفس بین موج‌های بازاسکن جهت تخلیه صف روتر/NAT (ثانیه)
    failed_retry_rotate_ip: bool = True     # چرخش خودکار به آی‌پی‌های جایگزین DNS (resolved_ips) در موج‌های بازاسکن
    failed_retry_rotate_utls: bool = True   # چرخش خودکار اثرانگشت uTLS (chrome/firefox/safari/edge) در موج ۲+
    enable_warm_ping: bool = True
    warm_ping_concurrency: int = 16         # همزمانی کم برای دقت بالای Latency (رفع O-2)
    warm_ping_samples: int = 3              # میانه ۳ نمونه برای حذف نویز لحظه‌ای (رفع O-2)
    warm_ping_timeout_sec: float = 6.0
    warm_ping_stagger_ms: float = 15.0      # میکرو-استگر ۱۵ms برای حذف نویز صف روتر در پینگ واقعی (v79)

    # --- بهینه‌سازی‌های سرعت + دقت نسخه v79 (صفر افت دقت) ---
    enable_macro_batching: bool = True      # بسته‌بندی تطبیقی ۳۰-۳۲تایی در Pass 1 با بازگشت فوری به ۱۰ در صورت کانفیگ مسموم
    macro_batch_size_desktop: int = 32
    macro_batch_size_android: int = 20
    enable_dynamic_tcp_p99_timeout: bool = True  # تایم‌اوت پویا بر مبنای P99 زنده در Pass 1 TCP (Pass 2 همچنان کامل ۵ ثانیه)
    enable_hedged_doh: bool = True          # الگوی Tail-at-Scale Hedged DoH برای حذف تاخیرهای دم توزیع DNS
    hedged_doh_delay_ms: float = 600.0      # آستانه ارسال نسخه دوم موازی DoH در صورت تاخیر سرور اول (ms)
    enable_isp_fast_track: bool = True      # هدایت مستقیم کلودفلر مسدود یا IP:Port تکراری به لایه ۲/۳ بدون تایم‌اوت تکراری

    # --- بهینه‌سازی‌های عمیق سرعت + دقت نسخه v80 (اوراکل اشباع، DPI تطبیقی، ادغام CDN، کش‌شکن 204) ---
    enable_saturation_oracle: bool = True       # اوراکل Canary تشخیص اشباع روتر/NAT برای جلوگیری از منفی کاذب در سرعت بالا
    enable_adaptive_dpi_bytes: bool = True      # تنظیم پویای حجم تست DPI (32KB روی برش زودهنگام / 96KB روی برش دیرهنگام)
    enable_early_slope_benchmark: bool = True   # تخمین زودهنگام شیب سرعت در بنچمارک تکی (۳ تا ۵ برابر سریع‌تر بدون افت دقت)
    enable_cdn_origin_collapse: bool = True     # ادغام معنایی کلون‌های CDN کلودفلر با بک‌اند یکسان پیش از لایه ۱
    enable_zero_core_tls_prefilter: bool = False  # پیش‌فیلتر سبک TLS ClientHello پیش از Spawn هسته Go (اختیاری)
    enable_204_cache_buster: bool = True        # افزودن پارامتر تصادفی به generate_204 جهت جلوگیری از پاسخ کش‌شده ISP

    # --- بهینه‌سازی‌های سطح سیستم نسخه v81 (Zero-Parse Splicing، sing-box stdin، Keep-Alive Warm Ping) ---
    enable_raw_byte_splicing: bool = True       # تزریق مستقیم بایت‌های mmap بدون orjson.loads/dumps در Pass 1 Xray
    enable_keepalive_warm_ping: bool = True     # سنجش Warm Ping روی همان تونل Keep-Alive پروب اصلی بدون هندشیک دوم
    singbox_use_stdin: bool = True              # ارسال کانفیگ sing-box از طریق stdin (صفر Disk I/O با fallback خودکار)

    # --- بهینه‌سازی‌های کرنل و پروتکل نسخه v82 (gRPC h2c، تلفیق TCP+TLS، DoH HTTP/2، Resumption، Dual-Mirror Race، Async SQLite) ---
    enable_grpc_native_hotswap: bool = True     # حذف CreateProcess در ResidentCorePool با کلاینت بومی HTTP/2 gRPC
    enable_fused_tcp_tls_peek: bool = False     # تلفیق تک‌سوکتی TCP + TLS ClientHello Peek برای غربال SNI Reset پیش از Xray
    enable_doh_http2: bool = True               # ارسال موازی کوئری‌های DoH روی HTTP/2 Multiplexing (با fallback خودکار HTTP/1.1)
    enable_tls_session_resumption: bool = True  # کش ssl.SSLSession برای تبدیل هندشیک ۲-RTT به ۱-RTT روی آینه‌های HTTPS
    enable_dpi_dual_mirror_race: bool = True    # مسابقه تطبیقی دوآینه‌ای (تاخیر 150ms) هنگام نرخ برش DPI >= 30%
    enable_sqlite_async_writer: bool = True     # نوشتن غیرمسدودکننده دسته‌های SQLite در Worker پس‌زمینه

    # --- رفع گلوگاه‌های شبکه اینترنت فیلترشده ایران (نسخه v83) ---
    enable_doh_bootstrap_ip: bool = True        # اتصال مستقیم DoH به IP بوت‌استرپ با SNI (حذف وابستگی به DNS مسموم سیستم‌عامل)
    enable_doh_circuit_breaker: bool = True     # قطع موقت ۶۰ ثانیه‌ای سرورهای DoH فیلترشده پس از ۳ خطای متوالی
    enable_ipv6_dns_fallback: bool = True       # در نبود مسیر IPv6 واقعی روی دستگاه به‌طور خودکار AAAA غیرفعال می‌شود
    enable_dynamic_xray_handshake: bool = True  # تنظیم پویای مهلت handshake داخلی Xray برای لایه‌های Fragment/CleanCF/Upstream
    enable_cf_worker_non_cf_probe: bool = True  # پرهیز از تله Error 1000 (کلودفلر-به-کلودفلر) برای نودهای Worker/Pages
    enable_fragmented_cert_pin: bool = True     # ارسال تکه‌تکه ClientHello در cert_pinner برای عبور از SNI Reset در لایه ۳
    upstream_dpi_concurrency: int = 10          # سقف امن دانلود هم‌زمان ۶۴KB روی تونل تک‌لوله --upstream 10808
    enable_cf_payload_verify: bool = True       # تایید دومرحله‌ای IP تمیز کلودفلر با عبور ۳۲KB داده (رد آی‌پی‌های نیمه‌تمیز)

    # --- لایه SQLite WAL و خروجی جریانی ---
    sqlite_batch_commit_size: int = 2000
    sqlite_healthy_flush_size: int = 100    # کامیت سریع‌تر سالم‌ها در SQLite جهت حفظ داده در قطع برق (رفع N-11)
    sqlite_cache_size_kb: int = 64_000      # 64MB بهینه برای بار نوشتنی (رفع P7)
    sqlite_mmap_size_bytes: int = 134_217_728  # 128MB
    sqlite_retain_runs: int = 20            # نگهداری خودکار ۲۰ اجرای اخیر (0 = نامحدود)
    # --- تنظیم خودکار منابع لایو (CPU / RAM / سرعت کارت شبکه / نرخ خطا) ---
    enable_auto_tune: bool = True           # تنظیم پویا (با --auto-tune / --no-auto-tune قابل کنترل دستی است)
    scan_speed_mode: str = "balanced"       # ultra_fast | fast | balanced | deep | overdrive | kyc | dual10808
    auto_tune_profile: str = "balanced"     # balanced | turbo | overdrive (حداکثر بهره‌وری بالای استاندارد)
    auto_tune_interval_sec: float = 2.0     # بازه پایش و تنظیم خودکار منابع (ثانیه)

    # --- خروجی زنده، فولدر JSON تک‌پراکسی و Checkpoint مرحله‌به‌مرحله ---
    show_live_healthy: bool = False         # عدم چاپ پراکسی‌های سالم در Command Prompt (قابل فعال‌سازی با --show-live-healthy)
    live_json_dir: Path = field(default_factory=lambda: Path("output/live_proxies"))
    checkpoint_file: Path = field(default_factory=lambda: Path("output/.scan_checkpoint.json"))
    live_working_txt: Path = field(default_factory=lambda: Path("output/candidates-live.txt"))
    live_working_jsonl: Path = field(default_factory=lambda: Path("output/candidates-live.jsonl"))
    verified_working_txt: Path = field(default_factory=lambda: Path("output/verified.txt"))
    unverified_64kb_txt: Path = field(default_factory=lambda: Path("output/unverified_64kb.txt"))
    dpi_cut_txt: Path = field(default_factory=lambda: Path("output/dpi_cut.txt"))
    finalmask_ready_json: Path = field(default_factory=lambda: Path("output/finalmask_ready.json"))
    sub_fetched_txt: Path = field(default_factory=lambda: Path("output/sub_fetched_proxies.txt"))
    clean_residential_txt: Path = field(default_factory=lambda: Path("output/clean_residential.txt"))

    # --- تحلیل هم‌زمان تمیزی آی‌پی خروجی با اجماع ۴ سرویس (IP2Location + proxycheck + ipapi.is + AbuseIPDB) ---
    enable_ip_quality_check: bool = True    # با تنظیم حداقل یک کلید API (یا --ip-check-keyless) به‌طور هم‌زمان فعال می‌شود
    ip2location_api_key: str = IP2LOCATION_API_KEY  # کلید IP2Location.io (از همین فایل، .env یا --ip2location-key)
    proxycheck_api_key: str = PROXYCHECK_API_KEY    # کلید proxycheck.io (۱۰۰۰ استعلام رایگان روزانه)
    ipapi_is_api_key: str = IPAPI_IS_API_KEY        # کلید ipapi.is (۱۰۰۰ استعلام رایگان روزانه)
    abuseipdb_api_key: str = ABUSEIPDB_API_KEY      # کلید AbuseIPDB (۱۰۰۰ استعلام رایگان روزانه)
    abuseipdb_max_age_days: int = 90        # بازه بررسی گزارش‌های سوءاستفاده در AbuseIPDB (روز)
    ip_quality_keyless: bool = False        # استفاده از حالت بدون کلید IP2Location.io (تا ۱۰۰۰ استعلام روزانه)
    ip_quality_accept_basic_clean: bool = False  # اگر False باشد، پلن پایه بدون پرچم امنیتی برچسب Clean Residential نمی‌گیرد
    ip_quality_cache_days: int = 0          # 0 = آی‌پی‌های بررسی‌شده قبلی هرگز دوباره بررسی نشوند (N>0 = اعتبار N روزه)
    ip_quality_api_delay_sec: float = 0.35  # حداقل فاصله زمانی بین درخواست‌های API (ثانیه)
    ip_quality_concurrency: int = 3         # تعداد Workerهای هم‌زمان تحلیل تمیزی آی‌پی
    ip_quality_timeout_sec: float = 10.0    # تایم‌اوت هر درخواست تحلیل آی‌پی (ثانیه)
    ip_quality_min_clean_score: int = DEFAULT_MIN_CLEAN_SCORE  # حداقل امتیاز تمیزی (۰ تا ۱۰۰) برای ثبت در clean_residential.txt
    explicit_resource_bounds: set[str] = field(default_factory=set)  # سقف‌های منابع تعیین‌شده صریح از CLI

    # --- قابلیت‌های فاز ۱، ۲ و ۳ (نسخه v49) ---
    target_healthy_count: int = 0           # توقف زودهنگام پس از یافتن N پراکسی سالم (0=غیرفعال)
    target_clean_count: int = 0             # توقف زودهنگام پس از یافتن N آی‌پی تمیز خانگی (0=غیرفعال)
    cf_scan_mode: str = "normal"            # حالت اسکن /24 کلودفلر: quick | normal | full
    serial_benchmark_top_n: int = 0         # بنچمارک واقعی سرعت دانلود (تکی، concurrency=1) + آپلود + Jitter روی Top-N (0=خاموش)
    serial_benchmark_bytes: int = 1_048_576 # حجم دانلود تست سرعت واقعی ترتیبی (پیش‌فرض ۱ مگابایت)
    serial_benchmark_timeout_sec: float = 12.0
    serial_benchmark_upload: bool = True    # بررسی واقعی قابلیت آپلود HTTP POST در بنچمارک ترتیبی
    stability_rounds: int = 3               # تعداد دور سنجش پایداری و Jitter روی Top-N
    site_check_targets: tuple[str, ...] = ()  # تست دسترسی سایت‌محور (مثلاً google,youtube,github,telegram,openai)
    enable_multi_export: bool = True        # تولید خروجی چندفرمتی (Base64، Clash YAML، sing-box، Xray Balanced، تفکیک کشور/پروتکل)
    export_routing_mode: str = "iran-smart" # iran-smart (.ir مستقیم + AI/Bank + بلاک تبلیغات) | global
    export_block_ads: bool = True           # مسدودسازی تبلیغات/ردیاب‌ها در پروفایل‌های Clash/sing-box/Xray
    enable_utls_rotate: bool = False        # چرخش خودکار اثرانگشت uTLS (chrome/firefox/safari/edge/ios) برای عبور از JA3/JA4
    enable_antidetect_export: bool = False  # تولید خروجی گروهی Anti-Detect (Dolphin / AdsPower / GoLogin)
    enable_smart_chain: bool = False        # زنجیره‌سازی خودکار دوپرشی Entry ایران -> Exit خانگی/KYC
    enable_security_audit: bool = False     # ممیزی امنیتی درون‌تونل (MITM + تزریق محتوا + نشت DNS)
    enable_resident_pool: bool = False      # استخر هسته‌های مقیم با Hot-Swap API (Xray gRPC / sing-box Clash API)
    gateway_port: int = 10888               # پورت پیش‌فرض درگاه پراکسی محلی چرخشی با Failover خودکار
    # --- قابلیت‌های نسخه v50 (بسته A و بسته C) ---
    strict_security: bool = False           # رد خودکار کانفیگ‌های بدون TLS یا allowInsecure=1 پیش از اسکن
    enable_udp_nat_check: bool = False      # تست واقعی UDP Relay و نوع NAT (STUN RFC 5780) روی Top-N سالم
    enable_dpi_grid_scan: bool = False      # اسکن گرید تطبیقی ۲مرحله‌ای Fragment (length x interval x packets) با کش ISP
    enable_warp_chain: bool = False         # تولید خودکار کانفیگ زنجیره‌ای Proxy -> WARP برای IPهای دیتاسنتر سریع
    warp_private_key: str = ""              # کلید خصوصی WireGuard WARP (اختیاری — خالی = Placeholder آماده جایگذاری)
    warp_endpoint: str = "162.159.192.1:2408"
    warp_reserved: str = ""                 # ۳ بایت reserved اختیاری مانند "12,34,56"
    gateway_strategy: str = "lowest-ping"   # lowest-ping | cleanest-ip | round-robin | sticky-per-host
    # --- قابلیت‌های نسخه v52: ممیزی ۱۰۰٪ رایگان بانکی / KYC (بدون هیچ API پولی) ---
    enable_kyc_audit: bool = False          # فعال‌سازی ممیزی رایگان بانکی/KYC (DNSBL + RDAP/BGP/RPKI + rDNS + Multi-GeoIP + پورت باز + Elite + Sticky + Shodan)
    enable_shodan_internetdb: bool = True   # Shodan InternetDB (۱۰۰٪ رایگان و بدون کلید API، با کش دائمی SQLite)
    ipqs_api_key: str = IPQS_API_KEY        # IPQualityScore (۱٬۰۰۰ استعلام رایگان/ماه، با کش دائمی SQLite)
    scamalytics_username: str = SCAMALYTICS_USERNAME
    scamalytics_api_key: str = SCAMALYTICS_API_KEY  # Scamalytics (۵٬۰۰۰ استعلام رایگان/ماه، با کش دائمی SQLite)
    kyc_audit_top_n: int = 10               # تعداد پراکسی‌های برتر مشمول ممیزی رایگان KYC (پیش‌فرض ۱۰)
    kyc_bank_ready_txt: Path = field(default_factory=lambda: Path("output/kyc_bank_ready.txt"))
    kyc_audit_report_json: Path = field(default_factory=lambda: Path("output/kyc_audit_report.json"))
    # --- قابلیت‌های نسخه v85: لودبالانسر Multi-Edge کلودفلر، کارنامه ISP، درمانگر خودکار کانفیگ و رفع گلوگاه‌های ایران ---
    enable_cf_multi_edge_failover: bool = True   # تولید خودکار بسته خودترمیم چند-آی‌پی کلودفلر (۳ تا ۵ ساب‌نت /24 مجزا)
    cf_multi_edge_max_nodes: int = 12            # حداکثر نود کلودفلری برتر مشمول بسته‌بندی Multi-Edge
    cf_multi_edge_count: int = 4                 # تعداد آی‌پی لبه تمیز از ساب‌نت‌های /24 متفاوت برای هر نود کلودفلر
    enable_isp_survival_profiler: bool = True    # ساخت کارنامه زنده فیلترینگ و بقای پروتکل/ترنسپورت/پورت/CDN روی ISP فعلی
    enable_isp_profile_prioritize: bool = True   # اولویت‌دهی خودکار ترکیب‌های برنده اسکن قبلی در ابتدای صف اسکن جدید
    enable_smart_config_healer: bool = True      # درمانگر هوشمند کانفیگ‌های نیمه‌مرده (چرخش uTLS/ALPN/پورت جایگزین TLS کلودفلر)
    smart_healer_max_candidates: int = 120       # سقف تعداد نودهای نیمه‌مرده ارسالی به درمانگر خودکار در هر اجرا
    enable_subnet_16_escalation: bool = True     # ارتقای هوشمند قرنطینه بلک‌هول به ساب‌نت /16 پس از ۳ ساب‌نت /24 مرده
    subnet_16_timeout_threshold: int = 24        # آستانه تعداد آی‌پی‌های تایم‌اوت یک /16 برای قرنطینه سریع (قابل بازگشت در Pass 2)
    tcp_syn_rate_per_sec: float = 0.0            # محدودکننده نرم نرخ ارسال SYN در ثانیه (0=خودکار؛ مثلاً 180 برای CGNAT محدود ایران)
    enable_xray_tcp_nodelay: bool = True         # فعال‌سازی sockopt.tcpNoDelay روی Outboundهای TCP برای حذف تأخیر Nagle
    enable_http_to_https_pivot: bool = True      # تغییر مسیر هوشمند از HTTP:80 به HTTPS:443 پس از ریست/EOF در تلاش اول
    # --- قابلیت‌های نسخه v86: Multi-CDN Clean-IP، ساب هوشمند، پروفایل چند-ISP، ECH خودکار، Fragment کلاینت و کلاینت خودترمیم ---
    enable_multi_cdn_clean_ip: bool = True       # کشف و جایگزینی خودکار آی‌پی لبه تمیز برای Fastly/Gcore/CloudFront/ArvanCloud/BunnyCDN
    multi_cdn_sample_per_provider: int = 24      # تعداد آی‌پی نمونه جهت تست برای هر CDN غیرکلودفلر
    clean_cdn_ips_file: Path | None = None       # فایل اختیاری آی‌پی‌های تمیز Multi-CDN (فرمت: Fastly,151.101.1.1:443)
    enable_multi_cdn_edge_failover: bool = True  # ساخت بسته Multi-Edge Failover برای Fastly/Gcore/CloudFront/... در کنار کلودفلر
    enable_sub_yield_attribution: bool = True    # نسبت‌دهی دقیق پراکسی‌های سالم/تمیز/KYC به لینک ساب مبدأ در SQLite Leaderboard
    enable_sub_backoff_quarantine: bool = True   # قرنطینه تصاعدی خودکار لینک‌های سابِ با بازده صفر متوالی در اجراهای بعدی
    sub_quarantine_zero_streak: int = 3          # تعداد اجرای متوالی با ۰ سالم پیش از فعال‌سازی قرنطینه ساب (12h->24h->48h->96h)
    enable_multi_isp_profiles: bool = True       # تفکیک خودکار کارنامه بقا و تنظیمات بهینه به ازای هر اپراتور (ASN/ISP)
    enable_resident_prewarm: bool = True         # پیش‌گرمایش موازی هسته‌های مقیم Xray در ResidentCorePool + بهینه‌سازی Hot-Swap
    enable_auto_ech_discovery: bool = False      # استخراج خودکار رکورد DNS HTTPS/SVCB (ECH) از DoH و تزریق به کانفیگ‌های TLS
    export_fragment_client_bundle: bool = True   # تولید بسته آماده Import کلاینت‌های v2rayNG و sing-box 1.14+ از نودهای Fragment/Healed
    # --- قابلیت‌های نسخه v87: تونل خروجی منجمد با ۵ ورودی هم‌کشور، تکامل ژنتیکی DPI، شکارچی تله‌عسل، رادار ساعتی، خزانه بانکی و برداشت ۶۴KB ---
    elastic_entry_count: int = 5                 # تعداد پروکسی‌های ورودی کشسان (۲ تا ۵) — همگی از یک کشور واحد
    elastic_entry_country: str = ""              # کد ۲حرفی کشور واحد ورودی‌ها (خالی = انتخاب خودکار بهترین تک‌کشور)
    enable_circadian_radar: bool = True          # ثبت تلمتری ساعتی ۲۴×۷ فیلترینگ اپراتور و پیش‌گرمایش پیش‌بینانه ساعت بعد
    enable_edge_harvester: bool = True           # برداشت خودتغذیه آی‌پی‌های لبه CDN تاییدشده در تست ۶۴KB و تزریق در اسکن‌های بعدی
    enable_sub_set_cover_report: bool = True     # تحلیل ریاضی Greedy Set-Cover و کشف اتاق پژواک ساب‌های تکراری پس از اسکن
    enable_dpi_genome_auto_apply: bool = True    # بارگذاری خودکار ژنوم برنده ISP DNA ذخیره‌شده برای لایه ۳ FinalMask
    banking_vault_max_velocity_kmh: float = 800.0

    # --- قیف اسکن آبشاری سه‌مرحله‌ای (خیلی سریع -> سریع -> معمولی — v88) ---
    enable_tiered_funnel: bool = True            # فعال‌سازی اسکن سه‌مرحله‌ای با پارامترهای مجزا برای هر مُد
    tiered_funnel_mode: str = "cascade"          # cascade | ultra_fast | fast | normal
    tiered_spillover_min_samples: int = 200      # حداقل نمونه پیش از فعال‌سازی مدارشکن سرریز مرحله ۱
    tiered_spillover_timeout_pct: float = 90.0   # آستانه درصد تایم‌اوت نرم مرحله ۱ برای سرریز فوری به مرحله ۲
    tier1_tcp_timeout_sec: float = 1.2
    tier1_probe_timeout_sec: float = 2.2
    tier1_xray_instances: int = 24
    tier1_singbox_instances: int = 4
    tier1_batch_size: int = 32
    tier1_aimd_max: int = 340
    tier1_cooldown_sec: float = 1.5
    tier2_tcp_timeout_sec: float = 2.8
    tier2_probe_timeout_sec: float = 4.5
    tier2_xray_instances: int = 14
    tier2_singbox_instances: int = 3
    tier2_batch_size: int = 16
    tier2_aimd_max: int = 180
    tier2_cooldown_sec: float = 2.5
    tier3_tcp_timeout_sec: float = 5.0
    tier3_probe_timeout_sec: float = 9.5
    tier3_xray_instances: int = 8
    tier3_singbox_instances: int = 2
    tier3_batch_size: int = 10
    tier3_aimd_max: int = 75
    tier3_max_candidates: int = 800
    tier3_max_duration_sec: float = 120.0        # حداکثر زمان اجرای مرحله ۳ قیف (ثانیه)
    # --- دسته‌بندی ۵تایی هم‌کشور / هم‌منطقه با Failover خودکار (v89) ---
    enable_regional_batches: bool = True         # ساخت خودکار Batchهای ۵تایی هم‌کشور و ترجیحاً هم‌منطقه در پایان اسکن
    regional_batch_size: int = 5                 # تعداد پراکسی سالم در هر Batch (پیش‌فرض ۵؛ قابل تنظیم ۲ تا ۵۰)
    regional_batch_max_batches: int = 12         # حداکثر تعداد Batchهای تولیدی در خروجی
    regional_batch_country: str = ""             # فیلتر کشور خاص (مثلاً DE؛ خالی = تمام کشورهای برتر)
    regional_batch_region: str = ""              # فیلتر منطقه/شهر ترجیحی (مثلاً Frankfurt؛ خالی = بهترین منطقه)
    regional_batch_strategy: str = "leastPing"   # leastPing | fallback
    regional_batch_direct_iran_only: bool = False  # فقط نودهای مستقیم از ایران
    regional_batch_clean_only: bool = False      # فقط نودهای Clean Residential

    def ensure_dirs(self) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.single_json_path.parent.mkdir(parents=True, exist_ok=True)
        self.live_working_txt.parent.mkdir(parents=True, exist_ok=True)
        self.live_json_dir.mkdir(parents=True, exist_ok=True)
        self.verified_working_txt.parent.mkdir(parents=True, exist_ok=True)
        self.finalmask_ready_json.parent.mkdir(parents=True, exist_ok=True)
