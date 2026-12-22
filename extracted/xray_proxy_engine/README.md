# Dual-Core Xray Proxy Engine (v100)

موتور اسکن، احیا و مخفی‌سازی پراکسی دوهسته‌ای (`Xray-core v26.11.9+` و `sing-box 1.14+` + هسته `Aether`) سازگار با پایتون ۳.۱۱ تا ۳.۱۴+ (ویندوز ۱۱ و اندروید ۱۶ بدون روت)، با ۷ مُد سرعت اسکن (`--scan-mode`)، قیف آبشاری ۳مرحله‌ای + ۵ لایه ضد‌فیلترینگ ایران، ادامه مرحله‌به‌مرحله (`--resume`) و `AutoTuner` لایو.

## معماری پروژه

```text
xray_proxy_engine/
├── main.py               # رابط خط فرمان (CLI)، انتخاب مُد سرعت (--scan-mode) و اجرای داشبورد (--web)
├── config.py             # تنظیمات پیش‌فرض پایپ‌لاین، هسته‌ها و متادیتای نسخه (ENGINE_VERSION)
├── pipeline/             # لایه ارکستراسیون OOP (context، checkpoint_sync، events، stages، runner)
├── parsers/              # پارس ۲۶ پروتکل (VLESS/VMess/Trojan/SS/Hy2/TUIC/AnyTLS/AWG/...) و all_proxies.json
├── precheck/             # حل موازی DoH (HTTP/2 + Hedged) و پیش‌چک TCP با قرنطینه /24 و /16
├── cores/                # مدیریت Xray/sing-box، بیلدر Batch/Raw-Splicing، Cert-Pinner و ResidentCorePool
├── scanner/              # HealthScanner، TieredFunnel، RescueEngine، MultiPassRetry، KYC و Honeypot
├── storage/              # SQLite (WAL/Async Writer)، CheckpointManager، LiveExporter و MultiFormatExporter
├── utils/                # AutoTuner، ScanSpeedModes، ObfsLab، Aether/WARP، RegionalBatch و BankingShield
├── web_server.py         # سرور محلی داشبورد وب (Pure Asyncio + SSE + توکن امنیتی --web-token)
├── web_routes/           # ماژول‌های API وب (v86..v99) و StaticAssetServer (gzip + ETag)
├── web/index.html        # داشبورد یکپارچه فارسی ۹ تبه با تب‌بندی درونی چندسطحی (تم روشن/تیره + موبایل)
├── doctor.py             # تشخیص سلامت محیط (ویندوز ۱۱ و اندروید ۱۶ بدون روت)
├── report_exporter.py    # گزارش‌گیری و فیلتر پیشرفته از proxy_scanner.db
└── tests/                # ۸۷ مجموعه تست رگرسیون (اجرا با pytest یا python tests/run_all.py)
```

## داشبورد وب یکپارچه v100 (۹ تب اصلی بدون هم‌پوشانی)

با اجرای `python main.py --web` (آدرس `http://127.0.0.1:8765`، یا با قفل توکن `--web-token auto`) تمام قابلیت‌ها در ۹ تب تخصصی بدون تکرار در دسترس هستند:

| تب اصلی | مسئولیت و ابزارهای یکپارچه‌شده در v100 |
|---|---|
| **📡 نتایج زنده (`mtLive`)** | استپر ۴فازه مراحل، نوار انتخاب فشرده ۷ مُد اسکن، **بازاسکن هدفمند آخرین تست (سالم/خراب/هر دو + فیلتر مرحله خرابی)**، جدول فیلتر/گروه‌بندی/صفحه‌بندی سالم‌ها، اجماع ۴سرویسه IP، مانیتور زنده سخت‌افزار و AutoTuner، کنسول زنده |
| **📱 کلاینت VPN (`mtClient`)** | اتصال یک‌کلیکه (System Proxy / TUN / Local / چندنودی / Aether مستقل)، استودیوی Batch هم‌کشور و تونل خروجی منجمد (همگام زنده با تنظیمات)، **سپر بانکی + خزانه + شکارچی تله‌عسل (Honeypot)** |
| **⚙️ تنظیمات (`mtSettings`)** | تست زنده پراکسی بالادستی، ورودی‌ها و باینری‌ها، **AutoTuner یکپارچه (خودکار/دستی)** + پنل کامل ۷ مُد و ۴۹ فاکتور سرعت، تنظیمات WARP، **کلیدهای API و IP (۴ سرویس + KYC + توکن‌ها)**، تنظیمات پیشرفته ۱۰۰٪ با فیلتر پیش‌فرض *فقط منحصربه‌فرد*، دستور CLI و فایل‌های خام اسکنر |
| **🌌 کلادفلر Aether (`mtAether`)** | کنترل کامل `CluvexStudio/Aether` (MASQUE H2/H3، WG، Gool/MIM)، قفل کشور (`--exit-loc`)، استخر چندنمونه‌ای، تمیزسازی معکوس، اسکنر IP تمیز و تایید عمیق **Ironclad** |
| **🔎 کشف ساب (`mtDiscover`)** | خزنده خودکار مخازن GitHub، Gist و صفحات وب با تبدیل Raw، تایید زنده پراکسی و ساخت/ادغام `sub.txt` |
| **🌐 هاب ساب (`mtSubHub`)** | مرجع واحد تمام اشتراک‌ها و بسته‌های **Chocolate4U**، اشتراک WARP (قبل/بعد)، ساب‌ساز سفارشی Sub-Store، زنجیره دوپرشی، QoS و Multi-Edge CF، کارنامه ISP، Multi-CDN، ECH و رادار ۲۴×۷ |
| **🔄 درگاه و ابزارها (`mtGateway`)** | **مرکز واحد درگاه محلی چرخشی** (پورت، استراتژی یکپارچه، Watchdog، Split-Routing، گارد ۳ثانیه‌ای)، MTProto و Anti-Detect، اسکنر REALITY SNI و جراح کانفیگ/کلونر CDN |
| **🤖 اتوپایلوت ۲۴/۷ (`mtAutopilot`)** | زمان‌بند Smart/Recheck/Full، بازتست سریع Keep-Alive و انتشار خودکار در Telegram / Private Gist / Webhook |
| **🧪 آزمایشگاه مخفی‌سازی (`mtObfsLab`)** | **مرکز یکپارچه ضد-DPI و Fragment**: بنچمارک جایگشت (هسته جداگانه برای هر حالت با کنترل AutoTuner)، گرید Fragment ISP، تکامل ژنتیکی DPI (`ISP DNA`) و سازنده قابل ویرایش بسته Fragment کلاینت |

## نصب پیش‌نیازها و اجرا (ویندوز ۱۱ و اندروید ۱۶)

1. فایل‌های اجرایی `xray` (`v26.11.9+`)، `sing-box` (`1.14+`) و در صورت نیاز `aether` را در پوشه `bin/` بگذارید (یا از `--install-cores` / داشبورد وب خودکار دانلود کنید).
2. وابستگی‌ها را نصب کنید (در اندروید/Termux بدون نیاز به Rust یا کامپایلر C از `bash setup_android.sh` استفاده کنید):

```powershell
pip install -r requirements.txt
python doctor.py                  # بررسی سلامت محیط، باینری‌ها و سنسورهای AutoTuner
python main.py --web              # اجرای داشبورد وب روی http://127.0.0.1:8765
```

## دستورات کلیدی CLI

```powershell
# ۱. اسکن متعادل ایران با قیف ۵لایه + AutoTuner + پراکسی کمکی 10808
python main.py -i proxies.txt --upstream socks5://127.0.0.1:10808 --upstream-mode dual --smart-order

# ۲. اسکن با انتخاب مستقیم یکی از ۷ مُد سرعت (ultra_fast | fast | balanced | deep | overdrive | kyc | dual10808)
python main.py --sub sub.txt --scan-mode fast --region-batch-size 5

# ۳. ادامه دقیق از آخرین مرحله قطع‌شده پس از Ctrl-C یا قطعی برق
python main.py --sub sub.txt --upstream socks5://127.0.0.1:10808 --resume

# ۴. اجرای دستی بدون AutoTuner با تعیین تعداد هسته‌ها
python main.py -i proxies.txt --no-auto-tune --xray-instances 16 --batch-size 10

# ۵. بازاسکن هدفمند فقط روی پراکسی‌های سالم، خراب یا هر دو از آخرین تست SQLite
python main.py --rescan-last both   # یا healthy | failed --rescan-failure-stages tcp_precheck,rescue_timeout

# ۶. گزارش‌گیری و فیلتر پیشرفته از دیتابیس SQLite
python report_exporter.py --route Iran-All --no-dpi-cut --min-speed 100 --unique-ip --sort-by clean --limit 200
```

## خروجی‌های اصلی

* **`output/verified.txt`** و **`output/clean_residential.txt`**: پراکسی‌های سالم تاییدشده (۶۴KB) و آی‌پی‌های تمیز خانگی مرتب‌شده بر اساس امتیاز تمیزی و پینگ.
* **`output/live_proxies/`**: فایل‌های JSON تک‌پراکسی زنده برای Xray/v2rayN و `sing-box 1.14+` (`*.json` + `*.meta.json`).
* **`output/exports/`**: بسته‌های چندفرمتی (Base64، Clash، sing-box، Chocolate4U Lite، Batch هم‌کشور، Multi-Edge، WARP و Fragment).
* **`output/obfs_lab/`**: گزارش‌های آزمایشگاه مخفی‌سازی (`obfs_report.{json,md,csv}` و `winner_config.json`).
* **`output/proxy_scanner.db`**: دیتابیس SQLite شامل `scan_runs`، `healthy_proxies`، `scan_failures`، `ip_intelligence`، ۴ جدول اختصاصی سرویس‌های IP، `node_reliability` و نمای `proxy_scan_overview`.

## اجرای تست‌ها (۸۷ مجموعه تست)

```powershell
pytest                  # پشتیبانی بومی async بدون نیاز به pytest-asyncio
python tests/run_all.py # اجرای یک‌جا و مستقل کل ۸۷ مجموعه تست
```

تاریخچه کامل تغییرات نسخه‌ها در [CHANGELOG.md](CHANGELOG.md) ثبت شده است.
