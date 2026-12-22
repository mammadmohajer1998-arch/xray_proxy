## v100 — Full Scan Speed Factors Studio, 7 Scan Speed Modes & 26-Key Settings Overlap Fix

- **Unified 7 Scan Speed Modes Engine (`utils/scan_speed_modes.py`)**:
  - Added 7 ready-to-run speed/recall modes (`ultra_fast`, `fast`, `balanced`, `deep`, `overdrive`, `kyc`, `dual10808`) that automatically compute and populate all timeouts, concurrencies, AIMD bounds, 3-tier cascade parameters, retry passes, and zero-loss accelerators with automatic Desktop (Windows 11) vs. Android 16 safety caps.
  - Added CLI `--scan-mode` flag in `main.py` with clean precedence: mode defaults fill first, while explicit CLI flags and `advanced_overrides` override mode values cleanly.
- **Web API Routes (`web_routes/v99_routes.py`, `web_server.py`)**:
  - Exposed `scan_modes` catalog inside `GET /api/bootstrap`.
  - Added `GET /api/scan-modes?platform=auto|windows|android` and `POST /api/scan-modes/apply` (supporting both instant preview `save=false` and persisted apply `save=true`).
  - Added `scan_speed_mode` to `config.py`, `utils/advanced_config_registry.py`, and `utils/settings_store.py`.
- **Complete Speed Factors Control Panel (`web/index.html`)**:
  - Built `#scanSpeedFactorsCard` with interactive 7-mode selector cards (`#scanModeGrid`), quick badges, and direct controls for all 4 factor groups (Timeouts, Concurrency & AIMD, 3-Tier Cascade & Spillover, and Accelerators & Retries).
- **26-Key Overlap Bug Fix (`web/index.html`)**:
  - Fixed silent override bug in `collectSettings()` by reading `[data-adv-key]` elements **before** primary `BOOL_KEYS`/`VAL_KEYS` (`cfg_*`) controls.
  - Added `wireMirroredSettingsSync()` to keep primary `cfg_*` controls and mirrored `[data-adv-key]` inputs bidirectionally synchronized in real time.
- **Full Web UI Consolidation, Deduplication & Runtime Fixes (`web/index.html`)**:
  - **DPI Evolution & Fragment Lab Unification (`mtObfsLab`)**: Consolidated ISP DPI Grid Scan, 3-generation Evolutionary Anti-DPI Genome (`ISP DNA`), and the configurable Fragment Client Bundle builder (`packets`, `length`, `interval`, `auto_ech`) inside `mtObfsLab` with 1-click matrix/bundle injection bridges (`applyLastDpiGridToObfsMatrix()`, `applyLastDnaGenomeToObfsMatrix()`, `syncFragmentBundleInputs()`).
  - **Local Gateway Consolidation (`mtGateway -> gwSubCore`)**: Moved `cfg_gateway_port` out of `mtSettings -> stResources` into `mtGateway -> gwSubCore`, removed legacy duplicate `gwStrategyLive` in favor of unified `cfg_gateway_strategy`, and added `openGatewaySubTabFromAnywhere()`.
  - **Regional Batch Live Sync (`mtSettings <-> mtClient`)**: Added bidirectional real-time synchronization (`wireRegionalBatchSync()`) across all 6 `cfg_regional_batch_*` ↔ `v89Rb*` controls plus direct navigation (`openClientBatchSubTab()`).
  - **Honeypot & Security Hub (`mtClient -> clSubBanking`)**: Relocated Honeypot Detector (`v87HoneypotCard`, `v87HoneypotUri`, `v87HoneypotOut`) from `mtSubHub` into Banking Shield with direct links to Local Gateway Guard and Anti-Detect Exporter.
  - **83 Mirrored Advanced Settings Filter (`stAdvancedAll`)**: Added default-checked `advHideMirroredChk` ("Unique-only") with `data-adv-mirrored="1"` tagging so mirrored keys stay 100% synced in DOM without visual clutter.
  - **Compact Presets, WARP/Aether Cross-Links & Download Deduplication**: Condensed `mtLive` Quick-Start Presets into a single-row bar linked to `#scanSpeedFactorsCard` (`openScanSpeedFactorsPanel()`), added clean navigation links across `stWarp`, `mtAether`, and `mtSubHub`, removed 9 duplicate packaged downloads from `stCli` (keeping raw scanner outputs + jump to `mtSubHub`), and removed 2 duplicate Chocolate4U buttons from `shSubChain`.
  - **Runtime JS Fixes**: Defined missing top-level `apiFetch()` and updated `apiJson()` to accept both `(url, payload, method)` and standard fetch-style `(url, {method, headers, body})` call signatures.
- **Tests**:
  - Added `tests/test_v100_scan_speed_modes.py` and `tests/test_v100_ui_consolidation.py` (8 dedicated UI consolidation & static HTML/JS integrity checks); verified **80/80** test suites passing with 0 duplicate DOM IDs, 0 nested/duplicate top-level JS functions, 0 missing `onclick`/`getElementById`/API references, balanced `<div>` trees across all 10 main panes, and valid JS syntax.

## v108 — Comprehensive Iran Bypass (`.dat` Builder + Crawler + Device Scanner) & Creative Dashboard Studios

* **استودیوی جامع بایپس سایت‌ها و برنامه‌های ایرانی (`utils/iran_bypass_dat.py` · `mtSubHub -> shSubIranBypass`)**:
  * انکودر و دیکودر خالص پایتون Protobuf (بدون وابستگی `protobuf`) برای تولید مستقیم فایل‌های باینری استاندارد **`geosite.dat`** و **`geoip.dat`** سازگار با صفحه Asset files در v2rayNG / Xray-core (شامل دسته‌های `IR`، `CATEGORY-IR`، `IRAN-APPS`، `IRAN-CUSTOM`، `IRAN-BANKS`، `IRAN-MESSENGERS`، `IRAN-SHOP`، `IRAN-MEDIA`، `IRAN-GOV`، `CATEGORY-ADS-ALL` و `PRIVATE` + تجمیع خودکار CIDRهای IPv4/IPv6).
  * کاتالوگ آفلاین جامع بیش از ۳۸۰ سایت ایرانی/بانکی/دولتی، ۱۷۰+ پکیج اندروید و ۷۵+ برنامه دسکتاپ ویندوز.
  * **اسکنر هوشمند برنامه‌های ایرانی نصب‌شده روی دستگاه کاربر** (Windows 11 Registry Uninstall + `tasklist` و Android 16 بدون روت `pm list packages` / `cmd package` با fallback روی `/sdcard/Android/data`).
  * **خزنده موازی چندمنبعی** (`Chocolate4U`، `bootmortis`، `v2fly`، `ipverse` IPv4/IPv6 + لینک‌های دلخواه کاربر) با پشتیبانی `--upstream`.
  * ویرایشگر دستی کامل دامنه‌ها (`domain:` / `full:` / `keyword:` / `regexp:`)، CIDRها، پکیج‌های اندروید، پروسه‌های ویندوز، استثناها (Force-VPN) + تولید یکجای `geosite.dat`، `geoip.dat`، لیست اپ‌های اندروید/ویندوز، قوانین v2rayNG/sing-box/Clash، بسته `iran_bypass_bundle.zip` و نصب یک‌کلیکه در `bin/`.
* **استودیوهای خلاقانه جدید داشبورد (`utils/dashboard_extras.py` · `web_routes/v108_routes.py` · `web/index.html`)**:
  * **کالبدشکافی خطاها (`ltFailures`)**: نمودار مراحل خطا، تحلیل فارسی از `failure_explainer.py`، خطاهای `parse_errors` و ارسال مستقیم به بازاسکن.
  * **خزانه پراکسی‌های طلایی (`ltGold`)**: ستاره‌دار کردن نودها از جدول سالم‌ها با برچسب/یادداشت و تست زنده اختصاصی.
  * **میدان رقابت نودها (`ltArena`)**: مسابقه رودرروی ۲ تا ۴ پراکسی (پینگ، سرعت، پایداری/جیتر، آنلاک و امتیاز قهرمان).
  * **نقشه آفلاین SVG کشورها (`ltGeoMap`)**: نمایش تراکم سالم‌ها/Clean/Bank-Ready با کلیک برای فیلتر فوری جدول.
  * **مقایسه دو اجرا و گزارش‌ساز گرافیکی (`ltReports`)**: مقایسه `Run A` با `Run B` (ماندگار، جدید، قطع‌شده، اختلاف پینگ) + خروجی `md / csv / txt / json`.
  * **شبیه‌ساز مسیریابی، نمای گرافیکی پرش‌ها و اتصالات زنده (`clSubRoute`)**: بررسی مسیر دقیق دامنه، IP، پکیج اندروید یا `.exe` + مانیتور ترافیک نشست.
  * **نگهداری دیتابیس/کش‌ها و بکاپ/بازیابی (`stMaintenance`)**: پاک‌سازی کش DNS/Fragment/`live_proxies`/اجراهای قدیمی، `VACUUM`، دانلود/بازیابی بکاپ JSON (بدون کلید محرمانه) و جدول Diff نسبت به پیش‌فرض‌ها.
  * **کاوشگر فایل‌ها و خروجی‌ها (`shSubFiles`)**: مشاهده، پیش‌نمایش متنی، دانلود تکی و دانلود ZIP کل `output/`.
  * **پالت فرمان سریع (`Ctrl+K`) و اعلان هوشمند مرورگر (Desktop Alerts + بوق ملایم)** در Topbar.
* **تست رگرسیون (`tests/test_v108_iran_bypass_and_studios.py`)**: کل **۸۷/۸۷ مجموعه تست** با موفقیت کامل پاس شدند.

## v99 — Native Obfuscation & Fragment Permutation Lab + Unified AutoTuner Control Center
- **Native Obfuscation & Fragment Grid Engine (`utils/obfs_benchmark_engine.py`):** Added full permutation benchmarking for a single healthy proxy covering Fragment grids (`packets × length × interval`, both Xray FinalMask and classic Freedom dialer), Noise (`finalmask.udp` light/heavy/hybrid & Freedom pre-noise), uTLS Fingerprints, ALPN, Kernel Sockopt (`tcpMaxSeg=536/1200`, `TFO`, `MPTCP`, `KeepAlive`), Mux, and sing-box native TLS/Record Fragment across `single`, `pairwise`, `smart_full`, and `cartesian` modes.
- **Isolated Core Per Variant + Live AutoTuner Controller (`utils/obfs_benchmark_engine.py`, `utils/platform_env.py`):** Every variant spawns its own isolated Xray/sing-box core instance on a dedicated `PortPool` port; `ObfsAutoTunerController` dynamically scales concurrent cores in Automatic mode via `SystemMetricsSampler` (CPU/RAM/error pressure) and strictly honors manual `obfs_lab_instances` in Manual mode.
- **Zero-Redundancy Unified AutoTuner Tab & Dedicated `🧪 آزمایشگاه مخفی‌سازی` Tab (`web_routes/v99_routes.py`, `web_server.py`, `web/index.html`):** Consolidated all Auto/Manual resource & core controls into `stResources` (auto-locking fields in Auto mode, unlocking every parameter in Manual mode), added 6 `/api/obfs-lab/*` endpoints + live SSE + JSON/Markdown/CSV/Winner-Config exports, and verified all 78/78 test suites.

## v98 — Aether Anti-DPI WARP/MASQUE Registration Fallback & Deep Data-Plane Ironclad Verification
- **Anti-DPI WARP/MASQUE Registration Fallback via Aether (`utils/aether_core.py`, `utils/warp_toolkit.py`):** Added `parse_aether_toml_file()`, `extract_warp_accounts_from_aether_files()`, and `register_warp_via_aether_fallback()` (`bin/aether --register <all|wg|masque> --fragment`), automatically wired into `ensure_warp_credentials()` when Cloudflare API is blocked (`warp_aether_register_fallback=True`).
- **Ironclad Deep Data-Plane Clean-IP Verification (`utils/aether_core.py`):** Added `verify_aether_endpoints_ironclad()` running real end-to-end Aether tunnel HTTP checks (with pure-Python HTTP/2 Data-Plane `GET /cdn-cgi/trace` fallback) to purge half-clean IPs from `aether_clean_ips_{mode}.json` / `aether_clean_ips.txt` before entering Failover and Multi-Instance pools.
- **Modular Routes, Minimal UI & Tests (`web_routes/v97_routes.py`, `web_server.py`, `web/index.html`, `tests/test_v98_aether_register_fallback_and_ironclad.py`):** Added `POST /api/warp/register-via-aether` and `POST /api/aether/ironclad-verify`, 1-click controls in WARP Settings and Aether Clean IP Scanner, and full regression coverage.

## v97 — Aether Multi-Instance Pool, Reverse Datacenter Cleaner, --exit-loc & Standalone Direct VPN Client
- **Exit-Location Lock (`--exit-loc`) & Live Stats (`--stats`) (`utils/aether_core.py`):** Added `normalize_aether_exit_loc()` / `is_valid_aether_exit_loc()` (`DE,SE`, `!IR,AZ,RU`), CLI/env generation, and real-time `live_stats` parsing (`rx_text`, `tx_text`, `exit_country`, `exit_colo`, `gateway_swaps`).
- **Multi-Instance Aether Pool (`utils/aether_pool.py`):** Added `AetherMultiInstancePool` running 2–4 lightweight Aether instances pinned to distinct `/24` clean endpoints behind a zero-dependency `LocalTcpPoolBalancer` (`127.0.0.1:1830`, Least-Connections + Round-Robin + automatic failover) to remove Layer-5 single-pipe HoL bottlenecks.
- **Reverse Datacenter Proxy Cleaner (`utils/aether_pool.py`):** Added `ReverseProxyAetherCleaner` (`Scanned Proxy -> Aether MASQUE-H2/Gool/MIM` with `--exit-loc`) exposing clean local SOCKS5/HTTP ports.
- **Standalone Aether Direct VPN Client (`utils/vpn_client.py`):** Added `connect_aether_direct()` with built-in Iran-Direct (`--route-direct`), Ad-Block (`--route-block`), `--exit-loc`, and live stats across `proxy`, `system_proxy`, and `tun` modes without requiring any scanned proxy.
- **Modular Routes & Minimal Web UI (`web_routes/v97_routes.py`, `web_server.py`, `web/index.html`):** Added 9 API routes, minimal preset chips & 2-card Aether suite, 1-click Standalone Aether Direct button in VPN Client, and `tests/test_v97_aether_pool_reverse_exitloc_direct.py`.

## v96 — Multi-Endpoint Aether Clean IP:Port Auto-Failover for Native Xray WARP-Before-Proxy
- **Anti-Correlated Aether Endpoint Selector (`utils/aether_core.py`):** Added `select_diverse_aether_endpoints()` selecting 2–8 clean Aether `IP:Port` endpoints across distinct `/24` subnets and ports (`443/8443/4443/8095/4500/500/1701`), returned as `failover_endpoints` by `load_cached_aether_clean_endpoint()` and `resolve_aether_clean_endpoint()`.
- **Zero-Loopback Native Xray Multi-Endpoint Failover (`utils/warp_chainer.py`, `utils/vpn_client.py`, `utils/iran_direct_rules.py`):** Extended `WarpConfig` with `failover_endpoints`, `masque_failover_endpoints`, `before_failover_enabled`, `before_failover_count`, `before_failover_strategy` (`leastPing` | `leastLoad`), and `before_failover_probe_interval`; builds `warp-entry`, `warp-entry-02`..`warp-entry-0K` (MASQUE-H2, MASQUE-H2+Fragment, WG+Noise), single-proxy failover paths (`proxy`, `proxy-w02`..`proxy-w0K`) + `observatory` + `warp-entry-balancer` (`apply_xray_warp_before_failover_routing`) with fixed exit-IP preservation, and multi-proxy expansion in `/sub/warp-before-*` + Chocolate4U Lite.
- **WARP Toolkit & Web Settings Panel (`utils/warp_toolkit.py`, `utils/settings_store.py`, `web/index.html`):** Always hydrates cached Aether failover endpoints when `warp_use_aether_clean_ip=True`, exposes `aether_failover_endpoints` in `/api/warp/status`, and adds `cfg_warp_before_failover_enabled`, `cfg_warp_before_failover_count`, `cfg_warp_before_failover_strategy`, and `cfg_warp_before_failover_probe_interval` controls in the WARP settings panel.
- **Tests:** Added `tests/test_v96_warp_before_multi_endpoint_failover.py` (75/75 test suites verified).

## v95 — Native Xray WARP-Before-Proxy (MASQUE-H2 & WG+Noise) Powered by Aether Clean IP:Port
- **Unified Aether Clean Endpoint Resolver (`utils/aether_core.py`):** Added mode-specific cache files (`aether_clean_ips_masque_h2.json`, `aether_clean_ips_masque_h3.json`, `aether_clean_ips_wg.json`), direct `bin/aether --scan turbo` binary discovery (`discover_aether_endpoint_via_binary`), and 4-tier single-source resolver `resolve_aether_clean_endpoint()` (`aether_live_peer -> aether_cache -> aether_binary -> aether_scanner`).
- **WARP Toolkit & Chainer Integration (`utils/warp_toolkit.py`, `utils/warp_chainer.py`, `utils/iran_direct_rules.py`):** Delegated `scan_warp_endpoints()` to Aether's multi-port ranges (`162.159.196–199/24` on `443/500/1701/4500/4443/8443/8095` for MASQUE-H2 and `162.159.192–195/24` + `188.114.96–99/24` for WG), auto-injected Aether clean IP:Port inside `ensure_warp_credentials()`, and exposed `entry_endpoint` / `entry_endpoint_source` in `warp_before_meta` and `iran_direct_meta`.
- **VPN Client, Subscriptions & Web Settings (`web_server.py`, `web_routes/v89_routes.py`, `utils/settings_store.py`, `web/index.html`):** Auto-injects Aether clean IP:Port into VPN client WARP-Before connections, `/sub/warp-before-*`, `/api/warp/ensure-keys`, and `/api/export/single-proxy`; syncs `/api/aether/scan-ips` results with WARP endpoints; adds `warp_use_aether_clean_ip` & `warp_aether_use_binary` toggles in the WARP settings panel.
- **Tests:** Added `tests/test_v95_warp_before_aether_clean_ip.py` (74/74 test suites verified).

## v89 — Same-Country / Same-Region 5-Proxy Failover Batch Builder & Live Client
- **New `utils/regional_batch.py`:** Automatically groups 5 (configurable 2..10) healthy proxies strictly from ONE country, prioritizing the SAME region/city/colo (via SQLite `ip_intelligence`, 70+ Cloudflare `colo` mappings, IANA timezone, or `/16` proximity) with Haversine geographic top-up inside the same country when a region has fewer than 5 nodes.
- **Anti-Correlated Failover Diversity:** 3-pass selection maximizes distinct `server_host`, `/24` subnet, and `exit_ipv4` independence (`independence_score`) so if one proxy fails, the remaining proxies keep the connection alive.
- **Multi-Core Failover Config Exports (`output/exports/region_batches/`):** Generates ready-to-import Xray-core v26+ (`observatory` 25s + `leastPing` + `fallbackTag`), sing-box 1.14+ (`urltest` 30s + `selector` + strict typed DNS), Clash/Mihomo (`fallback` + `url-test` + Iran-Smart routing), Plain URIs, Base64, and `regional_batches_manifest.json` automatically at the end of every scan.
- **Live VPN Client, Modular API & Subscription Hub (`utils/vpn_client.py`, `web_routes/v89_routes.py`, `web_server.py`, `web/index.html`):** Added 1-click `connect_regional_batch()`, `GET /api/v89/region-batch/catalog`, `POST /api/v89/region-batch/build`, `POST /api/client/connect-region-batch`, local sub endpoints `/sub/region-batch-{xray,singbox,clash,uris,base64}` + `/sub/region-batch/<batch_id>/<fmt>`, CLI flags (`--region-batch-size`, `--region-batch-country`, `--region-batch-region`, `--region-batch-strategy`, `--no-region-batch`), and interactive Country/Region Batch card in the VPN Client tab.
- **Tests:** Added `tests/test_v89_regional_batch.py` (all 71/71 test suites passing).

## v88 — Three-Tier Cascade Funnel (Ultra-Fast -> Fast -> Normal)
- **New `scanner/tiered_funnel.py`:** Three-tier cascade engine (`ultra_fast` 2.2s/x24/b32 -> `fast` 4.5s/x14/b16 + alt DNS/CF IP rotation -> `normal` 9.5s/x8/b10 + uTLS/ALPN rotation & budget caps).
- **3-Way Triage Router (`ALIVE` / `HARD_DROP` / `ESCALATE`):** Permanent failures (`poison_config`, `host_ip_leak`, `connection_refused`, `http_407`) drop immediately and are never re-scanned in later tiers.
- **Async Side-Lane 64KB Verification:** Tier 1 & Tier 2 ALIVE proxies verify 64KB + Warm Ping asynchronously in the background without stalling Ultra-Fast sweeps.
- **Spillover & Saturation Circuit-Breaker (`SpilloverGuard`) + Xray Handshake Lock:** Automatically forwards remaining unscanned nodes to Tier 2 on >=90% soft timeouts or NAT saturation, and locks Xray `policy.handshake` to `ceil(probe_timeout_sec)` per tier.
- **Android 16 Safety Caps, CLI Flags & Web UI:** Automatic mobile caps (`<=8` Xray / `<=20` batch), CLI `--tiered-mode {cascade,ultra_fast,fast,normal}` & `--no-tiered-funnel`, 26 registered advanced config fields, live parallel tier tracks, and dedicated Web UI card.
- **Tests:** Added `tests/test_v88_tiered_funnel.py` (all 70/70 test suites passing).

## v87 — 6 Breakthrough Innovations + Strict Same-Country 5-Entry Elastic Tunnel + Full Refactoring

- **1. Frozen-Exit / Same-Country 5-Entry Elastic Tunnel (`utils/elastic_tunnel.py` + `utils/vpn_client.py`):** Decouples censorship bypass (2–5 fast direct-Iran entry proxies strictly enforced from **one single country**) from external identity (1 frozen Bank-Ready/Clean-Residential exit proxy via Xray loopback `entry-bridge` + `Observatory leastPing` or sing-box 1.14+ `detour` + `urltest`). Zero exit-IP drift even on entry drop.
- **2. Evolutionary Anti-DPI Genome Optimizer (`utils/dpi_genome.py`):** 3-generation genetic search (elitism + crossover + mutation) over Fragment/uTLS/ALPN parameters producing shareable `ISP DNA Recipe` (`dna1:...`) auto-applied in Stage 0.
- **3. Active Honeypot & Trap Counter-Intelligence (`scanner/honeypot_detector.py`):** Client-side NXDOMAIN sinkhole probe (`.nxcanary.invalid`), selective censorship/DPI-echo timing, HTTP Date clock-skew, and coordinated Honeypot Farm clustering.
- **4. Circadian 24×7 Censorship Radar & Predictive Pre-Warming (`utils/circadian_radar.py` + SQLite `isp_hourly_telemetry`):** 24-hour survival heatmap per ISP with next-hour censorship drop alerts and predictive candidate pre-warming.
- **5. Banking Continuity Vault & Impossible-Travel Guard (`utils/banking_vault.py`):** Per-account locked geography, ASN & deterministic fingerprint seed with spherical Haversine velocity checks (> 800 km/h) and Residential→Datacenter drift blocking.
- **6. Greedy Minimum Set-Cover Sub Optimizer (`utils/sub_optimizer.py`) & 64KB Self-Feeding Edge Harvester (`utils/edge_harvester.py` + SQLite `isp_harvested_edges`):** Computes smallest subscription set covering ≥98% healthy nodes, detects ≥80% Jaccard echo chambers, and automatically feeds 64KB-verified CDN edges into future scans.
- **Modular v87 Web Routes (`web_routes/v87_routes.py`) & Dashboard UI (`web/index.html`):** 14 new endpoints + full interactive studios + full codebase DRY refactoring.

## نسخه v86 — ارتقای جامع ۵ بسته (Multi-CDN Clean-IP، کلاینت خودترمیم چندنودی، ساب هوشمند با قرنطینه تصاعدی، ECH/Fragment ۲۰۲۶ و معماری ماژولار وب با gzip/ETag)

* **بسته ۱ — اتصال کامل موتور Multi-CDN Clean-IP و Failover:**
  * اتصال `utils/multi_cdn_cleaner.py` به پایپ‌لاین (`pipeline/stages.py`) و افزودن `RescueEngine.run_multi_cdn_revival()` برای کشف و جایگزینی خودکار آی‌پی لبه تمیز در **Fastly، Gcore، CloudFront، ArvanCloud و BunnyCDN** (با حفظ SNI/Host).
  * افزودن `build_multi_cdn_failover_bundles()` در `utils/multi_edge_failover.py` برای تولید بسته‌های چندلبه `/24` مجزا (`multi_cdn_failover_{xray,singbox,clash,uris}`) و مسیرهای دانلود/ساب متناظر.
* **بسته ۲ — کلاینت VPN داخلی خودترمیم و چندنودی (`utils/vpn_client.py`):**
  * افزودن `build_xray_multinode_client_config()` (`observatory` + `leastPing`)، `build_singbox_multinode_client_config()` (`urltest` + `selector`) و `connect_multi_node()` برای اتصال هم‌زمان ۲ تا ۶ نود برتر.
  * افزودن **Auto-Failover** خودکار در Watchdog با **Sticky Bank Lock** (منع مطلق تغییر ناگهانی IP هنگام فعال بودن Banking Shield) و تاریخچه تله‌متری پینگ/نمودار Sparkline زنده.
* **بسته ۳ — هوشمندی منابع ساب، پروفایل چند-اپراتوری ISP و پیش‌گرمایش ResidentCorePool:**
  * نسبت‌دهی چندمنبعی سالم، آی‌پی تمیز و **Bank-Ready (`kyc_count`)** به هر لینک `sub.txt` در SQLite + **قرنطینه تصاعدی خودکار** (`12h -> 24h -> 48h -> 96h`) لینک‌های با بازده صفر متوالی (`zero_yield_streak` / `quarantined_until` / `skip_quarantined_urls`).
  * تفکیک خودکار کارنامه بقای ISP به ازای هر اپراتور (`output/isp_profiles/<isp_key>.json` با `infer_isp_profile_key()` و `list_isp_survival_profiles()`).
  * افزودن پیش‌گرمایش موازی اسلات‌های مقیم Xray (`prewarm_all_slots()` و `stats()`) در `cores/resident_pool.py`.
* **بسته ۴ — پروتکل‌ها و ضدسانسورهای ۲۰۲۶ (`utils/ech_and_fragment.py` و پارسرها):**
  * کشف خودکار **ECH (`Encrypted Client Hello`)** از رکورد DNS `HTTPS/SVCB` (`type=65`) از طریق DoH (متنی و باینری RFC 9460) و تزریق در `Xray` و `sing-box 1.14+`.
  * پشتیبانی `hop_interval` برای Hysteria2 Port-Hopping (`mport`) در Xray `udphop` و sing-box؛ پشتیبانی **XHTTP Split `downloadSettings`** (JSON و پارامترهای تخت `dl_addr`/`dl_port`/`dl_path`/`dl_mode`).
  * تولید خودکار بسته آماده Import کلاینت‌های v2rayNG و sing-box 1.14+ از نودهای Fragment/Healed (`exports/fragment_v2rayng.json`، `exports/fragment_singbox.json`، `exports/fragment_uris.txt`).
* **بسته ۵ — ماژولارسازی وب، فشرده‌سازی `gzip`/`ETag` و جدول صفحه‌بندی‌شده:**
  * ایجاد پکیج ماژولار `web_routes/` (`static_assets.py` با کش mtime + `gzip` + `ETag` + `304 Not Modified` و کاهش ~۷۵٪ حجم بارگذاری روی اندروید ۱۶؛ `v86_routes.py` با ۸ مسیر API جدید).
  * ایجاد فایل‌های استاتیک ماژولار `web/css/v86_modules.css` و `web/js/v86_modules.js` و ارتقای جدول نتایج `web/index.html` به صفحه‌بندی سریع (`50/100/250/500`) با `content-visibility: auto`.
* **مجموعه تست:** افزودن `tests/test_v86_features.py` — عبور کامل **۶۸ از ۶۸** مجموعه تست رگرسیون بدون خطا.

---

## v85 — Multi-Edge Self-Healing CF Failover, ISP Survival Profiler, Smart Config Auto-Healer & Deep Iran Bottleneck Fixes
- **Multi-Edge Self-Healing Cloudflare Failover (`utils/multi_edge_failover.py`)**: Wraps each healthy Cloudflare proxy with 3–5 Clean Cloudflare IPs from distinct `/24` subnets and exports ready-to-import failover bundles for Xray (`observatory` + `leastPing`), sing-box 1.14+ (`urltest` + `selector` + `default_domain_resolver`), Clash/Mihomo (per-node `fallback` + `CF-AUTO-FASTEST`), and expanded URIs (`/sub/cf-multi-edge*` & `POST /api/tools/cf-multi-edge/build`).
- **ISP Censorship & Survival Profiler (`utils/isp_survival_profiler.py`)**: Computes survival rate, DPI-cut rate, median ping, and composite score across protocols, transports, security modes, ports, CDNs, and combined signatures; persists `output/isp_survival_profile.json`, serves `GET /api/isp-profile`, and automatically boosts winning combinations on subsequent scans via `prioritize_records_by_isp_profile()`.
- **Smart Config Auto-Healer (`scanner/config_healer.py` & `cores/batch_builder.py`)**: Automatically revives salvageable failed proxies via targeted `uTLS` fingerprint rotation, `ALPN` downgrade (`http/1.1`), and alternate Cloudflare TLS ports (`2053/2083/2087/2096/8443`) while writing healed URIs directly to `revived_uri`.
- **Deep Iran Network Bottleneck Fixes**:
  - Added `/16` subnet quarantine + smooth `_SynRatePacer` token bucket in `precheck/tcp_precheck.py` to prevent CGNAT/router SYN-flood throttling.
  - Added multi-IP DoH bootstrap pool rotation on transient failure & poisoned IP filtering in `precheck/dns_resolver.py`.
  - Added `HTTP -> HTTPS` plain-IP pivot in `scanner/ip_prober.py` on plaintext HTTP DPI resets while avoiding Cloudflare Error 1000.
  - Added `sockopt.tcpNoDelay` & runtime `alpn_override` in `cores/batch_builder.py`.
  - Added `upstream_hol_guard` in `scanner/adaptive_limiter.py` with calibrated baseline drift (`0.02`) and `2.4x` spike backoff to detect TCP Head-of-Line saturation on single-pipe upstreams.
- **Web Dashboard & Reliability**: Added Multi-Edge CF Failover Studio & ISP Survival Profiler Studio in `web/index.html`, fixed `/api/tools/cf-multi-edge/build` JSON parsing in `web_server.py`, and verified all **67/67** test suites (`tests/run_all.py`).

## v84 — Direct Clean-IP Scanning for All Cloudflare Proxies & Multi-CDN Classification Across All Outputs
- **Direct Clean-IP Scanning for All Cloudflare Proxies (`utils/cdn_detector.py`, `pipeline/stages.py`, `precheck/tcp_precheck.py`, `scanner/health_scanner.py`, `scanner/rescue_engine.py`):**
  - Added `scan_all_cf_with_clean_ip=True` (`--no-cf-clean-all` to opt out) so every eligible Cloudflare proxy (including `*.workers.dev`, `*.pages.dev`, Cloudflare IPv4/IPv6 ranges, and `ws/grpc/xhttp/httpupgrade/splithttp/http`) is automatically assigned a verified Clean Cloudflare IP **before TCP Pre-Check and Layer 1** (in both Streaming and Sequential modes), eliminating redundant timeouts on filtered Cloudflare IPs while preserving original SNI/Host and exporting ready-to-use `revived_uri`.
  - Updated `precheck/tcp_precheck.py` (batch + streaming) to precheck `rec.runtime_address_override` directly, `scanner/health_scanner.py` to record CleanCF-preassigned healthy nodes under `scan_route='Iran-CleanCF'`, and `scanner/rescue_engine.py` Layer 2 to rotate to the next Clean CF IP on retry.
- **Multi-CDN Detection & Full Output Tagging (`utils/cdn_detector.py`, `models/schemas.py`, `storage/sqlite_manager.py`, `storage/live_exporter.py`, `storage/multi_exporter.py`, `report_exporter.py`, `utils/dashboard.py`, `web_server.py`, `web/index.html`):**
  - Added offline O(1) multi-CDN classifier distinguishing `Cloudflare`, `Cloudflare-Workers`, `Cloudflare-Pages`, `Fastly`, `CloudFront`, `Gcore`, `ArvanCloud`, `Akamai`, `BunnyCDN`, `Azure-CDN`, `Google-CDN`, `Imperva`, `Sucuri`, `CDN77`, `Other-CDN`, and `Direct` (with strict anti-false-positive guards for `XTLS-REALITY` and `WireGuard`/`AmneziaWG`).
  - Persisted `is_cdn` and `cdn_type` in SQLite `healthy_proxies` and `proxy_scan_overview` (auto-migrated), live single-proxy JSONs, `candidates-live.jsonl`, `verified.txt` remarks (`[CDN:<type>]` / `[Direct]`, controlled by `tag_cdn_in_remark`), terminal Dashboard, `report_exporter.py` (`--cdn-only`, `--cdn-type`, `--direct-only`), `exports/by_cdn/<type>.txt`, `exports/cdn_summary.json`, `/sub/cdn/<type>`, and Web Dashboard table/filter/grouping.
- **Tests:** Added `tests/test_v84_cf_clean_all_and_cdn_tagging.py` — 66/66 suites passing.

## v83 — Iran Restricted-Internet Network Bottleneck Elimination (8 End-to-End Network Fixes)
- **1. DoH Bootstrap IPs + Circuit-Breaker + Host IPv6 Blackhole Guard (`precheck/dns_resolver.py`, `utils/isp_tuner.py`):**
  - Added `DOH_BOOTSTRAP_IPS` so `_DohEndpointPool` and Stage 0 `_check_single_doh` connect directly to DoH bootstrap IPs with exact TLS `server_hostname` SNI (completely bypassing poisoned Iran ISP OS DNS).
  - Added a 60s Circuit-Breaker in `_DohEndpointPool` after 3 consecutive transient errors so blocked DoH servers are skipped immediately instead of cascading 4.5s timeouts.
  - Added sub-millisecond `detect_host_ipv6_capable()` skipping futile `AAAA` fallback lookups on IPv4-only Iran networks (saving 8.2s per IPv6-only domain).
- **2. Dynamic Xray `policy.levels.0.handshake` (`cores/batch_builder.py`, `cores/xray_runner.py`, `scanner/health_scanner.py`):**
  - Dynamically scales Xray's internal `handshake` policy from `4s` (Pass 1 direct) up to `8–15s` for `CleanCF`, `FinalMask` Fragment, `Upstream`, and Rescue layers — preventing Xray from prematurely killing valid fragmented/two-hop TLS handshakes at 4s.
- **3. Shared L2 ∥ L3 CGNAT/Router Budget & Active Saturation Canary Loop (`pipeline/stages.py`, `scanner/rescue_engine.py`, `scanner/health_scanner.py`):**
  - Split `xray_instances` and `rescue_max_concurrency` cleanly across parallel `L2 CleanCF ∥ L3 FinalMask` runs to prevent 2x instance/socket surges on Iran home routers and CGNAT.
  - Added `start_saturation_canary()` / `stop_saturation_canary()` lifecycle feeding live canary samples into `ClientSaturationOracle`.
- **4. Two-Stage 32KB CleanCF Verification & Fast Iran Fragment Profile (`utils/cf_cleaner.py`, `utils/isp_tuner.py`):**
  - Prioritized Iran-friendly Cloudflare CIDRs (`188.114.96/20`, `162.159.192/20`, `172.64/13`, `104.16/13`), diversified alt TLS ports (`8443/2053/2083/2087/2096`), and added `_verify_cf_payload_transfer()` (`32KB`) to reject "half-clean" IPs that cut mid-body at 16KB.
  - Added `tlshello_fast` (`length: 40-80`, `interval: 1-5ms`) to `DEFAULT_DPI_PROFILES`.
- **5. DPI-Resistant Fragmented ClientHello in `cert_pinner.py` (`cores/cert_pinner.py`):**
  - Performs TLS peer certificate fetching over `ssl.MemoryBIO()` splitting the first ClientHello flight into 24-byte (retry: 12-byte) chunks with 5ms delay + optional `--upstream` fallback, bypassing Iran SNI RSTs before Layer 3 Fragment starts.
- **6. Cloudflare-to-Cloudflare Error 1000 Avoidance (`scanner/ip_prober.py`, `scanner/health_scanner.py`):**
  - Routes Cloudflare / `*.workers.dev` / `*.pages.dev` nodes to non-Cloudflare probe targets (`api.ipify.org`, etc.) on Attempt 0 and non-Cloudflare 64KB mirrors (`OVH`/`Hetzner`) first.
- **7. Single-Pipe Upstream (`10808`) 64KB Congestion Cap (`config.py`, `scanner/health_scanner.py`):**
  - Added `upstream_dpi_concurrency=10` (capping `_in_batch_up_dpi_sem` and `_in_batch_up_warm_sem`) to prevent 60 concurrent 64KB downloads from causing Head-of-Line Blocking on a single `10808` upstream tunnel.
- **8. Wired Keep-Alive Warm Ping + UDP Fast-Track + Fast IP-Literal Host IP Discovery (`scanner/health_scanner.py`, `utils/net_socket.py`):**
  - Wired `probe_trace_and_warm_ping_keepalive()` into Pass 1 `_probe_one` (skipping redundant `probe_warm_ping` when already measured on the keep-alive socket).
  - Added `UDP Fast-Track` (`udp_min_samples=30`) to `LiveIspFastTracker` for Iran networks blocking UDP/QUIC.
  - Added IP-literal `http://1.1.1.1/cdn-cgi/trace` and `FIRST_COMPLETED` early-return race to `detect_host_public_ips()`.
- **Tests:** Added `tests/test_v83_iran_network_bottlenecks.py` — 65/65 suites passing.

## v82 — Kernel & Protocol Speed Engine (Native HTTP/2 gRPC, Fused TCP+TLS Peek, HTTP/2 Multiplexed DoH, TLS 1-RTT Resumption, Dual-Mirror Race & Async SQLite Writer)
- **Zero-Dependency HTTP/2, gRPC & MemoryBIO TLS Engine (`utils/h2_lite.py`):**
  - Added pure-Python RFC 7540/9113 `H2ClientConnection` (with RFC 7541 HPACK + Huffman decoding), persistent `XrayGrpcH2Client` (`h2c` gRPC + Protobuf encoder), and `TlsSessionCache` + `upgrade_transport_tls_resumable()` (`ssl.MemoryBIO` 1-RTT TLS Session Ticket Resumption on Python 3.10–3.14).
- **Zero-Subprocess Native gRPC in `ResidentCorePool` (`cores/resident_pool.py`):**
  - Uses persistent `XrayGrpcH2Client.remove_outbounds()` to multiplex `HandlerService/RemoveOutbound` over a single local `h2c` socket (`< 2ms`, eliminating Windows Defender `CreateProcess` overhead on `xray api rmo`, with automatic CLI fallback).
- **Single-Socket Fused `TCP + TLS ClientHello Peek` (`precheck/tcp_precheck.py`, `models/schemas.py`, `scanner/health_scanner.py`):**
  - Added `_FusedTcpTlsPeekProtocol` and `probe_tcp_and_tls_peek()` sending a lightweight TLS `ClientHello` with the real SNI on the already-open TCP socket (0 extra TCP handshakes), tagging `tls_peek_state` (`ok`/`reset`/`tls_alert`/`ambiguous`) so `LiveIspFastTracker` routes confirmed SNI resets straight to Layer 3 `FinalMask` without wasting Go core spawns.
- **HTTP/2 ALPN Multiplexed DoH (`precheck/dns_resolver.py`):**
  - Upgraded `_DohEndpointPool` to negotiate ALPN `h2` and multiplex up to 64 concurrent DoH queries over a single TLS socket (with seamless automatic HTTP/1.1 keep-alive fallback when ALPN `h2` is unavailable).
- **TLS Session Resumption & Adaptive Dual-Mirror Staggered Race (`scanner/ip_prober.py`):**
  - Integrated `TlsSessionCache` into HTTPS probes (`_request_https_connect`, `probe_anti_dpi_cut_with_ttfb`, `probe_serial_benchmark`).
  - Added Adaptive Dual-Mirror Staggered Race (`150ms` stagger when observed DPI cut rate `>= 30%`, cancelling the slower mirror immediately upon completion).
- **Constant-RAM Chunked Streaming Base64 Parser & Non-Blocking Async SQLite Writer (`parsers/json_exporter.py`, `storage/sqlite_manager.py`):**
  - Added `_iter_base64_lines_streaming()` decoding large Base64 subscription files in 256KB aligned blocks, streaming `Iterable[str]` support for `extra_lines`, and bounded error retention when `error_sink` is active.
  - Added background `_async_writer_loop()` in `SQLiteManager` offloading threshold commits off the scan hot-path while guaranteeing full linearizable flush on reads, `flush_all()`, and `close()`.
- **Tests:** Added `tests/test_v82_kernel_h2_resumption_and_async_db.py` — 64/64 suites passing.

## v81 — Streaming Path Parity, Zero-Parse Raw-Byte Splicing, Active Saturation Oracle, Keep-Alive Warm Ping, Deduplicated Cert-Pinning & Zero-Disk sing-box stdin
- **Streaming Path Parity (`scanner/health_scanner.py`):** Enabled `Adaptive Macro-Batching`, `CDN-Origin Collapse` (`compute_cdn_backend_fingerprint`), and `Live ISP Fast-Track` directly inside the default `run_streaming_scan()` path (2x–3.5x faster default scans with zero recall loss).
- **Zero-Parse Raw-Byte Outbound Splicing (`cores/batch_builder.py`, `cores/xray_runner.py`, `scanner/health_scanner.py`):** Added `build_xray_batch_config_raw_spliced()`, `XrayRunner.start_batch_raw()`, and `_MmapJsonReader.read_outbound_bytes()` to splice mmap JSON slices straight into Xray stdin without `orjson.loads`/`orjson.dumps` on the event loop (lazy decode only for `ALIVE` records).
- **Active `ClientSaturationOracle` & Keep-Alive Warm Ping (`scanner/health_scanner.py`, `scanner/ip_prober.py`):** Connected `ClientSaturationOracle` to `_execute_single_batch()` (`LOCAL_CONGESTION` + Canary spike window overlap automatically requeues affected timed-out nodes once via `unstarted_requeue`) and added single-socket Keep-Alive `probe_trace_and_warm_ping_keepalive()` (eliminating 1 full TCP/proxy handshake per healthy node).
- **Deduplicated Cert-Pinning & Layer 2 CleanCF Macro-Batching (`scanner/rescue_engine.py`):** Added `_pin_certs_deduplicated()` grouping TLS peer certificate fetches by `(ip, port, sni)` across L1b and L3 FinalMask (5x–20x fewer redundant TLS handshakes) and enabled Macro-Batching in Layer 2 `CleanCF`.
- **Zero-Disk-IO `SingBoxRunner` via `stdin` (`cores/singbox_runner.py`):** Feeds batch configs directly over `sing-box run -c stdin` (`singbox_use_stdin=True`, zero temp `.json` Disk I/O on Win11 Defender / Android 16) with automatic temp-file fallback if an older sing-box binary rejects `stdin`.
- **Tests:** Added `tests/test_v81_streaming_splicing_and_rescue_speed.py` — 63/63 suites passing.

## v80 — Deep Speed & Precision Engine (Saturation Oracle, Adaptive DPI Bytes, Early-Slope Benchmark, CDN-Origin Collapse, Zero-Core TLS Pre-Filter, ECT Mirror Tracker & 204 Cache-Buster)
- **New `scanner/saturation_oracle.py`:**
  - `ClientSaturationOracle`: Canary-based router/NAT saturation detector (`>= 2.5x` RTT spike or loss) with timestamp window tracking (`was_saturated_during`) so high-speed scans never suffer silent false negatives.
  - `AdaptiveDpiByteTracker`: Dynamically adjusts DPI test size from observed cut byte offsets (`32KB` when P90 cuts `<= 20KB` for 2x speedup; `96KB` when P90 cuts `>= 52KB` to catch late DPI cuts).
  - `probe_tls_client_hello()` / `build_minimal_tls_client_hello()`: Pure-Python zero-core TLS ClientHello pre-filter identifying instant SNI `reset`/`tls_alert` without spawning Go cores while keeping `ambiguous`/timeouts on Xray (0% recall loss).
  - `collapse_cdn_clones()` / `compute_cdn_backend_fingerprint()`: Semantic CDN-Origin Collapse deduplicating Cloudflare CDN clones sharing the same backend (`protocol|cred|host|sni|path`) before Layer 1, keeping the lowest-`tcp_ms` representative (30–65% fewer redundant scans in public subs).
- **Expected-Completion-Time Mirror Tracker, 204 Cache-Buster & Early-Slope Benchmark (`scanner/ip_prober.py`):**
  - Upgraded `TargetHealthTracker` to score mirrors by Expected Completion Time (`EWMA_ms / max(0.15, success_rate_ewma)^2`), preventing sticky lock-on to fast-but-flaky mirrors.
  - Added `?t=<6-hex>` cache-buster on HTTP `generate_204` probes (`enable_204_cache_buster=True`) to defeat ISP/proxy cached 204 false positives.
  - Added Early-Slope Bandwidth Estimation (`enable_early_slope_benchmark=True`) in `probe_serial_benchmark()` stopping early once speed stabilizes (`CV < 8%`) or is clearly slow (`< 80 KB/s`) after `>= 2.5s` / `256KB` (3x–5x faster benchmark).
- **Full Web Panel Config Parity (`config.py`, `utils/advanced_config_registry.py`):** Registered all 6 new v80 toggles in the 100% AppConfig Advanced Settings panel.
- **Tests**: Added `tests/test_v80_deep_speed_and_oracle.py` — 62/62 suites passing.

## v79 — 8 Zero-Loss Speed & Precision Engine Optimizations (Macro-Batching, P99 TCP, Hedged DoH, Hedged 64KB + Fused TTFB, Live ISP Fast-Track, Cold-Start Priority & Anti-Portal Guard)
- **Adaptive Macro-Batching (`scanner/health_scanner.py`)**: Expands Pass-1 batch size dynamically to `32` (desktop) / `20` (Android) when `poison_count == 0` and pool `>= 40` (cutting Go core spawns by 3x–4x), automatically stepping down to base batch size if any poisoned config is detected.
- **Dynamic P99 Pass-1 TCP Timeout (`precheck/tcp_precheck.py`)**: Computes live `compute_dynamic_pass1_timeout()` (`clamp(P99 * 2.2, 1.2s, base_timeout)`) after 80 alive samples (cached every 40 samples), sending fast nodes into streaming scan 2x faster while Pass-2 (`5.0s`) still rescues every slow node (0% recall loss).
- **Tail-Latency Hedged DoH (`precheck/dns_resolver.py`)**: Implements Google Tail-at-Scale hedged queries in `_resolve_domain_via_doh()` — if primary DoH stalls beyond `hedged_doh_delay_ms` (`600ms`), a second DoH pool is queried in parallel and the slower task is cancelled immediately (60–80% lower P99 DNS latency).
- **Hedged Stall-Cut 64KB + Fused TTFB (`scanner/ip_prober.py`, `scanner/health_scanner.py`)**: Added `probe_anti_dpi_cut_with_ttfb()` that launches mirror #2 concurrently as soon as mirror #1 stalls mid-body (`~1.5s`) and fuses response TTFB into Warm Ping (saving 1 TCP/TLS handshake per healthy proxy).
- **Live ISP Fast-Track (`scanner/health_scanner.py`)**: Added `LiveIspFastTracker` for Layer-1 Iran scans — once 50 CF probes return 0% alive (or 3+ distinct proxies on the same `IP:Port` fail with 0 alive), remaining matching proxies skip redundant Layer-1 timeouts and go straight to Layer-2/3 rescue (`CleanCF` / `FinalMask`).
- **Cold-Start Priority & Wave-1 uTLS Rotation (`scanner/multi_pass_retry.py`)**: Promotes low-TCP (`<= 200ms`) TLS/probe-timeout nodes to Tier 0 and enables Wave-1 uTLS fingerprint rotation for them.
- **Anti-Captive-Portal / Honeypot Guard (`scanner/ip_prober.py`)**: Added `_is_suspicious_captive_portal_body()` rejecting HTML/script captive-portal injections and malformed Cloudflare traces on HTTP port 80.
- **Warm Ping 15ms Micro-Stagger (`scanner/health_scanner.py`)**: Staggers concurrent Warm Ping slot entries by `15ms` (`warm_ping_stagger_ms`) to prevent home-router burst queuing spikes.
- **Tests**: Added `tests/test_v79_speed_and_precision_engine.py` — 61/61 suites passing.

## v78 — Full-Codebase Parallelization (11 Modules) + Mobile-First Widget Web Dashboard & Parallel Telemetry
- **11-Module Parallelization Sweep (Zero Accuracy Loss):**
  - `scanner/unlock_checker.py`: Parallelized `run_deep_unlock_checks()` (`Semaphore(6)` + `asyncio.gather` + concurrent OpenAI Web/API) while preserving exact deterministic output order (5x–12x faster).
  - `scanner/kyc_auditor.py`: Parallelized `run_proxy_tunnel_kyc_checks()` so Elite Anonymity Header, 3-round Sticky IP, and IPv6 Exit run concurrently (~50% faster per node).
  - `scanner/health_scanner.py`: Parallelized `run_serial_benchmark_and_site_checks()` when `top_n == 0` (shared core batch per engine, `concurrency=4` desktop / `2` Android) and overlapped `probe_site_unlocks` || `probe_udp_nat` during serial benchmark mode.
  - `utils/isp_tuner.py`: Overlapped DoH reachability with FinalMask DPI calibration in `run_isp_preflight()` and parallelized `run_fragment_grid_scan()` Coarse/Fine phases (`concurrency=2` desktop / `1` Android) with live `progress_callback`.
  - `utils/sub_discoverer.py`: Parallelized `search_github_proxy_repos()` across keywords (`Semaphore(3)`) with immediate stop on `403/429` rate limit.
  - `utils/local_gateway.py` & `utils/vpn_client.py`: Parallelized Xray || sing-box backend startup in `start_from_healthy_records()` and parallel core teardown in `_disconnect_unlocked()`.
  - `utils/doctor.py`: Parallelized independent diagnostic groups (`AutoTuner/TLS` || `binaries` || `storage/ports` || `DoH + Host IP`).
  - `utils/banking_shield.py`: Overlapped free KYC reputation check (#8) concurrently with Checks #4–7 (MITM, DNS, IPv6, Elite headers).
  - `main.py`: Parallelized `--install-cores` (`xray` || `singbox`).
  - `pipeline/stages.py` & `pipeline/events.py`: Parallelized `Iran-All` || `Proxy` post-check verify groups, added `workers` telemetry to tracks (`s1_sub_fetch`, `s1_stream_parse`, `l5_upstream`, `post_verify_iran`, `post_verify_proxy`, `post_bench`, `post_sites_udp`), and enriched `ScanEventBus` snapshots with per-track `rate_pps`/`elapsed_sec` and aggregate `parallel_summary`.
- **Mobile-First Widget Redesign (`web/index.html` — Zero Feature Removal):**
  - Added native-style **Mobile Bottom Navigation Bar** (`#mobileBottomNav`) + **"More" Bottom Sheet** (`#mobileMoreSheet`) and compact sticky mobile header (keeping all 9 tabs & quick tools accessible with 1 tap).
  - Reorganized `mtLive` into a compact **Live Command Strip** (`#liveQuickStrip`), always-visible **Progress + Parallel Engine Stats Strip** (`#parallelStatsStrip` showing active tracks, active workers, aggregate item/s, and per-module speed/time/worker badges), and 4 smart collapsible `<details class="w-acc">` widgets with live 1-line summaries + global expand/collapse toggle (`#btnToggleWidgetsMode`).
- **Tests**: Added `tests/test_v78_parallel_engine_and_mobile_ux.py` — 60/60 suites passing.

## v77 — 8 Zero-Accuracy-Loss High-Speed Scanning Optimizations
- **Fast-Start Exponential Core Readiness Polling (`cores/base_runner.py`)**: Replaced fixed 25–30ms readiness polling in `wait_local_port_ready()` with exponential `4ms -> 7ms -> 12ms -> 18ms -> 25ms` polling while keeping strict HTTP 407 verification (~3x faster core startup detection).
- **Zero-Copy Outbound Preparation & Cached DoH Builders (`cores/batch_builder.py`)**: Eliminated `copy.deepcopy` for FinalMask injection, added a zero-copy fast path in `prepare_outbound_for_runtime()` when no rewrite is needed, and `@lru_cache` wrappers for `_format_xray_doh_servers` and `_build_singbox_doh_dns`.
- **O(1) Amortized PortPool Cooldown Expiry (`utils/port_pool.py`)**: Replaced O(N) linear dict scan on `_PROCESS_PORT_COOLDOWN` per `acquire()` with an O(1) amortized expiry `deque`.
- **Zero-Stall TCP Refused Retry & Fast IPv4 /24 Extraction (`precheck/tcp_precheck.py`)**: Decoupled the 250ms `ConnectionRefused` verification retry from main TCP Pass-1 workers (both batch and streaming) into bounded async retry tasks, preventing worker stalls on closed-port lists (2x–4x speedup with identical accuracy), plus fast string-based `_ipv4_slash24()`.
- **Async Core Reaper, Unlocked ResidentCorePool Hot-Swap & Snappier Stream Drain (`scanner/health_scanner.py`)**: Offloaded Go core teardown and port release to a bounded background reaper (with guaranteed full drain in `finally:` before scan exit and Android 16 phantom-process cap `2`), unlocked `ResidentCorePool` Hot-Swap for `run_in_batch_post_check`, `address_overrides`, `utls_fp_overrides`, and `pinned_certs`, and tightened `_drain_stream_batch` `fast_wait` (`0.12s -> 0.08s`) and `mid_wait` (`0.35s -> 0.22s`).
- **Incremental O(N) Chunked Counter, Cached Range GET & Mirror Timeout EWMA (`scanner/ip_prober.py`)**: Replaced O(N^2) per-packet chunked scanning with `_IncrementalChunkedCounter` (O(N)), cached HTTP `GET Range` headers on `ParsedTarget.build_range_get_req()`, and added `TargetHealthTracker.report_timeout()`.
- **Dynamic Retry Wave Instances & Smart Zero-Yield Pruning (`scanner/multi_pass_retry.py`)**: Dynamically allocates core instances per retry wave from `plan.max_concurrency` and prunes zero-yield candidates lacking alternate DNS IP or uTLS rotation on large pools (`>= 50` nodes).
- **Tests**: Added `tests/test_v77_zero_loss_speed_optimizations.py` — 59/59 suites passing.

## v76 — Multi-Pass Failed-Proxy Retry Engine & First-Pass Target Failover Redesign
- **New `scanner/multi_pass_retry.py` (`MultiPassRetryEngine`)**: Multi-wave progressive re-scanning on retryable failed proxies (`failed_retry_passes=2` default, configurable 0..5) to recover false negatives caused by transient ISP jitter, router/NAT congestion, cold server wake-up, single blocked DNS IP, or JA3/JA4 resets.
- **Smart Retryability Filtering (`is_failure_retryable`)**: Skips permanent failures (`parse`, `dns`/NXDOMAIN, `poison_config`, `host_ip_leak`, `http_407`/`proxy_auth_failed`, TCP `connection_refused`) so retry waves never waste time on truly dead/malformed nodes.
- **Progressive Wave Plan (`build_retry_wave_plan`)**: Inter-wave breathing cooldown (`failed_retry_cooldown_sec`), progressively relaxed concurrency backoff (`0.65x -> 0.42x -> 0.30x`), extended probe timeouts, automatic alternate DNS IP rotation (`resolved_ips[1..n]`), and automatic per-record uTLS fingerprint rotation (`utls_fp_overrides`) on Wave 2+.
- **First-Pass Target Failover (`scanner/ip_prober.py`)**: On transient transport resets (`eof`, `connection_reset`, `broken_pipe`, `tunnel_tls_broken`) during Pass 1, immediately fails over to the alternate probe target while budget remains instead of aborting on the first target.
- **Full Pipeline & Web Dashboard Integration**: Wired into Branch A (`upstream-only`), Branch B (`stage_failed_retry` between Layer 3 and Layer 5 + DB failure cleanup on revival), Layer 5 (`Upstream Rescue`), CLI flags (`--failed-retry-passes`, `--failed-retry-cooldown`, `--no-failed-retry-rotate-ip`, `--no-failed-retry-rotate-utls`), and `web/index.html` (`stage_failed_retry` in Live Matrix + controls).
- **Tests**: Added `tests/test_v76_multi_pass_retry_and_scanner_redesign.py` — 58/58 suites passing.

# Changelog — Dual-Core Xray Proxy Engine

## v68 — Comprehensive Architecture Audit, DRY Refactoring, Strict sing-box 1.14+ Schema & Windows 11 / Android 16 Hardening
- **Strict `sing-box 1.14+` Schema Compliance (`utils/vpn_client.py`, `storage/multi_exporter.py`):**
  - Removed deprecated `inbounds[].sniff` field (replaced with `{"action": "sniff"}` rule action) and replaced legacy `dns.servers[].address` with strict typed DNS servers (`type: "https"` + `type: "local"` + `route.default_domain_resolver`).
- **Windows 11 & Unrooted Android 16 (Termux) Hardening (`utils/vpn_client.py`, `utils/aether_core.py`, `utils/core_installer.py`):**
  - Fixed `DeviceVpnClientManager` identical `if/else` branch, made `_wait_tcp_port()` fail explicitly on timeout (no false-connected state), added `asyncio.Lock` serialization, and offloaded binary/config prep to `asyncio.to_thread()`.
  - Fixed `SystemProxyController` with `threading.Lock`, universal Windows 11 `127.0.0.1:{http_port}` proxy format, explicit UTF-8 encoding on Linux `subprocess.run`, and LAN UDP support (`allow_lan=True`) in Xray `socks-in`.
  - Upgraded Windows 11 `run_vpn_tun_admin.bat` to track and terminate backend `xray.exe` PID cleanly (`taskkill /PID`) on `sing-box` exit.
  - Hardened `AetherProcessManager` with `asyncio.Lock`, Android 16 `TMPDIR` injection, non-blocking binary detection, and guaranteed cleanup on immediate startup crash.
  - Hardened `CoreBinaryInstaller` with full `urllib.parse.urljoin()` redirect resolution, `Accept-Encoding: identity` + safe `gzip`/`deflate` decompression, and non-blocking `asyncio.to_thread()` archive extraction.
- **Web Server DRY Architecture, Security & Frontend Cleanup (`web_server.py`, `web/index.html`, `config.py`, `utils/doctor.py`):**
  - Refactored `web_server.py` `_dispatch()` into 6 cohesive route-group methods with `_BadRequestError` (HTTP `400` on malformed JSON), `ContextVar`-backed 100% CORS header consistency across all 69 routes, DRY path/core resolvers, non-blocking `sub.txt` read, and `VALID_CLIENT_SETTING_KEYS` whitelist on `/api/client/connect`.
  - Centralized `ENGINE_VERSION` and `ENGINE_USER_AGENT` in `config.py` (removing 6 stale hardcoded User-Agents), removed all 6 unused imports, replaced production `assert` checks in `utils/doctor.py` / `vpn_client.py` / `aether_core.py` / `web_server.py` (100% safe under `python -O`), and removed dead `switchTab()` + added `apiJson()` error wrapper in `web/index.html`.

## v67 — Dedicated Device VPN & Proxy Client Tab (`📱 کلاینت VPN` — v2rayNG / v2rayN Style + Post-Scan Auto-Collection)
- **Full Client Runner & OS Tunnel Controller (`utils/vpn_client.py`):**
  - Added `VpnClientConfig` & `DeviceVpnClientManager` supporting 3 selectable modes:
    1. **System Proxy (`system_proxy`):** Runs selected proxy via `Xray-core` or `sing-box` and atomically applies OS System Proxy on Windows 11 (`HKCU\...\Internet Settings` + live `InternetSetOptionW` refresh — zero Admin required) with snapshot-backed guaranteed rollback on disconnect/exit (`atexit`).
    2. **Full-Device VPN (`tun`):** Builds native `sing-box` 1.14+ Wintun/TUN configs (`auto_route`, `strict_route`, `stack: system/mixed/gvisor`, `hijack-dns`, Iran-Smart bypass + Ad-Block). For Xray-only protocols (e.g. VLESS XHTTP / FinalMask / MLKEM), automatically chains `sing-box TUN -> local Xray SOCKS5` with server loop-bypass. Generates 1-click self-elevating `output/client/run_vpn_tun_admin.bat` (Windows 11) and `run_vpn_tun_root.sh` (Linux).
    3. **Local Proxy (`proxy`):** Opens local SOCKS5+UDP (`10818`) & HTTP (`10819`) inbounds (with optional `0.0.0.0` LAN sharing), working identically on Windows 11 and unrooted Android 16 Termux.
  - Added transparent OS capability detection (`get_device_capabilities`) and 1-tap Android `v2rayNG` / `Hiddify` / QR handoff for unrooted Android 16 devices.
- **Post-Scan Healthy Proxy Auto-Collection & Web API (`web_server.py`, `utils/settings_store.py`):**
  - Added `_collect_client_nodes()` merging live `ScanEventBus` healthy proxies with SQLite / `verified.txt`, deduplicated and smart-ranked (Iran Direct -> Bank-Ready/Clean -> Lowest Ping), auto-broadcasting `client_nodes_updated` upon scan completion.
  - Added 6 REST endpoints (`/api/client/status`, `/nodes`, `/connect`, `/disconnect`, `/test`, `/export-tun`), live SSE streams (`vpn_client_status`, `vpn_client_log`, `client_nodes_updated`), and persistent `client_*` defaults.
- **Dedicated `📱 کلاینت VPN` Dashboard Tab (`web/index.html`):**
  - Added standalone main tab `mtClient` right after `mtLive` with v2rayNG-style connection hero card, 3-mode switcher, live exit IP/country/ping tester, auto-collected healthy server list with filters/sort and 1-click connect/switch per row, port/routing/TUN settings, and live core log console.

## v66 — Dedicated Cloudflare Aether Core Tab (`CluvexStudio/Aether` MASQUE HTTP/2 & HTTP/3 + WireGuard + Built-in Clean IP Scanner + 1-Click Upstream Integration)
- **Full `CluvexStudio/Aether` Core Engine (`utils/aether_core.py`):**
  - Added `AetherConfig` covering every documented Aether flag & environment variable: `--masque` (HTTP/3 QUIC with QUIC v2 Opener toggle `--no-quic-v2` and HTTP/2 TLS `--h2`), `--wg`, `--gool`, `--gool-classic`, `--mim`, `--masque-sni` (strict domain validator), `--fragment` / `--fragment-size` / `--fragment-delay`, `--noize` (`off`/`light`/`balanced`/`aggressive`/`firewall`/`gfw`), `--scan` (`turbo`/`balanced`/`thorough`/`stealth`/`ironclad`), `-4`/`-6`/`--dual`, `--bind`, `--http-proxy`, `--peer`, `--gool-peer`, `--wiw-outer`/`--wiw-inner`, `--keepalive`, `--perf`, `--quick-reconnect`, `--ech auto` / `--ech-dns` / `--ech-domain`, full BoringSSL TLS fingerprint parameters (`--tls-groups`, `--tls-key-shares`, `--tls-ciphers`, `--tls13-ciphers`, `--tls-sigalgs`, `--tls-cert-compression`, `--tls-alps`, `--tls-server-padding`, `--disable-grease`, `--enable-grease-sigalgs`), WARP API (`--api-host`, `--api-sni`, `--api-address`), routing rules (`--route-direct`, `--route-block`), `--upstream`, and persistent `--config output/aether/aether.toml`.
  - Added built-in **Cloudflare Clean IP Scanner (`scan_aether_clean_endpoints`)** probing stratified official MASQUE (`162.159.196–199/24`) and WireGuard (`162.159.192–195/24`, `188.114.96–99/24`) ranges in 3 live modes: **MASQUE HTTP/2** (real TCP+TLS ALPN `h2` with chosen SNI), **MASQUE HTTP/3** (1200-byte QUIC v2 Opener + QUIC Initial UDP datagrams), and **WireGuard UDP**, ranking by packet loss/ALPN/latency and exporting `output/aether_clean_ips.txt` + `output/aether_clean_ips.json`.
  - Added `AetherProcessManager` with Windows 11 Job Object & Android 16 Termux PID cleanup, free Cloudflare identity registration (`--register all|masque|wg|gool`), live log streaming, tunnel verification, and standalone script exports (`aether_profile.json`, `aether_run.bat`, `aether_run.sh`).
- **Auto-Installer, Persistent Store & Web API (`utils/core_installer.py`, `utils/settings_store.py`, `web_server.py`):**
  - Added automatic GitHub Release download & extraction for `CluvexStudio/Aether` (`windows-x86_64.zip` on Windows 11, `android-arm64.tar.gz` on Android 16 Termux) plus manual binary import.
  - Added 8 dedicated REST endpoints (`/api/aether/status`, `/start`, `/stop`, `/register`, `/test`, `/scan-ips`, `/use-as-upstream`, `/export-config`) and live SSE events (`aether_log`, `aether_status`, `aether_scan_progress`).
- **Dedicated `🌌 کلادفلر Aether` Dashboard Tab (`web/index.html`):**
  - Added standalone main tab `mtAether` with binary manager, start/stop/test controls, 1-click **Select as Scanner Upstream**, built-in Clean IP Scanner table with per-row Peer selector, 3 organized parameter sub-tabs, and live log console (all JS handlers cleanly placed at top-level scope).

## v65 — Six Accuracy-Preserving Pipeline Parallelizations (Startup Pre-Warm, Sub Fetch⟶Parse Overlap, Dual-Track KYC, Batched Security Audit, L3 UDP Zero-Wait & Non-Blocking Parallel Finalize)
- **1. Startup Pre-Warm Overlap (`pipeline/context.py`, `pipeline/stages.py`):**
  - Added `_start_startup_prewarm_tasks()` launching `run_isp_preflight`, `find_clean_cloudflare_ips`, `detect_host_public_ips`, `db.load_dns_cache`, and `ip_analyzer.start()` concurrently alongside Stage 1 subscription download & parsing.
  - All pre-warm tasks are fully awaited before core probing begins (zero ping/NAT interference), honor Stage Checkpoints, and are cleanly cancelled & drained on interruption in `cleanup_pipeline_resources()`.
- **2. Dual-Track Parallel Free KYC Audit (`scanner/kyc_auditor.py`, `scanner/health_scanner.py`):**
  - Extracted `KycOutsideSignals` and `fetch_kyc_outside_signals()` for DRY reuse and exit-IP deduplication.
  - Upgraded `HealthScanner.run_free_kyc_audit()` to run **Track A (outside-tunnel DNSBL/RDAP/rDNS/GeoIP/ports/Shodan/IPQS/Scamalytics)** concurrently (`outside_concurrency=4`, deduplicated by Exit-IP) alongside **Track B (in-tunnel Elite/Sticky/IPv6)** inside a single shared core batch per engine (`tunnel_concurrency=3`, preserving exact 3-round Sticky checks and single-node fallback).
- **3. Batched Parallel In-Tunnel Security Audit & Concurrent Post-Check Audits (`scanner/health_scanner.py`, `pipeline/stages.py`):**
  - Upgraded `HealthScanner.run_security_audit_top()` to audit all Top-N candidates inside one shared core batch per engine (`concurrency=4`) with safe single-node fallback.
  - Kept serial bandwidth benchmark (`run_serial_benchmark_and_site_checks`, `concurrency=1`) strictly isolated first, then runs KYC Audit and In-Tunnel Security Audit concurrently afterward.
- **4. Streaming Subscription Fetch ⟶ Parse Overlap (`utils/sub_fetcher.py`, `parsers/json_exporter.py`, `pipeline/stages.py`):**
  - Added `on_item_fetched` callback to `fetch_subscriptions_detailed()` and `StreamingSubParser` + `preparsed_extra_results` to `parse_and_export_single_json()`.
  - Fast subscriptions are parsed & serialized in a bounded `ThreadPoolExecutor` while slow subscriptions finish downloading, preserving exact deterministic URL ordering, deduplication, and `ParseErrorRecord` line numbers.
- **5. Layer 3 FinalMask UDP Zero-Wait (`scanner/rescue_engine.py`):**
  - Moved `allowInsecure` TLS SHA-256 certificate pinning (`fm_pin_tasks`) inside `_run_tcp_fm()` so `_run_udp_fm()` (WireGuard / Hysteria2 UDP Noise) starts immediately without waiting for TCP TLS handshakes.
- **6. Non-Blocking Parallel Finalize Exports (`pipeline/stages.py`):**
  - Annotates Relay/Transit nodes once in memory, then runs all disjoint read-only file exporters (`verified/clean/finalmask`, `MultiFormatExporter`, `AntiDetect`, `SmartChain`, `WarpChain`) concurrently via `asyncio.to_thread()` alongside SQLite `node_reliability` & `sub_sources` writes — preventing Web UI SSE stalls.

## v64 — True Parallel Streaming DNS Resolution Alongside Proxy Scanning (`DNS ⟶ TCP ⟶ Core Scan`)
- **Zero-Wait Streaming DNS Resolver (`precheck/dns_resolver.py`):**
  - Added `on_records_ready` streaming callback to `run_dns_precheck()`.
  - Literal-IP proxies and SQLite DNS-cached domains are emitted immediately at `t = 0s` before the first DoH/UDP query completes.
  - Each domain's proxies are emitted immediately upon DoH/UDP resolution (`ok` or `ambiguous`), while confirmed `NXDOMAIN` domains are withheld and recorded cleanly in `scan_failures`.
- **3-Stage Concurrent Pipeline (`precheck/tcp_precheck.py`, `scanner/health_scanner.py`, `pipeline/stages.py`):**
  - Added `run_streaming_tcp_precheck()` consuming live DNS-resolved chunks concurrently with Pass 1 TCP workers, forwarding UDP/alive endpoints straight into `HealthScanner.run_streaming_scan()`, deduplicating late-arriving duplicate endpoints without double-probing, and finishing with `/24` quarantine verification, Pass 2 Rescue, and Alt-IP fallback.
  - Extended `HealthScanner.run_streaming_scan()` with `batch_size_override`, `xray_instances_override`, and `singbox_instances_override`, enabling **Parallel DNS + Proxy Scan** in both **Iran Direct Funnel (`dual`)** and **Upstream-Only (`only`)** modes.
  - Preserved full Checkpoint/SQLite DNS cache/failure consistency via `_finalize_dns_results()`.
- **CLI, Config & Live Web Dashboard Controls (`config.py`, `main.py`, `pipeline/events.py`, `utils/settings_store.py`, `web_server.py`, `web/index.html`):**
  - Enabled by default (`enable_parallel_dns=True`), toggleable via `--no-parallel-dns` CLI flag and the Settings tab checkbox (`cfg_enable_parallel_dns`).
  - Added live `dns_progress` SSE event & real-time **`dnsLivePill`** status badge in the Live Results stage bar showing concurrent DNS resolution progress alongside live proxy scanning.

## v63 — Advanced Mobile-First Filter Drawer, Multi-Criteria Sorting & Collapsible Grouping (Country / Route / Protocol / Clean Grade / KYC / NAT)
- **Live Healthy Proxies Advanced Filter Drawer (`web/index.html`):**
  - Added collapsible mobile-responsive **Advanced Filter Drawer** (`🎛️ فیلتر پیشرفته`) with active-filter counter badge and one-tap reset (`🔄 پاک‌سازی فیلترها`).
  - Dynamic live-populated **Country** (`🇩🇪 DE (N)`) and **Protocol** (`vless (N)`) filters, plus **Route** (`Iran-All`, `Iran`, `Iran-CleanCF`, `Iran-Fragment`, `Iran-Noise`, `Proxy`), **AI/Service Unlock** (`GPT`, `Claude`, `Gemini`, `Netflix`, `YouTube`, `PayPal`, `Stripe`, `Wise`, `Turnstile`), **Max Ping (ms)**, **Min Clean Score (0–100)**, **Min Download Speed (KB/s)**, and **NAT / UDP** filters.
  - Added 1-tap mobile **Quick Filter Chips**: `🧼 فقط Clean Residential`, `🏦 فقط Bank-Ready (KYC)`, `🛰️ فقط تانل/Relay`, and `🎯 یکتا بر اساس Exit-IP`.
- **Multi-Criteria Sorting + Clickable Table Headers:**
  - Added live **Sort By** selector (`newest`, `ping`, `clean`, `kyc`, `speed`, `stability`, `uptime`, `country`, `protocol`) with Asc/Desc toggle (`⬆ صعودی` / `⬇ نزولی`) and clickable `<th>` column headers with active `▲`/`▼` indicators.
  - Added **Copy Filtered & Sorted Results** (`📋 کپی نتایج (N)`) copying the exact filtered/sorted slice.
- **Interactive 6-Mode Collapsible Grouping + Per-Group Copy:**
  - Added **Group By** selector supporting **Country (with auto flag emoji)**, **Route**, **Protocol**, **IP Cleanliness Grade**, **KYC Banking Grade**, and **NAT Type**.
  - Each group renders a collapsible header with node count, fastest ping, clean/KYC badges, Expand/Collapse All buttons, and a 1-tap **`📋 کپی گروه`** button.
- **4-Provider IP Table Sort & Group (`ltIp`):**
  - Added sorting (`score_desc`, `score_asc`, `newest`, `country`) and grouping (`country`, `status`, `grade`) to the live 4-provider IP table.

## v62 — Streamlined 7-Tab Web Architecture (All Live Gauges in Live Tab, Unified Settings Tab & Dedicated API Keys Vault)
- **All Live Telemetry & Results Unified in `📡 نتایج زنده` (`mtLive`):**
  - Moved live hardware gauges & AutoTuner telemetry (CPU, RAM, NIC, Event Loop Lag, Error Rate, Throughput, Concurrency, Xray/sing-box instances, Batch size, Rollbacks) directly into the primary **Live Results** tab.
  - Added inner live sub-tabs for **Healthy Proxies Table**, **4-Provider IP Cleanliness Table**, **Live Subscriptions Status**, **Long-Term Reliability / Runs Trend**, and **Live Event Console** — keeping every real-time view in one place without vertical clutter.
- **Unified `⚙️ تنظیمات` (`mtSettings`) Tab:**
  - Consolidated all configuration panels into a single **Settings** tab with 4 clean inner sub-tabs: **Upstream Proxy Tester & 5-Layer Funnel**, **Input Files & Core Binaries**, **Hardware Profile & Resource Flags**, and **CLI Command & Downloads**.
- **Dedicated `🔑 کلیدهای API` (`mtKeys`) Vault Tab:**
  - Centralized all 10 secret API keys & tokens (`IP2Location.io`, `proxycheck.io`, `ipapi.is`, `AbuseIPDB`, `IPQualityScore`, `Scamalytics`, `GITHUB_TOKEN`, `WARP Private Key`, `TELEGRAM_BOT_TOKEN`, `Webhook URL`) plus free `Shodan InternetDB` & IP quality tuning into one dedicated tab with zero-leak masking and quick jump buttons from related tabs.
- **Preserved Feature Tabs:** Kept `🔎 کشف ساب`, `🌐 هاب ساب و زنجیره`, `🔄 درگاه، WARP و ابزارها`, and `🤖 اتوپایلوت ۲۴/۷` intact and mobile-responsive.

## v61 — Python 3.14 `argparse` Fix, Mobile-First Responsive Tabbed Web UI, 4 Detailed Live Stat Cards & Real Upstream Proxy Tester
- **Python 3.14 Compatibility Fix (`main.py`):**
  - Escaped `"100%"` -> `"100%%"` in `--kyc-audit` help string, fixing `ValueError: badly formed help string` raised eagerly by Python 3.14's `argparse._check_help()` on Android 16 Termux and Windows 11.
- **Live Upstream Proxy Tester (`utils/upstream.py`, `web_server.py`, `POST /api/upstream/test`):**
  - Added `UpstreamProbeResult` & `probe_upstream_proxy()` that connects through the configured SOCKS5/HTTP/HTTPS upstream proxy, runs Cloudflare trace + GeoIP enrichment through the tunnel, and returns verified Exit IP, Country Flag & Full Name, City, ISP, Colo, and real Ping RTT.
  - Added dedicated **Live Upstream Proxy Tester** panel in the Web Dashboard (`🛡️ پراکسی بالادستی و قیف`) so users can verify `10808` or any upstream proxy works before scanning.
- **Mobile-First Responsive Multi-Tab Web Dashboard (`web/index.html`):**
  - Rebuilt layout into **9 top-level horizontally scrollable main tabs** (`📡 نتایج زنده`, `🛡️ پراکسی بالادستی و قیف`, `📂 فایل‌ها و هسته‌ها`, `⚙️ AutoTuner و پایداری`, `⚡ منابع، API و CLI`, `🔎 کشف ساب`, `🌐 هاب ساب و زنجیره`, `🔄 درگاه، WARP و ابزارها`, `🤖 اتوپایلوت ۲۴/۷`) eliminating long vertical stacking.
  - Redesigned **Live Results (`📡 نتایج زنده`)** as the default main tab with **4 dedicated, separated, rich Stat Cards** (Subscriptions, Healthy Proxies, Errors & Queue, Clean IPs & KYC) showing complete sub-metrics, plus clean inner sub-tabs for Healthy Table, 4-Provider IP Table, and Live Console.
  - Added responsive breakpoints (`<= 1100px`, `<= 820px`, `<= 420px`) with touch-friendly buttons (`>= 40px`), single-column stacked cards, smooth touch-scrollable tables, and bottom-sheet modals for Android phones.

## v60 — Full Software Engineering Audit, 10 Verified Bug Fixes & DRY Architecture Refactoring
- **Critical & High-Severity Bug Fixes:**
  - **BUG-01 (`web/index.html`):** Fixed critical JS `SyntaxError` caused by a literal newline inside `lines.join('...')` in `runPreLoginGuardUI()`, verified by full lexical JS scanner.
  - **BUG-02 (`scanner/health_scanner.py`, `pipeline/stages.py`):** Wired `--security-audit` / `cfg.enable_security_audit` end-to-end via `HealthScanner.run_security_audit_top()` inside `run_stage_post_check()`, persisting results in SQLite & streaming live SSE updates.
  - **BUG-03 (`scanner/security_auditor.py`):** Fixed `run_prelogin_kyc_guard()` falsely returning `"READY"` when `sec_rep.status` was `"warn"` (e.g. `DNS_COUNTRY_MISMATCH`) or `"error"` (timeout) — now properly raises a warning and returns `"CAUTION"`; fixed IPv6/non-default-port `Host:` header formatting.
  - **BUG-04 (`utils/sub_fetcher.py`, `parsers/sub_formats.py`):** Restored full 26-scheme protocol parity by adding `amneziawg://`, `awg://`, `shadowtls://`, `juicity://`, `mieru://`, `ssh://`, and `http2://` to subscription & messy-text extractors.
  - **BUG-05 (`utils/keepalive_recheck.py`):** Fixed stale dead proxies lingering in `clean_residential.txt` / `kyc_bank_ready.txt` when the active pool is alive (`ver_uris` non-empty) but 0 clean/KYC nodes survived.
  - **BUG-06 (`utils/smart_chainer.py`):** Prevented `"204_ok_ip_blocked"` from falsely deduplicating distinct exit nodes in `select_smart_chain_candidates()`.
  - **BUG-07 (`parsers/validators.py`):** Added `"amneziawg"` to `UDP_PROTOCOLS`.
  - **BUG-08 (`utils/local_gateway.py`):** Wired `LocalRotatingGateway` default `strategy` to `config.gateway_strategy` and added `DIRECT` bypass for `localhost` / private / loopback IPs in `classify_destination()`.
  - **BUG-09 (`web_server.py`):** Offloaded the final 4 blocking disk I/O calls (`idx_path.read_bytes()` and 3 `self._store.load()` calls) to `asyncio.to_thread()`.
  - **BUG-10 (`storage/sqlite_manager.py`, `report_exporter.py`):** Extended `proxy_scan_overview` SQL view with `kyc_score`, `kyc_grade`, `entry_country`, `is_relay`, `uptime_pct`, `alive_streak`, `ip_churn_count`, and `security_status`, and added `--relay-only`, `--min-uptime`, and `--exclude-security-risks` to `report_exporter.py`.
- **DRY & Modularity Refactoring:**
  - Centralized `parse_http_status_and_headers()` and `http_fetch_raw()` in `utils/net_socket.py`, eliminating duplicated HTTP clients in `utils/notifier.py`, `utils/rule_sets.py`, and `scanner/security_auditor.py`.
  - Centralized `decode_vmess_json_uri()` and `decode_ss_userinfo_uri()` in `parsers/normalizer.py`, removing 3x duplicated decoders across `storage/multi_exporter.py` and `utils/rule_sets.py`.
  - Centralized `utc_now_iso()` in `utils/io_helpers.py`, unified `DEFAULT_WARP_PEER_PUBKEY` between `utils/warp_chainer.py` and `utils/warp_toolkit.py`, and replaced 11 repeated `output_dir` resolution blocks in `web_server.py` with `_resolve_output_dir()`.

## v59 — Packages 1–4: Smart 2-Hop Chaining (Iran Entry → Clean/KYC Exit), In-Tunnel Security & Pre-Login Guard, Local Iran Rule-Sets + iOS Clients & Relay/Uptime Reliability Engine
- **Package 1 — Smart 2-Hop Chaining (`utils/smart_chainer.py`, `--smart-chain`, `POST /api/smart-chain/build`, `/sub/smart-chain-{xray,singbox,clash}`):**
  - Automatically pairs the fastest direct Iran-reachable nodes (`Iran` / `Iran-CleanCF` / `Iran-Fragment`) as **Entry** (`dialerProxy` / `detour` / `dialer-proxy`) with filtered Layer-5 **Clean Residential / Bank-Ready** nodes as **Exit** (deduplicated by Exit-IP), creating standalone Xray, sing-box, and Clash configs that deliver clean residential IPs directly from Iran with zero auxiliary VPN.
- **Package 2 — In-Tunnel Security Auditor & Pre-Login KYC Guard (`scanner/security_auditor.py`, `--security-audit`, `POST /api/security-audit`, `POST /api/gateway/prelogin-guard`):**
  - Performs 3 concurrent in-tunnel checks: real TLS certificate CA/Issuer validation (**MITM / SSL-Stripping detection**), HTTP `generate_204` payload inspection (**script/ad injection & honeypot detection**), and remote EDNS resolver lookup (**in-tunnel DNS leak & country mismatch detection**).
  - Added 3-second **Pre-Login KYC Session Guard** on the active local gateway verifying Sticky Exit-IP (2 consecutive rounds), tunnel integrity/DNS, Country→Timezone alignment, and clean PayPal/WAF surface (`READY` / `CAUTION` / `BLOCK`).
- **Package 3 — Local Iran Rule-Sets, Standard Subscription Headers, One-Click Deep Links & iOS Formats (`utils/rule_sets.py`, `storage/multi_exporter.py`, `GET /rules/*`, `POST /api/rules/sync`, `--sync-rules`):**
  - Generates and serves local Clash `rule-providers` (`iran_direct.yaml`, `iran_ads.yaml`, `ai_domains.yaml`, `kyc_bank.yaml`) and sing-box 1.14+ `rule_set` v2 (`*.json`) under `/rules/*`, with optional online community sync (`iran-hosted-domains`).
  - Added **Shadowrocket** (`/sub/shadowrocket`), **Surge `.conf`** (`/sub/surge`), and **Quantumult X** (`/sub/quanx`) exports across both `MultiFormatExporter` and Sub-Store Composer (now 8 formats), plus `Subscription-Userinfo`, `Profile-Update-Interval`, base64 `Profile-Title` headers, and one-click Deep Links (`v2rayng://`, `hiddify://`, `clash://`, `sing-box://`).
- **Package 4 — Relay/Transit Detection, Unique-Exit-IP Deduplication & Long-Term Node Reliability (`utils/relay_and_reliability.py`, `storage/sqlite_manager.py`, `utils/sub_composer.py`, `GET /api/node-reliability`):**
  - Automatically detects and annotates `IR→Foreign` & cross-`/16` **Relay/Transit** tunnel nodes.
  - Added persistent `node_reliability` SQLite table tracking `first_seen`, `last_alive`, `total_checks`, `alive_checks`, `alive_streak`, `uptime_pct`, `ip_churn_count`, and `security_status` across scans and Keep-Alive rechecks.
  - Added Sub-Store filters for `unique_exit_ip`, `relay_only`, `min_uptime_pct`, `max_ip_churn`, `exclude_security_risks`, plus `{{relay}}` and `{{uptime}}` Template Renamer tokens.

## v58 — Stage 4: Cloudflare WARP Auto-Register + Endpoint Scanner + AmneziaWG/WoW, Captcha/Financial Surface Probes + Anti-Detect Bulk Exporter, uTLS Rotator & 2026 Protocols
- **Cloudflare WARP Toolkit & AmneziaWG (`utils/warp_toolkit.py`, `--warp-register`, `--warp-scan`, `--amneziawg-export`, `/api/warp/*`):**
  - **Pure-Python RFC 7748 X25519 Keypair Generator:** Zero external dependencies (verified against RFC 7748 test vector), working natively on Windows 11 & Android 16 Termux (Python 3.11–3.14+).
  - **Automatic Free WARP Account Registration:** Registers new Cloudflare WARP accounts via `POST /v0a2158/reg` (with full `--upstream 10808` support), decodes 3-byte `reserved` from `client_id`, persists to `output/warp_account.json`, and saves masked credentials securely.
  - **WARP Endpoint Scanner:** Concurrently probes stratified official Cloudflare WARP CIDRs (`162.159.192-195/24`, `188.114.96-99/24`) and UDP ports, ranks by packet loss & latency, and exports `output/warp_endpoints.txt`.
  - **AmneziaWG (`AWG`) & WARP-in-WARP (`WoW`):** Generates Cloudflare-compatible & standalone AmneziaWG obfuscation profiles (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1..H4`), exporting `warp_amneziawg.conf`, `amneziawg://` URI, and `warp_in_warp_singbox.json`.
- **Captcha & Financial Surface Probes + Anti-Detect Bulk Exporter (`scanner/unlock_checker.py`, `utils/antidetect_exporter.py`, `--antidetect-export`, `/sub/antidetect/*`):**
  - Added live unlock & clean-surface probes for **Google reCAPTCHA (`google_captcha`)**, **Cloudflare Turnstile (`cf_turnstile`)**, **PayPal (`paypal`)**, **Stripe (`stripe`)**, **Wise (`wise`)**, and **Binance (`binance`, detecting HTTP 451 geo-blocks)**.
  - Added bulk Anti-Detect profile exporter generating ready-to-import **Dolphin{anty} CSV**, **AdsPower CSV**, **GoLogin JSON**, and **Full Bundle JSON** with automatic Country → IANA Timezone mapping.
- **Smart uTLS Fingerprint Rotator & 2026 Modern Protocol Support (`utils/utls_rotator.py`, `cores/batch_builder.py`, `parsers/extra_protocols.py`, `parsers/vless_vmess.py`, `parsers/udp_and_misc.py`, `--utls-rotate`):**
  - Diversifies TLS/REALITY fingerprints (`chrome`, `firefox`, `safari`, `edge`, `ios`, `randomized`) across outbounds and URIs to resist ISP JA3/JA4 clustering.
  - Added full **`amneziawg://` / `awg://`** URI parser with automatic Xray v26+ FinalMask UDP noise injection, **AnyTLS `padding_scheme`** support, and **2026 VLESS XHTTP** flat query parameter mapping (`xPaddingBytes`, `scMaxEachPostBytes`, `noGRPCHeader`).

## v57 — Stage 3: Sub-Store Custom Profile Composer, Iran-Smart Routing (Clash / sing-box / Xray) & Smart Local Gateway (Watchdog + Split-Routing + `/proxy.pac`)
- **Sub-Store Custom Subscription Composer (`utils/sub_composer.py`, `GET /sub/custom/<slug>`, `/api/custom-subs/*`):**
  - Persistent custom subscription profiles (`output/custom_subs.json`) seeded with 4 ready-to-use presets (`iran-smart-clean`, `paypal-kyc`, `ai-ultra`, `gaming-udp`).
  - Multi-dimensional live filtering (`countries_include/exclude`, `protocols`, `routes`, `min_clean_score`, `clean_residential_only`, `min_kyc_score`, `bank_ready_only`, `max_ping_ms`, `min_speed_kbps`, `unlock_contains`, `nat_types`, `max_nodes`, `sort_by`).
  - Built-in **Template Renamer** (`{{flag}} {{cc}} | {{proto}} | {{ping}}ms | S{{clean}} | {{kyc}} | {{unlock}} | {{nat}}`) with automatic empty-separator cleanup and live export in 5 formats (`plain`, `base64`, `clash`, `singbox`, `xray`).
- **Iran-Smart Routing, Anti-Leak DoH DNS & Extended Protocol Exports (`storage/multi_exporter.py`, `--routing-mode`, `--no-block-ads`):**
  - Upgraded Clash/Mihomo YAML with anti-leak `fake-ip` DoH DNS, `nameserver-policy` for `+.ir`, `AUTO` + `FALLBACK` + country groups + `AI-Unlocked` + `Bank-Ready` groups, Iranian `.ir`/banking `DIRECT` bypass + `GEOIP,IR`, and optional ad/tracker blocking (`REJECT`), plus `anytls` and `wireguard` Clash export support.
  - Upgraded `sing-box 1.14+` JSON to support standard `REALITY` (skipping only incompatible `mlkem` post-quantum links), DoH DNS + local `.ir` DNS rule, `action: reject` ad-block, and `ai-proxy`/`bank-proxy` selector outbounds.
  - Upgraded `Xray Balanced` JSON with DoH DNS (`https+local://`), sniffing, `.ir`/banking `direct`, and ad-block `blackhole`.
- **Smart Local Gateway (`utils/local_gateway.py`, `GET /proxy.pac`, `/api/gateway/rules`, `/api/gateway/watchdog-now`):**
  - **Active Health Watchdog:** Periodically probes loaded gateway nodes in the background, proactively marks dead nodes into cooldown, updates `live_ping_ms` & `alive`, and auto-recovers nodes when back online.
  - **Domain Split-Routing:** Direct TCP bypass (`DIRECT`) for `.ir`/Iranian banking and custom direct domains across both HTTP & SOCKS5; automatic routing of AI domains (`openai.com`/`claude.ai`/`gemini.google.com`) to AI-Unlocked nodes; persistent sticky-pin routing of KYC/Banking domains (`paypal.com`/`stripe.com`/`wise.com`) to the best `Bank-Ready` node (zero IP churn).
  - **Automatic `/proxy.pac`:** Serves a ready-to-use PAC auto-configuration script synced with the active gateway port and direct bypass rules, plus a live Node Pool table with per-node Pin button in the Web Dashboard.

## v56 — Stage 2: 24/7 Auto-Pilot Daemon, Ultra-Fast Keep-Alive Recheck (`--recheck-healthy`) & Auto-Publisher (Telegram / Private GitHub Gist / Webhook)
- **24/7 Auto-Pilot Daemon & Scheduler (`utils/autopilot.py`, `--autopilot`):**
  - Supports 3 modes (`smart`, `recheck`, `full`): in `smart` mode runs ultra-fast Keep-Alive recheck every cycle and automatically escalates to GitHub Sub Discovery + Full Scan + Dead-Sub Pruning whenever alive pool drops below `min_alive_threshold` or every `full_scan_every_n` cycles.
  - Safely skips overlapping manual scans, automatically hot-reloads `LocalRotatingGateway` when active, persists cycle history in `output/autopilot_history.json`, and streams live SSE events (`autopilot_status`, `autopilot_cycle_done`).
- **Ultra-Fast Keep-Alive Pool Recheck (`utils/keepalive_recheck.py`, `--recheck-healthy`, `POST /api/recheck-healthy`):**
  - Reloads previously healthy proxies from the latest SQLite run (with `verified.txt` fallback), preserves `clean_score` & `kyc_score` metadata, re-probes only the existing pool in seconds, prunes dead nodes, and immediately refreshes `verified.txt`, `clean_residential.txt`, `kyc_bank_ready.txt`, and `exports/*` (`/sub/*`).
- **Pure-Asyncio Multi-Channel Auto-Publisher (`utils/notifier.py`, `--publish-now`, `POST /api/publish/test`):**
  - **Telegram Bot API:** Sends formatted scan summaries and optional multipart/form-data file attachments (`verified.txt`, `clean_residential.txt`, `clash_verified.yaml`, `kyc_bank_ready.txt`) with full `--upstream` proxy support for Iran.
  - **Private GitHub Gist Publisher:** Creates (`POST /gists`, `public: false`) or updates (`PATCH /gists/{id}`) a stable private Gist containing subscription exports and auto-saves `github_gist_id` for persistent raw subscription URLs across devices.
  - **Discord / Slack / Custom JSON Webhooks:** Auto-formats payload by target URL and masks `telegram_bot_token` & `webhook_url` via `utils/web_security.py`.
- **Web Dashboard Tab (`web/index.html`, `web_server.py`):**
  - Added dedicated **«🤖 اتوپایلوت ۲۴/۷ و انتشار (Telegram/Gist)»** tab with scheduler controls, live countdown, cycle history table, one-click Keep-Alive recheck, and multi-channel publish test.

## v55 — Stage 1: Web Dashboard Security Hardening, Secret Masking & Row-Level Instant Actions
- **Web Security Module (`utils/web_security.py`, `web_server.py`, `main.py`, `.env.example`):**
  - **Optional Auth Token (`--web-token <secret|auto>` / `WEB_AUTH_TOKEN`):** Constant-time (`hmac.compare_digest`) authentication protecting all `/api/*` and `/sub/*` endpoints via `X-Auth-Token`, `Authorization: Bearer`, or `?token=` (for SSE & downloads), plus `GET /api/auth/check` and an automatic browser login modal (`authModal`).
  - **Strict Local CORS & Security Headers:** Replaced wildcard `Access-Control-Allow-Origin: *` with strict loopback/server-host origin validation (`resolve_cors_origin`) and added `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, and `Vary: Origin`.
  - **Zero-Leak Secret Masking:** `/api/bootstrap` and `/api/settings` never return plaintext API keys (`ip2location_key`, `proxycheck_key`, `ipapi_key`, `abuseipdb_key`, `ipqs_key`, `scamalytics_key`, `github_token`, `warp_private_key`) to the browser — instead returning masked `secrets_meta` (`••••1234`), preserving existing secrets on empty/masked saves, and supporting explicit `clear_secrets` deletion.
- **Local Gateway Pinning & Live Row-Level Instant Actions (`utils/local_gateway.py`, `web_server.py`, `web/index.html`):**
  - Added `LocalRotatingGateway.pin_node()` / `unpin_node()` and `POST /api/gateway/pin` + `POST /api/gateway/unpin` (locks gateway traffic onto a specific node for sticky PayPal/KYC sessions, or auto-launches a pinned 1-node gateway on demand).
  - Added 6 one-click action buttons on every row of the Live Healthy Proxies table: **📋 Copy**, **🔄 Instant Re-Test**, **🏦 Live KYC Audit**, **📌 Pin on Gateway**, **📱 Single-Node QR**, and **🕵️ Copy Anti-Detect Profile JSON**.

## v54 — Auto Subscription Discovery & GitHub/Web/Telegram Crawler (`utils/sub_discoverer.py` + Web UI Tab + CLI `--discover-subs`)
- **Multi-Source Subscription Discovery Engine (`utils/sub_discoverer.py`):**
  - **GitHub Repository Search API + Curated Community Repos:** Automatically searches freshly pushed proxy/subscription repos by customizable keywords (with optional `GITHUB_TOKEN` for 5,000 req/hr and graceful rate-limit fallback) alongside 10 built-in active community collector repos.
  - **GitHub File-Tree Scorer + Raw README Extractor:** Inspects Git Trees API recursively, scores candidate subscription files (`sub`, `all`, `mix`, `clash`, `singbox`, `vless`, `base64`, `.txt`/`.yaml`/`.json`) while rejecting source code, docs, images, and CI files; also parses raw `README.md` (zero API quota!) to extract external raw/Worker/Pages/Gist subscription links.
  - **Web Page, GitHub Gist & Public Telegram (`t.me/s/`) Crawler:** Extracts candidate subscription URLs, auto-converts `github.com/.../blob/...` and `cdn.jsdelivr.net/gh/...` mirrors into canonical `raw.githubusercontent.com` URLs, follows linked repos (depth 1), and exports any direct inline proxy URIs to `output/discovered_direct_proxies.txt`.
  - **Live Proxy Verification & Content Deduplication:** Probes all candidates concurrently via `fetch_subscriptions_detailed` (full Base64 / Double-Base64 / Clash YAML / sing-box JSON / Plaintext + `--upstream` 10808 support), enforces `min_proxies_per_sub`, deduplicates identical mirror files via SHA-256 content hash, and automatically builds/merges `sub.txt` atomically + saves `output/discovered_subs.json`.
- **Live Web Dashboard Tab & API Endpoints (`web_server.py`, `web/index.html`, `utils/settings_store.py`, `main.py`):**
  - Added dedicated **«🔎 کشف خودکار ساب (GitHub/Web)»** tab in `web/index.html` with live SSE progress (`sub_discover_progress`, `sub_discover_done`, `sub_discover_error`), customizable keywords/sources, `GITHUB_TOKEN` (`.env`-synced), interactive selection table, and one-click `sub.txt` Merge/Replace builder.
  - Added `GET /api/sub-discover/status`, `POST /api/sub-discover/start`, `POST /api/sub-discover/stop`, `POST /api/sub-discover/apply`, and CLI `--discover-subs`.

## v53 — Free-Tier KYC Fraud Score & Threat Intelligence (IPQualityScore + Scamalytics + Keyless Shodan InternetDB) with Permanent SQLite Cache
- **Dedicated KYC Free-Tier Provider Engine (`utils/kyc_providers.py`):**
  - **Shodan InternetDB (100% Free, Zero API Key):** Queries `https://internetdb.shodan.io/{ip}`, caches both `200` data (`ports`, `tags`, `vulns`, `hostnames`) and clean `404` results permanently in SQLite `ip_check_shodan_idb`, detects cloud/VPN/proxy/compromised tags, merges Shodan-observed proxy ports with live port scan, and penalizes unpatched CVEs.
  - **IPQualityScore / IPQS (Optional Free Tier — 1,000/month):** Queries `fraud_score`, `proxy`/`vpn`/`active_vpn`/`tor`/`active_tor`, `recent_abuse`, `bot_status`, `connection_type`, and `timezone` ONLY on Top-N KYC candidates, caches permanently in SQLite `ip_check_ipqs` (never re-queries an already-checked IP), and auto-halts cleanly on quota exhaustion without impacting other checks.
  - **Scamalytics (Optional Free Tier — 5,000/month):** Supports both v3 nested and v2 flat payloads + flexible config (`username` + `key`, full base URL, or `username:key`), caches permanently in SQLite `ip_check_scamalytics`, and auto-halts cleanly on quota/auth errors.
- **Full Pipeline, Storage, Doctor, CLI & Web Dashboard Integration (`storage/sqlite_manager.py`, `scanner/kyc_auditor.py`, `scanner/health_scanner.py`, `config.py`, `main.py`, `utils/settings_store.py`, `utils/doctor.py`, `web_server.py`, `web/index.html`, `.env.example`):**
  - Added CLI flags `--ipqs-key`, `--scamalytics-user`, `--scamalytics-key`, `--no-shodan-idb` and `.env` variables `IPQS_API_KEY`, `SCAMALYTICS_USERNAME`, `SCAMALYTICS_API_KEY`.
  - Wired SQLite permanent caching into both pipeline `--kyc-audit` and Web UI `/api/kyc-audit` + `/api/quick-test` so manual single-IP checks also never waste monthly quota.
  - Added Web Dashboard controls in the IP API tab and live Shodan/IPQS/Scamalytics breakdown in the Quick-Test / KYC audit modal.

## v52 — 100% Free KYC / Banking IP Readiness Auditor (Zero Paid APIs)
- **Zero-Paid-API KYC & Banking Auditor (`scanner/kyc_auditor.py`, `--kyc-audit`, `--kyc-audit-top N`):**
  - **5 Free DNSBL Zones over DoH:** Queries `zen.spamhaus.org` (accurately separating SBL/CSS/XBL/DROP threats from normal residential PBL `127.0.0.10/11` and public-resolver blocks `127.255.255.x`), `bl.spamcop.net`, `b.barracudacentral.org`, `dnsbl.dronebl.org`, and `dnsbl-1.uceprotect.net`.
  - **Free RDAP + BGP Origin ASN + RPKI + Reverse DNS (FCrDNS):** Queries official RIR RDAP (`rdap.org`) and RIPEstat (`network-info` & `rpki-validation`) plus PTR/FCrDNS classification (`residential` vs `datacenter`).
  - **Free Multi-Source GeoIP Consistency & Timezone:** Cross-checks Cloudflare trace + `ipwho.is` + `ip-api.com` + RDAP to flag `GEO_MISMATCH`, `GEO_HOSTING_FLAG`, `GEO_PROXY_FLAG`, and returns exact IANA Timezone (`Europe/Berlin`, etc.).
  - **Exit IP Open-Port & In-Tunnel Checks:** Scans high-risk proxy/Tor (`1080, 3128, 8080, 8118, 8888, 9050`) and admin (`22, 23, 3389`) ports, tests Elite Level-1 HTTP header anonymity (`httpbin.org/headers` for zero `X-Forwarded-For`/`Via`/`Forwarded` leak), Sticky/Zero-Churn IP stability across consecutive requests, and IPv6 exit detection.
  - **Outputs, SQLite & Web UI (`storage/sqlite_manager.py`, `pipeline/stages.py`, `web_server.py`, `web/index.html`, `report_exporter.py`):**
    - Persists `kyc_score`, `kyc_grade` (`Bank-Ready` / `KYC-Caution` / `High-Risk` / `Reject`), `kyc_timezone`, `kyc_flags`, `kyc_summary` in SQLite.
    - Exports `output/kyc_bank_ready.txt` (`/sub/kyc`) and `output/kyc_audit_report.json`.
    - Added `POST /api/kyc-audit` (direct single-IP free audit), integrated KYC option in `POST /api/quick-test`, added Web Dashboard KYC column + Quick-Test button, and `--min-kyc-score` / `--bank-ready-only` / `--sort-by kyc` in `report_exporter.py`.

## v51 — Full Python 3.14 & Free-Threaded (3.14t) Compatibility
- **DNS Resolver `aiodns` 3.x / 4.x Dual-API & Leak-Free Cleanup (`precheck/dns_resolver.py`):**
  - Added unified `_extract_aiodns_answers()` supporting both `aiodns 4.x` (`query_dns()` -> `DNSResult.answer` -> `data.addr`) and `aiodns 3.x` (`query()` -> `host`), plus `_close_aiodns_resolver()` awaiting async `close()` in `finally:` to eliminate Python 3.14 `ResourceWarning` and socket leaks.
  - Replaced `aiodns.DNSResolver` runtime annotations with `Any` for PEP 649 / PEP 749 safety when `aiodns` is absent, and broadened fallback error handling to `(NotImplementedError, RuntimeError, OSError, TypeError)`.
- **Python 3.14 `forkserver` Lazy-Submit Fallback & Free-Threaded `3.14t` Support (`parsers/json_exporter.py`):**
  - Hardened `ProcessPoolExecutor` for Python 3.14's new POSIX default `forkserver` start method (catching lazy-spawn `PermissionError`/`OSError`/`BrokenProcessPool` on first submit with automatic sequential fallback).
  - Automatically switches to `ThreadPoolExecutor` when running under free-threaded Python 3.14t (`sys._is_gil_enabled() == False`) for zero-copy multi-core parsing.
- **Python 3.13/3.14 TLS Strictness, PEP 649, `os.process_cpu_count()` & Diagnostics (`utils/net_socket.py`, `utils/isp_tuner.py`, `utils/platform_env.py`, `utils/doctor.py`):**
  - Cleared `ssl.VERIFY_X509_STRICT` on Android/Termux fallback CA bundles while preserving full `CERT_REQUIRED` + `check_hostname=True`, preventing false CA rejections on Android Conscrypt APEX / Termux under Python 3.13/3.14.
  - Replaced `entries: list[...] = None` in `FragmentGridReport` with PEP 649-clean `field(default_factory=list)`.
  - Adopted `os.process_cpu_count()` (Python 3.13/3.14 affinity/cgroup-aware) in `detect_platform()`.
  - Upgraded `doctor.py` to report GIL status (`GIL=on|off(free-threaded)`) and `multiprocessing` start method (`forkserver`/`spawn`/`fork`).
- **Packaging & Tooling (`pyproject.toml`, `requirements.txt`, `requirements-android.txt`, `setup_android.sh`):**
  - Added PEP 621 `pyproject.toml` (`requires-python = ">=3.11"`, Python 3.11–3.14 classifiers) and updated `requirements.txt` (`orjson>=3.11.0`, `aiodns>=3.2.0`, `aiosqlite>=0.21.0`, `rich>=13.9.4`) for prebuilt Python 3.14 wheels.
  - Updated `setup_android.sh` to prefer native Termux `python` (Python 3.14/3.13/3.12) while keeping `tur-repo` + `python3.11` fallback.

## v50 — Packages A & C (Real ResidentCorePool Hot-Swap + Clash API, STUN RFC 5780 UDP/NAT, Deep AI & Streaming Unlock, Mixed SOCKS5+HTTP+UDP Gateway, Adaptive ISP Fragment Grid, Proxy-over-WARP, Extra Protocols & Strict Security)
- **Package A — Core Accuracy, Speed & Full Web Metrics (`cores/resident_pool.py`, `scanner/health_scanner.py`, `scanner/udp_nat_prober.py`, `scanner/unlock_checker.py`, `scanner/ip_prober.py`, `web/index.html`):**
  - **Real `ResidentCorePool` Integration:** Wired `ResidentCorePool.try_xray_hotswap_batch()` (`xray api ado/rmo` slot injection with automatic batch fallback) inside `HealthScanner._execute_single_batch()` and `ResidentCorePool.run_singbox_clash_precheck()` (`/proxies/{tag}/delay` pre-triage for large sing-box batches) inside `HealthScanner.scan_records()`.
  - **Real UDP Relay + STUN NAT Type Prober (`scanner/udp_nat_prober.py`, `--udp-nat-check`):** Added full RFC 5389/5780 STUN Binding probe over SOCKS5 `UDP ASSOCIATE` (with optional `socks_port` UDP inbound in `cores/batch_builder.py` / `XrayRunner` / `SingBoxRunner`), detecting `FullCone`, `Restricted`, `Symmetric`, and `NoUDP` and persisting `udp_ok` & `nat_type` in SQLite.
  - **Deep AI & Streaming Unlock Engine (`scanner/unlock_checker.py`):** Upgraded `probe_site_unlocks()` to inspect headers & response bodies, rejecting Cloudflare challenges and geo-blocks while accurately distinguishing `GPT-Web+API` / `GPT-Web` / `GPT-API`, `Claude`, `Gemini`, `NF-Full` vs `NF-Orig`, `YT:<CC>`, `Disney+`, `TikTok`, and `Spotify`.
  - **Complete Web Metrics Table & Runs History:** Added Speed/Upload, Stability/Jitter, UDP/NAT badge, and AI/Streaming Unlock columns to `web/index.html` plus `/api/runs-history` trend chart.
- **Package C — Anti-DPI, Mixed Gateway, WARP Chaining & Extra Protocols (`utils/local_gateway.py`, `utils/isp_tuner.py`, `utils/warp_chainer.py`, `parsers/extra_protocols.py`, `web_server.py`):**
  - **Mixed SOCKS5 + HTTP + UDP Rotating Gateway (`utils/local_gateway.py`):** Upgraded `LocalRotatingGateway` to auto-detect first byte (`0x05` = RFC 1928 SOCKS5 CONNECT + `UDP ASSOCIATE`; otherwise HTTP/HTTPS Proxy) on a single port (`10888`) with 4 live-switchable strategies (`lowest-ping`, `cleanest-ip`, `round-robin`, `sticky-per-host`) and `POST /api/gateway/strategy`.
  - **2-Phase Adaptive ISP Fragment Grid Scanner (`utils/isp_tuner.py`, `--dpi-grid-scan`, `POST /api/dpi-grid-scan`):** Added Coarse + Refine grid search across `packets × length × interval` with 24-hour SQLite persistence in `isp_fragment_cache`.
  - **Automatic Proxy-over-WARP Chain Exporter (`utils/warp_chainer.py`, `--warp-chain`, `/sub/warp-xray`, `/sub/warp-singbox`):** Auto-selects fast datacenter/dirty-IP healthy proxies and exports ready-to-run Xray (`dialerProxy`) and sing-box (`detour`) `Proxy -> WARP` chained configs.
  - **Extra Protocols & Strict Security Pre-Filter (`parsers/extra_protocols.py`, `parsers/registry.py`, `parsers/json_exporter.py`, `--strict-security`):** Added full parsers for `shadowtls://`, `juicity://`, `mieru://`, and `ssh://`, plus `--strict-security` rejecting plaintext/unencrypted and `allowInsecure=1` links before scanning.
  - **Quick Single-Proxy Tester (`POST /api/quick-test` & Web Modal):** Instant one-link parse, strict-security check, live ping/exit-IP, AI unlock & STUN UDP/NAT test directly from the Web Dashboard header.

## v49 — Complete Phase 1, 2 & 3 Expansion (Termux Python 3.11 Toolchain, REALITY X25519MLKEM768 Guard, Serial Top-N Benchmark, Multi-Format Sub/Export Hub, QR SVG, Resident Core Pool, Core Auto-Installer, Local Rotating Gateway & MTProto Checker)
- **Phase 1 — Accuracy, Speed & Android 16 Termux Toolchain (`setup_android.sh`, `parsers/validators.py`, `utils/cf_cleaner.py`, `scanner/ip_prober.py`, `scanner/health_scanner.py`, `pipeline/stages.py`):**
  - Upgraded `setup_android.sh` with full Termux `tur-repo` + `python3.11`, `rust`, `maturin`, `clang`, `c-ares`, `openssl`, `zlib`, `sqlite`, `ca-certificates`, `patchelf`, `sing-box` and Bionic build flags (`PYCARES_USE_SYSTEM_LIB=1`, `ANDROID_API_LEVEL=24`, `RUSTFLAGS="-C lto=no"`, `CARGO_BUILD_JOBS=2`) with graceful pure-Python fallback.
  - Enforced strict `REALITY -> Xray-core` routing in `select_core_engine()` (eliminating stock `sing-box` `X25519MLKEM768` false negatives).
  - Added `/24` stratified Cloudflare Clean-IP sampling modes (`--cf-mode quick|normal|full`) + config-aware SNI probing.
  - Added early-stop scanning (`--target-healthy N`, `--target-clean N`) skipping unnecessary remaining batches/rescue layers cleanly.
  - Added strictly serial (`concurrency=1`) Top-N benchmark (`--serial-benchmark-top N`) measuring true non-contended download speed (`real_speed_kbps`), HTTP POST upload capability (`upload_ok`), and multi-round `jitter_ms` / `stability_score` (0–100).
- **Phase 2 — Multi-Format Subscription Hub, Offline QR SVG & Sub Source Leaderboard (`parsers/sub_formats.py`, `utils/sub_fetcher.py`, `storage/multi_exporter.py`, `utils/qr_svg.py`, `storage/sqlite_manager.py`, `web_server.py`, `web/index.html`):**
  - Added zero-dependency parsers for **Clash/Mihomo YAML** (flow & block), **sing-box / Xray JSON**, and **messy text** embedded proxy extraction.
  - Added `MultiFormatExporter` producing `verified_base64.txt`, `clean_base64.txt`, `clash_verified.yaml`, `clash_clean.yaml`, `singbox_verified.json`, `singbox_clean.json`, `xray_balanced.json`, plus `by_country/*.txt` and `by_protocol/*.txt`.
  - Added live local subscription endpoints (`/sub/verified`, `/sub/clean`, `/sub/verified-b64`, `/sub/clean-b64`, `/sub/clash`, `/sub/singbox`, `/sub/xray`, `/sub/country/<CC>`, `/sub/protocol/<proto>`) and offline pure-Python ISO/IEC 18004 QR Code SVG endpoint (`/api/qr`).
  - Added persistent `sub_sources` table & `/api/sub-leaderboard` + `/api/sub-prune` to rank subscription sources by healthy/clean yield and prune dead URLs.
- **Phase 3 — Resident Core Pool, Auto-Install Cores, Site Unlocks, Local Rotating Gateway & MTProto (`cores/resident_pool.py`, `utils/core_installer.py`, `utils/local_gateway.py`, `utils/mtproto_checker.py`, `scanner/ip_prober.py`):**
  - Added `ResidentCorePool` (`--resident-pool`) supporting Xray resident API configs & sing-box Clash API `/proxies/{tag}/delay` probing with leak-free shutdown.
  - Added `CoreBinaryInstaller` (`--install-cores` and Web `/api/install-core`) auto-downloading latest compatible `xray` / `sing-box` releases for Windows 11 & Android 16 ARM64 (with `--upstream 10808` support).
  - Added site-specific unlock probing (`--site-check google,youtube,github,telegram,openai`).
  - Added `LocalRotatingGateway` (`/api/gateway/start|stop|rotate|status`) providing a local failover rotating HTTP/HTTPS proxy gateway over top discovered nodes.
  - Added `utils/mtproto_checker.py` (`--mtproto` and Web `/api/mtproto/check`) validating & probing `tg://proxy` / `t.me/proxy` links.

## v48 — Final Deep-Audit Verified Fixes (4-Provider Web Scores, AutoTuner Web Scale-Up, Thread-Safe EventBus, Non-Blocking Web I/O, Android 16 Doze Telemetry & Final Summary Sync)
- **4-Provider IP Scores in Web Dashboard (`pipeline/stages.py`):**
  - Fixed `_serialize_ip_report_for_bus()` to read per-provider scores from `IpQualityReport.provider_scores` (`ip2location`, `proxycheck`, `ipapi_is`, `abuseipdb`) instead of non-existent top-level attributes, restoring live `IP2L / PC / api / Abuse` breakdown in `web/index.html`.
- **AutoTuner Scale-Up Unlocked in Web Mode (`web_server.py`):**
  - Fixed `_settings_to_cli_namespace()` so when `enable_auto_tune=True`, numeric form defaults are not passed as hard `explicit_resource_bounds` ceilings (allowing `AutoTuner` to scale up freely), while preserving exact manual values when `enable_auto_tune=False`.
- **Thread-Safe `ScanEventBus` (`pipeline/events.py`):**
  - Added `threading.Lock` around snapshot state and `loop.call_soon_threadsafe()` for cross-thread `emit()` calls (such as Stage 1b `_on_parse` inside `asyncio.to_thread`).
- **Non-Blocking Web Dashboard I/O (`web_server.py`):**
  - Offloaded `SettingsStore.get_binaries_status()` (`subprocess.run`), `save()` (`fsync`), `read_input_files_with_meta()`, and `/api/download` file reads to `asyncio.to_thread()` so browser requests during an active scan never freeze the event loop or induce false `AutoTuner` lag.
- **Android 16 Doze Telemetry & Live Streaming/Finalize Progress (`utils/auto_tuner.py`, `pipeline/stages.py`):**
  - Emitted live telemetry in `AutoTuner.step_once()` on Android 16 `os_suspend_resume` (Doze) events.
  - Emitted live pre-scan streaming TCP progress in `_on_tcp_stream` and final authoritative `healthy`/`rescued`/`failed`/`clean_ip_count` counters at the end of `run_stage_finalize()`.

## v47 — Deep Audit Hardening (Large-File Data Protection, API Key Removal Sync, Live Sub/DPI-Cut SSE, Zero Dead/Undefined Symbols)
- **Large-File Data-Loss Protection & API Key Deletion Sync (`utils/settings_store.py`, `web_server.py`, `web/index.html`):**
  - Added `read_input_files_with_meta()` reporting `size_bytes`, `line_count`, and `truncated` (>2MB) and `dirtyFiles` tracking in `web/index.html` so saving settings or starting a scan NEVER overwrites or truncates large (>2MB) `proxies.txt`/`sub.txt` files.
  - Fixed API key deletion in `SettingsStore._sync_api_keys_to_dotenv()`: explicitly clearing a key (`""`) now removes it from both `.env` and `os.environ` instead of leaving the deleted key active.
  - Added `409 Conflict` guard on `/api/import-binary` while a scan is actively running (preventing Windows 11 `xray.exe` file lock errors) and added live-network Doctor button (`🌐 تست با شبکه زنده`) + manual `AutoTuner OFF` defaults hint in `web/index.html`.
- **Live SSE Consistency & Streaming Engine Polish (`pipeline/events.py`, `pipeline/stages.py`, `scanner/health_scanner.py`, `scanner/ip_prober.py`):**
  - Removed dead `ScanEventBus.has_subscribers` property, preserved cumulative `healthy` counts across stage transitions, synced live `stage1_sub` progress (`sub_ok`/`sub_proxies`) into the Web UI KPI cards, emitted live `dpi_cut` events to remove DPI-cut proxies from the Web UI healthy table, and cleared `logBox` on SSE snapshot reconnect to prevent log duplication.
  - Extracted `HealthScanner._drain_streaming_requeue()` (shrinking `run_streaming_scan` by 55 lines) and fixed `eff_route` propagation during streaming requeue.
  - Fixed undefined type annotation `_ProbeTarget` → `ParsedTarget` in `scanner/ip_prober.py`.

## v46 — Complete OOP Stage Hierarchy, Live Telemetry in AutoTuner OFF Mode, All-Stage Web Progress, Real Network Defaults & Deep Clean-Code Decomposition
- **OOP `PipelineStage` Hierarchy & Full-Stage Live Progress (`pipeline/stages.py`, `pipeline/runner.py`, `pipeline/__init__.py`):**
  - Added abstract `PipelineStage` base class and 9 concrete OOP stages (`ResumeInitStage`, `ParseAndSubStage`, `PreflightStage`, `DnsAndScannerInitStage`, `UpstreamOnlyBranchStage`, `IranFunnelBranchStage`, `PostCheckStage`, `FinalizeStage`, `ResourceCleanupStage`) orchestrated cleanly by `PipelineOrchestrator` (keeping 100% backward-compatible module delegates).
  - Wired live `"stage"` and `"progress"` SSE emissions across EVERY pipeline stage (`stage1_sub`, `stage1_parse`, `stage0_preflight`, `stage2_dns`, `stage3_tcp_l1` streaming & non-streaming, `stage_l1_rescue`, `stage_l2_cleancf`, `stage_l3_finalmask`, `stage_l5_upstream`, `branch_a` upstream-only, `stage_post_check`, and `stage_finalize` IP drain).
- **Live 2-Second Telemetry Even with `AutoTuner` OFF (`utils/auto_tuner.py`, `pipeline/runner.py`):**
  - Added dedicated `on_telemetry` callback on `AutoTuner` invoked every sampling interval (`auto_tune_interval_sec`) in BOTH ON and OFF modes — allowing the Web Dashboard to display live CPU/RAM/NIC/lag/throughput gauges while keeping parameters strictly locked when `AutoTuner` is disabled.
- **Real Network Probing for Smart Recommended Defaults (`utils/platform_env.py`, `web_server.py`, `web/index.html`):**
  - Added `probe_network_and_compute_defaults()` measuring real NIC link speed (`SystemMetricsSampler`) and live concurrent DoH latency (`_check_single_doh`), exposed via `/api/defaults?probe_network=1` and the `🌐 سنجش زنده شبکه` button in `web/index.html`.
  - Added remaining CLI flags and controls to `web/index.html` & `SettingsStore`: `--stage` (`all`/`convert`), `-o`/`--output-dir`, `--db`, `--json-out`, `--live-json-dir`, and file picker buttons (`📂 انتخاب`) for `proxies.txt`, `sub.txt`, and `clean_cf_ips.txt`.
- **Deep Clean-Code Decomposition (`precheck/dns_resolver.py`, `scanner/ip_prober.py`, `scanner/health_scanner.py`):**
  - Decomposed `run_dns_precheck` into `_resolve_domain_via_doh()`, `_resolve_domain_via_udp()`, and `_assemble_dns_result()`.
  - Decomposed `IpProber.probe_proxy` into shared `_evaluate_200_body()` (eliminating duplicate IPv4/IPv6/leak-guard logic in 250ms retry) and `_try_204_fallback()`.
  - Extracted `_order_records_for_scan()` and `_drain_stream_batch()` in `HealthScanner`.

## v45 — OOP Architecture Refinement, Parallel L3 FinalMask, Zero-Leak Upstream Sub Fetch & Live Web Dashboard
- **Dead Code Removal & Clean Code (`storage/sqlite_manager.py`, `utils/auto_tuner.py`, `precheck/dns_resolver.py`, `scanner/rescue_engine.py`):**
  - Removed verified unused methods (`SQLiteManager.get_ip_intelligence`, `AutoTuner.running`).
  - Decomposed `run_dns_precheck` with `_apply_dns_cache_to_records()` and `_build_doh_pools()`.
  - Added `RescueSummary.merge_batch_output()` eliminating repetitive merge boilerplate and safely parallelized Layer 3 TCP Fragment and UDP Noise branches via `gather_or_cancel` with balanced instance splitting.
- **OOP Orchestration & Live Streaming Event Bus (`pipeline/events.py`, `pipeline/runner.py`, `pipeline/stages.py`, `pipeline/context.py`):**
  - Refactored pipeline execution into `PipelineOrchestrator` with optional `ScanEventBus` (zero overhead in CLI mode; live SSE state snapshot & real-time events for stages, subscription extraction, `AutoTuner`, healthy proxies, and 4-service IP cleanliness analysis).
- **Zero-Leak Upstream Subscription Fetching (`utils/sub_fetcher.py`):**
  - Disabled local OS DNS lookup (`use_dns=False`) in `_is_private_or_local_host()` whenever `--upstream` (e.g. `socks5://127.0.0.1:10808`) is active, preventing Iran DNS poisoning (`10.10.34.x`) from triggering false `redirect_to_private_host` errors or leaking subscription domains; added `via_upstream` & `upstream_label` telemetry.
- **Persistent Settings, Smart Hardware Defaults & Live Web Dashboard (`utils/platform_env.py`, `utils/settings_store.py`, `web_server.py`, `web/index.html`, `main.py`):**
  - Added `RecommendedDefaults` & `compute_recommended_defaults()` calculating optimal static defaults for Windows 11 and unrooted Android 16 (even when `AutoTuner` is OFF).
  - Added `SettingsStore` persisting settings (`output/web_settings.json`), `.env` API keys, input files (`proxies.txt`/`sub.txt`/`clean_cf_ips.txt`), and direct `xray`/`sing-box` binary imports to `bin/` with auto-`chmod +x` and Android noexec staging.
  - Added zero-dependency pure-`asyncio` `web_server.py` (`python main.py --web`) serving `web/index.html` with live SSE streaming, Doctor diagnostics, binary upload, and real-time healthy & 4-provider IP tables.

## v44 — Pre-Scan Environment Health Doctor (`doctor.py` & `python main.py --doctor`)
- **Cross-Platform Diagnostic Engine (`utils/doctor.py`, `doctor.py`, `main.py`):**
  - Added standalone `python doctor.py` (with `--network`, `--json`, `--strict`, `--platform`, `--xray`, `--singbox`) and integrated `python main.py --doctor` / `--stage doctor`.
  - Verifies Python version & event loop, OS/architecture & adaptive profile (including 16KB page size on Android 16), core & optional dependencies, OS-specific guardrails (Windows 11 Job Object, CP65001 UTF-8, `parse_workers <= 60` vs. unrooted Android 16 `RLIMIT_NOFILE`, FUSE `/sdcard` warning, Phantom Process headroom, `termux-wake-lock`, Go `TMPDIR`), real `xray -test` & `sing-box check` execution smoke tests, retracted Xray `26.10.12–14` warnings, atomic I/O + `mmap` + SQLite `WAL`/`TRUNCATE` + `PortPool` bind probes, TLS root CA store count, live 2-tick `AutoTuner` sensor dry-run (with unrooted Android 16 SELinux NIC bypass awareness), and optional `--network` DoH & anti-leak public IP reachability without leaking secret API keys.

## v43 — Full Windows 11 (x64) & Unrooted Android 16 (API 36 / Termux) OS-Level Compatibility Hardening
- **Windows 11 Durability & ABI Safety (`utils/io_helpers.py`, `utils/auto_tuner.py`, `utils/net_socket.py`, `utils/platform_env.py`, `cores/base_runner.py`):**
  - Added `safe_os_replace()` with short exponential backoff on Windows 11 `PermissionError` / `WinError 5/32/33` (Windows Defender & Search Indexer transient file locks), adopted across `atomic_write_bytes`, `CheckpointManager`, `LiveExporter`, `json_exporter`, and `platform_env`.
  - Cached Win32 `kernel32` & `iphlpapi` DLL handles with explicit 64-bit `argtypes`/`restype` in `SystemMetricsSampler` and `platform_env`, and added `+4096B` headroom for `GetIfTable` buffer sizing.
  - Added `install_windows_proactor_exception_filter()` to cleanly suppress benign `WinError 10054/995` teardown noise from `ProactorEventLoop` when closing sockets with `SO_LINGER(1, 0)`.
  - Added `SetConsoleOutputCP(65001)` / `SetConsoleCP(65001)` in `ensure_utf8_console()`, explicit `encoding="utf-8", errors="replace"` in `_read_binary_version()`, and CPU/RAM-aware Windows `parse_workers` (capped safely below Windows' 61-worker `ProcessPoolExecutor` limit) and low-RAM instance caps.
- **Unrooted Android 16 (API 36 / Termux) Resilience (`pipeline/runner.py`, `utils/win_job.py`, `cores/singbox_runner.py`, `cores/base_runner.py`, `utils/platform_env.py`, `utils/isp_tuner.py`, `scanner/error_triage.py`, `report_exporter.py`):**
  - Registered POSIX `SIGTERM`/`SIGHUP` graceful cancellation handlers on the event loop in `execute_pipeline()` so Android 16 LMKD / Termux session exits flush emergency checkpoints, SQLite WAL, and partial outputs cleanly.
  - Upgraded `WindowsJobGuard.cleanup_posix_children()` to `SIGTERM` → brief reap → `SIGKILL` fallback so zero orphan `xray`/`sing-box` processes count toward Android 16's 32 Phantom Process limit.
  - Redirected `SingBoxRunner._runtime_root` off Android FUSE `/sdcard` shared storage into fast internal `$TMPDIR`/`~/.cache`, wired `TMPDIR` into Go runtime env (since Android lacks `/tmp`), added stepped `RLIMIT_NOFILE` fallback (`8192 -> 4096 -> 2048`), multi-candidate writable `stage_dir`, `arm64-v8a` binary discovery, Android-friendly `isp_tuner` startup timeout (`8s`), first-class `posix_socket_congestion` triage, and `immutable=1` read-only SQLite fallback in `report_exporter.py`.

## v42 — Unrooted Android 16 (API 36 / Termux) AutoTuner Deep Hardening
- **Live Same-UID Child CPU Telemetry (`utils/auto_tuner.py`, `utils/win_job.py`):**
  - Added `WindowsJobGuard.get_active_posix_pids()` and `/proc/self/stat` + `/proc/<child_pid>/stat` live CPU sampling (`SC_CLK_TCK` + `rfind(")")` safe parsing) for unrooted Android 16 where SELinux blocks both `/proc/stat` and `os.getloadavg()`.
  - Eliminated the `RUSAGE_CHILDREN` batch-reap CPU spike bug (false 100% spikes when `xray` batches exit) and blind spots while batches are running.
- **Sticky SELinux `PermissionError` Caching (`utils/auto_tuner.py`):**
  - Cached sticky denial flags for `/proc/stat`, `/proc/loadavg`, `/proc/net/dev`, `/proc/meminfo`, and `psutil` CPU/NIC calls to eliminate repeated syscall failures and Android 16 SELinux `avc: denied` logcat spam.
- **Android 16 `/proc/meminfo` & 16KB Page Safety (`utils/auto_tuner.py`, `utils/platform_env.py`):**
  - Added `MemFree + Buffers + Cached + SReclaimable` fallback if `MemAvailable:` is missing (preventing permanent false `100% RAM` scale-downs), plus `SC_PHYS_PAGES * SC_PAGE_SIZE` + `/proc/<pid>/statm` fallback if `/proc/meminfo` is SELinux-restricted.
  - Tuned Android RAM percentage thresholds (`scale_up_ram_max_pct=80%`, `high_ram_pct=88%`, `crit_ram_pct=94%`) with strict free-MB guardrails and deferred threshold calibration on the first valid sample.
- **Android 16 Doze/Suspend Guard & Smooth Scaling (`utils/auto_tuner.py`, `utils/dashboard.py`):**
  - Added OS suspend/Doze detection (`dt > max(6s, 3.5*interval)` or `raw_lag > 3000ms`) that holds parameters safely and resets `_lag_ewma` instead of triggering 20+ seconds of false lag scale-downs, plus clamped `loop_lag_ms` at `1500ms`.
  - Fixed the `singbox_instances` scale-up deadlock (`xray >= 16` was unreachable on Android where `max_xray <= 10`, causing an infinite phantom scale-up loop), added smooth Android-proportional step sizes, RAM-tiered Phantom Process caps (`6/8/10`), and honest `NIC=N/A(SELinux)` display.

## v41 — Android 15 & Termux Deep Hardening (SELinux, FUSE, Phantom Processes, Conscrypt APEX & PID Hygiene)
- **Android 15 SELinux `/proc/net/dev` AutoTuner Fix (`utils/auto_tuner.py`):**
  - Fixed a hidden deadlock introduced in v40 where unrooted Android 15 SELinux blocking `/proc/net/dev` (`net_valid=False`) permanently prevented `AutoTuner` from scaling back up; Android mode now safely allows scale-up under CPU/RAM/Lag/Error/Latency-Knee guardrails while keeping desktop NIC fail-safe strict, and caps `auto_max_xray` to 10 to stay safely below Android 15's 32 phantom process limit.
- **Android 15 FUSE `/sdcard` Safety (`storage/sqlite_manager.py`, `scanner/health_scanner.py`, `utils/platform_env.py`):**
  - Added `is_android_shared_storage()` and automatic SQLite fallback from `WAL`/`mmap` to `TRUNCATE` + `mmap_size=0` when running on Android FUSE shared storage (`/sdcard`, `/storage/emulated/0`) or if `PRAGMA journal_mode = WAL` raises `OperationalError`.
  - Added safe `try/except (OSError, ValueError)` fallback in `_MmapJsonReader` so `mmap` failures on FUSE gracefully fall back to `seek`/`read`.
  - Replaced `shutil.copy2` with `shutil.copyfile` + `os.chmod(0o755)` + best-effort `os.utime` + PID-scoped temp file in `prepare_executable_binary()` to avoid `copystat` `PermissionError` on Android 15 FUSE, and added script-directory `bin/` discovery in `resolve_core_binary()`.
- **POSIX/Android PID Hygiene, Conscrypt APEX CA & Termux Setup (`cores/xray_runner.py`, `cores/singbox_runner.py`, `utils/isp_tuner.py`, `cores/base_runner.py`, `utils/net_socket.py`, `setup_android.sh`):**
  - Added missing `unassign_pid()` cleanup in `validate_config_bytes`, `start_batch` error paths, and `isp_tuner` to eliminate stale-PID accumulation and recycled-PID `SIGTERM` risk on Android.
  - Added Android 14/15 Conscrypt APEX root CA directory (`/apex/com.android.conscrypt/cacerts`) in `get_shared_ssl_context()`, auto-wired `XRAY_LOCATION_ASSET` for Termux `$PREFIX/share/xray`, and fixed `setup_android.sh` (removed `pip install --upgrade pip` which breaks Termux's patched `python-pip`, added `python-pip`/`ca-certificates`, and documented `termux-wake-lock`).

## v40 — Verified Cross-Audit Fixes (Absolute IP Quorum, Cache Threshold Parity, CLI Hard Caps, NIC Fail-Safe, Thread-Safe Persistence & Fault Isolation)
- **IP Cleanliness Accuracy & Cache Parity (`utils/ip_providers.py`, `utils/ip_intelligence.py`):**
  - Fixed even-provider quorum bug: `full_clean_quorum` now enforces strict absolute majority (`len(full_providers) // 2 + 1`, so `2->2`, `3->2`, `4->3`; `1 clean + 1 unknown` and `2 clean + 2 unknown` no longer pass as Clean Residential), and `lone_outlier` requires `len(full_providers) - 1` full-clean votes for 3–4 full providers.
  - Fixed warm-cache vs cold-cache threshold mismatch: `provider_score_from_db_row()` now dynamically recomputes `is_clean` from stored raw signals + current `min_clean_score` across all 4 providers, and `RealtimeIpQualityAnalyzer.start()` re-aggregates cached reports with the current threshold.
  - Fixed `_ip_to_records` memory leak when all providers are halted or return no scores, and updated HTTP `User-Agent` to `XrayProxyEngine/40`.
- **AutoTuner CLI Respect, Stage Clamping & NIC Fail-Safe (`config.py`, `main.py`, `utils/auto_tuner.py`, `scanner/health_scanner.py`, `precheck/tcp_precheck.py`):**
  - Stored `explicit_resource_bounds` from CLI flags (`--xray-instances`, `--singbox-instances`, `--batch-size`, `--tcp-concurrency`) so `AutoTuner` treats explicit user limits as **hard ceilings** rather than floors, and exposed public `max_xray_instances` / `max_singbox_instances` / `max_tcp_concurrency` properties.
  - Clamped `AutoTuner.current_batch_size` and `set_stage()` immediately to `_stage_max_batch()`, activated the `"tcp"` stage profile before non-streaming TCP precheck, and added gentle error-rate decay across low-traffic windows.
  - Added `SystemSnapshot.net_valid`: when NIC telemetry fails (`None`), scale-up is blocked safely while CPU/RAM/lag scale-down guardrails remain active.
- **Scanner, Post-Check, Poison Cache & Pipeline Durability (`scanner/health_scanner.py`, `scanner/ip_prober.py`, `pipeline/stages.py`, `pipeline/context.py`, `pipeline/checkpoint_sync.py`, `utils/port_pool.py`, `utils/cloudflare_ips.py`):**
  - Added `deferred_post_updates` retry queue in `HealthScanner`/`run_stage_finalize` so transient SQLite errors during in-batch post-check never permanently drop `warm_ping_ms`/`speed_kbps`/`dpi_status`; stopped saving partial burst speed into `speed_kbps` for `dpi_cut`/`unconfirmed_cut`.
  - Replaced last-wins healthy deduplication in `run_stage_finalize` with deterministic best-route selection (`verified > untested > dpi_cut`, then `Iran > CleanCF > Fragment > Noise > Proxy`, then lowest ping).
  - Extended poison cache context key with `route`, `addr`, `pin`, and `fp`, introduced dedicated `PortPoolExhausted(RuntimeError)`, removed dead `_active_batches`, separated `live_write_errors` from `db_write_errors`, prioritized `dpi_cut`/`unconfirmed_cut` over `slow` in 64KB triage, fixed `eff_route` in streaming requeue, and added official Cloudflare IPv6 CIDRs.
  - Isolated non-cancellation errors in Stage 0 (Preflight/CleanCF) and Stage 3 (TCP precheck) so optional optimization errors never abort the main scan.
- **Thread-Safe Storage, DNS Normalization & Bounded Sub Fetcher (`storage/checkpoint.py`, `storage/live_exporter.py`, `storage/sqlite_manager.py`, `precheck/dns_resolver.py`, `utils/sub_fetcher.py`):**
  - Added `threading.Lock` + unique `.tmp.{seq}` paths + state snapshot copying in `CheckpointManager.save_snapshot_sync()` preventing concurrent async/emergency checkpoint corruption.
  - Added `_stats_lock` and atomic write/remove under `_json_lock` in `LiveExporter`.
  - Cached SQLite `PRAGMA table_info` column metadata per table (`_get_table_columns_locked`), normalized DNS cache domain keys to lowercase, accurately separated `alt_rescued_endpoints` and `quarantined_subnet_count` in TCP stats, and converted `fetch_subscriptions_detailed()` to a fixed bounded worker pool.

## v39 — Verified Audit Fixes (3-State IP Consensus, Cache Parity, Transactional Checkpoints, Full-Duplex NIC, Streaming `/24` Anti-Hammer & SSRF Guard)
- **IP Cleanliness Accuracy & Cache Parity (`utils/ip_providers.py`, `utils/ip_intelligence.py`):**
  - Replaced implicit `not is_dirty` consensus counting with explicit 3-state votes (`clean` / `dirty` / `unknown`); `unknown` votes (e.g., basic/free tier or borderline scores) no longer count toward clean quorum or `lone_outlier` majorities, and `consensus_summary` transparently reports `clean`/`unk`/`dirty`.
  - Extracted shared `_classify_ip2location_signals()` used by both fresh evaluation and SQLite DB reconstruction so `ISP_KW:` datacenter flags and `is_clean`/`is_dirty` remain 100% identical across restarts (plus preserved `ipapi_is` `fraud_or_risk_score` on cache load).
  - Fixed `_compact_raw_json()` truncation to wrap oversized responses in a valid JSON envelope (`{"_truncated": true, "original_len": ..., "head": ...}`) instead of slicing mid-JSON string.
- **Checkpoint Integrity & Signature Completeness (`storage/checkpoint.py`, `pipeline/checkpoint_sync.py`, `pipeline/runner.py`, `pipeline/stages.py`):**
  - Upgraded `_file_fingerprint()` to full streaming SHA-256 (`compute_file_sha256`) so mid-file edits with unchanged size/mtime always invalidate stale checkpoints.
  - Extended `compute_input_signature()` with effective options (redacted `upstream_target`, `dns_mode`, `enable_warm_ping`, `strict_anti_leak`, `require_verified_exit_ip`, probe timeouts, and core versions).
  - Added multi-file snapshot `generation_id` and per-sidecar SHA-256 digests (`all_proxies_json_sha256`, `records_sha256`, `failures_sha256`) committed atomically via manifest replacement, rejecting torn/mixed-generation snapshots on load.
- **Streaming `/24` Anti-Hammering & Hot-Path Cleanup (`scanner/health_scanner.py`):**
  - Added `/24` subnet spreading (`subnet_slot_counter` + `_extract_ip_and_subnet`) to `run_streaming_scan` matching non-streaming `scheduler.py` behavior.
  - Replaced hot-path `setdefault(engine, _BoundedLruSet(...))` with `_poison_bucket()` to eliminate per-call allocations.
- **Full-Duplex NIC Telemetry & Low-RAM Desktop Thresholds (`utils/auto_tuner.py`):**
  - Separated RX and TX byte counters across `psutil`, Win32 `GetIfTable2`/`GetIfTable`, and Linux/Android `/proc/net/dev`; `net_util_pct` now uses `max(rx_kbps, tx_kbps) / max_dir_kbps` (fixing false full-duplex over-reporting) and filters virtual/tunnel/VPN adapters while preserving physical adapters (including Android `wlan*`/`rmnet*`).
  - Enabled `thresholds_for_platform()` for low-RAM desktops (`<10GB RAM`) as well as Android, and removed dead `_ram_ewma` field.
- **CLI Validation, SSRF Redirect Guard & Lazy `utils` Exports (`main.py`, `utils/sub_fetcher.py`, `utils/__init__.py`, `requirements-dev.txt`):**
  - Modularized `main._build_config` into 5 helpers and uniformly validated/clamped all concurrency CLI flags (`upstream_concurrency`, `batch_size`, `xray_instances`, `singbox_instances`, `tcp_concurrency`).
  - Added cross-boundary SSRF protection in `utils/sub_fetcher.py` blocking public-to-private/loopback redirects while preserving explicit local subscription URLs.
  - Converted `utils/__init__.py` to PEP 562 lazy `__getattr__` exports so lightweight helpers (`json_compat`, `platform_env`) do not eagerly import `rich`/`Dashboard`/`AutoTuner`.

## v38 — Automatic Android (Termux) Detection, Mobile Profile & Zero-Compile Cross-Platform Support
- **Automatic Platform & Android/Termux Detection (`utils/platform_env.py`, `main.py`, `config.py`, `pipeline/runner.py`):**
  - Automatically detects Android/Termux via `sys.platform`, `sys.getandroidapilevel()`, `TERMUX_VERSION`/`PREFIX`/`ANDROID_ROOT`/`ANDROID_DATA`, and `/system/build.prop` (with optional `--platform {auto,android,windows,linux}` override).
  - Auto-resolves core binaries per OS: `bin/xray.exe` / `bin/sing-box.exe` on Windows; `bin/xray`, `bin/xray-android-{arch}`, Termux `$PREFIX/bin/xray`, or `PATH` on Android/Linux/macOS.
  - Auto-`chmod +x` and automatic staging out of Android `noexec` shared storage (`/sdcard`, `/storage/emulated/0`) into executable private cache so binaries run without `PermissionError`.
  - Automatically raises `RLIMIT_NOFILE` on POSIX/Android and applies an adaptive Mobile Performance Profile (tuned `xray_instances`, `go_mem_limit`, concurrency, SQLite cache, and `parse_workers=1` avoiding Android `/dev/shm` `ProcessPoolExecutor` crashes) while respecting explicit CLI overrides.
- **Android-Safe AutoTuner & POSIX Runtime (`utils/auto_tuner.py`, `precheck/tcp_precheck.py`, `scanner/ip_prober.py`, `utils/win_job.py`, `parsers/json_exporter.py`):**
  - Added unrooted Android SELinux CPU fallbacks (`os.getloadavg()` and `resource.getrusage(RUSAGE_SELF + RUSAGE_CHILDREN)`) when `/proc/stat` is blocked on Android 8–15+.
  - Added `thresholds_for_platform()` with realistic mobile RAM headroom thresholds and Android instance caps.
  - Added POSIX socket congestion `errno` handling (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `EADDRNOTAVAIL`) in `tcp_precheck.py` and `ip_prober.py`.
  - Added POSIX/Android child PID cleanup (`atexit`) in `WindowsJobGuard` and graceful sequential fallback if `ProcessPoolExecutor` raises `PermissionError`.
- **Zero-Rust / Zero-C Termux Installation (`utils/json_compat.py`, `precheck/dns_resolver.py`, `utils/net_socket.py`, `requirements-android.txt`, `setup_android.sh`):**
  - Added `utils/json_compat.py` (uses native `orjson` when installed; seamlessly falls back to stdlib `json` on Android/Termux without Rust).
  - Made `aiodns` optional in `precheck/dns_resolver.py` (automatically uses pure-asyncio DoH when `aiodns` is unavailable).
  - Added Android/Termux CA certificate fallback (`$PREFIX/etc/tls/cert.pem`, `certifi`, `/system/etc/security/cacerts`) in `get_shared_ssl_context()`.

## v37 — 4-Service Multi-Provider IP Cleanliness Consensus & Per-Provider SQLite Tables
- **4-Provider Configuration (`config.py`, `main.py`, `.env.example`):**
  - Added static config constants & `AppConfig` fields for `IP2LOCATION_API_KEY`, `PROXYCHECK_API_KEY`, `IPAPI_IS_API_KEY`, and `ABUSEIPDB_API_KEY` (override precedence: CLI > OS env / `.env` > `config.py`).
- **Dedicated Per-Provider SQLite Tables (`storage/sqlite_manager.py`):**
  - Added 4 dedicated tables: `ip_check_ip2location`, `ip_check_proxycheck`, `ip_check_ipapi_is`, and `ip_check_abuseipdb` (each storing raw/parsed provider metrics, per-provider 0–100 score, and serving as an independent zero-recheck cache).
  - Extended `ip_intelligence` and `healthy_proxies` (with auto-migration) to store consensus breakdown (`providers_checked`, `providers_clean`, `providers_flagged`, `providers_used`, per-provider scores, and `consensus_summary`).
- **Outlier-Resistant 4-Service Consensus Scoring (`utils/ip_providers.py`, `utils/ip_intelligence.py`):**
  - Added pure evaluators and async clients for **proxycheck.io v3** (plus v2 fallback), **ipapi.is** (`Authorization: Bearer` + `abuser_score` parsing + 401/403/429 immediate backoff), and **AbuseIPDB v2** (`Key` header + `abuseConfidenceScore`/`isTor`/`usageType`).
  - Built `aggregate_provider_scores()` consensus engine: damps lone single-provider false-positive outliers (e.g., 3/4 clean + 1 dirty stays Clean with transparent `SINGLE_DISPUTE:<provider>` flag), enforces corroborated hard ceilings when 2+ providers agree on VPN/Proxy/Datacenter/Critical Threat, and scales basic-plan weight appropriately.
  - Upgraded `RealtimeIpQualityAnalyzer` to query all configured providers concurrently per IP with independent per-provider rate limiters, per-provider SQLite caching, and per-provider quota-halt isolation.

## v36 — Verified Audit Fixes, Fail-Safe AutoTuner, Modular IP Scoring & `.env` Security
- **Fail-Safe AutoTuner & Deterministic Replay (`utils/auto_tuner.py`):**
  - Fixed sensor-failure bug: `SystemMetricsSampler` now returns `None` instead of fake idle values (`cpu=0`, `ram_avail=4096`), and `AutoTuner.step_once()` holds parameters safely (`reason="sensor_unavailable"`, `bottleneck="sensor"`) while tracking `sensor_failures`.
  - Moved Win32 `ctypes.Structure` definitions to module level (zero per-tick class recreation).
  - Extracted named `TuningThresholds`, pure `analyze_pressure()`, and `ReplayFrame`/`replay_auto_tune()` for deterministic trace testing.
- **IP Cleanliness Accuracy, Security & Clean Decomposition (`utils/ip_intelligence.py`, `utils/net_socket.py`, `config.py`, `main.py`):**
  - Fixed `usage_type`/`as_usage_type` normalization bug (`"unknown"`, `"none"`, `"null"`, `"n/a"` were previously uppercased before checking lowercase `INVALID_TEXT_VALS_LOWER`).
  - Fixed basic/free-plan false confidence: `is_clean_residential` now defaults to `False` when `data_depth == "basic"` (opt-in via `--accept-basic-clean`), while preserving `clean_score` and `clean_confidence`.
  - Fixed `_parse_int_or_none("inf")` `OverflowError` via `math.isfinite()` and `(ValueError, OverflowError)`.
  - Replaced unbounded `gzip.decompress()` in `_http_get_json_async` with shared `net_socket.decompress_body_safely()` (2 MiB cap, shared with `sub_fetcher.py`).
  - Replaced O(N) `sum(...)` 250ms polling in `RealtimeIpQualityAnalyzer.drain()` with O(1) incremental counters + `asyncio.Event`.
  - Decomposed 309-line `evaluate_ip_cleanliness()` into focused per-layer pure functions with `_ScoreAcc` and unified `DEFAULT_MIN_CLEAN_SCORE = 70` in `config.py`.
- **Secret Hygiene & Visible Error Reporting (`config.py`, `utils/io_helpers.py`, `pipeline/stages.py`, `.env.example`, `.gitignore`):**
  - Removed plaintext `IP2LOCATION_API_KEY` from `config.py`; added zero-dependency `load_dotenv_file()` loading local `.env` (gitignored) with precedence `CLI > OS env > .env`.
  - Added structured `get_logger()` and explicit warnings/counters for SQLite cache preload failures, IP DB write errors, and emergency checkpoint/failure flush errors on exit.
- **LRU Poison Cache (`scanner/health_scanner.py`):** Replaced full-wipe eviction on `_poison_cache` overflow with `_BoundedLruSet` (preserving known poisoned entries).

## v35 — Quiet Command Prompt, Static IP2Location Config, Real-Time Deduplicated IP Check & Pro Adaptive AutoTuner
- **Quiet Terminal by Default (`config.py`, `main.py`):** Set `show_live_healthy = False` by default so discovered healthy proxies are no longer spammed in the Command Prompt (live JSON files, `candidates-live.txt`, `verified.txt`, `clean_residential.txt`, and SQLite continue saving normally; optional `--show-live-healthy` flag re-enables terminal printing).
- **Static IP2Location API Key in Config (`config.py`, `main.py`):** Defined `IP2LOCATION_API_KEY` statically at the top of `config.py` and wired `AppConfig.ip2location_api_key` to use it automatically without requiring `--ip2location-key` on every run (still overridable via `--ip2location-key` or `IP2LOCATION_API_KEY` env var, or disabled via `--no-ip-quality`).
- **Real-Time Parallel IP Cleanliness & Strict Zero-Recheck (`utils/ip_intelligence.py`, `storage/sqlite_manager.py`, `pipeline/stages.py`):**
  - Default `ip_quality_cache_days = 0` so any IP previously analyzed and saved in SQLite `ip_intelligence` is **never queried again** across runs or resumes (configurable via `--ip-cache-days N`).
  - Added SQLite double-check (`get_ip_intelligence`) before every API request and real-time in-memory + DB enrichment (`update_healthy_ip_quality_for_ip`) as soon as each background worker finishes, plus partial `output/clean_residential.txt` export on interruption (`Ctrl-C`).
- **Professional Adaptive AutoTuner (`utils/auto_tuner.py`):**
  - Added asymmetric fast-attack/slow-decay EWMA filtering for CPU, RAM, NIC, and Event-Loop Lag.
  - Added bottleneck attribution (`cpu`, `ram`, `net`, `lag`, `socket`, `err_spike`, `latency_knee`) with targeted proportional scaling and per-worker RAM-budget safety cap (`_ram_safe_xray_cap`).
  - Added throughput (`throughput_pps`), goodput (`goodput_pps`), latency gradient (`latency_ewma_ms` / `min_latency_ms`), best-operating-point memory (`_best_params`), latency-knee rollback, exponential rollback cooldown backoff, stage-aware profiles (`set_stage`), and `get_telemetry_summary()`.

## v34 — Real-Time Concurrent IP Cleanliness Intelligence & 0–100 Scoring Engine
- **New Pure-Async Module (`utils/ip_intelligence.py`):**
  - Replaced rigid binary residential checks with a **9-dimension 0–100 Cleanliness Score** (`Elite` 90–100, `Clean` 75–89, `Acceptable` 60–74, `Suspicious` 40–59, `Dirty` 0–39) incorporating continuous `fraud_score` curves, hard ceilings for critical threats (`is_botnet`, `is_bogon`, `is_tor`, `is_public_proxy`, `is_web_proxy`, `is_spammer`, `is_scanner`), VPN/residential-proxy/bot/AI-crawler detection, `last_seen` recency modifiers, IP/ASN usage type consistency, Anycast routing, word-boundary-safe datacenter/VPN ISP keyword regex, ads category, mobile carrier checks, and Anti-Detect geo/timezone completeness.
  - Plan-aware scoring (`data_depth="full"` vs `"basic"`): safely handles Free/Keyless API responses missing `fraud_score` by capping basic-plan scores at 75.
  - **Real-Time Concurrent Analysis (`RealtimeIpQualityAnalyzer`):** Submits each discovered healthy exit IP immediately during scanning without blocking `HealthScanner`, with per-IP deduplication, L1 RAM + L2 persistent SQLite `ip_intelligence` cache (`--ip-cache-days`), `Authorization: Bearer` authentication, `--upstream` routing support, rate limiting, and fixed IP2Location fatal error codes (`10000`, `10005`, `10006`, `10007` — no longer halting on `10001` Invalid IP).
- **Pipeline, Storage & Reporter Integration:**
  - Extended `HealthyProxyRecord`, SQLite `healthy_proxies`, `proxy_scan_overview`, `LiveExporter`, and `Dashboard` with `clean_score`, `clean_grade`, `fraud_score`, `is_clean_residential`, `ip_isp`, `ip_usage_type`, `ip_risk_flags`, and `ip_status_reason`.
  - Automatically exports `output/clean_residential.txt` sorted by `clean_score DESC, ping_ms ASC`.
  - Added CLI flags `--ip2location-key` (or `IP2LOCATION_API_KEY` env var), `--ip-check-keyless`, `--no-ip-quality`, `--min-clean-score`, `--ip-cache-days`, `--ip-api-delay`, `--ip-concurrency`, and reporter flags `--min-clean-score`, `--clean-residential-only`, `--max-fraud-score`, `--sort-by clean`.

## v33 — Durability, Cancellation Safety, Collision-Free Live JSON & Shared Async/Lease Helpers
- **Cancellation Safety (`cores/base_runner.py`):** Fixed `stop_stderr_drainer` using `asyncio.gather(task, return_exceptions=True)` so it ignores only the drainer task's own cancellation/errors while always propagating caller `CancelledError` and `KeyboardInterrupt`.
- **Power-Loss Durability (`utils/io_helpers.py`, `storage/checkpoint.py`):** Added `flush() + os.fsync()` before `os.replace()` in `atomic_write_bytes`, `CheckpointManager.save_records`, and `CheckpointManager.save_pending_failures`.
- **Collision-Free Live JSON (`storage/live_exporter.py`):** Upgraded filename hash suffix from 10 hex chars (40-bit) to 16 hex chars (64-bit) and keyed in-memory path tracking by full `canonical_hash` (with backward-compatible disk indexing on `--resume`). Increased `LiveExporter.close()` sentinel wait to `min(5.0, max(0.05, join_timeout / 2))` before fallback drop so normal bursts finish with zero drops while remaining deadlock-free on stalled disks.
- **Unified Post-Check & Error-Path Accuracy (`scanner/health_scanner.py`):** Extracted `_probe_single_post_check` shared by in-batch and standalone post-checks. Fixed `measure_post_checks` error handling so already-classified `slow` and `unconfirmed_cut` records are never overwritten as `indeterminate` and `done` progress is never double-counted.
- **Reusable Helpers (`utils/port_pool.py`, `utils/async_helpers.py`):** Added `PortPool.lease()` / `CorePortLease` (with safe `await lease.replace()`) and `gather_or_cancel()` / `cancel_and_drain()`, adopted across `health_scanner.py`, `isp_tuner.py`, `cf_cleaner.py`, `dns_resolver.py`, `tcp_precheck.py`, and `rescue_engine.py`.

## v32 — Test Suite Unification, Deep Decomposition & Code Hygiene
- **Pytest + Standalone Test Support:** Added `tests/conftest.py` (native `pytest_pyfunc_call` async hook requiring no external `pytest-asyncio`), shared `tests/_test_env.py` (deduplicated `_install_rich_mock` and optional shims across all test files), and `tests/run_all.py` one-command runner.
- **Scanner & Precheck Decomposition:**
  - Split `precheck/tcp_precheck.py:run_tcp_precheck` (370 lines → ~115 lines) into `_run_tcp_pass1`, `_run_tcp_pass2`, and `_assemble_tcp_results`.
  - Split `scanner/health_scanner.py:_execute_single_batch` (350 lines → ~155 lines) and `_handle_probe_outcome` (214 lines → ~80 lines) into focused helpers (`_filter_cached_poisons`, `_handle_port_pool_exhausted`, `_build_healthy_record`, `_record_alive_outcome`, `_record_probe_failure`, `_await_probes_with_watchdog`, `_handle_batch_stall`, `_handle_batch_exception`).
- **Decoupled `ScanContext`:** Moved checkpoint serialization and in-batch post-check merging into `pipeline/checkpoint_sync.py`; `ScanContext` is now a pure state container with `TYPE_CHECKING`-only imports.
- **DRY Cleanup:** Added `ProxyRecord.copy_runtime_state_from()` (eliminating manual 10–13-field copies in `health_scanner.py` and `rescue_engine.py`), collapsed 3 duplicate `prepare_outbound_for_runtime` branches in `_build_items_from_mmap`, and replaced repetitive `--no-*` flag branches in `main.py:_build_config` with a mapping table.
- **Data-Path Error Visibility:** Tracked `output.db_write_errors += 1` when `add_failures_bulk` fails in `_execute_single_batch`'s `finally` block (replacing silent `except Exception: pass`).
- **Dependencies & Docs:** Removed redundant direct `pycares` from `requirements.txt` (installed by `aiodns`), condensed `README.md`, and moved historical release notes here.

## v31 — Layered Pipeline Architecture & 5 Audit Fixes
- Extracted `pipeline/` (`context.py`, `stages.py`, `runner.py`), reducing `main.py` from 1,737 lines to 246 lines (-85.8%).
- Centralized atomic file I/O and UTF-8 console setup in `utils/io_helpers.py`.
- Fixed 5 audit bugs: IPv4 multicast rejection (`224.0.0.0/4`) in `extract_valid_ipv4`/`load_clean_cf_file`, child-task cancel+drain in `detect_host_public_ips`, accurate `tcp_frag:`/`udp_noise:`/`clean_cf:` override restoration on resume, URI-safe read-only SQLite open in `report_exporter.py`, and bounded LRU fallback cache in `_route_single_record`.
- Removed unused code (`parse_qs`, `fetch_peer_cert_sha256`, `SQLiteManager.add_failure`, unused `AutoTuner` properties, stale `scanner/net_socket.py`).

## v30 — v2rayN/sing-box Live JSON Split, RFC 8484 DoH & Unified Auto-Tuner
- Live single-proxy JSON export: Xray/v2rayN keeps `raw_proxy` in JSON; sing-box emits strict schema-compliant `.json` + companion `.meta.json` containing `raw_proxy`.
- Automatic stale cleanup on fresh runs and resume deduplication in `output/live_proxies/`.
- RFC 8484 `/dns-query` normalization + Xray DoH bootstrap `dns.hosts` + valid sing-box TLS SNI.
- Multi-limiter `AutoTuner` registry, unified `_auto_tune_cap` with AIMD, 64-bit Win32 `GetIfTable2` NIC telemetry, and non-blocking streaming Checkpoint saves (`asyncio.to_thread`).

## v29 — Stage-Level Checkpoint Resume, Live Auto-Tuner & Live Single-Proxy JSON
- Atomic crash-resilient stage checkpoints (`output/.scan_checkpoint.json`) with exact mid-stage `--resume` and `--reset-checkpoint`.
- Live OS CPU/RAM/NIC/Error `AutoTuner` with error-spike rollback and `--no-auto-tune` override.
- Real-time `[ALIVE]` terminal output and per-proxy importable JSON export during scan.

## v21–v28 — Native `sub.txt` Support, Performance & Hardening
- Native `--sub sub.txt` subscription downloader (redirects, gzip/deflate zip-bomb guard, chunked, double-Base64, auto-fallback).
- In-batch post-check (Warm Ping + 64KB Anti-DPI-Cut inside the live batch) and streaming batch coalescing.
- Hardened Windows Job Objects, stderr drainer anti-deadlock, process-wide `PortPool`, strict parser matrix, and 5-layer Iran anti-DPI funnel (Direct → CleanCF → FinalMask TCP/UDP → Upstream Proxy).
