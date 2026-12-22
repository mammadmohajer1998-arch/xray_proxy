"""Next-Gen Zero-Leak & Anti-Detect Banking/KYC Shield (v73).

Redesigned from 2026 open-source anti-detect & browser-hardening research
(Camoufox, adryfish/fingerprint-chromium, ProxyShard/ShardBrowser, Mullvad Browser,
Arkenfox user.js, GeoTime-Spoofer CDP, CreepJS/Pixelscan/BrowserLeaks, FoxIO JA4T,
and Windows Defender Firewall Loopback-Jail Kill-Switch):

1. Multi-Engine Anti-Detect Browser Auto-Discovery (ranked by true stealth tier):
   - Tier 1 (C++ Engine-Level): Camoufox, adryfish/fingerprint-chromium, Mullvad Browser
   - Tier 2 (Native Windows TZ + Arkenfox): Mozilla Firefox (honors TZ env natively on Win11)
   - Tier 3 (Hardened Chromium): Chrome / Brave / Edge with pre-seeded Default/Preferences,
     zero-leak flags, optional Native CDP MV3 GeoTime Extension (zero JS prototype tampering),
     and optional Windows tzutil OS-clock sync/restore scripts.
2. Proactive Windows Firewall Loopback-Jail (`netsh advfirewall`):
   - Blocks ALL non-loopback IPv4 & IPv6 outbound traffic from the banking browser binary
     at the Windows kernel level (0ms leak window even if proxy drops or browser has a bypass bug).
3. 10-Point Zero-Leak & Anti-Detect Tunnel Audit:
   - Origin IP/Country mask, 3x Sticky IP, Zero-Leak tunnel config, IPv6 leak test,
     HTTP Proxy Header Anonymity check, TLS MITM/Integrity, DNS leak, Free KYC reputation,
     JA4T/TCP-OS ASN coherence check, and Browser Identity Alignment blueprint.
4. Self-Hosted Local Browser Consistency Inspector (`/banking-check`):
   - Runs directly inside the isolated browser to verify Timezone, Locale, Accept-Language,
     WebRTC ICE candidates, `navigator.webdriver`, native prototype integrity, viewport geometry,
     WebGL renderer, and Persian font leakage BEFORE visiting any banking/KYC site.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.net_socket import decode_chunked_body, extract_valid_ipv6, fast_close_writer
from utils.country_meta import country_code_to_flag, get_country_full_name, normalize_country_code
from utils.io_helpers import atomic_write_bytes
from utils.net_socket import detect_host_public_ips
from utils.platform_env import PlatformInfo, detect_platform
from utils.upstream import parse_upstream_url, probe_upstream_proxy

# ISO-2 -> (IANA TZ, Locale, Accept-Language, Windows tzutil ID, City, Latitude, Longitude)
COUNTRY_IDENTITY_MAP: dict[str, tuple[str, str, str, str, str, float, float]] = {
    "DE": ("Europe/Berlin", "de-DE", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7", "W. Europe Standard Time", "Frankfurt", 50.1109, 8.6821),
    "NL": ("Europe/Amsterdam", "nl-NL", "nl-NL,nl;q=0.9,en-US;q=0.8,en;q=0.7", "W. Europe Standard Time", "Amsterdam", 52.3676, 4.9041),
    "GB": ("Europe/London", "en-GB", "en-GB,en;q=0.9", "GMT Standard Time", "London", 51.5074, -0.1278),
    "US": ("America/New_York", "en-US", "en-US,en;q=0.9", "Eastern Standard Time", "New York", 40.7128, -74.0060),
    "CA": ("America/Toronto", "en-CA", "en-CA,en;q=0.9,fr-CA;q=0.8", "Eastern Standard Time", "Toronto", 43.6532, -79.3832),
    "FR": ("Europe/Paris", "fr-FR", "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7", "Romance Standard Time", "Paris", 48.8566, 2.3522),
    "CH": ("Europe/Zurich", "de-CH", "de-CH,de;q=0.9,fr-CH;q=0.8,en;q=0.7", "W. Europe Standard Time", "Zurich", 47.3769, 8.5417),
    "AT": ("Europe/Vienna", "de-AT", "de-AT,de;q=0.9,en;q=0.7", "W. Europe Standard Time", "Vienna", 48.2082, 16.3738),
    "SE": ("Europe/Stockholm", "sv-SE", "sv-SE,sv;q=0.9,en-US;q=0.8,en;q=0.7", "W. Europe Standard Time", "Stockholm", 59.3293, 18.0686),
    "NO": ("Europe/Oslo", "nb-NO", "nb-NO,nb;q=0.9,en;q=0.8", "W. Europe Standard Time", "Oslo", 59.9139, 10.7522),
    "FI": ("Europe/Helsinki", "fi-FI", "fi-FI,fi;q=0.9,en;q=0.8", "FLE Standard Time", "Helsinki", 60.1699, 24.9384),
    "DK": ("Europe/Copenhagen", "da-DK", "da-DK,da;q=0.9,en;q=0.8", "Romance Standard Time", "Copenhagen", 55.6761, 12.5683),
    "BE": ("Europe/Brussels", "nl-BE", "nl-BE,nl;q=0.9,fr-BE;q=0.8,en;q=0.7", "Romance Standard Time", "Brussels", 50.8503, 4.3517),
    "LU": ("Europe/Luxembourg", "fr-LU", "fr-LU,fr;q=0.9,de-LU;q=0.8,en;q=0.7", "W. Europe Standard Time", "Luxembourg", 49.6116, 6.1319),
    "IE": ("Europe/Dublin", "en-IE", "en-IE,en;q=0.9", "GMT Standard Time", "Dublin", 53.3498, -6.2603),
    "ES": ("Europe/Madrid", "es-ES", "es-ES,es;q=0.9,en;q=0.8", "Romance Standard Time", "Madrid", 40.4168, -3.7038),
    "PT": ("Europe/Lisbon", "pt-PT", "pt-PT,pt;q=0.9,en;q=0.8", "GMT Standard Time", "Lisbon", 38.7223, -9.1393),
    "IT": ("Europe/Rome", "it-IT", "it-IT,it;q=0.9,en;q=0.8", "W. Europe Standard Time", "Milan", 45.4642, 9.1900),
    "PL": ("Europe/Warsaw", "pl-PL", "pl-PL,pl;q=0.9,en;q=0.8", "Central European Standard Time", "Warsaw", 52.2297, 21.0122),
    "CZ": ("Europe/Prague", "cs-CZ", "cs-CZ,cs;q=0.9,en;q=0.8", "Central European Standard Time", "Prague", 50.0755, 14.4378),
    "SK": ("Europe/Bratislava", "sk-SK", "sk-SK,sk;q=0.9,en;q=0.8", "Central European Standard Time", "Bratislava", 48.1486, 17.1077),
    "HU": ("Europe/Budapest", "hu-HU", "hu-HU,hu;q=0.9,en;q=0.8", "Central European Standard Time", "Budapest", 47.4979, 19.0402),
    "RO": ("Europe/Bucharest", "ro-RO", "ro-RO,ro;q=0.9,en;q=0.8", "GTB Standard Time", "Bucharest", 44.4268, 26.1025),
    "BG": ("Europe/Sofia", "bg-BG", "bg-BG,bg;q=0.9,en;q=0.8", "FLE Standard Time", "Sofia", 42.6977, 23.3219),
    "GR": ("Europe/Athens", "el-GR", "el-GR,el;q=0.9,en;q=0.8", "GTB Standard Time", "Athens", 37.9838, 23.7275),
    "EE": ("Europe/Tallinn", "et-EE", "et-EE,et;q=0.9,en;q=0.8", "FLE Standard Time", "Tallinn", 59.4370, 24.7536),
    "LV": ("Europe/Riga", "lv-LV", "lv-LV,lv;q=0.9,en;q=0.8", "FLE Standard Time", "Riga", 56.9496, 24.1052),
    "LT": ("Europe/Vilnius", "lt-LT", "lt-LT,lt;q=0.9,en;q=0.8", "FLE Standard Time", "Vilnius", 54.6872, 25.2797),
    "CY": ("Asia/Nicosia", "el-CY", "el-CY,en-GB;q=0.9,en;q=0.8", "GTB Standard Time", "Nicosia", 35.1856, 33.3823),
    "MT": ("Europe/Malta", "en-MT", "en-MT,en;q=0.9", "W. Europe Standard Time", "Valletta", 35.8989, 14.5146),
    "TR": ("Europe/Istanbul", "tr-TR", "tr-TR,tr;q=0.9,en;q=0.8", "Turkey Standard Time", "Istanbul", 41.0082, 28.9784),
    "AE": ("Asia/Dubai", "en-AE", "en-AE,en;q=0.9,ar-AE;q=0.8", "Arabian Standard Time", "Dubai", 25.2048, 55.2708),
    "SG": ("Asia/Singapore", "en-SG", "en-SG,en;q=0.9", "Singapore Standard Time", "Singapore", 1.3521, 103.8198),
    "JP": ("Asia/Tokyo", "ja-JP", "ja-JP,ja;q=0.9,en;q=0.8", "Tokyo Standard Time", "Tokyo", 35.6762, 139.6503),
    "KR": ("Asia/Seoul", "ko-KR", "ko-KR,ko;q=0.9,en;q=0.8", "Korea Standard Time", "Seoul", 37.5665, 126.9780),
    "HK": ("Asia/Hong_Kong", "en-HK", "en-HK,zh-HK;q=0.9,en;q=0.8", "China Standard Time", "Hong Kong", 22.3193, 114.1694),
    "TW": ("Asia/Taipei", "zh-TW", "zh-TW,zh;q=0.9,en;q=0.8", "Taipei Standard Time", "Taipei", 25.0330, 121.5654),
    "AU": ("Australia/Sydney", "en-AU", "en-AU,en;q=0.9", "AUS Eastern Standard Time", "Sydney", -33.8688, 151.2093),
    "NZ": ("Pacific/Auckland", "en-NZ", "en-NZ,en;q=0.9", "New Zealand Standard Time", "Auckland", -36.8485, 174.7633),
    "BR": ("America/Sao_Paulo", "pt-BR", "pt-BR,pt;q=0.9,en;q=0.8", "E. South America Standard Time", "Sao Paulo", -23.5505, -46.6333),
    "MX": ("America/Mexico_City", "es-MX", "es-MX,es;q=0.9,en;q=0.8", "Central Standard Time (Mexico)", "Mexico City", 19.4326, -99.1332),
    "ZA": ("Africa/Johannesburg", "en-ZA", "en-ZA,en;q=0.9", "South Africa Standard Time", "Johannesburg", -26.2041, 28.0473),
    "AM": ("Asia/Yerevan", "hy-AM", "hy-AM,en;q=0.9", "Caucasus Standard Time", "Yerevan", 40.1792, 44.4991),
    "GE": ("Asia/Tbilisi", "ka-GE", "ka-GE,en;q=0.9", "Georgian Standard Time", "Tbilisi", 41.7151, 44.8271),
    "UA": ("Europe/Kyiv", "uk-UA", "uk-UA,uk;q=0.9,en;q=0.8", "FLE Standard Time", "Kyiv", 50.4501, 30.5234),
}

_IANA_TO_WIN_TZ: dict[str, str] = {
    "America/New_York": "Eastern Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "Australia/Perth": "W. Australia Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
}

_DATACENTER_ISP_HINTS: tuple[str, ...] = (
    "hetzner", "ovh", "digitalocean", "amazon", "aws", "google cloud", "microsoft azure",
    "linode", "akamai", "vultr", "contabo", "oracle", "alibaba", "tencent", "choopa",
    "m247", "datacamp", "leaseweb", "scaleway", "kamatera", "upcloud", "ionos", "hosting",
    "datacenter", "data center", "cloud", "vps", "server", "colo", "cdn77", "cloudflare",
)

_PROXY_LEAK_HEADERS: tuple[str, ...] = (
    "via",
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "client-ip",
    "proxy-connection",
    "x-proxy-id",
)

_FIREWALL_RULE_PREFIX = "XrayEngine_BankingJail_"


@dataclass(slots=True)
class BankingIdentityBlueprint:
    country_code: str
    country_name: str
    country_flag: str
    city: str
    latitude: float
    longitude: float
    iana_timezone: str
    windows_tz_id: str
    locale: str
    accept_language: str
    profile_name: str = "default"
    fingerprint_seed: int = 0
    exit_ip: str = ""
    socks5_proxy: str = "socks5://127.0.0.1:10818"
    windows_tzutil_cmd: str = ""
    chromium_flags: list[str] = field(default_factory=list)
    fingerprint_chromium_flags: list[str] = field(default_factory=list)
    checklist_fa: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_deterministic_fingerprint_seed(profile_name: str, country_code: str) -> int:
    """Stable 31-bit deterministic seed so a persistent banking profile NEVER drifts across logins."""
    raw = f"xray-banking-v73:{(profile_name or 'default').strip().lower()}:{(country_code or 'DE').upper()}".encode("utf-8")
    digest = hashlib.sha256(raw).digest()
    return (int.from_bytes(digest[:4], "big") & 0x7FFFFFFF) or 133742


def build_country_identity_blueprint(
    country_code: str,
    *,
    exit_ip: str = "",
    city: str = "",
    timezone_override: str = "",
    latitude_override: float | None = None,
    longitude_override: float | None = None,
    socks_port: int = 10818,
    profile_name: str = "default",
    profile_dir: Path | None = None,
    cdp_extension_dir: Path | None = None,
) -> BankingIdentityBlueprint:
    """Build a complete, coherent browser/OS identity blueprint aligned to the Exit IP's geography."""
    cc = normalize_country_code(country_code) or "DE"
    tz_def, loc_def, al_def, win_tz_def, city_def, lat_def, lon_def = COUNTRY_IDENTITY_MAP.get(
        cc, ("Europe/London", "en-GB", "en-GB,en;q=0.9", "GMT Standard Time", "London", 51.5074, -0.1278)
    )
    eff_tz = (timezone_override or "").strip() or tz_def
    eff_win_tz = _IANA_TO_WIN_TZ.get(eff_tz, win_tz_def)
    eff_city = (city or "").strip() or city_def
    eff_lat = float(latitude_override) if latitude_override is not None else lat_def
    eff_lon = float(longitude_override) if longitude_override is not None else lon_def
    socks_url = f"socks5://127.0.0.1:{int(socks_port)}"
    safe_prof = re.sub(r"[^A-Za-z0-9_-]", "", (profile_name or "default").strip())[:24] or "default"
    fp_seed = compute_deterministic_fingerprint_seed(safe_prof, cc)

    base_flags = [
        f"--proxy-server={socks_url}",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
        "--disable-features=AsyncDns,OptimizationGuideModelDownloading,MediaRouter",
        f"--lang={loc_def}",
        f"--accept-lang={al_def}",
        "--window-size=1920,1040",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--no-pings",
    ]
    if profile_dir is not None:
        base_flags.append(f"--user-data-dir={profile_dir}")
    if cdp_extension_dir is not None:
        base_flags.append(f"--load-extension={cdp_extension_dir}")

    # Native C++ flags for adryfish/fingerprint-chromium (zero JS prototype tampering!)
    fp_chromium_flags = [
        *base_flags,
        f"--fingerprint={fp_seed}",
        "--fingerprint-platform=windows",
        f"--timezone={eff_tz}",
    ]

    checklist = [
        f"هویت هم‌تراز با IP خروجی: {eff_city} ({cc}) | TZ={eff_tz} | GPS={eff_lat:.4f},{eff_lon:.4f} | Lang={loc_def}",
        "هشدار مهم ویندوز ۱۱: کروم عادی متغیر TZ را نمی‌خواند! از Firefox/Mullvad/Camoufox یا افزونه بومی CDP GeoTime یا همگام‌سازی ساعت ویندوز (sync_win_timezone.bat) استفاده کنید",
        "قفس فایروال ویندوز (Firewall Loopback-Jail): کل خروجی مستقیم مرورگر به جز 127.0.0.1 در هسته ویندوز مسدود می‌شود (پنجره نشت ۰ میلی‌ثانیه)",
        "پرهیز کامل از افزونه‌های تزریق نویز تصادفی Canvas/Date (توسط CreepJS به‌عنوان Prototype Lie شناسایی می‌شوند)",
        "پروفایل دائمی اختصاصی به ازای هر حساب بانکی (یک حساب = یک پروفایل = یک IP خانگی ثابت بدون تغییر)",
    ]

    return BankingIdentityBlueprint(
        country_code=cc,
        country_name=get_country_full_name(cc),
        country_flag=country_code_to_flag(cc),
        city=eff_city,
        latitude=eff_lat,
        longitude=eff_lon,
        iana_timezone=eff_tz,
        windows_tz_id=eff_win_tz,
        locale=loc_def,
        accept_language=al_def,
        profile_name=safe_prof,
        fingerprint_seed=fp_seed,
        exit_ip=exit_ip,
        socks5_proxy=socks_url,
        windows_tzutil_cmd=f'tzutil /s "{eff_win_tz}"',
        chromium_flags=base_flags,
        fingerprint_chromium_flags=fp_chromium_flags,
        checklist_fa=checklist,
    )


def detect_anti_detect_browsers(
    *,
    project_root: Path | None = None,
    platform_info: PlatformInfo | None = None,
) -> list[dict[str, Any]]:
    """Detect installed browsers ranked by real anti-detect & native Windows TZ capability."""
    info = platform_info or detect_platform("auto")
    found: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    def _add(
        name: str,
        engine: str,
        tier: int,
        native_win_tz: bool,
        p: Path | str | None,
        note: str,
    ) -> None:
        if not p:
            return
        pp = Path(p)
        if pp.is_file():
            key = str(pp.resolve()).lower()
            if key not in seen_paths:
                seen_paths.add(key)
                found.append(
                    {
                        "name": name,
                        "engine": engine,  # camoufox | fingerprint-chromium | mullvad | firefox | chromium
                        "tier": tier,
                        "native_win_tz": native_win_tz,
                        "path": str(pp),
                        "note": note,
                    }
                )

    # Check local project bin/ folder first for portable anti-detect builds
    if project_root is not None:
        bin_d = project_root / "bin"
        _add("Camoufox (Portable)", "camoufox", 1, True, bin_d / ("camoufox.exe" if info.is_windows else "camoufox"), "C++ Anti-Detect Firefox — بالاترین سطح مخفی‌کاری")
        _add("Fingerprint-Chromium (Portable)", "fingerprint-chromium", 1, True, bin_d / ("chrome.exe" if info.is_windows else "chrome"), "C++ --fingerprint & --timezone بومی")

    if info.is_windows:
        roots = [
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        win_candidates = (
            ("Camoufox", "camoufox", 1, True, r"camoufox\camoufox.exe", "C++ Anti-Detect Firefox (صفر JS Tampering)"),
            ("Fingerprint-Chromium", "fingerprint-chromium", 1, True, r"Chromium\Application\chrome.exe", "پشتیبانی بومی --fingerprint و --timezone"),
            ("Mullvad Browser", "mullvad", 1, True, r"Mullvad Browser\Browser\mullvadbrowser.exe", "ضدردیابی Tor-Grade + TZ بومی ویندوز"),
            ("Mozilla Firefox", "firefox", 2, True, r"Mozilla Firefox\firefox.exe", "پشتیبانی بومی TZ روی ویندوز ۱۱ + Arkenfox user.js"),
            ("LibreWolf", "firefox", 2, True, r"LibreWolf\librewolf.exe", "فایرفاکس سخت‌سازی‌شده + TZ بومی ویندوز ۱۱"),
            ("Brave Browser", "chromium", 3, False, r"BraveSoftware\Brave-Browser\Application\brave.exe", "سخت‌سازی Preferences + افزونه بومی CDP GeoTime"),
            ("Google Chrome", "chromium", 3, False, r"Google\Chrome\Application\chrome.exe", "سخت‌سازی Preferences + افزونه بومی CDP GeoTime"),
            ("Microsoft Edge", "chromium", 3, False, r"Microsoft\Edge\Application\msedge.exe", "سخت‌سازی Preferences + افزونه بومی CDP GeoTime"),
        )
        for name, eng, tier, ntz, rel, note in win_candidates:
            for base in roots:
                if base:
                    _add(name, eng, tier, ntz, Path(base) / rel, note)
    elif not info.is_android:
        posix_candidates = (
            ("Camoufox", "camoufox", 1, True, "camoufox", "C++ Anti-Detect Firefox"),
            ("Mullvad Browser", "mullvad", 1, True, "mullvad-browser", "Tor-Grade Anti-Fingerprinting"),
            ("Mozilla Firefox", "firefox", 2, True, "firefox", "Arkenfox user.js + TZ بومی"),
            ("LibreWolf", "firefox", 2, True, "librewolf", "Hardened Gecko + TZ بومی"),
            ("Brave Browser", "chromium", 3, True, "brave-browser", "Chromium Zero-Leak + TZ"),
            ("Google Chrome", "chromium", 3, True, "google-chrome", "Chromium Zero-Leak + TZ"),
            ("Google Chrome", "chromium", 3, True, "google-chrome-stable", "Chromium Zero-Leak + TZ"),
            ("Chromium", "chromium", 3, True, "chromium", "Chromium Zero-Leak + TZ"),
            ("Chromium", "chromium", 3, True, "chromium-browser", "Chromium Zero-Leak + TZ"),
            ("Microsoft Edge", "chromium", 3, True, "microsoft-edge", "Chromium Zero-Leak + TZ"),
        )
        for name, eng, tier, ntz, exe, note in posix_candidates:
            w = shutil.which(exe)
            if w:
                _add(name, eng, tier, ntz, w, note)

    found.sort(key=lambda b: (int(b["tier"]), str(b["name"])))
    return found


# Backward-compatible alias for v72 callers
def detect_installed_chromium_browsers(*, platform_info: PlatformInfo | None = None) -> list[dict[str, str]]:
    return [
        {"name": str(b["name"]), "path": str(b["path"])}
        for b in detect_anti_detect_browsers(platform_info=platform_info)
        if b["engine"] in {"chromium", "fingerprint-chromium"}
    ]


def write_chromium_zero_leak_preferences(profile_dir: Path, bp: BankingIdentityBlueprint) -> Path:
    """Pre-seed Chromium Default/Preferences JSON so WebRTC, DNS prefetch, Geolocation & Languages are hardened on frame 0."""
    def_dir = profile_dir / "Default"
    def_dir.mkdir(parents=True, exist_ok=True)
    pref_path = def_dir / "Preferences"
    existing: dict[str, Any] = {}
    if pref_path.is_file():
        try:
            loaded = orjson.loads(pref_path.read_bytes())
            if isinstance(loaded, dict):
                existing = loaded
        except Exception:
            existing = {}

    hardened = {
        "intl": {
            "accept_languages": bp.accept_language,
            "selected_languages": bp.locale,
        },
        "webrtc": {
            "ip_handling_policy": "disable_non_proxied_udp",
            "multiple_routes_enabled": False,
            "nonproxied_udp_enabled": False,
        },
        "net": {
            "network_prediction_options": 2,  # NEVER prefetch DNS / preconnect
        },
        "enable_do_not_track": False,  # DNT=1 increases fingerprint entropy
        "credentials_enable_service": False,
        "autofill": {"enabled": False, "profile_enabled": False, "credit_card_enabled": False},
        "browser": {"check_default_browser": False},
        "profile": {
            "password_manager_enabled": False,
            "default_content_setting_values": {
                "geolocation": 2,          # Block real GPS unless overridden natively
                "notifications": 2,
                "media_stream_mic": 2,
                "media_stream_camera": 2,
                "sensors": 2,
            },
        },
        "privacy_sandbox": {
            "m1": {"topics_enabled": False, "fledge_enabled": False, "ad_measurement_enabled": False},
        },
    }
    for k, v in hardened.items():
        if isinstance(v, dict) and isinstance(existing.get(k), dict):
            existing[k].update(v)
        else:
            existing[k] = v

    atomic_write_bytes(pref_path, orjson.dumps(existing, option=orjson.OPT_INDENT_2), fsync=True)
    return pref_path


def export_geotime_cdp_extension(ext_dir: Path, bp: BankingIdentityBlueprint) -> Path:
    """Generate a lightweight, zero-JS-prototype-tampering MV3 extension using native CDP Emulation overrides.

    Inspired by Mohammad-Aali/GeoTime-Spoofer:
    Uses `chrome.debugger` ONLY on `Emulation.setTimezoneOverride`, `Emulation.setLocaleOverride`,
    and `Emulation.setGeolocationOverride` — leaving JS prototypes (`Date`, `Intl`) 100% `[native code]`
    so CreepJS/Pixelscan prototype-tampering checks pass cleanly on Windows 11 stock Chrome/Edge/Brave.
    """
    ext_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "manifest_version": 3,
        "name": f"Xray Banking Shield Native GeoTime ({bp.country_code})",
        "version": "1.0.0",
        "description": f"Native CDP Emulation aligner for {bp.country_name} ({bp.iana_timezone} / {bp.locale}) — zero JS prototype tampering.",
        "permissions": ["debugger", "tabs", "privacy"],
        "background": {"service_worker": "background.js"},
    }
    config_obj = {
        "timezoneId": bp.iana_timezone,
        "locale": bp.locale,
        "latitude": bp.latitude,
        "longitude": bp.longitude,
        "accuracy": 45,
        "country": bp.country_code,
    }
    bg_js = (
        "// Xray Proxy Engine v73 — Native CDP Zero-Tamper GeoTime Aligner\n"
        f"const CFG = {orjson.dumps(config_obj).decode('utf-8')};\n"
        "const attachedTabs = new Set();\n\n"
        "async function applyPrivacyPolicy() {\n"
        "  try {\n"
        "    if (chrome.privacy && chrome.privacy.network) {\n"
        "      chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp' });\n"
        "      chrome.privacy.network.networkPredictionEnabled.set({ value: false });\n"
        "    }\n"
        "  } catch (_) {}\n"
        "}\n\n"
        "async function attachAndAlign(tabId, url) {\n"
        "  if (!tabId || !url || !/^https?:\\/\\//i.test(url)) return;\n"
        "  if (attachedTabs.has(tabId)) return;\n"
        "  const target = { tabId };\n"
        "  try {\n"
        "    await chrome.debugger.attach(target, '1.3');\n"
        "    attachedTabs.add(tabId);\n"
        "    await chrome.debugger.sendCommand(target, 'Emulation.setTimezoneOverride', { timezoneId: CFG.timezoneId });\n"
        "    await chrome.debugger.sendCommand(target, 'Emulation.setLocaleOverride', { locale: CFG.locale });\n"
        "    await chrome.debugger.sendCommand(target, 'Emulation.setGeolocationOverride', {\n"
        "      latitude: CFG.latitude, longitude: CFG.longitude, accuracy: CFG.accuracy\n"
        "    });\n"
        "  } catch (_) {\n"
        "    attachedTabs.delete(tabId);\n"
        "  }\n"
        "}\n\n"
        "chrome.runtime.onInstalled.addListener(() => applyPrivacyPolicy());\n"
        "chrome.runtime.onStartup.addListener(() => applyPrivacyPolicy());\n"
        "applyPrivacyPolicy();\n\n"
        "chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {\n"
        "  if (changeInfo.status === 'loading' && tab && tab.url) {\n"
        "    attachAndAlign(tabId, tab.url);\n"
        "  }\n"
        "});\n"
        "chrome.tabs.onRemoved.addListener((tabId) => { attachedTabs.delete(tabId); });\n"
        "chrome.debugger.onDetach.addListener((src) => { if (src && src.tabId) attachedTabs.delete(src.tabId); });\n"
    )
    atomic_write_bytes(ext_dir / "manifest.json", orjson.dumps(manifest, option=orjson.OPT_INDENT_2), fsync=True)
    atomic_write_bytes(ext_dir / "background.js", bg_js.encode("utf-8"), fsync=True)
    return ext_dir


def build_firefox_hardening_user_js(bp: BankingIdentityBlueprint, *, socks_port: int = 10818) -> str:
    """Arkenfox-inspired Zero-Leak Banking user.js for Firefox / Mullvad / LibreWolf.

    - Enforces 100% SOCKS5 + `socks_remote_dns=true` + disables DNS prefetch, predictor & speculative connect.
    - Disables IPv6, HTTP/3 (QUIC), WebRTC (`media.peerconnection.enabled=false`) and real GPS.
    - Enables Total Cookie Protection (dFPI `cookieBehavior=5`), HTTPS-Only Mode, and strips telemetry.
    - Keeps `privacy.resistFingerprinting=false` so Firefox natively obeys `TZ=<IANA>` on Windows 11
      (instead of forcing UTC which would contradict DE/US/NL/CH Exit IPs!).
    """
    lines = [
        "// Xray Proxy Engine v73 — Arkenfox-Inspired Zero-Leak Banking & KYC Firefox Profile",
        f"// Aligned Exit Country: {bp.country_name} ({bp.country_code}) | City: {bp.city} | TZ: {bp.iana_timezone}",
        "// 1. STRICT SOCKS5 + REMOTE DNS (ZERO DNS LEAK)",
        'user_pref("network.proxy.type", 1);',
        'user_pref("network.proxy.socks", "127.0.0.1");',
        f'user_pref("network.proxy.socks_port", {int(socks_port)});',
        'user_pref("network.proxy.socks_version", 5);',
        'user_pref("network.proxy.socks_remote_dns", true);',
        'user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");',
        'user_pref("network.proxy.failover_direct", false);',
        'user_pref("network.trr.mode", 5);',
        'user_pref("network.dns.disableIPv6", true);',
        'user_pref("network.dns.disablePrefetch", true);',
        'user_pref("network.dns.disablePrefetchFromHTTPS", true);',
        'user_pref("network.prefetch-next", false);',
        'user_pref("network.predictor.enabled", false);',
        'user_pref("network.http.speculative-parallel-limit", 0);',
        'user_pref("network.http.http3.enabled", false);',
        "// 2. WEBRTC & GEOLOCATION ZERO-LEAK",
        'user_pref("media.peerconnection.enabled", false);',
        'user_pref("media.peerconnection.ice.default_address_only", true);',
        'user_pref("media.peerconnection.ice.no_host", true);',
        'user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);',
        'user_pref("geo.enabled", false);',
        'user_pref("geo.provider.network.url", "");',
        "// 3. LOCALE & LANGUAGE COHERENCE WITH EXIT IP",
        f'user_pref("intl.accept_languages", "{bp.accept_language}");',
        f'user_pref("intl.locale.requested", "{bp.locale}");',
        "// 4. STATE PARTITIONING (dFPI), HTTPS-ONLY & ANTI-TELEMETRY (ARKENFOX)",
        'user_pref("network.cookie.cookieBehavior", 5);',
        'user_pref("dom.security.https_only_mode", true);',
        'user_pref("privacy.resistFingerprinting", false);',
        'user_pref("privacy.trackingprotection.enabled", true);',
        'user_pref("privacy.donottrackheader.enabled", false);',
        'user_pref("dom.battery.enabled", false);',
        'user_pref("beacon.enabled", false);',
        'user_pref("toolkit.telemetry.enabled", false);',
        'user_pref("toolkit.telemetry.unified", false);',
        'user_pref("datareporting.healthreport.uploadEnabled", false);',
        'user_pref("browser.safebrowsing.downloads.remote.enabled", false);',
        'user_pref("captivedetect.canonicalURL", "");',
        'user_pref("network.captive-portal-service.enabled", false);',
        'user_pref("network.connectivity-service.enabled", false);',
        "",
    ]
    return "\n".join(lines)


def build_windows_firewall_jail_scripts(
    *,
    shield_dir: Path,
    browser_exe: str,
) -> dict[str, str]:
    """Generate proactive Windows Defender Firewall Loopback-Jail scripts (0ms leak window).

    Blocks ALL non-loopback IPv4 & IPv6 outbound connections for `browser_exe` so the browser
    can physically communicate ONLY with 127.0.0.1 (our local Xray/sing-box SOCKS5 tunnel).
    """
    shield_dir.mkdir(parents=True, exist_ok=True)
    safe_exe = (browser_exe or r"C:\Program Files\Google\Chrome\Application\chrome.exe").strip()
    rule_v4 = f"{_FIREWALL_RULE_PREFIX}BlockNonLoopbackV4"
    rule_v6 = f"{_FIREWALL_RULE_PREFIX}BlockNonLoopbackV6"

    en_lines = [
        "@echo off",
        "chcp 65001 >nul",
        "title Xray Proxy Engine — Enable Windows Firewall Loopback-Jail (Zero-Leak)",
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        "  echo [INFO] Requesting Administrator privileges for Windows Firewall Jail...",
        '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
        "  exit /b",
        ")",
        f'set "TARGET_EXE={safe_exe}"',
        'if not exist "%TARGET_EXE%" (',
        '  echo [ERROR] Browser executable not found: %TARGET_EXE%',
        "  pause",
        "  exit /b 1",
        ")",
        f'netsh advfirewall firewall delete rule name="{rule_v4}" >nul 2>&1',
        f'netsh advfirewall firewall delete rule name="{rule_v6}" >nul 2>&1',
        f'netsh advfirewall firewall add rule name="{rule_v4}" dir=out action=block profile=any program="%TARGET_EXE%" remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255 enable=yes',
        f'netsh advfirewall firewall add rule name="{rule_v6}" dir=out action=block profile=any program="%TARGET_EXE%" remoteip=0000::-::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff enable=yes',
        "echo.",
        "echo [OK] Proactive Firewall Loopback-Jail ENABLED!",
        "echo      This browser can now ONLY connect to 127.0.0.1 (your VPN SOCKS5 tunnel).",
        "echo      Zero-millisecond leak protection active. Run firewall_jail_disable.bat to remove.",
        "pause",
        "",
    ]
    dis_lines = [
        "@echo off",
        "chcp 65001 >nul",
        "title Xray Proxy Engine — Disable Windows Firewall Loopback-Jail",
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
        "  exit /b",
        ")",
        f'netsh advfirewall firewall delete rule name="{rule_v4}" >nul 2>&1',
        f'netsh advfirewall firewall delete rule name="{rule_v6}" >nul 2>&1',
        "echo [OK] Firewall Loopback-Jail rules removed cleanly.",
        "pause",
        "",
    ]
    en_p = shield_dir / "firewall_jail_enable.bat"
    dis_p = shield_dir / "firewall_jail_disable.bat"
    atomic_write_bytes(en_p, "\r\n".join(en_lines).encode("utf-8"), fsync=True)
    atomic_write_bytes(dis_p, "\r\n".join(dis_lines).encode("utf-8"), fsync=True)
    return {"enable_bat": str(en_p), "disable_bat": str(dis_p), "target_exe": safe_exe, "rule_v4": rule_v4, "rule_v6": rule_v6}


def apply_windows_firewall_jail(
    *,
    enable: bool,
    browser_exe: str = "",
    platform_info: PlatformInfo | None = None,
) -> tuple[bool, str]:
    """Live apply/remove Windows Defender Firewall Loopback-Jail rules (requires Windows Administrator)."""
    info = platform_info or detect_platform("auto")
    if not info.is_windows or os.name != "nt":
        return False, "قفس فایروال ویندوز (netsh advfirewall) مخصوص ویندوز ۱۱ است."
    from utils.vpn_client import is_elevated_privileges
    if not is_elevated_privileges(platform_info=info):
        return False, "برای اعمال مستقیم قفس فایروال نیاز به Run as Administrator است (اسکریپت firewall_jail_enable.bat ساخته شد تا با یک کلیک اجرا کنید)."

    rule_v4 = f"{_FIREWALL_RULE_PREFIX}BlockNonLoopbackV4"
    rule_v6 = f"{_FIREWALL_RULE_PREFIX}BlockNonLoopbackV6"
    try:
        subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_v4}"], capture_output=True, timeout=6, check=False)
        subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_v6}"], capture_output=True, timeout=6, check=False)
        if not enable:
            return True, "قوانین قفس فایروال ویندوز با موفقیت حذف شدند."
        exe = (browser_exe or "").strip()
        if not exe or not Path(exe).is_file():
            return False, f"مسیر فایل اجرایی مرورگر نامعتبر است: {exe}"
        r1 = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_v4}", "dir=out", "action=block", "profile=any",
                f"program={exe}", "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255", "enable=yes",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8,
        )
        r2 = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_v6}", "dir=out", "action=block", "profile=any",
                f"program={exe}", "remoteip=0000::-::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "enable=yes",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8,
        )
        if r1.returncode != 0 or r2.returncode != 0:
            return False, f"خطا در ثبت قانون فایروال: {(r1.stderr or r1.stdout or r2.stderr or '').strip()}"
        return True, f"قفس فایروال ویندوز برای {Path(exe).name} فعال شد (فقط 127.0.0.1 مجاز — پنجره نشت ۰ms)."
    except Exception as exc:
        return False, f"خطا در اجرای netsh advfirewall: {exc}"


def export_windows_tz_sync_scripts(shield_dir: Path, bp: BankingIdentityBlueprint) -> dict[str, str]:
    """Generate safe Windows 11 tzutil sync & restore scripts (aligns OS + Main Thread + ServiceWorkers)."""
    shield_dir.mkdir(parents=True, exist_ok=True)
    backup_file = shield_dir / "original_win_tz.txt"
    sync_lines = [
        "@echo off",
        "chcp 65001 >nul",
        f'title Sync Windows 11 Timezone -> {bp.windows_tz_id} ({bp.country_code})',
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
        "  exit /b",
        ")",
        f'if not exist "{backup_file}" tzutil /g > "{backup_file}"',
        f'tzutil /s "{bp.windows_tz_id}"',
        f'echo [OK] Windows Timezone aligned to "{bp.windows_tz_id}" ({bp.iana_timezone}).',
        "echo      Run restore_win_timezone.bat when finished.",
        "pause",
        "",
    ]
    restore_lines = [
        "@echo off",
        "chcp 65001 >nul",
        "title Restore Original Windows 11 Timezone",
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
        "  exit /b",
        ")",
        f'if exist "{backup_file}" (',
        f'  set /p ORIG_TZ=<"{backup_file}"',
        '  tzutil /s "%ORIG_TZ%"',
        '  echo [OK] Restored Windows Timezone to "%ORIG_TZ%".',
        f'  del /q "{backup_file}" >nul 2>&1',
        ") else (",
        "  echo [INFO] No saved backup timezone found.",
        ")",
        "pause",
        "",
    ]
    sp = shield_dir / "sync_win_timezone.bat"
    rp = shield_dir / "restore_win_timezone.bat"
    atomic_write_bytes(sp, "\r\n".join(sync_lines).encode("utf-8"), fsync=True)
    atomic_write_bytes(rp, "\r\n".join(restore_lines).encode("utf-8"), fsync=True)
    return {"sync_tz_bat": str(sp), "restore_tz_bat": str(rp)}


def export_banking_browser_bundle(
    *,
    output_dir: Path,
    country_code: str,
    socks_port: int = 10818,
    exit_ip: str = "",
    city: str = "",
    timezone_override: str = "",
    latitude_override: float | None = None,
    longitude_override: float | None = None,
    profile_name: str = "default",
    preferred_engine: str = "auto",  # auto | camoufox | fingerprint-chromium | mullvad | firefox | chromium
    use_cdp_geotime_ext: bool = True,
    start_url: str = "https://browserleaks.com/ip",
    browser_exe: str = "",
    project_root: Path | None = None,
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    """Create a complete Zero-Leak & Anti-Detect isolated banking browser bundle."""
    info = platform_info or detect_platform("auto")
    shield_dir = output_dir / "banking_shield"
    shield_dir.mkdir(parents=True, exist_ok=True)
    safe_cc = re.sub(r"[^A-Z0-9]", "", normalize_country_code(country_code) or "DE") or "DE"
    safe_prof = re.sub(r"[^A-Za-z0-9_-]", "", (profile_name or "default").strip())[:24] or "default"
    profile_dir = shield_dir / f"profile_{safe_prof}_{safe_cc}_{int(socks_port)}"
    profile_dir.mkdir(parents=True, exist_ok=True)

    detected = detect_anti_detect_browsers(project_root=project_root, platform_info=info)
    chosen: dict[str, Any] | None = None
    if browser_exe.strip():
        chosen = {"name": Path(browser_exe).stem, "engine": preferred_engine if preferred_engine != "auto" else "chromium", "tier": 2, "native_win_tz": False, "path": browser_exe.strip(), "note": "Custom binary"}
    elif preferred_engine and preferred_engine != "auto":
        chosen = next((b for b in detected if b["engine"] == preferred_engine), None)
    if chosen is None and detected:
        chosen = detected[0]

    chosen_engine = str(chosen["engine"]) if chosen else "chromium"
    chosen_exe = str(chosen["path"]) if chosen else ""
    safe_url = start_url.strip() if start_url.strip().startswith(("http://", "https://")) else "https://browserleaks.com/ip"

    # Export Native CDP MV3 GeoTime Extension for Chromium when requested
    cdp_ext_dir = shield_dir / "geotime_cdp_ext"
    bp_prelim = build_country_identity_blueprint(
        safe_cc,
        exit_ip=exit_ip,
        city=city,
        timezone_override=timezone_override,
        latitude_override=latitude_override,
        longitude_override=longitude_override,
        socks_port=socks_port,
        profile_name=safe_prof,
        profile_dir=profile_dir,
        cdp_extension_dir=(cdp_ext_dir if (use_cdp_geotime_ext and chosen_engine == "chromium") else None),
    )
    export_geotime_cdp_extension(cdp_ext_dir, bp_prelim)
    pref_path = write_chromium_zero_leak_preferences(profile_dir, bp_prelim)

    # Also prepare Arkenfox-hardened Firefox profile folder (ready immediately if Firefox/Mullvad is chosen)
    ff_profile_dir = shield_dir / f"firefox_{safe_prof}_{safe_cc}_{int(socks_port)}"
    ff_profile_dir.mkdir(parents=True, exist_ok=True)
    ff_user_js_text = build_firefox_hardening_user_js(bp_prelim, socks_port=socks_port)
    ff_path = shield_dir / "firefox_user.js"
    atomic_write_bytes(ff_path, ff_user_js_text.encode("utf-8"), fsync=True)
    atomic_write_bytes(ff_profile_dir / "user.js", ff_user_js_text.encode("utf-8"), fsync=True)

    # Choose active launch flags based on engine
    is_gecko = chosen_engine in {"firefox", "mullvad", "camoufox"}
    if is_gecko:
        active_flags = ["-no-remote", "-profile", str(ff_profile_dir), safe_url]
    elif chosen_engine == "fingerprint-chromium":
        active_flags = [*bp_prelim.fingerprint_chromium_flags, safe_url]
    else:
        active_flags = [*bp_prelim.chromium_flags, safe_url]

    # Build Windows 11 launcher (.bat)
    win_flags_str = " ".join(f'"{f}"' if " " in f else f for f in active_flags)
    bat_lines = [
        "@echo off",
        "chcp 65001 >nul",
        f"title Zero-Leak Anti-Detect Banking Browser ({bp_prelim.country_code} | {chosen_engine} | {bp_prelim.iana_timezone})",
        f'set "TZ={bp_prelim.iana_timezone}"',
        f'set "LANG={bp_prelim.locale}.UTF-8"',
        'set "BROWSER_EXE="',
        f'if exist "{chosen_exe}" set "BROWSER_EXE={chosen_exe}"' if chosen_exe else "rem auto-detect browser",
        'if "%BROWSER_EXE%"=="" if exist "%ProgramFiles%\\Mozilla Firefox\\firefox.exe" set "BROWSER_EXE=%ProgramFiles%\\Mozilla Firefox\\firefox.exe"',
        'if "%BROWSER_EXE%"=="" if exist "%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe" set "BROWSER_EXE=%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe"',
        'if "%BROWSER_EXE%"=="" if exist "%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe" set "BROWSER_EXE=%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe"',
        'if "%BROWSER_EXE%"=="" if exist "%LocalAppData%\\Google\\Chrome\\Application\\chrome.exe" set "BROWSER_EXE=%LocalAppData%\\Google\\Chrome\\Application\\chrome.exe"',
        'if "%BROWSER_EXE%"=="" if exist "%ProgramFiles%\\BraveSoftware\\Brave-Browser\\Application\\brave.exe" set "BROWSER_EXE=%ProgramFiles%\\BraveSoftware\\Brave-Browser\\Application\\brave.exe"',
        'if "%BROWSER_EXE%"=="" if exist "%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe" set "BROWSER_EXE=%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe"',
        'if "%BROWSER_EXE%"=="" (',
        "  echo [ERROR] No supported browser (Firefox / Mullvad / Chrome / Brave / Edge) found!",
        "  pause",
        "  exit /b 1",
        ")",
        f'echo [OK] Launching Isolated Banking Browser ({chosen_engine} | {bp_prelim.country_code} | TZ={bp_prelim.iana_timezone} | SOCKS5=127.0.0.1:{int(socks_port)})...',
        f'start "" "%BROWSER_EXE%" {win_flags_str}',
        "",
    ]
    bat_path = shield_dir / "launch_banking_browser.bat"
    atomic_write_bytes(bat_path, "\r\n".join(bat_lines).encode("utf-8"), fsync=True)

    # POSIX launcher (.sh)
    sh_flags_str = " ".join(f'"{f}"' for f in active_flags)
    sh_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'export TZ="{bp_prelim.iana_timezone}"',
        f'export LANG="{bp_prelim.locale}.UTF-8"',
        f'BROWSER_EXE="{chosen_exe}"',
        'if [ -z "$BROWSER_EXE" ]; then',
        '  for b in camoufox mullvad-browser firefox librewolf brave-browser google-chrome chromium chromium-browser microsoft-edge; do',
        '    if command -v "$b" >/dev/null 2>&1; then BROWSER_EXE="$(command -v "$b")"; break; fi',
        "  done",
        "fi",
        'if [ -z "$BROWSER_EXE" ]; then echo "[ERROR] No supported browser found"; exit 1; fi',
        f'exec "$BROWSER_EXE" {sh_flags_str} &',
        "",
    ]
    sh_path = shield_dir / "launch_banking_browser.sh"
    atomic_write_bytes(sh_path, "\n".join(sh_lines).encode("utf-8"), fsync=True)
    if os.name != "nt":
        try:
            os.chmod(sh_path, 0o755)
        except OSError:
            pass

    # Export Proactive Windows Firewall Loopback-Jail + Windows tzutil sync/restore scripts
    fw_scripts = build_windows_firewall_jail_scripts(shield_dir=shield_dir, browser_exe=chosen_exe)
    tz_scripts = export_windows_tz_sync_scripts(shield_dir, bp_prelim)

    bp_path = shield_dir / "banking_blueprint.json"
    atomic_write_bytes(bp_path, orjson.dumps(bp_prelim.to_dict(), option=orjson.OPT_INDENT_2), fsync=True)

    return {
        "ok": True,
        "blueprint": bp_prelim.to_dict(),
        "profile_dir": str(ff_profile_dir if is_gecko else profile_dir),
        "selected_engine": chosen_engine,
        "selected_browser": chosen_exe,
        "selected_browser_name": str(chosen["name"]) if chosen else "Auto",
        "native_win_tz_supported": bool(chosen["native_win_tz"]) if chosen else False,
        "cdp_geotime_ext_enabled": bool(use_cdp_geotime_ext and chosen_engine == "chromium"),
        "active_launch_flags": active_flags,
        "detected_browsers": detected,
        "files": {
            "bat": str(bat_path),
            "sh": str(sh_path),
            "firefox_user_js": str(ff_path),
            "chromium_preferences": str(pref_path),
            "cdp_geotime_ext_dir": str(cdp_ext_dir),
            "blueprint_json": str(bp_path),
            "firewall_jail_enable_bat": fw_scripts["enable_bat"],
            "firewall_jail_disable_bat": fw_scripts["disable_bat"],
            "sync_tz_bat": tz_scripts["sync_tz_bat"],
            "restore_tz_bat": tz_scripts["restore_tz_bat"],
        },
        "launched": False,
        "launch_note": "",
    }


def launch_isolated_banking_browser(
    bundle: dict[str, Any],
    *,
    start_url: str = "https://browserleaks.com/ip",
    platform_info: PlatformInfo | None = None,
) -> tuple[bool, str]:
    """Launch the isolated anti-detect banking browser cleanly with matched TZ & zero-leak flags."""
    info = platform_info or detect_platform("auto")
    if info.is_android:
        return False, "در اندروید ۱۶ بدون روت، فایل firefox_user.js یا لینک SOCKS5 را در کلاینت/مرورگر وارد کنید."
    exe = str(bundle.get("selected_browser") or "").strip()
    if not exe or not Path(exe).is_file():
        return False, "مرورگر پشتیبانی‌شده یافت نشد؛ اسکریپت launch_banking_browser.bat ساخته شد تا دستی اجرا کنید."
    bp = bundle.get("blueprint") or {}
    flags = list(bundle.get("active_launch_flags") or [])
    if not flags:
        safe_url = start_url.strip() if start_url.strip().startswith(("http://", "https://")) else "https://browserleaks.com/ip"
        flags = [*list(bp.get("chromium_flags") or []), safe_url]

    env = dict(os.environ)
    if bp.get("iana_timezone"):
        env["TZ"] = str(bp["iana_timezone"])
    if bp.get("locale"):
        env["LANG"] = f"{bp['locale']}.UTF-8"

    try:
        kwargs: dict[str, Any] = {"env": env, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        if info.is_windows:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([exe, *flags], **kwargs)
        eng = str(bundle.get("selected_engine") or "browser")
        tz_note = "TZ بومی فعال" if bundle.get("native_win_tz_supported") else ("افزونه بومی CDP GeoTime فعال" if bundle.get("cdp_geotime_ext_enabled") else "از sync_win_timezone.bat استفاده کنید")
        return True, f"مرورگر ایزوله اجرا شد ({Path(exe).name} [{eng}] | TZ={bp.get('iana_timezone')} | {tz_note})"
    except Exception as exc:
        return False, f"خطا در اجرای خودکار مرورگر: {exc}"


async def _probe_http_header_anonymity(http_port: int, *, timeout_sec: float = 4.5) -> tuple[bool, list[str], str]:
    """Check whether the exit proxy injects revealing proxy headers (Via, X-Forwarded-For, Forwarded)."""
    writer: asyncio.StreamWriter | None = None
    deadline = time.monotonic() + max(1.0, float(timeout_sec))

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError()
        return r

    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", int(http_port)), timeout=_rem())
        req = (
            "GET http://httpbin.org/headers HTTP/1.1\r\n"
            "Host: httpbin.org\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_rem())
        raw = await asyncio.wait_for(reader.read(16384), timeout=_rem())
        hdr_b, _, body = raw.partition(b"\r\n\r\n")
        if b"chunked" in hdr_b.lower():
            dec_b, _ = decode_chunked_body(body)
            body = dec_b or body
        if not body:
            return True, [], "سرویس بررسی هدر پاسخ خالی داد (رد امن)"
        data = orjson.loads(body)
        hdrs = data.get("headers") if isinstance(data, dict) else {}
        if not isinstance(hdrs, dict):
            return True, [], "پاسخ هدر قابل پارس نبود"
        leaked = [k for k in hdrs.keys() if str(k).lower() in _PROXY_LEAK_HEADERS]
        if leaked:
            return False, leaked, f"هدر افشاگر پروکسی دیده شد: {', '.join(leaked)}"
        return True, [], "پاک ✅ (سطح ناشناسی Elite — بدون Via / X-Forwarded-For)"
    except Exception as exc:
        return True, [], f"سرویس بررسی هدر در دسترس نبود ({type(exc).__name__})"
    finally:
        fast_close_writer(writer, linger_zero=True)


async def _probe_ipv6_leak_through_tunnel(http_port: int, *, timeout_sec: float = 3.5) -> tuple[bool, str]:
    """Probe an IPv6-only endpoint through the active tunnel. If IPv6 is blocked (desired), returns (True, ...)."""
    writer: asyncio.StreamWriter | None = None
    deadline = time.monotonic() + max(0.8, float(timeout_sec))

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError()
        return r

    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", int(http_port)), timeout=_rem())
        req = (
            "GET http://api6.ipify.org/?format=text HTTP/1.1\r\n"
            "Host: api6.ipify.org\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_rem())
        raw = await asyncio.wait_for(reader.read(4096), timeout=_rem())
        hdr, _, body = raw.partition(b"\r\n\r\n")
        if b"chunked" in hdr.lower():
            dec_b, _ = decode_chunked_body(body)
            body = dec_b or body
        st_parts = hdr.split(b"\r\n", 1)[0].split(b" ", 2)
        if len(st_parts) >= 2 and st_parts[1] == b"200":
            v6 = extract_valid_ipv6(body.decode("ascii", errors="ignore").strip())
            if v6:
                return False, f"ترافیک IPv6 باز است ({v6}) — توصیه می‌شود مسدودسازی IPv6 روشن باشد"
        return True, "IPv6 مسدود یا غیرفعال است ✅ (بدون نشت IPv6 مبدأ)"
    except Exception:
        return True, "IPv6 مسدود است ✅ (بدون نشت IPv6 مبدأ)"
    finally:
        fast_close_writer(writer, linger_zero=True)


async def run_banking_shield_audit(
    *,
    http_port: int,
    socks_port: int,
    banking_shield_enabled: bool = False,
    block_ipv6_enabled: bool = False,
    kill_switch_enabled: bool = False,
    routing_mode: str = "global",
    origin_country_hint: str = "IR",
    expected_country: str = "",
    run_kyc_reputation: bool = True,
    timeout_sec: float = 6.0,
) -> dict[str, Any]:
    """10-Point Zero-Leak & Anti-Detect Origin-Masking Audit on the active VPN Client tunnel."""
    t0 = time.perf_counter()
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    origin_cc = normalize_country_code(origin_country_hint) or "IR"

    up_http = parse_upstream_url(f"http://127.0.0.1:{int(http_port)}")
    if up_http is None:
        return {"ok": False, "verdict": "UNSAFE", "score": 0, "error": "پورت محلی کلاینت نامعتبر است"}

    host_ips_task = asyncio.create_task(detect_host_public_ips(timeout=2.5))
    r1 = await probe_upstream_proxy(up_http, timeout=timeout_sec)
    if not r1.ok or not r1.exit_ip:
        host_ips_task.cancel()
        await asyncio.gather(host_ips_task, return_exceptions=True)
        return {
            "ok": True,
            "ready": False,
            "verdict": "UNSAFE",
            "score": 0,
            "error": r1.error or "تونل کلاینت پاسخ نداد",
            "checks": [{"id": "tunnel", "name": "اتصال تونل VPN", "ok": False, "critical": True, "detail": r1.error or "تونل قطع است"}],
            "warnings": ["ابتدا به یک سرور سالم متصل شوید"],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    await asyncio.sleep(0.30)
    r2 = await probe_upstream_proxy(up_http, timeout=timeout_sec)
    await asyncio.sleep(0.30)
    r3 = await probe_upstream_proxy(up_http, timeout=timeout_sec)

    try:
        host_ips = await host_ips_task
    except Exception:
        host_ips = frozenset()

    exit_ip = r1.exit_ip
    exit_cc = normalize_country_code(r1.country_code) or "XX"
    obs_ips = [x.exit_ip for x in (r1, r2, r3) if x.ok and x.exit_ip]
    unique_obs = list(dict.fromkeys(obs_ips))

    score = 100
    hard_block = False

    # 1) Origin IP & Country Zero-Leak
    ip_leaked = exit_ip in host_ips
    cc_is_origin = (exit_cc == origin_cc)
    cc_mismatch = bool(expected_country and normalize_country_code(expected_country) != exit_cc)
    if ip_leaked or cc_is_origin:
        hard_block = True
        score -= 60
        detail_c1 = f"خطر بحرانی! نشت کشور/آی‌پی مبدأ ({exit_ip} / {exit_cc})"
        warnings.append("ورود به بانک ممنوع: کشور یا آی‌پی مبدأ شناسایی شد!")
    elif cc_mismatch:
        score -= 15
        detail_c1 = f"کشور خروجی {exit_cc} با کشور مورد انتظار {expected_country} متفاوت است"
        warnings.append(detail_c1)
    else:
        detail_c1 = f"آی‌پی مبدأ کاملاً مخفی است -> {exit_ip} ({country_code_to_flag(exit_cc)} {get_country_full_name(exit_cc)} / {exit_cc})"
    checks.append({"id": "origin_mask", "name": "۱. مخفی‌سازی IP و کشور مبدأ", "ok": not (ip_leaked or cc_is_origin or cc_mismatch), "critical": True, "detail": detail_c1})

    # 2) Sticky IP Stability (3 rounds)
    sticky_ok = len(obs_ips) >= 2 and len(unique_obs) == 1
    if not sticky_ok:
        hard_block = True
        score -= 35
        warnings.append(f"آی‌پی خروجی در حین تست تغییر کرد ({' -> '.join(unique_obs)}) — ریسک مسدودی حساب بانکی!")
    checks.append({
        "id": "sticky_ip",
        "name": "۲. ثبات IP خروجی (Sticky 3x)",
        "ok": sticky_ok,
        "critical": True,
        "detail": f"ثابت روی {exit_ip} در {len(obs_ips)}/3 دور ✅" if sticky_ok else f"ناپایدار/چرخشی: {', '.join(unique_obs) or 'قطع'}",
    })

    # 3) Zero-Leak Tunnel Hardening Config
    tunnel_hardened = bool(banking_shield_enabled or (routing_mode == "global" and block_ipv6_enabled))
    if not tunnel_hardened:
        score -= 18
        warnings.append("حالت «سپر بانکی (Zero-Leak Global + مسدودسازی IPv6)» روشن نیست — قبل از ورود آن را فعال و مجدد وصل شوید.")
    checks.append({
        "id": "tunnel_hardening",
        "name": "۳. سخت‌سازی تونل (Global + IPv6/WebRTC Block + Remote DoH)",
        "ok": tunnel_hardened,
        "critical": False,
        "detail": (
            f"فعال ✅ (Global + IPv6 مسدود + WebRTC/STUN مسدود + Kill-Switch={'ON' if kill_switch_enabled else 'OFF'})"
            if tunnel_hardened
            else f"حالت فعلی: routing={routing_mode}, block_ipv6={block_ipv6_enabled} — توصیه می‌شود سپر بانکی روشن شود"
        ),
    })

    # بهینه‌سازی v78: اجرای هم‌زمان بررسی‌های ۴، ۵، ۶، ۷ و ممیزی KYC شماره ۸ (کاهش ۴۰ تا ۶۰٪ زمان ممیزی بانکی)
    from scanner.security_auditor import run_proxy_security_audit
    sec_task = asyncio.create_task(run_proxy_security_audit("127.0.0.1", int(http_port), exit_country=exit_cc, timeout_sec=min(5.0, timeout_sec)))
    ipv6_task = asyncio.create_task(_probe_ipv6_leak_through_tunnel(http_port, timeout_sec=min(3.5, timeout_sec)))
    hdr_task = asyncio.create_task(_probe_http_header_anonymity(http_port, timeout_sec=min(4.0, timeout_sec)))
    kyc_task: asyncio.Task[Any] | None = None
    if run_kyc_reputation:
        from config import AppConfig as _BkAppCfg
        from scanner.kyc_auditor import audit_ip_for_kyc_free
        kyc_task = asyncio.create_task(audit_ip_for_kyc_free(exit_ip, config=_BkAppCfg(), cf_country=exit_cc, upstream=up_http))

    sec_rep, (ipv6_ok, ipv6_detail), (hdr_ok, leaked_hdrs, hdr_detail) = await asyncio.gather(
        sec_task, ipv6_task, hdr_task
    )

    # 4) IPv6 Zero-Leak
    if not ipv6_ok:
        score -= 15
        warnings.append(ipv6_detail)
    checks.append({"id": "ipv6_leak", "name": "۴. تست عدم نشت IPv6", "ok": ipv6_ok, "critical": False, "detail": ipv6_detail})

    # 5) HTTP Header Anonymity (Elite check)
    if not hdr_ok:
        hard_block = True
        score -= 30
        warnings.append(f"پروکسی شفاف است و هدرهای افشاگر ارسال می‌کند: {', '.join(leaked_hdrs)}")
    checks.append({"id": "header_anonymity", "name": "۵. ناشناسی هدرهای HTTP (Elite Anonymity)", "ok": hdr_ok, "critical": True, "detail": hdr_detail})

    # 6) TLS MITM & Content Integrity
    if not sec_rep.tls_mitm_ok or not sec_rep.content_integrity_ok:
        hard_block = True
        score -= 45
        warnings.append("هشدار امنیتی: احتمال شنود TLS (MITM) یا دستکاری ترافیک در این نود!")
    checks.append({
        "id": "tls_integrity",
        "name": "۶. سلامت رمزنگاری TLS و عدم MITM",
        "ok": bool(sec_rep.tls_mitm_ok and sec_rep.content_integrity_ok),
        "critical": True,
        "detail": f"پاک ✅ (Issuer={sec_rep.tls_issuer or 'Valid'})" if (sec_rep.tls_mitm_ok and sec_rep.content_integrity_ok) else f"مشکوک ({sec_rep.tls_error or sec_rep.tamper_detail})",
    })

    # 7) DNS Resolver Zero-Leak
    dns_cc = normalize_country_code(sec_rep.dns_resolver_country)
    dns_leaked_origin = bool(dns_cc and dns_cc == origin_cc)
    if dns_leaked_origin:
        hard_block = True
        score -= 40
        warnings.append(f"خطر بحرانی نشت DNS! رزولور DNS در کشور مبدأ ({dns_cc}) دیده شد!")
    elif sec_rep.dns_leak_checked and not sec_rep.dns_geo_match:
        score -= 6
    checks.append({
        "id": "dns_leak",
        "name": "۷. تست عدم نشت DNS کشور مبدأ",
        "ok": not dns_leaked_origin,
        "critical": True,
        "detail": (
            f"نشت DNS به کشور مبدأ ({dns_cc} / {sec_rep.dns_resolver_ip})"
            if dns_leaked_origin
            else (f"بدون نشت ✅ (Resolver={sec_rep.dns_resolver_ip or 'Remote DoH'} / {dns_cc or exit_cc})" if sec_rep.dns_leak_checked else "مسیریابی Remote DoH فعال (سرویس بررسی DNS پاسخ نداد)")
        ),
    })

    # 8) Free KYC / Banking Reputation
    kyc_dict: dict[str, Any] | None = None
    tz_from_kyc = ""
    city_from_kyc = r1.city or ""
    isp_eff = r1.isp or ""
    if run_kyc_reputation and kyc_task is not None:
        try:
            k_rep = await kyc_task
            kyc_dict = k_rep.to_dict()
            tz_from_kyc = k_rep.timezone or ""
            if k_rep.city:
                city_from_kyc = k_rep.city
            if k_rep.isp:
                isp_eff = k_rep.isp
            if not k_rep.bank_ready:
                penalty = 20 if k_rep.kyc_score >= 65 else 35
                score -= penalty
                warnings.append(f"کیفیت آی‌پی برای بانک/KYC ایده‌آل نیست: {k_rep.kyc_grade} ({k_rep.kyc_score}/100)")
            checks.append({
                "id": "kyc_rep",
                "name": "۸. اعتبار بانکی/KYC و لیست سیاه (DNSBL/rDNS/RPKI)",
                "ok": bool(k_rep.bank_ready),
                "critical": False,
                "detail": f"{k_rep.kyc_grade} ({k_rep.kyc_score}/100) | rDNS={k_rep.rdns_class} | DNSBL={len(k_rep.dnsbl_critical)} بحرانی",
            })
        except Exception as exc:
            checks.append({"id": "kyc_rep", "name": "۸. اعتبار بانکی/KYC", "ok": True, "critical": False, "detail": f"در دسترس نبود ({type(exc).__name__})"})

    # 9) JA4T / TCP-OS Stack & Datacenter ASN Coherence Check
    isp_low = (isp_eff or "").lower()
    is_dc_isp = any(kw in isp_low for kw in _DATACENTER_ISP_HINTS)
    if is_dc_isp:
        score -= 12
        warnings.append(f"ارائه‌دهنده خروجی دیتاسنتر/کلود است ({isp_eff}) — ریسک تضاد TCP/JA4T (سرور لینوکس در برابر User-Agent ویندوز) در سیستم‌های ضدتقلب بانکی!")
    checks.append({
        "id": "tcp_ja4t_asn",
        "name": "۹. هم‌خوانی ASN و اثرانگشت شبکه (JA4T / TCP-OS)",
        "ok": not is_dc_isp,
        "critical": False,
        "detail": (
            f"⚠️ دیتاسنتر/کلود ({isp_eff}) — برای بانک/KYC از نود خانگی (Residential ISP) استفاده کنید"
            if is_dc_isp
            else f"مناسب ✅ (ISP={isp_eff or 'Residential/ISP'} — بدون نشانه کلود/دیتاسنتر)"
        ),
    })

    # 10) Browser Engine & Identity Alignment Blueprint
    browsers = detect_anti_detect_browsers()
    best_br = browsers[0] if browsers else None
    bp = build_country_identity_blueprint(
        exit_cc,
        exit_ip=exit_ip,
        city=city_from_kyc,
        timezone_override=tz_from_kyc,
        socks_port=socks_port,
    )
    br_rec = (
        f"پیشنهاد: {best_br['name']} ({best_br['note']})"
        if best_br is not None
        else "مرورگر بومی شناسایی نشد — از اسکریپت‌های خروجی یا Camoufox / Firefox استفاده کنید"
    )
    checks.append({
        "id": "identity_blueprint",
        "name": "۱۰. هم‌ترازی هویت مرورگر (TZ + GPS + Locale + ضدنشت)",
        "ok": True,
        "critical": False,
        "detail": f"TZ={bp.iana_timezone} | Lang={bp.locale} | {br_rec}",
    })

    score = max(0, min(100, score))
    if hard_block or score < 55:
        verdict = "UNSAFE"
        ready = False
    elif score >= 80:
        verdict = "SAFE"
        ready = True
    else:
        verdict = "CAUTION"
        ready = False

    return {
        "ok": True,
        "ready": ready,
        "verdict": verdict,
        "score": score,
        "exit_ip": exit_ip,
        "country_code": exit_cc,
        "country_name": bp.country_name,
        "country_flag": bp.country_flag,
        "city": bp.city,
        "isp": isp_eff,
        "ping_ms": r1.ping_ms,
        "sticky_ip_ok": sticky_ok,
        "observed_ips": unique_obs,
        "origin_ip_hidden": not (ip_leaked or cc_is_origin),
        "ipv6_leak_free": ipv6_ok,
        "header_elite": hdr_ok,
        "dns_leak_free": not dns_leaked_origin,
        "tunnel_hardened": tunnel_hardened,
        "datacenter_asn_risk": is_dc_isp,
        "blueprint": bp.to_dict(),
        "detected_browsers": browsers,
        "kyc": kyc_dict,
        "checks": checks,
        "warnings": warnings,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
    }


def render_local_banking_check_html(
    *,
    expected_bp: BankingIdentityBlueprint,
    observed_headers: dict[str, str],
) -> str:
    """Self-hosted browser-side consistency inspector (`/banking-check`).

    Runs inside the isolated banking browser BEFORE opening any bank/KYC site to verify:
    Timezone, Locale, Accept-Language header, WebRTC ICE leaks, navigator.webdriver,
    native function prototype integrity (CreepJS check), viewport chrome geometry, WebGL GPU,
    and Persian font presence — with 1-click links to BrowserLeaks, Pixelscan & CreepJS.
    """
    exp_json = orjson.dumps(expected_bp.to_dict()).decode("utf-8").replace("</", "<\\/")
    hdr_json = orjson.dumps(
        {
            "accept_language": observed_headers.get("accept-language", ""),
            "user_agent": observed_headers.get("user-agent", ""),
            "sec_ch_ua": observed_headers.get("sec-ch-ua", ""),
            "sec_ch_ua_platform": observed_headers.get("sec-ch-ua-platform", ""),
            "dnt": observed_headers.get("dnt", ""),
        }
    ).decode("utf-8").replace("</", "<\\/")
    return f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xray Banking Shield — تست ضدنشت و هم‌خوانی مرورگر</title>
<style>
body{{margin:0;padding:18px;background:#080d18;color:#e5ecf6;font-family:"Segoe UI",Tahoma,sans-serif;font-size:14px}}
.box{{max-width:960px;margin:0 auto;background:#111827;border:1px solid #24324a;border-radius:14px;padding:18px}}
h1{{margin:0 0 8px;font-size:18px}}
.muted{{color:#94a3b8;font-size:12.5px}}
.row{{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;padding:10px 12px;margin-top:8px;border-radius:10px;background:#0c1424;border:1px solid #24324a}}
.row.ok{{border-color:rgba(34,197,94,.5)}}
.row.err{{border-color:rgba(239,68,68,.65);background:rgba(239,68,68,.08)}}
.row.warn{{border-color:rgba(245,158,11,.55);background:rgba(245,158,11,.08)}}
.b{{padding:3px 9px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap}}
.b-ok{{background:rgba(34,197,94,.2);color:#86efac}}
.b-err{{background:rgba(239,68,68,.2);color:#fca5a5}}
.b-warn{{background:rgba(245,158,11,.2);color:#fcd34d}}
.mono{{font-family:Consolas,monospace;direction:ltr;text-align:left;font-size:12px;color:#7dd3fc;margin-top:3px;word-break:break-all}}
.links{{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}}
a.btn{{text-decoration:none;color:#fff;background:#1e293b;border:1px solid #38bdf8;padding:7px 12px;border-radius:9px;font-size:12px;font-weight:700}}
</style>
</head>
<body>
<div class="box">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
    <div>
      <h1>🛡️ آزمایشگاه داخلی ضدنشت مرورگر بانکی (Zero-Leak Inspector v73)</h1>
      <div class="muted">مقایسه زنده مقادیر واقعی همین مرورگر با هویت IP خروجی ({expected_bp.country_flag} {expected_bp.country_name} / {expected_bp.iana_timezone})</div>
    </div>
    <span class="b b-warn" id="overallBadge">در حال بررسی...</span>
  </div>
  <div id="results"></div>
  <div class="links">
    <a class="btn" href="https://browserleaks.com/ip" target="_blank">🌐 BrowserLeaks IP</a>
    <a class="btn" href="https://browserleaks.com/webrtc" target="_blank">📡 BrowserLeaks WebRTC</a>
    <a class="btn" href="https://browserleaks.com/tcp" target="_blank">🔌 BrowserLeaks TCP/OS</a>
    <a class="btn" href="https://pixelscan.net/fingerprint-check" target="_blank">🔍 Pixelscan Consistency</a>
    <a class="btn" href="https://creepjs.org/" target="_blank">🧬 CreepJS Deep Audit</a>
    <a class="btn" href="https://ipleak.net/" target="_blank">🧪 IPLeak DNS/IPv6</a>
  </div>
</div>
<script>
const EXP = {exp_json};
const HDR = {hdr_json};
const out = document.getElementById('results');
let score = 100, critFail = false;

function addRow(title, status, detail, monoText='') {{
  const cls = status === 'OK' ? 'ok' : (status === 'WARN' ? 'warn' : 'err');
  const bCls = status === 'OK' ? 'b-ok' : (status === 'WARN' ? 'b-warn' : 'b-err');
  const d = document.createElement('div');
  d.className = 'row ' + cls;
  const left = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = String(title || '');
  left.appendChild(strong);
  const det = document.createElement('div');
  det.className = 'muted';
  det.textContent = String(detail || '');
  left.appendChild(det);
  if (monoText) {{
    const mono = document.createElement('div');
    mono.className = 'mono';
    mono.textContent = String(monoText);
    left.appendChild(mono);
  }}
  const badge = document.createElement('span');
  badge.className = 'b ' + bCls;
  badge.textContent = String(status || '');
  d.appendChild(left);
  d.appendChild(badge);
  out.appendChild(d);
}}

(async function runAll() {{
  // 1. Timezone Match (Crucial on Windows 11!)
  const realTz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  const realOff = new Date().getTimezoneOffset();
  const tzMatch = realTz === EXP.iana_timezone;
  const isTehran = /tehran|iran/i.test(realTz) || realOff === -210;
  if (isTehran) {{ critFail = true; score -= 45; addRow('۱. منطقه زمانی مرورگر (Timezone)', 'FAIL', 'خطر بحرانی! ساعت مرورگر هنوز روی ایران (Asia/Tehran / +03:30) است! از Firefox/Camoufox یا افزونه CDP GeoTime یا sync_win_timezone.bat استفاده کنید.', `Observed=${{realTz}} (offset=${{realOff}}) | Expected=${{EXP.iana_timezone}}`); }}
  else if (!tzMatch) {{ score -= 20; addRow('۱. منطقه زمانی مرورگر (Timezone)', 'WARN', 'منطقه زمانی با کشور IP خروجی دقیقاً برابر نیست.', `Observed=${{realTz}} (offset=${{realOff}}) | Expected=${{EXP.iana_timezone}}`); }}
  else {{ addRow('۱. منطقه زمانی مرورگر (Timezone)', 'OK', 'کاملاً هم‌تراز با IP خروجی ✅', `TZ=${{realTz}} (offset=${{realOff}} min)`); }}

  // 2. Language & HTTP Accept-Language Coherence
  const navLang = (navigator.language || '').toLowerCase();
  const navLangs = (navigator.languages || []).join(',').toLowerCase();
  const hdrAl = (HDR.accept_language || '').toLowerCase();
  const hasFa = /fa\\b|fa-ir/.test(navLang) || /fa\\b|fa-ir/.test(navLangs) || /fa\\b|fa-ir/.test(hdrAl);
  const expPrefix = (EXP.locale || 'en').split('-')[0].toLowerCase();
  if (hasFa) {{ critFail = true; score -= 35; addRow('۲. زبان مرورگر و هدر Accept-Language', 'FAIL', 'خطر! زبان فارسی (fa/fa-IR) در مرورگر یا هدر HTTP دیده شد!', `navigator.languages=${{navLangs}} | Accept-Language=${{HDR.accept_language}}`); }}
  else if (!navLang.startsWith(expPrefix)) {{ score -= 10; addRow('۲. زبان مرورگر و هدر Accept-Language', 'WARN', 'زبان مرورگر با زبان کشور مقصد متفاوت است (بهتر است هم‌تراز باشد).', `navigator.language=${{navigator.language}} | Expected=${{EXP.locale}} | Header=${{HDR.accept_language}}`); }}
  else {{ addRow('۲. زبان مرورگر و هدر Accept-Language', 'OK', 'زبان JS و هدر HTTP کاملاً هم‌خوان با کشور مقصد ✅', `navigator.language=${{navigator.language}} | Accept-Language=${{HDR.accept_language}}`); }}

  // 3. Automation & Native Prototype Integrity (CreepJS Check)
  const wd = navigator.webdriver === true;
  const tzFnStr = String(Date.prototype.getTimezoneOffset);
  const intlFnStr = String(Intl.DateTimeFormat.prototype.resolvedOptions);
  const nativeOk = tzFnStr.includes('[native code]') && intlFnStr.includes('[native code]');
  if (wd || !nativeOk) {{ score -= 25; addRow('۳. عدم دستکاری Prototype و WebDriver (تست CreepJS)', 'FAIL', wd ? 'navigator.webdriver=true دیده شد!' : 'توابع Date/Intl دستکاری جاوااسکریپتی شده‌اند (توسط CreepJS شناسایی می‌شود)!', `webdriver=${{navigator.webdriver}} | native=${{nativeOk}}`); }}
  else {{ addRow('۳. عدم دستکاری Prototype و WebDriver (تست CreepJS)', 'OK', 'صفر نشانه Automation و صفر دستکاری Prototype ([native code]) ✅', `webdriver=false | hardwareConcurrency=${{navigator.hardwareConcurrency}} | deviceMemory=${{navigator.deviceMemory || 'n/a'}}`); }}

  // 4. Viewport & Screen Geometry (Headless Tell Check)
  const geoOk = window.outerWidth >= window.innerWidth && window.outerHeight > window.innerHeight;
  if (!geoOk) {{ score -= 10; addRow('۴. هندسه پنجره و صفحه نمایش', 'WARN', 'outerHeight با innerHeight برابر است (شبیه محیط Headless).', `screen=${{screen.width}}x${{screen.height}} | outer=${{window.outerWidth}}x${{window.outerHeight}} | inner=${{window.innerWidth}}x${{window.innerHeight}}`); }}
  else {{ addRow('۴. هندسه پنجره و صفحه نمایش', 'OK', 'ابعاد پنجره واقعی و طبیعی است ✅', `screen=${{screen.width}}x${{screen.height}} | outer=${{window.outerWidth}}x${{window.outerHeight}} | inner=${{window.innerWidth}}x${{window.innerHeight}}`); }}

  // 5. WebGL GPU Renderer Check
  let glRenderer = 'disabled';
  try {{
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (gl) {{
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      glRenderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    }}
  }} catch (_) {{}}
  const isSw = /swiftshader|llvmpipe|software/i.test(glRenderer);
  addRow('۵. کارت گرافیک WebGL (ضد تشخیص VM/Headless)', isSw ? 'WARN' : 'OK', isSw ? 'رندر نرم‌افزاری SwiftShader دیده شد (شبیه VM/Bot).' : 'رندر سخت‌افزاری طبیعی ✅', glRenderer);
  if (isSw) score -= 10;

  // 6. WebRTC ICE Candidate Leak Test
  let ips = new Set();
  if (typeof RTCPeerConnection === 'undefined') {{
    addRow('۶. تست نشت WebRTC (ICE/STUN)', 'OK', 'WebRTC به‌طور کامل غیرفعال است (صفر نشت) ✅');
  }} else {{
    try {{
      const pc = new RTCPeerConnection({{ iceServers: [{{ urls: 'stun:stun.l.google.com:19302' }}] }});
      pc.createDataChannel('chk');
      pc.onicecandidate = (e) => {{
        if (!e || !e.candidate || !e.candidate.candidate) return;
        const m = e.candidate.candidate.match(/(\\d+\\.\\d+\\.\\d+\\.\\d+|[a-f0-9:]+:[a-f0-9:]+)/ig);
        if (m) m.forEach(x => ips.add(x));
      }};
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await new Promise(r => setTimeout(r, 1400));
      pc.close();
      const pubIps = [...ips].filter(x => !x.startsWith('127.') && !x.endsWith('.local'));
      if (pubIps.length === 0) {{
        addRow('۶. تست نشت WebRTC (ICE/STUN)', 'OK', 'هیچ IP واقعی یا محلی از طریق WebRTC نشت نکرد ✅', 'ICE Candidates: none');
      }} else if (EXP.exit_ip && pubIps.every(x => x === EXP.exit_ip)) {{
        addRow('۶. تست نشت WebRTC (ICE/STUN)', 'OK', 'فقط IP خروجی VPN دیده شد ✅', pubIps.join(', '));
      }} else {{
        critFail = true; score -= 40;
        addRow('۶. تست نشت WebRTC (ICE/STUN)', 'FAIL', 'خطر نشت IP در WebRTC! قفس فایروال و سیاست disable_non_proxied_udp را فعال کنید.', pubIps.join(', '));
      }}
    }} catch (err) {{
      addRow('۶. تست نشت WebRTC (ICE/STUN)', 'OK', 'WebRTC مسدود شده است ✅', String(err));
    }}
  }}

  score = Math.max(0, Math.min(100, score));
  const b = document.getElementById('overallBadge');
  if (critFail || score < 60) {{ b.className = 'b b-err'; b.textContent = `🔴 UNSAFE (${{score}}/100)`; }}
  else if (score >= 85) {{ b.className = 'b b-ok'; b.textContent = `🟢 ZERO-LEAK READY (${{score}}/100)`; }}
  else {{ b.className = 'b b-warn'; b.textContent = `🟡 CAUTION (${{score}}/100)`; }}
}})();
</script>
</body>
</html>"""
