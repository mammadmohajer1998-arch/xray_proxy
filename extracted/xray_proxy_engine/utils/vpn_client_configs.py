"""VPN Client configuration models, OS System Proxy controller, Xray/sing-box config builders & TUN scripts.

Extracted from utils/vpn_client.py so pure config builders and OS proxy registry
helpers are cleanly separated from the async DeviceVpnClientManager lifecycle.
All symbols are re-exported in utils/vpn_client.py for 100% backward compatibility.
"""
from __future__ import annotations

import atexit
import ctypes
import ipaddress
import os
import re
import shutil
import subprocess
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
)
from utils.io_helpers import atomic_write_bytes, atomic_write_lines, get_logger
from utils.platform_env import PlatformInfo, detect_platform

_LOG = get_logger("utils.vpn_client_configs")


VALID_CLIENT_MODES: tuple[str, ...] = ("proxy", "system_proxy", "tun")
VALID_CLIENT_ROUTING: tuple[str, ...] = ("iran-smart", "global")
VALID_TUN_STACKS: tuple[str, ...] = ("system", "gvisor", "mixed")

# لیست سفید دقیق کلیدهای مجاز کلاینت برای جلوگیری از تزریق کلیدهای دلخواه در web_settings.json
VALID_CLIENT_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "client_mode",
        "client_socks_port",
        "client_http_port",
        "client_allow_lan",
        "client_routing_mode",
        "client_block_ads",
        "client_tun_interface",
        "client_tun_address",
        "client_tun_mtu",
        "client_tun_stack",
        "client_strict_route",
        "client_auto_refresh_after_scan",
        "client_banking_shield",
        "client_block_ipv6",
        "client_kill_switch",
        "client_auto_failover",
        "client_multi_node",
        "client_multi_node_count",
        "client_sticky_bank_lock",
        "client_warp_after",
        "client_warp_mode",
        "client_warp_before",
        "client_warp_before_mode",
        "client_warp_before_fragment",
    }
)

# لیست استثنای پیش‌فرض پراکسی سیستم ویندوز ۱۱ (عبور مستقیم محلی و سایت‌های ایران)
_WIN_LOCAL_BYPASS: tuple[str, ...] = (
    "<local>",
    "localhost",
    "127.*",
    "10.*",
    "172.16.*",
    "172.17.*",
    "172.18.*",
    "172.19.*",
    "172.20.*",
    "172.21.*",
    "172.22.*",
    "172.23.*",
    "172.24.*",
    "172.25.*",
    "172.26.*",
    "172.27.*",
    "172.28.*",
    "172.29.*",
    "172.30.*",
    "172.31.*",
    "192.168.*",
)


def is_elevated_privileges(*, platform_info: PlatformInfo | None = None) -> bool:
    """بررسی دسترسی Administrator (ویندوز ۱۱) یا root (لینوکس/اندروید روت‌شده) برای حالت VPN TUN."""
    info = platform_info or detect_platform("auto")
    if info.is_windows and os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    if os.name != "nt":
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    return False


def get_device_capabilities(
    *, platform_info: PlatformInfo | None = None, elevated_override: bool | None = None
) -> dict[str, Any]:
    """گزارش دقیق و شفاف قابلیت‌های سیستم‌عامل جاری برای حالت‌های Proxy، System Proxy و Full-Device VPN TUN."""
    info = platform_info or detect_platform("auto")
    elevated = is_elevated_privileges(platform_info=info) if elevated_override is None else bool(elevated_override)
    if info.is_windows:
        return {
            "os": "windows",
            "elevated": elevated,
            "supports_local_proxy": True,
            "supports_system_proxy": True,
            "supports_tun_vpn": True,
            "tun_ready_now": elevated,
            "tun_note": (
                "دسترسی Administrator فعال است؛ حالت تونل کل دستگاه (VPN / Wintun) آماده اجراست."
                if elevated
                else "حالت پراکسی سیستم بدون نیاز به Admin فوراً کار می‌کند؛ برای تونل کامل VPN (Wintun) برنامه را با Run as Administrator اجرا کنید یا اسکریپت run_vpn_tun_admin.bat را بزنید."
            ),
        }
    if info.is_android:
        return {
            "os": "android",
            "elevated": elevated,
            "supports_local_proxy": True,
            "supports_system_proxy": False,
            "supports_tun_vpn": elevated,
            "tun_ready_now": elevated,
            "tun_note": (
                "دسترسی Root فعال است؛ تونل TUN قابل اجراست."
                if elevated
                else "در اندروید ۱۶ بدون روت، هسته سیستم‌عامل اجازه ساخت /dev/net/tun به Termux نمی‌دهد؛ حالت پراکسی محلی فوراً در Termux کار می‌کند و برای VPN کل گوشی از دکمه ارسال یک‌کلیکه به v2rayNG / Hiddify استفاده کنید."
            ),
        }
    return {
        "os": info.os_family,
        "elevated": elevated,
        "supports_local_proxy": True,
        "supports_system_proxy": bool(shutil.which("gsettings") or shutil.which("networksetup")),
        "supports_tun_vpn": True,
        "tun_ready_now": elevated,
        "tun_note": (
            "دسترسی root فعال است؛ حالت VPN TUN آماده اجراست."
            if elevated
            else "برای حالت VPN TUN روی لینوکس/مک دسترسی sudo/root لازم است؛ حالت پراکسی محلی بدون نیاز به root فعال است."
        ),
    }


@dataclass(slots=True)
class VpnClientConfig:
    """تنظیمات کلاینت اجراکننده و تونل کل دستگاه (مشابه v2rayN / v2rayNG)."""

    mode: str = "system_proxy"          # proxy | system_proxy | tun
    socks_port: int = 10818             # پورت محلی SOCKS5 (پیش‌فرض 10818 تا با 10808 تداخل نداشته باشد)
    http_port: int = 10819              # پورت محلی HTTP
    allow_lan: bool = False             # 0.0.0.0 برای اشتراک روی شبکه محلی/وای‌فای
    routing_mode: str = "iran-smart"    # iran-smart | global
    block_ads: bool = True
    tun_interface: str = "xray-tun"
    tun_address: str = "172.19.0.1/30"
    tun_mtu: int = 9000
    tun_stack: str = "system"           # system | gvisor | mixed
    strict_route: bool = True
    auto_refresh_after_scan: bool = True
    banking_shield: bool = False        # سپر بانکی Zero-Leak (Global اجباری + حذف بای‌پس ایران + Remote DoH + مسدودسازی IPv6 و WebRTC/STUN)
    block_ipv6: bool = False            # مسدودسازی کامل IPv6 جهت جلوگیری از نشت کشور مبدأ روی IPv6
    kill_switch: bool = False           # قفل IP و Kill-Switch (قطع خودکار در صورت تغییر ناگهانی IP خروجی یا افت تونل)
    auto_failover: bool = True          # جابه‌جایی خودکار به نود پشتیبان در صورت افت اتصال (قفل خودکار هنگام Banking Shield)
    multi_node: bool = False            # اتصال هم‌زمان ۳ تا ۵ نود برتر با Observatory leastPing / urltest (v86)
    multi_node_count: int = 4           # تعداد نودهای فعال هم‌زمان در مود Multi-Node (2..6)
    sticky_bank_lock: bool = True       # منع مطلق Failover خودکار هنگام فعال بودن سپر بانکی (جلوگیری از تغییر ناگهانی IP بانکی)
    warp_after: bool = False            # عبور مستقیم اتصال کلاینت VPN از پشت WARP رایگان (Proxy -> WARP)
    warp_mode: str = "auto"             # auto (WG + MASQUE-H2) | masque | wireguard
    warp_before: bool = False           # قرار دادن WARP بومی Xray یا هسته Aether قبل از پراکسی سالم (WARP -> Proxy)
    warp_before_mode: str = "masque"    # masque (TCP H2) | wireguard (WG+Noise) | aether (هسته Aether محلی)
    warp_before_fragment: bool = False  # افزودن TLS Fragment قبل از ورودی MASQUE-H2 برای عبور از DPI شدید

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None) -> VpnClientConfig:
        s = settings or {}

        def _s(k: str, default: str) -> str:
            v = s.get(f"client_{k}", s.get(k, default))
            return str(v if v is not None else default).strip()

        def _b(k: str, default: bool) -> bool:
            v = s.get(f"client_{k}", s.get(k, default))
            return bool(v)

        def _i(k: str, default: int, lo: int, hi: int) -> int:
            v = s.get(f"client_{k}", s.get(k, default))
            try:
                return max(lo, min(hi, int(v)))
            except (TypeError, ValueError):
                return default

        mode = _s("mode", "system_proxy").lower()
        if mode not in VALID_CLIENT_MODES:
            mode = "system_proxy"
        routing = _s("routing_mode", "iran-smart").lower()
        if routing not in VALID_CLIENT_ROUTING:
            routing = "iran-smart"
        stack = _s("tun_stack", "system").lower()
        if stack not in VALID_TUN_STACKS:
            stack = "system"
        socks_p = _i("socks_port", 10818, 1024, 65534)
        http_p = _i("http_port", 10819, 1024, 65535)
        if http_p == socks_p:
            http_p = socks_p + 1 if socks_p < 65535 else socks_p - 1

        iface = re.sub(r"[^A-Za-z0-9_-]", "", _s("tun_interface", "xray-tun")) or "xray-tun"
        raw_tun_addr = _s("tun_address", "172.19.0.1/30") or "172.19.0.1/30"
        try:
            ipaddress.ip_interface(raw_tun_addr)
        except ValueError:
            raw_tun_addr = "172.19.0.1/30"

        return cls(
            mode=mode,
            socks_port=socks_p,
            http_port=http_p,
            allow_lan=_b("allow_lan", False),
            routing_mode=routing,
            block_ads=_b("block_ads", True),
            tun_interface=iface[:15],
            tun_address=raw_tun_addr,
            tun_mtu=_i("tun_mtu", 9000, 1280, 9000),
            tun_stack=stack,
            strict_route=_b("strict_route", True),
            auto_refresh_after_scan=_b("auto_refresh_after_scan", True),
            banking_shield=_b("banking_shield", False),
            block_ipv6=_b("block_ipv6", False),
            kill_switch=_b("kill_switch", False),
            auto_failover=_b("auto_failover", True),
            multi_node=_b("multi_node", False),
            multi_node_count=_i("multi_node_count", 4, 2, 6),
            sticky_bank_lock=_b("sticky_bank_lock", True),
            warp_after=_b("warp_after", False),
            warp_mode=(_s("warp_mode", "auto").lower() if _s("warp_mode", "auto").lower() in {"auto", "masque", "wireguard", "wg"} else "auto"),
            warp_before=_b("warp_before", False),
            warp_before_mode=(_s("warp_before_mode", "masque").lower() if _s("warp_before_mode", "masque").lower() in {"masque", "wireguard", "wg", "aether"} else "masque"),
            warp_before_fragment=_b("warp_before_fragment", bool(s.get("warp_before_fragment", False))),
        )

    @property
    def listen_host(self) -> str:
        return "0.0.0.0" if self.allow_lan else "127.0.0.1"

    def socks5_url(self) -> str:
        return f"socks5://127.0.0.1:{self.socks_port}"

    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.http_port}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SystemProxyController:
    """
    کنترلر ایمن و Thread-Safe پراکسی سیستم‌عامل (ویندوز ۱۱ و لینوکس):
    - قبل از فعال‌سازی، وضعیت فعلی رجیستری ویندوز (`Internet Settings`) را اسنپ‌شات می‌گیرد.
    - از فرمت استاندارد `127.0.0.1:{http_port}` (سازگار با Chrome/Edge/Electron/UWP/Go — مشابه v2rayN) استفاده می‌کند.
    - با فراخوانی `InternetSetOptionW` تغییرات را بی‌درنگ در تمام مرورگرها و برنامه‌های ویندوز ۱۱ اعمال می‌کند.
    - در زمان قطع اتصال یا بسته شدن برنامه (`atexit`)، با قفل Thread-Safe دقیقاً تنظیمات قبلی کاربر را بازیابی می‌کند.
    """

    _REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = False
        self._snapshot: dict[str, Any] | None = None
        self._applied_desc: str = ""
        atexit.register(self._atexit_restore)

    @property
    def active(self) -> bool:
        return self._active

    @property
    def applied_description(self) -> str:
        return self._applied_desc

    def _atexit_restore(self) -> None:
        if self._active:
            try:
                self.restore()
            except Exception:
                pass

    @staticmethod
    def _build_windows_bypass_string(bypass_iran: bool) -> str:
        items = list(_WIN_LOCAL_BYPASS)
        if bypass_iran:
            for d in IRAN_DIRECT_DOMAIN_SUFFIXES[:25]:
                pat = f"*.{d}"
                if pat not in items:
                    items.append(pat)
        return ";".join(items)

    @staticmethod
    def _format_windows_proxy_server(http_port: int) -> str:
        """فرمت استاندارد ویندوز ۱۱ سازگار با مرورگرها، Electron، UWP و کتابخانه‌های Go/Python."""
        return f"127.0.0.1:{int(http_port)}"

    @staticmethod
    def _notify_windows_inet() -> None:
        if os.name != "nt":
            return
        try:
            wininet = ctypes.WinDLL("wininet")  # type: ignore[attr-defined]
            wininet.InternetSetOptionW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
            wininet.InternetSetOptionW.restype = ctypes.c_int
            wininet.InternetSetOptionW(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
            wininet.InternetSetOptionW(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
        except Exception as exc:
            _LOG.warning("WinINET refresh notify failed: %s", exc)

    def enable(
        self,
        *,
        http_port: int,
        socks_port: int,
        bypass_iran: bool = True,
        platform_info: PlatformInfo | None = None,
    ) -> tuple[bool, str]:
        with self._lock:
            info = platform_info or detect_platform("auto")
            if info.is_windows and os.name == "nt":
                try:
                    import winreg  # type: ignore[import-not-found]

                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, self._REG_SUBKEY, 0, winreg.KEY_READ | winreg.KEY_WRITE
                    ) as key:
                        if self._snapshot is None:
                            snap: dict[str, Any] = {}
                            for val_name in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"):
                                try:
                                    snap[val_name] = winreg.QueryValueEx(key, val_name)
                                except FileNotFoundError:
                                    snap[val_name] = None
                            self._snapshot = snap

                        proxy_val = self._format_windows_proxy_server(http_port)
                        bypass_val = self._build_windows_bypass_string(bypass_iran)
                        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_val)
                        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, bypass_val)
                        try:
                            winreg.DeleteValue(key, "AutoConfigURL")
                        except FileNotFoundError:
                            pass

                    self._notify_windows_inet()
                    self._active = True
                    self._applied_desc = f"Windows System Proxy -> {proxy_val} (SOCKS5:{socks_port})"
                    return True, self._applied_desc
                except Exception as exc:
                    return False, f"خطا در تنظیم پراکسی سیستم ویندوز: {exc}"

            if info.is_android:
                self._active = False
                self._applied_desc = f"Android Local Proxy -> SOCKS5:{socks_port} / HTTP:{http_port}"
                return (
                    False,
                    "در اندروید بدون روت تنظیم خودکار پراکسی کل سیستم محدود است؛ پورت محلی فعال شد (در Wi-Fi یا v2rayNG استفاده کنید).",
                )

            # Linux GNOME best-effort
            if shutil.which("gsettings"):
                try:
                    if self._snapshot is None:
                        prev_mode = subprocess.run(
                            ["gsettings", "get", "org.gnome.system.proxy", "mode"],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=3,
                        ).stdout.strip().strip("'")
                        self._snapshot = {"gnome_mode": prev_mode or "none"}
                    cmds = [
                        ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"],
                        ["gsettings", "set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
                        ["gsettings", "set", "org.gnome.system.proxy.http", "port", str(http_port)],
                        ["gsettings", "set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
                        ["gsettings", "set", "org.gnome.system.proxy.https", "port", str(http_port)],
                        ["gsettings", "set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
                        ["gsettings", "set", "org.gnome.system.proxy.socks", "port", str(socks_port)],
                    ]
                    for c in cmds:
                        subprocess.run(c, capture_output=True, timeout=3, check=False)
                    self._active = True
                    self._applied_desc = f"GNOME System Proxy -> HTTP:{http_port} / SOCKS5:{socks_port}"
                    return True, self._applied_desc
                except Exception as exc:
                    return False, f"خطا در تنظیم GNOME Proxy: {exc}"

            self._active = False
            self._applied_desc = f"Local Proxy -> HTTP:{http_port} / SOCKS5:{socks_port}"
            return False, "ابزار تنظیم خودکار پراکسی دسکتاپ یافت نشد؛ پراکسی محلی روی پورت تنظیم‌شده آماده است."

    def restore(self) -> tuple[bool, str]:
        with self._lock:
            if not self._active and self._snapshot is None:
                return True, "already_restored"
            snap = self._snapshot
            self._snapshot = None
            self._active = False
            self._applied_desc = ""

            if os.name == "nt" and isinstance(snap, dict):
                try:
                    import winreg  # type: ignore[import-not-found]

                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._REG_SUBKEY, 0, winreg.KEY_WRITE) as key:
                        for val_name in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"):
                            orig = snap.get(val_name)
                            if orig is None:
                                try:
                                    winreg.DeleteValue(key, val_name)
                                except FileNotFoundError:
                                    pass
                            else:
                                v_data, v_type = orig
                                winreg.SetValueEx(key, val_name, 0, v_type, v_data)
                    self._notify_windows_inet()
                    return True, "پراکسی سیستم ویندوز به حالت اولیه بازگردانده شد."
                except Exception as exc:
                    return False, f"خطا در بازیابی پراکسی سیستم ویندوز: {exc}"

            if isinstance(snap, dict) and "gnome_mode" in snap and shutil.which("gsettings"):
                try:
                    subprocess.run(
                        ["gsettings", "set", "org.gnome.system.proxy", "mode", str(snap["gnome_mode"] or "none")],
                        capture_output=True,
                        timeout=3,
                        check=False,
                    )
                    return True, "پراکسی سیستم GNOME بازگردانده شد."
                except Exception as exc:
                    return False, str(exc)

            return True, "restored"


# =============================================================================
# سازنده‌های کانفیگ کامل کلاینت Xray-core و sing-box 1.14+ (Proxy + Iran-Smart + TUN)
# =============================================================================
def build_xray_client_config(
    outbound: dict[str, Any],
    cfg: VpnClientConfig,
    *,
    warp_config: Any | None = None,
    record: Any | None = None,
    aether_socks: str = "127.0.0.1:1819",
) -> dict[str, Any]:
    """تولید کانفیگ کامل و استاندارد کلاینت Xray-core (SOCKS5+UDP + HTTP + DoH + مسیریابی هوشمند یا سپر بانکی + WARP قبل/بعد)."""
    ob = dict(outbound)
    ob["tag"] = "proxy"
    from utils.warp_chainer import apply_xray_warp_before_failover_routing, build_single_xray_warp_outbounds

    proxy_obs, wg_policy, _, _ = build_single_xray_warp_outbounds(
        ob,
        record,
        warp_config=warp_config,
        warp_after=cfg.warp_after,
        warp_mode=cfg.warp_mode,
        warp_before=cfg.warp_before,
        warp_before_mode=cfg.warp_before_mode,
        aether_socks=aether_socks,
        use_fragment=(True if cfg.warp_before_fragment else None),
    )

    strict_bank = bool(cfg.banking_shield)
    eff_routing = "global" if strict_bank else cfg.routing_mode
    drop_ipv6 = bool(strict_bank or cfg.block_ipv6)

    rules: list[dict[str, Any]] = []
    if drop_ipv6:
        # مسدودسازی کامل IPv6 جهت جلوگیری از نشت کشور مبدأ روی IPv6
        rules.append({"type": "field", "ip": ["::/0"], "outboundTag": "block"})
    if strict_bank:
        # مسدودسازی پورت‌های STUN/WebRTC و QUIC UDP جهت جلوگیری از نشت IP مبدأ در مرورگر
        rules.append({"type": "field", "network": "udp", "port": "443,3478,5349,19302", "outboundTag": "block"})
    if cfg.block_ads:
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES],
                "outboundTag": "block",
            }
        )
    if eff_routing == "iran-smart":
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in IRAN_DIRECT_DOMAIN_SUFFIXES],
                "outboundTag": "direct",
            }
        )
        rules.append(
            {
                "type": "field",
                "ip": ["10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "::1/128"],
                "outboundTag": "direct",
            }
        )

    dns_servers: list[Any] = [
        {"address": "https://1.1.1.1/dns-query" if strict_bank else "https+local://1.1.1.1/dns-query", "domains": ["domain:cloudflare.com", "domain:google.com"]},
        "https://8.8.8.8/dns-query" if strict_bank else "https+local://8.8.8.8/dns-query",
    ]
    if eff_routing == "iran-smart":
        dns_servers.append({"address": "localhost", "domains": ["domain:ir"]})

    # در حالت allow_lan=True فیلد ip='127.0.0.1' حذف می‌شود تا UDP از دستگاه‌های شبکه Wi-Fi نیز کار کند
    socks_settings: dict[str, Any] = {"auth": "noauth", "udp": (not strict_bank)}
    if not cfg.allow_lan:
        socks_settings["ip"] = "127.0.0.1"

    dns_cfg: dict[str, Any] = {"servers": dns_servers, "queryStrategy": "UseIPv4"}
    if strict_bank:
        dns_cfg["disableFallback"] = True
        dns_cfg["disableFallbackIfMatch"] = True

    doc: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "dns": dns_cfg,
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": cfg.listen_host,
                "port": cfg.socks_port,
                "protocol": "socks",
                "settings": socks_settings,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
            {
                "tag": "http-in",
                "listen": cfg.listen_host,
                "port": cfg.http_port,
                "protocol": "http",
                "settings": {"allowTransparent": False},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
        ],
        "outbounds": [
            *proxy_obs,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
        },
        **({"policy": wg_policy} if wg_policy is not None else {}),
    }
    apply_xray_warp_before_failover_routing(doc, proxy_obs, warp_config=warp_config)
    return doc


def build_xray_multinode_client_config(
    outbounds: list[dict[str, Any]],
    cfg: VpnClientConfig,
) -> dict[str, Any]:
    """ساخت کانفیگ چندنودی خودترمیم Xray-core با Observatory + leastPing Balancer روی ۲ تا ۶ نود برتر (v86)."""
    if not outbounds:
        raise ValueError("لیست Outbound برای اتصال چندنودی خالی است")
    base = build_xray_client_config(outbounds[0], cfg)
    tagged_obs: list[dict[str, Any]] = []
    for idx, ob in enumerate(outbounds[:6], start=1):
        c = dict(ob)
        c["tag"] = f"mn-node-{idx:02d}"
        tagged_obs.append(c)
    tail_obs = [o for o in base["outbounds"] if o.get("tag") != "proxy"]
    base["outbounds"] = [*tagged_obs, *tail_obs]
    base["observatory"] = {
        "subjectSelector": ["mn-node-"],
        "probeURL": "http://cp.cloudflare.com/generate_204",
        "probeInterval": "30s",
        "enableConcurrency": True,
    }
    routing = base.setdefault("routing", {})
    routing["balancers"] = [
        {
            "tag": "mn-least-ping",
            "selector": ["mn-node-"],
            "strategy": {"type": "leastPing"},
            "fallbackTag": tagged_obs[0]["tag"],
        }
    ]
    rules = routing.setdefault("rules", [])
    rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "mn-least-ping"})
    return base


def build_singbox_multinode_client_config(
    outbounds: list[dict[str, Any]],
    cfg: VpnClientConfig,
    *,
    enable_tun: bool = False,
) -> dict[str, Any]:
    """ساخت کانفیگ چندنودی خودترمیم sing-box 1.14+ با urltest + selector و default_domain_resolver (v86)."""
    if not outbounds:
        raise ValueError("لیست Outbound برای اتصال چندنودی خالی است")
    base = build_singbox_client_config(outbounds[0], cfg, enable_tun=enable_tun)
    tagged_obs: list[dict[str, Any]] = []
    tags: list[str] = []
    for idx, ob in enumerate(outbounds[:6], start=1):
        c = dict(ob)
        c.pop("domain_strategy", None)
        c.pop("detour", None)
        t = f"mn-node-{idx:02d}"
        c["tag"] = t
        tagged_obs.append(c)
        tags.append(t)
    tail_obs = [o for o in base["outbounds"] if o.get("tag") != "proxy"]
    base["outbounds"] = [
        {"type": "selector", "tag": "proxy", "outbounds": ["mn-auto", *tags]},
        {"type": "urltest", "tag": "mn-auto", "outbounds": list(tags), "url": "http://cp.cloudflare.com/generate_204", "interval": "45s", "tolerance": 50},
        *tagged_obs,
        *tail_obs,
    ]
    return base


def build_singbox_client_config(
    outbound: dict[str, Any],
    cfg: VpnClientConfig,
    *,
    enable_tun: bool = False,
) -> dict[str, Any]:
    """
    تولید کانفیگ ۱۰۰٪ استاندارد کلاینت sing-box 1.13/1.14+ (SOCKS5 + HTTP + اختیاری TUN Wintun کل دستگاه):
    - بدون فیلدهای منسوخ‌شده `inbounds[].sniff` و `dns.servers[].address` (سازگار کامل با sing-box 1.14+).
    - استفاده از Rule Actions (`{"action": "sniff"}`, `{"action": "hijack-dns"}`, `{"action": "reject"}`)
      و سرورهای DNS تایپ‌دار (`type: "https"` + `type: "local"` + `default_domain_resolver`).
    """
    ob = dict(outbound)
    ob.pop("domain_strategy", None)
    ob.pop("detour", None)
    ob["tag"] = "proxy"

    inbounds: list[dict[str, Any]] = [
        {
            "type": "socks",
            "tag": "socks-in",
            "listen": cfg.listen_host,
            "listen_port": cfg.socks_port,
        },
        {
            "type": "http",
            "tag": "http-in",
            "listen": cfg.listen_host,
            "listen_port": cfg.http_port,
        },
    ]
    if enable_tun:
        inbounds.insert(
            0,
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": cfg.tun_interface,
                "address": [cfg.tun_address],
                "mtu": cfg.tun_mtu,
                "auto_route": True,
                "strict_route": cfg.strict_route,
                "stack": cfg.tun_stack,
            },
        )

    strict_bank = bool(cfg.banking_shield)
    eff_routing = "global" if strict_bank else cfg.routing_mode
    drop_ipv6 = bool(strict_bank or cfg.block_ipv6)

    route_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if drop_ipv6:
        route_rules.append({"ip_version": 6, "action": "reject"})
    if strict_bank:
        route_rules.append({"network": "udp", "port": [443, 3478, 5349, 19302], "action": "reject"})
    route_rules.append({"ip_is_private": True, "outbound": "direct"})
    if cfg.block_ads:
        route_rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})
    if eff_routing == "iran-smart":
        route_rules.append({"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "outbound": "direct"})

    dns_rules: list[dict[str, Any]] = []
    if eff_routing == "iran-smart":
        dns_rules.append({"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "server": "dns_local"})

    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "dns_remote",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                    "detour": "proxy",
                },
                {"type": "local", "tag": "dns_local"},
            ],
            "rules": dns_rules,
            "final": "dns_remote",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": [
            ob,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "dns_local",
            "final": "proxy",
            "rules": route_rules,
        },
    }


def build_singbox_tun_bridge_config(
    xray_socks_port: int,
    cfg: VpnClientConfig,
    *,
    server_bypass_host: str = "",
) -> dict[str, Any]:
    """
    پل سبک TUN در sing-box 1.14+ روی یک Xray محلی:
    وقتی نود انتخابی فقط با Xray-core سازگار است (مثل VLESS XHTTP، FinalMask یا MLKEM) ولی کاربر حالت
    «تونل کل دستگاه (VPN / TUN)» را انتخاب کرده، sing-box کارت شبکه مجازی TUN را می‌سازد و ترافیک را
    به SOCKS5 محلی Xray هدایت می‌کند و هم‌زمان آدرس سرور Xray را direct می‌گذارد تا حلقه (Loop) رخ ندهد.
    """
    proxy_ob: dict[str, Any] = {
        "type": "socks",
        "tag": "proxy",
        "server": "127.0.0.1",
        "server_port": int(xray_socks_port),
        "version": "5",
    }
    sb_cfg = build_singbox_client_config(proxy_ob, cfg, enable_tun=True)
    # فقط TUN در پل sing-box باز می‌شود چون پورت‌های SOCKS5/HTTP را خود Xray گوش می‌دهد
    sb_cfg["inbounds"] = [ib for ib in sb_cfg["inbounds"] if ib.get("type") == "tun"]
    # جلوگیری از Routing Loop برای ترافیک خروجی خود Xray به سمت سرور اصلی (بعد از sniff و hijack-dns)
    clean_srv = (server_bypass_host or "").strip().strip("[]")
    if clean_srv:
        insert_pos = 2  # بعد از sniff و hijack-dns
        try:
            ipaddress.ip_address(clean_srv)
            sb_cfg["route"]["rules"].insert(
                insert_pos,
                {"ip_cidr": [f"{clean_srv}/32" if ":" not in clean_srv else f"{clean_srv}/128"], "outbound": "direct"},
            )
        except ValueError:
            sb_cfg["route"]["rules"].insert(insert_pos, {"domain": [clean_srv], "outbound": "direct"})
    return sb_cfg


def build_aether_iran_direct_route_csv(extra_direct: str = "") -> str:
    """تولید رشته استاندارد `--route-direct` هسته Aether شامل `private` و دامنه‌های مستقیم ایران (`.ir`، بانک‌ها، فارسی)."""
    items: list[str] = ["private", "ir"]
    for d in IRAN_DIRECT_DOMAIN_SUFFIXES:
        clean_d = str(d or "").strip().lower().lstrip("*.")
        if clean_d and clean_d != "ir" and not clean_d.endswith(".ir"):
            items.append(clean_d)
    for part in str(extra_direct or "").split(","):
        p = part.strip()
        if p:
            items.append(p)
    return ",".join(dict.fromkeys(items))


def build_aether_ad_block_route_csv(extra_block: str = "") -> str:
    """تولید رشته استاندارد `--route-block` هسته Aether شامل تبلیغات/ردیاب‌ها و پورت پرریسک `port:25`."""
    items: list[str] = ["port:25"]
    for d in AD_BLOCK_DOMAIN_SUFFIXES[:30]:
        clean_d = str(d or "").strip().lower().lstrip("*.")
        if clean_d:
            items.append(clean_d)
    for part in str(extra_block or "").split(","):
        p = part.strip()
        if p:
            items.append(p)
    return ",".join(dict.fromkeys(items))


def healthy_record_to_client_node(rec: HealthyProxyRecord) -> dict[str, Any]:
    """تبدیل HealthyProxyRecord به آیتم ساختاریافته لیست سرورهای تب کلاینت VPN."""
    uri = rec.working_uri or rec.revived_uri or rec.raw_uri
    return {
        "canonical_hash": rec.canonical_hash,
        "uri": uri,
        "protocol": rec.protocol,
        "remark": rec.remark or f"{rec.country_code or '--'}-{rec.protocol}",
        "server": f"{rec.server_host}:{rec.server_port}",
        "exit_ipv4": rec.exit_ipv4 or "",
        "country_code": (rec.country_code or "--").upper(),
        "country_name": rec.country_name or "",
        "colo": rec.colo or "",
        "kyc_timezone": rec.kyc_timezone or "",
        "scan_route": rec.scan_route or "Iran",
        "is_cdn": bool(rec.is_cdn),
        "cdn_type": rec.cdn_type or ("Cloudflare" if rec.is_cloudflare else "Direct"),
        "core_engine": rec.core_engine or "xray",
        "ping_ms": round(float(rec.ping_ms or 0.0), 1),
        "speed_kbps": rec.real_speed_kbps if rec.real_speed_kbps is not None else rec.speed_kbps,
        "clean_score": rec.clean_score,
        "clean_grade": rec.clean_grade or "",
        "is_clean_residential": bool(rec.is_clean_residential),
        "kyc_score": rec.kyc_score,
        "kyc_grade": rec.kyc_grade or "",
        "site_unlocks": rec.site_unlocks or "",
        "nat_type": rec.nat_type or "",
        "uptime_pct": rec.uptime_pct,
    }


def export_tun_admin_scripts(
    *,
    project_root: Path,
    output_dir: Path,
    cfg: VpnClientConfig,
    singbox_bin: Path,
    singbox_cfg_path: Path,
    xray_bin: Path | None = None,
    xray_cfg_path: Path | None = None,
) -> dict[str, str]:
    """تولید اسکریپت آماده اجرای Elevated TUN VPN برای ویندوز ۱۱ (.bat بدون نشت Xray) و لینوکس (.sh)."""
    client_dir = output_dir / "client"
    client_dir.mkdir(parents=True, exist_ok=True)

    bat_lines = [
        "@echo off",
        "setlocal",
        "title Xray Proxy Engine - Full-Device VPN (TUN Mode)",
        ":: Auto-elevate to Administrator on Windows 11 for Wintun TUN interface",
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        "  echo Requesting Administrator privileges for Full-Device VPN TUN...",
        '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
        "  exit /b",
        ")",
        f'cd /d "{project_root}"',
        'set "XRAY_PID="',
    ]
    if xray_bin is not None and xray_cfg_path is not None:
        ps_cmd = (
            f"$p = Start-Process -FilePath '{xray_bin}' -ArgumentList 'run','-c','{xray_cfg_path}' "
            "-WindowStyle Hidden -PassThru; Write-Output $p.Id"
        )
        bat_lines.append(f'for /f %%i in (\'powershell -NoProfile -Command "{ps_cmd}"\') do set "XRAY_PID=%%i"')
        bat_lines.append("timeout /t 1 /nobreak >nul")
    bat_lines.append(f'echo Starting Full-Device VPN TUN ({cfg.tun_interface})...')
    bat_lines.append(f'"{singbox_bin}" run -c "{singbox_cfg_path}"')
    if xray_bin is not None and xray_cfg_path is not None:
        bat_lines.append('if defined XRAY_PID taskkill /PID %XRAY_PID% /F >nul 2>&1')
    bat_lines.append("pause")

    bat_path = client_dir / "run_vpn_tun_admin.bat"
    atomic_write_lines(bat_path, bat_lines, fsync=False)

    sh_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'cd "{project_root}"',
        'if [ "$(id -u)" -ne 0 ]; then exec sudo "$0" "$@"; fi',
    ]
    if xray_bin is not None and xray_cfg_path is not None:
        sh_lines.append(f'"{xray_bin}" run -c "{xray_cfg_path}" &')
        sh_lines.append("XRAY_PID=$!")
        sh_lines.append('trap "kill $XRAY_PID 2>/dev/null || true" EXIT')
        sh_lines.append("sleep 1")
    sh_lines.append(f'exec "{singbox_bin}" run -c "{singbox_cfg_path}"')

    sh_path = client_dir / "run_vpn_tun_root.sh"
    atomic_write_lines(sh_path, sh_lines, fsync=False)
    try:
        os.chmod(sh_path, 0o755)
    except OSError:
        pass

    return {"tun_bat": str(bat_path), "tun_sh": str(sh_path)}
