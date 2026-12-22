"""Obfuscation Permutation Lab Catalog, Capability Inspector, Variant Generator & Outbound Mutator.

Extracted from utils/obfs_benchmark_engine.py; all symbols are re-exported there for backward compatibility.
"""
from __future__ import annotations

import itertools
from dataclasses import asdict, dataclass, field
from typing import Any

from cores.batch_builder import prepare_outbound_for_runtime
from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from parsers.registry import parse_uri
from utils import json_compat as orjson
from utils.platform_env import PlatformInfo, compute_obfs_lab_auto_instances, detect_platform

VALID_PERM_MODES: tuple[str, ...] = ("single", "pairwise", "smart_full", "cartesian")
DIMENSION_ORDER: tuple[str, ...] = ("fragment", "noise", "utls", "alpn", "sockopt", "mux")

DEFAULT_FRAGMENT_PACKETS: tuple[str, ...] = ("tlshello", "1-1", "1-2", "1-3")
DEFAULT_FRAGMENT_LENGTHS: tuple[str, ...] = ("5-15", "10-20", "20-50", "40-80", "100-200")
DEFAULT_FRAGMENT_INTERVALS: tuple[str, ...] = ("1-3", "1-5", "5-10", "10-20", "20-40")

DIMENSION_META: dict[str, dict[str, str]] = {
    "fragment": {
        "title_fa": "فرگمنت و تکه‌تکه‌سازی بسته (Fragment: packets · length · interval)",
        "short_fa": "فرگمنت",
        "none_id": "none",
    },
    "noise": {
        "title_fa": "نویز و استتار پکت (Noise / FinalMask)",
        "short_fa": "نویز",
        "none_id": "none",
    },
    "utls": {
        "title_fa": "اثرانگشت مرورگر (uTLS Fingerprint)",
        "short_fa": "uTLS",
        "none_id": "orig",
    },
    "alpn": {
        "title_fa": "مذاکره لایه کاربرد (ALPN)",
        "short_fa": "ALPN",
        "none_id": "orig",
    },
    "sockopt": {
        "title_fa": "تنظیمات کرنل سوکت (MSS / TFO / MPTCP / KeepAlive)",
        "short_fa": "سوکت/MSS",
        "none_id": "none",
    },
    "mux": {
        "title_fa": "مالتی‌پلکس اتصال (Mux.Cool)",
        "short_fa": "Mux",
        "none_id": "off",
    },
}


@dataclass(frozen=True, slots=True)
class ObfsOption:
    id: str
    dimension: str
    label_fa: str
    short_label: str
    description_fa: str
    cores: tuple[str, ...] = ("xray",)
    transports: tuple[str, ...] = ("tcp",)
    securities: tuple[str, ...] = ("tls", "reality", "none")
    allow_vision: bool = True
    is_default: bool = False
    spec: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "dimension": self.dimension,
            "label_fa": self.label_fa,
            "short_label": self.short_label,
            "description_fa": self.description_fa,
            "cores": list(self.cores),
            "transports": list(self.transports),
            "securities": list(self.securities),
            "is_default": self.is_default,
        }


OBFS_OPTIONS: tuple[ObfsOption, ...] = (
    # ---------------- FRAGMENT PRESETS ----------------
    ObfsOption(
        id="none",
        dimension="fragment",
        label_fa="بدون فرگمنت",
        short_label="No-Frag",
        description_fa="ارسال استاندارد بسته‌ها بدون تکه‌تکه‌سازی (مرجع Baseline)",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        is_default=True,
    ),
    ObfsOption(
        id="frag_tls_fast",
        dimension="fragment",
        label_fa="فرگمنت سریع TLS (tlshello · len=40-80 · int=1-5)",
        short_label="Frag:TLS(40-80/1-5)",
        description_fa="Xray FinalMask فرگمنت سریع روی ClientHello با حداقل افت سرعت (پیشنهادی ایران)",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "finalmask_tcp", "mask": {"type": "fragment", "settings": {"packets": "tlshello", "length": "40-80", "interval": "1-5"}}},
    ),
    ObfsOption(
        id="frag_tls_med",
        dimension="fragment",
        label_fa="فرگمنت متعادل TLS (tlshello · len=20-50 · int=5-10)",
        short_label="Frag:TLS(20-50/5-10)",
        description_fa="توازن بین عبور از DPI و حفظ سرعت دانلود بالا روی خطوط خانگی/موبایل",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "finalmask_tcp", "mask": {"type": "fragment", "settings": {"packets": "tlshello", "length": "20-50", "interval": "5-10"}}},
    ),
    ObfsOption(
        id="frag_tls_micro",
        dimension="fragment",
        label_fa="میکرو-فرگمنت SNI (tlshello · len=10-20 · int=10-20)",
        short_label="Frag:TLS(10-20/10-20)",
        description_fa="Xray FinalMask تکه‌تکه‌سازی ریز ClientHello برای عبور از DPI حساس به SNI",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "finalmask_tcp", "mask": {"type": "fragment", "settings": {"packets": "tlshello", "length": "10-20", "interval": "10-20"}}},
    ),
    ObfsOption(
        id="frag_tls_tiny",
        dimension="fragment",
        label_fa="فرگمنت خیلی ریز (tlshello · len=5-15 · int=1-3)",
        short_label="Frag:TLS(5-15/1-3)",
        description_fa="اسپلیت فوق‌ریز ClientHello با تاخیر کوتاه برای فیلترینگ بسیار سخت",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "finalmask_tcp", "mask": {"type": "fragment", "settings": {"packets": "tlshello", "length": "5-15", "interval": "1-3"}}},
    ),
    ObfsOption(
        id="frag_1_3_med",
        dimension="fragment",
        label_fa="فرگمنت ۳ پکت اول TCP (1-3 · len=10-30 · int=5-15)",
        short_label="Frag:1-3(10-30/5-15)",
        description_fa="تکه‌تکه‌سازی ۳ پکت ابتدایی TCP (مناسب TLS، REALITY و پروتکل‌های بدون TLS)",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality", "none"),
        spec={"kind": "finalmask_tcp", "mask": {"type": "fragment", "settings": {"packets": "1-3", "length": "10-30", "interval": "5-15"}}},
    ),
    ObfsOption(
        id="frag_1_1_strict",
        dimension="fragment",
        label_fa="فرگمنت پکت اول (1-1 · len=10-20 · int=10-20)",
        short_label="Frag:1-1(10-20/10-20)",
        description_fa="اسپلیت دقیق اولین بسته TCP (سازگار با REALITY و فایروال‌های دولتی)",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality", "none"),
        spec={"kind": "finalmask_tcp", "mask": {"type": "fragment", "settings": {"packets": "1-1", "length": "10-20", "interval": "10-20"}}},
    ),
    ObfsOption(
        id="frag_freedom_tls",
        dimension="fragment",
        label_fa="فرگمنت کلاسیک Dialer Freedom (tlshello · len=20-50 · int=2-8)",
        short_label="Frag:Freedom(20-50/2-8)",
        description_fa="تکه‌تکه‌سازی از طریق dialerProxy -> freedom outbound (مقایسه با FinalMask جدید)",
        cores=("xray",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "freedom_fragment", "fragment": {"packets": "tlshello", "length": "20-50", "interval": "2-8"}},
    ),
    ObfsOption(
        id="sb_tls_frag",
        dimension="fragment",
        label_fa="sing-box فرگمنت بومی TLS",
        short_label="SB:TLS-Frag",
        description_fa="تکه‌تکه‌سازی بومی TLS در sing-box 1.12+ (tls.fragment=true)",
        cores=("singbox",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "sb_tls_fragment", "fragment": True, "record_fragment": False},
    ),
    ObfsOption(
        id="sb_record_frag",
        dimension="fragment",
        label_fa="sing-box فرگمنت رکورد TLS",
        short_label="SB:Rec-Frag",
        description_fa="تقسیم ClientHello به چند رکورد TLS در sing-box (tls.record_fragment=true)",
        cores=("singbox",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "sb_tls_fragment", "fragment": False, "record_fragment": True},
    ),
    ObfsOption(
        id="sb_both_frag",
        dimension="fragment",
        label_fa="sing-box ترکیب TLS + Record Fragment",
        short_label="SB:Dual-Frag",
        description_fa="ترکیب هم‌زمان فرگمنت بسته TCP و فرگمنت رکورد TLS در sing-box",
        cores=("singbox",),
        transports=("tcp",),
        securities=("tls", "reality"),
        spec={"kind": "sb_tls_fragment", "fragment": True, "record_fragment": True},
    ),

    # ---------------- NOISE ----------------
    ObfsOption(
        id="none",
        dimension="noise",
        label_fa="بدون نویز",
        short_label="No-Noise",
        description_fa="بدون تزریق بسته نویز پیش از هندشیک",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        is_default=True,
    ),
    ObfsOption(
        id="noise_udp_light",
        dimension="noise",
        label_fa="نویز سبک UDP FinalMask (10-40B · 3-10ms)",
        short_label="Noise:UDP-Light",
        description_fa="تزریق ۱ بسته نویز تصادفی ۱۰ تا ۴۰ بایتی پیش از هندشیک UDP (کم‌سربار)",
        cores=("xray",),
        transports=("udp",),
        spec={"kind": "finalmask_udp", "mask": {"type": "noise", "settings": {"noise": [{"rand": "10-40", "delay": "3-10"}]}}},
    ),
    ObfsOption(
        id="noise_udp_heavy",
        dimension="noise",
        label_fa="نویز سنگین ۲پکتی UDP FinalMask",
        short_label="Noise:UDP-Heavy",
        description_fa="تزریق ۲ بسته نویز متوالی با طول‌های متغیر برای گمراه‌سازی DPI روی UDP",
        cores=("xray",),
        transports=("udp",),
        spec={"kind": "finalmask_udp", "mask": {"type": "noise", "settings": {"noise": [{"rand": "15-50", "delay": "5-12"}, {"rand": "20-80", "delay": "3-8"}]}}},
    ),
    ObfsOption(
        id="noise_udp_str",
        dimension="noise",
        label_fa="نویز ترکیبی الگو+رندوم UDP",
        short_label="Noise:UDP-Hybrid",
        description_fa="تزریق پیشوند شبه‌پروتکل همراه با پکت تصادفی روی لایه UDP FinalMask",
        cores=("xray",),
        transports=("udp",),
        spec={"kind": "finalmask_udp", "mask": {"type": "noise", "settings": {"noise": [{"str": "STUN", "delay": "2-6"}, {"rand": "12-36", "delay": "4-10"}]}}},
    ),
    ObfsOption(
        id="noise_freedom_pre",
        dimension="noise",
        label_fa="نویز Dialer Freedom (تزریق پیش‌اتصال 10-30B)",
        short_label="Noise:Freedom",
        description_fa="تزریق پکت نویز روی freedom dialerProxy (قابل ترکیب با فرگمنت در Xray)",
        cores=("xray",),
        transports=("tcp", "udp"),
        spec={"kind": "freedom_noise", "noises": [{"type": "rand", "packet": "10-30", "delay": "5-10", "applyTo": "ip"}]},
    ),

    # ---------------- uTLS FINGERPRINT ----------------
    ObfsOption(
        id="orig",
        dimension="utls",
        label_fa="اثرانگشت اصلی لینک",
        short_label="uTLS:Orig",
        description_fa="حفظ اثرانگشت TLS تعریف‌شده در خود لینک پراکسی",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        securities=("tls", "reality"),
        is_default=True,
    ),
    ObfsOption(
        id="chrome",
        dimension="utls",
        label_fa="اثرانگشت Chrome",
        short_label="uTLS:Chrome",
        description_fa="شبیه‌سازی کامل TLS ClientHello مرورگر گوگل کروم",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        securities=("tls", "reality"),
        spec={"fp": "chrome"},
    ),
    ObfsOption(
        id="firefox",
        dimension="utls",
        label_fa="اثرانگشت Firefox",
        short_label="uTLS:Firefox",
        description_fa="شبیه‌سازی ClientHello فایرفاکس (مؤثر در عبور از فیلترهای JA3/JA4 کروم)",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        securities=("tls", "reality"),
        spec={"fp": "firefox"},
    ),
    ObfsOption(
        id="safari",
        dimension="utls",
        label_fa="اثرانگشت Safari",
        short_label="uTLS:Safari",
        description_fa="شبیه‌سازی ClientHello سافاری macOS/iOS",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        securities=("tls", "reality"),
        spec={"fp": "safari"},
    ),
    ObfsOption(
        id="ios",
        dimension="utls",
        label_fa="اثرانگشت iOS",
        short_label="uTLS:iOS",
        description_fa="شبیه‌سازی ClientHello اپلیکیشن‌های بومی iOS",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        securities=("tls", "reality"),
        spec={"fp": "ios"},
    ),
    ObfsOption(
        id="randomized",
        dimension="utls",
        label_fa="اثرانگشت تصادفی (Randomized)",
        short_label="uTLS:Rand",
        description_fa="تصادفی‌سازی افزونه‌های ClientHello ضد شناسایی JA3/JA4",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        securities=("tls", "reality"),
        spec={"fp": "randomized"},
    ),

    # ---------------- ALPN ----------------
    ObfsOption(
        id="orig",
        dimension="alpn",
        label_fa="ALPN اصلی لینک",
        short_label="ALPN:Orig",
        description_fa="حفظ تنظیم ALPN موجود در کانفیگ اصلی",
        cores=("xray", "singbox"),
        transports=("tcp",),
        securities=("tls",),
        is_default=True,
    ),
    ObfsOption(
        id="h2_h1",
        dimension="alpn",
        label_fa="ALPN دوگانه (h2, http/1.1)",
        short_label="ALPN:h2+h1",
        description_fa="اولویت HTTP/2 با امکان افت خودکار به HTTP/1.1",
        cores=("xray", "singbox"),
        transports=("tcp",),
        securities=("tls",),
        spec={"alpn": ["h2", "http/1.1"]},
    ),
    ObfsOption(
        id="h1_only",
        dimension="alpn",
        label_fa="فقط HTTP/1.1 (ضد تراتلینگ h2)",
        short_label="ALPN:h1",
        description_fa="اجبار مذاکره HTTP/1.1 — بسیار مؤثر در برابر تراتلینگ DPI روی WebSocket/h2",
        cores=("xray", "singbox"),
        transports=("tcp",),
        securities=("tls",),
        spec={"alpn": ["http/1.1"]},
    ),
    ObfsOption(
        id="h2_only",
        dimension="alpn",
        label_fa="فقط HTTP/2 (h2)",
        short_label="ALPN:h2",
        description_fa="اجبار مذاکره HTTP/2 خالص",
        cores=("xray", "singbox"),
        transports=("tcp",),
        securities=("tls",),
        spec={"alpn": ["h2"]},
    ),

    # ---------------- SOCKOPT / KERNEL ----------------
    ObfsOption(
        id="none",
        dimension="sockopt",
        label_fa="سوکت پیش‌فرض سیستم",
        short_label="Sock:Def",
        description_fa="تنظیمات استاندارد TCP سیستم‌عامل",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        is_default=True,
    ),
    ObfsOption(
        id="mss_536",
        dimension="sockopt",
        label_fa="کاهش MSS کرنل به 536 بایت",
        short_label="MSS:536",
        description_fa="شکستن خودکار سگمنت‌های TCP در لایه کرنل (بدون نیاز به فرگمنت اپلیکیشن)",
        cores=("xray",),
        transports=("tcp",),
        spec={"sockopt": {"tcpMaxSeg": 536}},
    ),
    ObfsOption(
        id="mss_1200",
        dimension="sockopt",
        label_fa="بهینه‌سازی MSS روی 1200 بایت",
        short_label="MSS:1200",
        description_fa="جلوگیری از Blackhole MTU در خطوط PPPoE، موبایل و CGNAT",
        cores=("xray",),
        transports=("tcp",),
        spec={"sockopt": {"tcpMaxSeg": 1200}},
    ),
    ObfsOption(
        id="tfo",
        dimension="sockopt",
        label_fa="TCP Fast Open (TFO)",
        short_label="Sock:TFO",
        description_fa="کاهش تاخیر هندشیک TCP در اتصالات متوالی",
        cores=("xray", "singbox"),
        transports=("tcp",),
        spec={"sockopt": {"tcpFastOpen": True}, "sb_tfo": True},
    ),
    ObfsOption(
        id="mptcp",
        dimension="sockopt",
        label_fa="Multipath TCP (MPTCP)",
        short_label="Sock:MPTCP",
        description_fa="ارسال از طریق Multipath TCP در صورت پشتیبانی کرنل",
        cores=("xray",),
        transports=("tcp",),
        spec={"sockopt": {"tcpMptcp": True}},
    ),
    ObfsOption(
        id="keepalive_15",
        dimension="sockopt",
        label_fa="KeepAlive سریع (15s)",
        short_label="Sock:KA15",
        description_fa="جلوگیری از قطع ناگهانی اتصالات طولانی توسط NAT اپراتور",
        cores=("xray",),
        transports=("tcp",),
        spec={"sockopt": {"tcpKeepAliveInterval": 15}},
    ),

    # ---------------- MUX ----------------
    ObfsOption(
        id="off",
        dimension="mux",
        label_fa="بدون مالتی‌پلکس (Mux خاموش)",
        short_label="Mux:Off",
        description_fa="هر اتصال مستقل (کمترین سربار برای دانلود فایل بزرگ)",
        cores=("xray", "singbox"),
        transports=("tcp", "udp"),
        is_default=True,
    ),
    ObfsOption(
        id="mux_4",
        dimension="mux",
        label_fa="Mux متعادل (concurrency=4)",
        short_label="Mux:4",
        description_fa="تجمیع چند درخواست روی یک تونل پایدار برای کاهش هزینه هندشیک TLS",
        cores=("xray", "singbox"),
        transports=("tcp",),
        allow_vision=False,
        spec={"mux": {"enabled": True, "concurrency": 4, "xudpConcurrency": 8}, "sb_mux": {"enabled": True, "protocol": "smux", "max_connections": 4}},
    ),
    ObfsOption(
        id="mux_8",
        dimension="mux",
        label_fa="Mux پرظرفیت (concurrency=8)",
        short_label="Mux:8",
        description_fa="مالتی‌پلکس تهاجمی ۸ استریم هم‌زمان روی تونل واحد",
        cores=("xray", "singbox"),
        transports=("tcp",),
        allow_vision=False,
        spec={"mux": {"enabled": True, "concurrency": 8, "xudpConcurrency": 16}, "sb_mux": {"enabled": True, "protocol": "smux", "max_connections": 8}},
    ),
)

_OPTION_LOOKUP: dict[tuple[str, str], ObfsOption] = {(o.dimension, o.id): o for o in OBFS_OPTIONS}


def _sanitize_range_token(raw: str, *, allow_packets: bool = False) -> str:
    s = str(raw or "").strip().lower()
    if not s:
        return ""
    if allow_packets:
        if s == "tlshello":
            return "tlshello"
    parts = s.split("-")
    if len(parts) == 1 and parts[0].isdigit():
        v = int(parts[0])
        return str(v) if 0 <= v <= 16384 else ""
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        a, b = int(parts[0]), int(parts[1])
        if 0 <= a <= b <= 16384:
            return f"{a}-{b}"
    return ""


def _parse_grid_tokens(raw: Any, *, allow_packets: bool = False) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [x.strip() for x in raw.replace("،", ",").split(",") if x.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(x).strip() for x in raw if str(x).strip()]
    else:
        return []
    out: list[str] = []
    for it in items:
        clean = _sanitize_range_token(it, allow_packets=allow_packets)
        if clean and clean not in out:
            out.append(clean)
    return out


def make_custom_frag_id(packets: str, length: str, interval: str, *, engine_kind: str = "finalmask") -> str:
    prefix = "grid_fm" if engine_kind != "freedom" else "grid_fr"
    return f"{prefix}|{packets}|{length}|{interval}"


def parse_custom_frag_id(frag_id: str) -> dict[str, str] | None:
    if not frag_id or not (frag_id.startswith("grid_fm|") or frag_id.startswith("grid_fr|")):
        return None
    parts = frag_id.split("|")
    if len(parts) != 4:
        return None
    return {
        "kind": "freedom_fragment" if parts[0] == "grid_fr" else "finalmask_tcp",
        "packets": parts[1],
        "length": parts[2],
        "interval": parts[3],
    }


def _describe_fragment_id(frag_id: str) -> tuple[str, str]:
    parsed = parse_custom_frag_id(frag_id)
    if parsed is not None:
        short = f"Frag:{parsed['packets']}({parsed['length']}/{parsed['interval']}ms)"
        full = f"فرگمنت گرید ({parsed['packets']} · len={parsed['length']}B · int={parsed['interval']}ms)"
        return short, full
    opt = _OPTION_LOOKUP.get(("fragment", frag_id))
    if opt is not None:
        return opt.short_label, opt.label_fa
    return f"Frag:{frag_id}", frag_id


def _detect_is_vision(outbound: dict[str, Any]) -> bool:
    try:
        vnext = (outbound.get("settings") or {}).get("vnext")
        if isinstance(vnext, list):
            for vn in vnext:
                for u in (vn.get("users") or []):
                    if "vision" in str(u.get("flow") or "").lower():
                        return True
        if "vision" in str(outbound.get("flow") or "").lower():
            return True
    except Exception:
        pass
    return False


def _detect_network_name(record: ProxyRecord, outbound: dict[str, Any]) -> str:
    if record.core_engine == CoreEngine.XRAY:
        ss = outbound.get("streamSettings")
        if isinstance(ss, dict) and ss.get("network"):
            return str(ss["network"]).lower()
    else:
        tr = outbound.get("transport")
        if isinstance(tr, dict) and tr.get("type"):
            return str(tr["type"]).lower()
    return record.transport_layer.value


def inspect_proxy_capabilities(uri: str, *, enable_dual_core: bool = True) -> dict[str, Any]:
    """پارس لینک پراکسی و استخراج دقیق قابلیت‌ها و روش‌های مخفی‌سازی سازگار با آن."""
    record, outbound = parse_uri(uri, enable_dual_core=enable_dual_core)
    core_s = record.core_engine.value
    trans_s = record.transport_layer.value
    sec_s = (record.security or "none").lower()
    if sec_s not in {"tls", "reality", "none"}:
        sec_s = "tls" if "tls" in sec_s else "none"
    is_vision = _detect_is_vision(outbound)
    net_name = _detect_network_name(record, outbound)
    allow_mux_proto = record.protocol in {"vless", "vmess", "trojan", "shadowsocks"} and (not is_vision) and (net_name != "xhttp")
    supports_frag_grid = (core_s == "xray") and (trans_s == "tcp")

    applicable: dict[str, list[dict[str, Any]]] = {}
    for dim in DIMENSION_ORDER:
        opts: list[dict[str, Any]] = []
        for opt in OBFS_OPTIONS:
            if opt.dimension != dim:
                continue
            if opt.is_default:
                opts.append(opt.to_dict())
                continue
            if core_s not in opt.cores:
                continue
            if trans_s not in opt.transports:
                continue
            if sec_s not in opt.securities:
                continue
            if is_vision and not opt.allow_vision:
                continue
            if dim == "mux" and not allow_mux_proto:
                continue
            opts.append(opt.to_dict())
        applicable[dim] = opts

    return {
        "ok": True,
        "proxy": {
            "uri": uri.strip(),
            "protocol": record.protocol,
            "core_engine": core_s,
            "transport_layer": trans_s,
            "network": net_name,
            "security": sec_s,
            "is_vision": is_vision,
            "supports_frag_grid": supports_frag_grid,
            "server_host": record.server_host,
            "server_port": record.server_port,
            "sni": record.sni or "",
            "remark": record.remark or f"{record.protocol}-{record.server_host}",
            "canonical_hash": record.canonical_hash,
        },
        "applicable_dimensions": applicable,
        "dimension_meta": DIMENSION_META,
        "fragment_grid_defaults": {
            "packets": list(DEFAULT_FRAGMENT_PACKETS) if sec_s in {"tls", "reality"} else ["1-1", "1-2", "1-3"],
            "lengths": list(DEFAULT_FRAGMENT_LENGTHS),
            "intervals": list(DEFAULT_FRAGMENT_INTERVALS),
        },
    }


def resolve_obfs_core_control(
    settings: dict[str, Any] | None = None,
    *,
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    """
    منبع واحد (Single Source of Truth) برای تعیین تعداد هسته‌های جداگانه هم‌زمان آزمایشگاه مخفی‌سازی
    مستقیماً از تنظیمات تب AutoTuner (`enable_auto_tune`, `auto_tune_profile`, `obfs_lab_instances`):
    - اگر AutoTuner در حالت خودکار باشد -> محاسبه هوشمند از شرایط سخت‌افزاری + پروفایل
    - اگر AutoTuner در حالت دستی باشد -> دقیقاً عدد دستی `obfs_lab_instances` از تب AutoTuner
    """
    s = settings or {}
    plat = platform_info or detect_platform("auto")
    auto_enabled = bool(s.get("enable_auto_tune", True))
    profile = str(s.get("auto_tune_profile") or "balanced").strip().lower()
    if profile not in {"balanced", "turbo", "overdrive"}:
        profile = "balanced"
    at_interval = max(0.5, min(30.0, float(s.get("auto_tune_interval") or 2.0)))

    auto_init, auto_min, auto_max, auto_reason = compute_obfs_lab_auto_instances(plat, profile=profile)
    if auto_enabled:
        return {
            "mode": "auto",
            "enable_auto_tune": True,
            "profile": profile,
            "interval_sec": at_interval,
            "resolved_instances": auto_init,
            "min_instances": auto_min,
            "max_instances": auto_max,
            "reason_fa": f"خودکار (AutoTuner · {auto_reason})",
        }

    raw_manual = s.get("obfs_lab_instances")
    try:
        manual_n = int(raw_manual) if raw_manual not in (None, "") else auto_init
    except (TypeError, ValueError):
        manual_n = auto_init
    hard_cap = 8 if plat.is_android else 16
    manual_n = max(1, min(hard_cap, manual_n))
    return {
        "mode": "manual",
        "enable_auto_tune": False,
        "profile": profile,
        "interval_sec": at_interval,
        "resolved_instances": manual_n,
        "min_instances": manual_n,
        "max_instances": manual_n,
        "reason_fa": f"دستی از تب AutoTuner ({manual_n} هسته جداگانه ثابت)",
    }


def get_obfs_catalog(settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """برگرداندن کاتالوگ کامل روش‌های بومی مخفی‌سازی، گرید فرگمنت و وضعیت AutoTuner."""
    by_dim: dict[str, list[dict[str, Any]]] = {d: [] for d in DIMENSION_ORDER}
    for opt in OBFS_OPTIONS:
        by_dim[opt.dimension].append(opt.to_dict())
    return {
        "dimensions": DIMENSION_ORDER,
        "dimension_meta": DIMENSION_META,
        "options_by_dimension": by_dim,
        "fragment_grid_defaults": {
            "packets": list(DEFAULT_FRAGMENT_PACKETS),
            "lengths": list(DEFAULT_FRAGMENT_LENGTHS),
            "intervals": list(DEFAULT_FRAGMENT_INTERVALS),
        },
        "core_control": resolve_obfs_core_control(settings),
        "modes": [
            {"id": "single", "label_fa": "تک‌روش‌ها (Single)", "desc_fa": "تست Baseline + هر روش مخفی‌سازی (و هر حالت گرید فرگمنت) به‌صورت جداگانه"},
            {"id": "pairwise", "label_fa": "تک‌روش + ترکیب‌های ۲تایی (Pairwise)", "desc_fa": "همه تک‌روش‌ها + تمام جفت‌های ۲تایی بین ابعاد مختلف"},
            {"id": "smart_full", "label_fa": "هوشمند کامل (تک + ۲تایی + ۳تایی)", "desc_fa": "تک‌روش‌ها + همه ترکیب‌های ۲تایی و ۳تایی مؤثر (پیشنهادی)"},
            {"id": "cartesian", "label_fa": "جایگشت کامل دکارتی (All Permutations)", "desc_fa": "تمامی ترکیبات ممکن از همه روش‌ها و مقادیر انتخاب‌شده"},
        ],
    }


@dataclass(slots=True)
class ObfsPermutationVariant:
    variant_id: str
    label: str
    is_baseline: bool
    applied_methods: dict[str, str]
    tags: list[str]
    method_count: int
    fragment_packets: str = ""
    fragment_length: str = ""
    fragment_interval: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_frag_triplet(frag_id: str) -> tuple[str, str, str]:
    g = parse_custom_frag_id(frag_id)
    if g is not None:
        return g["packets"], g["length"], g["interval"]
    opt = _OPTION_LOOKUP.get(("fragment", frag_id))
    if opt is not None:
        if opt.spec.get("kind") == "finalmask_tcp":
            st = (opt.spec.get("mask") or {}).get("settings") or {}
            return str(st.get("packets") or ""), str(st.get("length") or ""), str(st.get("interval") or "")
        if opt.spec.get("kind") == "freedom_fragment":
            st = opt.spec.get("fragment") or {}
            return str(st.get("packets") or ""), str(st.get("length") or ""), str(st.get("interval") or "")
    return "", "", ""


def _build_variant_from_combo(combo: dict[str, str]) -> ObfsPermutationVariant:
    normalized: dict[str, str] = {}
    tags: list[str] = []
    parts_id: list[str] = []
    for dim in DIMENSION_ORDER:
        none_id = DIMENSION_META[dim]["none_id"]
        val = str(combo.get(dim) or none_id)
        normalized[dim] = val
        if val != none_id:
            if dim == "fragment":
                short_lbl, _ = _describe_fragment_id(val)
                tags.append(short_lbl)
                safe_id = val.replace("|", "_").replace("-", "t")
                parts_id.append(f"frag_{safe_id}")
            else:
                opt = _OPTION_LOOKUP.get((dim, val))
                tags.append(opt.short_label if opt else f"{dim}:{val}")
                parts_id.append(f"{dim}_{val}")
    is_base = len(parts_id) == 0
    vid = "baseline" if is_base else "__".join(parts_id)
    lbl = "Baseline (بدون مخفی‌سازی)" if is_base else " + ".join(tags)
    fpkt, flen, fint = _extract_frag_triplet(normalized.get("fragment", "none"))
    return ObfsPermutationVariant(
        variant_id=vid,
        label=lbl,
        is_baseline=is_base,
        applied_methods=normalized,
        tags=["Baseline"] if is_base else tags,
        method_count=len(parts_id),
        fragment_packets=fpkt,
        fragment_length=flen,
        fragment_interval=fint,
    )


def generate_obfs_permutations(
    uri: str,
    *,
    mode: str = "smart_full",
    selected_dimensions: dict[str, list[str]] | None = None,
    fragment_packets: list[str] | str | None = None,
    fragment_lengths: list[str] | str | None = None,
    fragment_intervals: list[str] | str | None = None,
    fragment_engine: str = "finalmask",
    max_permutations: int = 80,
    enable_dual_core: bool = True,
) -> tuple[dict[str, Any], list[ObfsPermutationVariant]]:
    """
    تولید فهرست دقیق و بدون تکرار جایگشت‌های روش‌های مخفی‌سازی متناسب با پروتکل و هسته پراکسی:
    - پشتیبانی کامل از گرید پارامتریک Fragment (`packets × length × interval`) کنار سایر ابعاد مخفی‌سازی!
    - همیشه `baseline` به عنوان اولین حالت قرار می‌گیرد.
    - حالت‌های `single`, `pairwise`, `smart_full`, `cartesian` را دقیق پشتیبانی می‌کند.
    """
    eff_mode = (mode or "smart_full").strip().lower()
    if eff_mode not in VALID_PERM_MODES:
        eff_mode = "smart_full"
    cap = max(1, min(500, int(max_permutations or 80)))

    caps = inspect_proxy_capabilities(uri, enable_dual_core=enable_dual_core)
    app_dims = caps["applicable_dimensions"]
    pr_meta = caps["proxy"]

    # ساخت گزینه‌های گرید Fragment (packets × length × interval) اگر کاربر ارسال کرده باشد
    grid_frag_ids: list[str] = []
    if pr_meta.get("supports_frag_grid"):
        pkts = _parse_grid_tokens(fragment_packets, allow_packets=True)
        lens = _parse_grid_tokens(fragment_lengths, allow_packets=False)
        ints = _parse_grid_tokens(fragment_intervals, allow_packets=False)
        if pkts or lens or ints:
            if pr_meta.get("security") not in {"tls", "reality"}:
                pkts = [p for p in pkts if p != "tlshello"]
            eff_pkts = pkts or (["tlshello"] if pr_meta.get("security") in {"tls", "reality"} else ["1-3"])
            eff_lens = lens or ["10-20", "40-80"]
            eff_ints = ints or ["1-5", "10-20"]
            for p_v in eff_pkts:
                for l_v in eff_lens:
                    for i_v in eff_ints:
                        grid_frag_ids.append(make_custom_frag_id(p_v, l_v, i_v, engine_kind=fragment_engine))

    active_by_dim: dict[str, list[str]] = {}
    for dim in DIMENSION_ORDER:
        none_id = DIMENSION_META[dim]["none_id"]
        valid_ids = [o["id"] for o in app_dims.get(dim, []) if o["id"] != none_id]
        if dim == "fragment" and grid_frag_ids:
            # ترکیب گزینه‌های گرید (در اولویت) + هر پریست فرگمنت که کاربر صریح انتخاب کرده باشد
            extra_presets: list[str] = []
            if selected_dimensions and isinstance(selected_dimensions.get("fragment"), list):
                wanted_f = {str(x).strip() for x in selected_dimensions["fragment"] if str(x).strip()}
                extra_presets = [x for x in valid_ids if x in wanted_f]
            active_by_dim[dim] = list(dict.fromkeys([*grid_frag_ids, *extra_presets]))
            continue

        if selected_dimensions is not None:
            if dim not in selected_dimensions:
                active_by_dim[dim] = []
                continue
            wanted = {str(x).strip() for x in (selected_dimensions.get(dim) or []) if str(x).strip()}
            active_by_dim[dim] = [x for x in valid_ids if x in wanted]
        else:
            if eff_mode == "cartesian":
                active_by_dim[dim] = valid_ids[:3]
            else:
                active_by_dim[dim] = valid_ids

    base_combo = {d: DIMENSION_META[d]["none_id"] for d in DIMENSION_ORDER}
    variants: list[ObfsPermutationVariant] = []
    seen_ids: set[str] = set()

    def _add(c: dict[str, str]) -> bool:
        if len(variants) >= cap:
            return False
        v = _build_variant_from_combo(c)
        if v.variant_id in seen_ids:
            return False
        seen_ids.add(v.variant_id)
        variants.append(v)
        return True

    # 1) همیشه Baseline اول
    _add(base_combo)

    # 2) همه تک‌روش‌ها (Single methods + همه خانه‌های گرید Fragment)
    non_empty_dims = [d for d in DIMENSION_ORDER if active_by_dim.get(d)]
    for dim in non_empty_dims:
        for opt_id in active_by_dim[dim]:
            c = dict(base_combo)
            c[dim] = opt_id
            _add(c)

    if eff_mode == "single":
        return caps, variants

    # 3) ترکیب‌های ۲تایی (Pairwise) بین ابعاد مختلف
    if eff_mode in {"pairwise", "smart_full"}:
        for d1, d2 in itertools.combinations(non_empty_dims, 2):
            for v1 in active_by_dim[d1]:
                for v2 in active_by_dim[d2]:
                    if len(variants) >= cap:
                        break
                    c = dict(base_combo)
                    c[d1] = v1
                    c[d2] = v2
                    _add(c)

    # 4) ترکیب‌های ۳تایی هوشمند (در حالت smart_full)
    if eff_mode == "smart_full" and len(non_empty_dims) >= 3 and len(variants) < cap:
        for d1, d2, d3 in itertools.combinations(non_empty_dims, 3):
            for v1 in active_by_dim[d1][:3]:
                for v2 in active_by_dim[d2][:2]:
                    for v3 in active_by_dim[d3][:2]:
                        if len(variants) >= cap:
                            break
                        c = dict(base_combo)
                        c[d1] = v1
                        c[d2] = v2
                        c[d3] = v3
                        _add(c)

    # 5) جایگشت کامل دکارتی (All Cartesian Permutations)
    if eff_mode == "cartesian":
        full_choices: list[tuple[str, list[str]]] = []
        for dim in non_empty_dims:
            none_id = DIMENSION_META[dim]["none_id"]
            full_choices.append((dim, [none_id, *active_by_dim[dim]]))
        if full_choices:
            dim_names = [x[0] for x in full_choices]
            for prod in itertools.product(*(x[1] for x in full_choices)):
                if len(variants) >= cap:
                    break
                c = dict(base_combo)
                for dn, dv in zip(dim_names, prod):
                    c[dn] = dv
                _add(c)

    return caps, variants


def apply_obfs_variant_to_outbound(
    record: ProxyRecord,
    base_outbound: dict[str, Any],
    variant: ObfsPermutationVariant,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    اعمال غیرمخرب یک جایگشت مخفی‌سازی (پریست یا گرید packets×length×interval) روی Outbound پایه.
    خروجی: `(mutated_outbound, extra_dialer_outbounds)`
    """
    ob = orjson.loads(orjson.dumps(base_outbound))
    extra_outbounds: list[dict[str, Any]] = []
    methods = variant.applied_methods

    frag_id = methods.get("fragment", "none")
    noise_id = methods.get("noise", "none")
    utls_id = methods.get("utls", "orig")
    alpn_id = methods.get("alpn", "orig")
    sock_id = methods.get("sockopt", "none")
    mux_id = methods.get("mux", "off")

    custom_frag = parse_custom_frag_id(frag_id)
    frag_opt = None if custom_frag is not None else _OPTION_LOOKUP.get(("fragment", frag_id))
    noise_opt = _OPTION_LOOKUP.get(("noise", noise_id))
    utls_opt = _OPTION_LOOKUP.get(("utls", utls_id))
    alpn_opt = _OPTION_LOOKUP.get(("alpn", alpn_id))
    sock_opt = _OPTION_LOOKUP.get(("sockopt", sock_id))
    mux_opt = _OPTION_LOOKUP.get(("mux", mux_id))

    if record.core_engine == CoreEngine.XRAY:
        fm_tcp = None
        if custom_frag is not None and custom_frag["kind"] == "finalmask_tcp":
            fm_tcp = {
                "type": "fragment",
                "settings": {
                    "packets": custom_frag["packets"],
                    "length": custom_frag["length"],
                    "interval": custom_frag["interval"],
                },
            }
        elif frag_opt and frag_opt.spec.get("kind") == "finalmask_tcp":
            fm_tcp = frag_opt.spec["mask"]

        fm_udp = None
        if noise_opt and noise_opt.spec.get("kind") == "finalmask_udp":
            fm_udp = noise_opt.spec["mask"]

        fp_ov = str(utls_opt.spec["fp"]) if (utls_opt and "fp" in utls_opt.spec) else None
        alpn_ov = ",".join(alpn_opt.spec["alpn"]) if (alpn_opt and "alpn" in alpn_opt.spec) else None

        ob = prepare_outbound_for_runtime(
            record,
            ob,
            finalmask_tcp=fm_tcp,
            finalmask_udp=fm_udp,
            utls_fp_override=fp_ov,
            alpn_override=alpn_ov,
            inplace=True,
        )

        # Freedom dialerProxy (fragment کلاسیک و/یا noises)
        freedom_settings: dict[str, Any] = {}
        if custom_frag is not None and custom_frag["kind"] == "freedom_fragment":
            freedom_settings["fragment"] = {
                "packets": custom_frag["packets"],
                "length": custom_frag["length"],
                "interval": custom_frag["interval"],
            }
        elif frag_opt and frag_opt.spec.get("kind") == "freedom_fragment":
            freedom_settings["fragment"] = dict(frag_opt.spec["fragment"])
        if noise_opt and noise_opt.spec.get("kind") == "freedom_noise":
            freedom_settings["noises"] = [dict(x) for x in noise_opt.spec["noises"]]
        if freedom_settings:
            dial_tag = f"obfs_dial_{variant.variant_id[:20]}"
            extra_outbounds.append({"tag": dial_tag, "protocol": "freedom", "settings": freedom_settings})
            stream = ob.setdefault("streamSettings", {})
            sockopt = stream.setdefault("sockopt", {})
            sockopt["dialerProxy"] = dial_tag

        # Kernel Sockopt
        if sock_opt and "sockopt" in sock_opt.spec:
            stream = ob.setdefault("streamSettings", {})
            sockopt = stream.setdefault("sockopt", {})
            for k, v in sock_opt.spec["sockopt"].items():
                sockopt[k] = v

        # Mux.Cool
        if mux_opt and "mux" in mux_opt.spec:
            ob["mux"] = dict(mux_opt.spec["mux"])
        else:
            ob.pop("mux", None)
    else:
        fp_ov = str(utls_opt.spec["fp"]) if (utls_opt and "fp" in utls_opt.spec) else None
        alpn_ov = ",".join(alpn_opt.spec["alpn"]) if (alpn_opt and "alpn" in alpn_opt.spec) else None
        ob = prepare_outbound_for_runtime(
            record,
            ob,
            utls_fp_override=fp_ov,
            alpn_override=alpn_ov,
            inplace=True,
        )
        if frag_opt and frag_opt.spec.get("kind") == "sb_tls_fragment":
            tls_cfg = ob.get("tls")
            if isinstance(tls_cfg, dict) and tls_cfg.get("enabled"):
                if frag_opt.spec.get("fragment"):
                    tls_cfg["fragment"] = True
                    tls_cfg["fragment_fallback_delay"] = "500ms"
                if frag_opt.spec.get("record_fragment"):
                    tls_cfg["record_fragment"] = True
        if sock_opt and sock_opt.spec.get("sb_tfo"):
            ob["tcp_fast_open"] = True
        if mux_opt and "sb_mux" in mux_opt.spec:
            ob["multiplex"] = dict(mux_opt.spec["sb_mux"])
        else:
            ob.pop("multiplex", None)

    return ob, extra_outbounds


def build_variant_client_config(
    record: ProxyRecord,
    base_outbound: dict[str, Any],
    variant: ObfsPermutationVariant,
    *,
    socks_port: int = 10808,
    http_port: int = 10809,
    iran_direct: bool = True,
) -> dict[str, Any]:
    """تولید کانفیگ کامل و آماده ایمپورت در v2rayNG / Xray / sing-box برای یک جایگشت برنده."""
    mut_ob, extra_obs = apply_obfs_variant_to_outbound(record, base_outbound, variant)
    mut_ob["tag"] = "proxy"
    if record.core_engine == CoreEngine.XRAY:
        outbounds: list[dict[str, Any]] = [mut_ob, *extra_obs]
        outbounds.append({"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}})
        outbounds.append({"tag": "block", "protocol": "blackhole"})
        rules: list[dict[str, Any]] = [
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
        ]
        if iran_direct:
            rules.extend(
                [
                    {"type": "field", "domain": ["regexp:.*\\.ir$", "geosite:ir"], "outboundTag": "direct"},
                    {"type": "field", "ip": ["geoip:ir"], "outboundTag": "direct"},
                ]
            )
        rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "proxy"})
        return {
            "remarks": f"OBFS-Winner [{variant.label}] - {record.remark or record.protocol}",
            "log": {"loglevel": "warning"},
            "dns": {"servers": ["https+local://1.1.1.1/dns-query", "localhost"]},
            "inbounds": [
                {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": True}, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
                {"tag": "http-in", "listen": "127.0.0.1", "port": http_port, "protocol": "http", "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
            ],
            "outbounds": outbounds,
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
        }
    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"tag": "dns-remote", "type": "https", "server": "1.1.1.1"},
                {"tag": "dns-local", "type": "local"},
            ],
            "final": "dns-remote",
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": socks_port},
        ],
        "outbounds": [mut_ob, {"type": "direct", "tag": "direct"}],
        "route": {
            "default_domain_resolver": "dns-local",
            "rules": [
                {"action": "sniff"},
                {"ip_is_private": True, "outbound": "direct"},
                *([{"domain_suffix": [".ir"], "outbound": "direct"}] if iran_direct else []),
            ],
            "final": "proxy",
        },
    }
