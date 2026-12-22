"""Unified Iran Direct Routing & Security-Hardened Single/Multi-Proxy Exporter (v89).

Single Source of Truth for:
  1) Curated, offline-ready Iran Direct Route database:
     - All `.ir` TLDs & `.ایران` (`xn--mgba3a4f16a`)
     - 220+ Iranian & Persian-language websites on `.ir` and non-`.ir` TLDs
     - Collapsed RIPE IPv4 CIDR ranges hosted inside Iran + Private LAN CIDRs
     - Auto-merges synced community Iran hosted domains from `output/rules/iran_direct.json`
  2) `SecurityProfile` (Hardened Security Defaults):
     - Block Ads & Trackers (`geosite:category-ads-all`)
     - Block Malware, Phishing & Cryptominers (`geosite:malware`, `geosite:phishing`, `geosite:cryptominers`, `geoip:malware`, `geoip:phishing`)
     - Block BitTorrent / P2P leakage (`protocol: ["bittorrent"]`)
     - Block WebRTC / STUN real-IP leakage (UDP `3478,5349,19302`)
     - Block QUIC / HTTP3 UDP/443 bypass (`network: "udp"`, `port: "443"`)
     - Block risky cleartext / LAN leak ports (`25,135,137-139,445,1900,5353`)
     - Block public IPv6 leakage (`2000::/3`) + strict `UseIPv4` anti-leak DNS (`disableFallback: true`)
     - TLS Outbound Hardening (strips `allowInsecure`, ensures uTLS `fingerprint`, enables `tcpNoDelay`)
  3) Self-contained single-file & multi-proxy exporters:
     - Lightweight Chocolate4U Xray/v2rayNG JSON (`build_single_proxy_xray_chocolate4u_lite`, `build_multi_proxy_xray_chocolate4u_lite`)
     - Offline Full Xray JSON (`build_single_proxy_xray_iran_direct`)
     - sing-box 1.14+ strict JSON (+ optional TUN) (`build_single_proxy_singbox_iran_direct`)
     - Clash / Mihomo / FlClash YAML (`build_single_proxy_clash_iran_direct`)
     - Standalone single-file Rules (`render_iran_direct_rules_file`)
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from models.schemas import PRIVATE_LAN_CIDRS, PRIVATE_LAN_IPV4_CIDRS, CoreEngine, HealthyProxyRecord
from parsers.registry import parse_uri
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    _build_singbox_standard_reality_outbound,
    _uri_to_clash_dict,
)
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

# ---------------------------------------------------------------------------
# 1. پروفایل امنیتی سخت‌سازی‌شده (Single Source of Truth برای تمامی اکسپورت‌ها)
# ---------------------------------------------------------------------------
WEBRTC_STUN_PORTS: tuple[int, ...] = (3478, 5349, 19302)
WEBRTC_STUN_PORTS_STR = "3478,5349,19302"

RISKY_LEAK_PORTS: tuple[int, ...] = (25, 135, 137, 138, 139, 445, 1900, 5353)
RISKY_LEAK_PORTS_STR = "25,135,137-139,445,1900,5353"

PUBLIC_IPV6_CIDR = "2000::/3"

# PRIVATE_LAN_IPV4_CIDRS و PRIVATE_LAN_CIDRS به‌صورت واحد از models.schemas وارد و بازنشر می‌شوند


@dataclass(frozen=True, slots=True)
class SecurityProfile:
    """تنظیمات یکپارچه امنیتی و ضدنشت برای فایل‌های خروجی تک‌فایله و چندنودی."""

    block_ads: bool = True
    block_malware: bool = True
    block_bittorrent: bool = True
    block_webrtc_stun: bool = True
    block_quic: bool = True
    block_risky_ports: bool = True
    block_ipv6: bool = True
    harden_tls: bool = True

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


DEFAULT_SECURITY_PROFILE = SecurityProfile()


# ---------------------------------------------------------------------------
# 2. پایگاه جامع و واحد دامنه‌های مستقیم ایران (ملی + دولتی + بانکی + فارسی بین‌المللی)
# ---------------------------------------------------------------------------
IRAN_NON_IR_PERSIAN_DOMAINS: tuple[str, ...] = (
    # --- بانک‌ها، پرداخت، درگاه، بیمه، بورس و صرافی‌های ایرانی ---
    "sb24.com", "bpi.com", "blu.bank", "blubank.com", "zarinpal.com", "sepehrpay.com",
    "behpardakht.com", "nextpay.org", "mydigipay.com", "digipay.com", "sadadpsp.com",
    "asanpardakht.com", "vandar.io", "paystar.ir", "tsetmc.com", "farabourse.com",
    "emofid.com", "mofidonline.com", "agah.com", "exir.io", "ramzinex.com", "tetherland.com",
    "tabdeal.org", "abantether.com", "ompfinex.com", "bitpin.org", "bit24.cash",
    "azki.com", "bimebazar.com", "bimeh.com", "kiabimeh.com",
    # --- فروشگاه‌های اینترنتی، نیازمندی‌ها، کتاب و کاریابی فارسی ---
    "digikala.com", "digistyle.com", "digikala-statics.com", "torob.com", "basalam.com",
    "banimode.com", "sheypoor.com", "okala.com", "snappmarket.com", "snapp.market",
    "snapp.shop", "takhfifan.com", "netbarg.com", "khanoumi.com", "lioncomputer.com",
    "meghdadit.com", "fafait.net", "mobit.ir", "technolife.com", "kalatik.com", "esam.ir",
    "taaghche.com", "fidibo.com", "ketabrah.ir", "hamrah-mechanic.com", "bama.ir",
    "kilid.com", "shabesh.com", "jobinja.ir", "jobvision.ir", "e-estekhdam.com",
    "iranestekhdam.ir", "karboom.io", "karlancer.com", "ponisha.ir",
    # --- تاکسی اینترنتی، حمل‌ونقل، سفر، اقامتگاه و نقشه ایرانی ---
    "snapp.taxi", "snapp.eco", "snapp.cab", "snapp.doctor", "snapptrip.com", "snapp-box.com",
    "tapsi.cab", "alopeyk.com", "miare.ir", "mrbilit.com", "flightio.com", "eligasht.com",
    "safarmarket.com", "jabama.com", "jajiga.com", "otaghak.com", "eghamat24.com", "shab.ir",
    "neshan.org", "tipaxco.com", "chaparnet.com", "mahex.com",
    # --- پیام‌رسان‌ها، استریم، فیلم، موسیقی و شبکه‌های اجتماعی فارسی ---
    "aparat.com", "filimo.com", "filimo.school", "telewebion.com", "tamasha.com", "filmnet.ir",
    "eitaa.com", "bale.ai", "igap.net", "gap.im", "virgool.io", "ninisite.com", "cloob.com",
    "facenama.com", "radiojavan.com", "music-fa.com", "upmusics.com", "nex1music.ir",
    "beeptunes.com", "shenoto.com", "castbox.ir",
    # --- خبرگزاری‌ها، ورزش، اقتصاد، فناوری و دانلود فارسی ---
    "varzesh3.com", "tarafdari.com", "khabarvarzeshi.com", "footballi.net", "mehrnews.com",
    "tasnimnews.com", "asriran.com", "entekhab.ir", "khabaronline.ir", "tabnak.ir",
    "fararu.com", "mashreghnews.ir", "donya-e-eqtesad.com", "eghtesadnews.com",
    "eghtesadonline.com", "tejaratnews.com", "tgju.org", "bonbast.com", "digiato.com",
    "zoomg.ir", "zoomit.ir", "shahrsakhtafzar.com", "sakhtafzarmag.com", "vigiato.net",
    "gamefa.com", "p30world.com", "p30download.ir", "soft98.ir", "yasdl.com", "downloadha.com",
    "sarzamindownload.com", "beytoote.com", "namnak.com", "bartarinha.ir", "vajehyab.com",
    "abadis.ir", "ganjoor.net", "time.ir", "bahesab.ir",
    # --- آموزش آنلاین، برنامه‌نویسی، کلود، هاستینگ و سلامت فارسی ---
    "faradars.org", "maktabkhooneh.org", "quera.org", "toplearn.com", "daneshjooyar.com",
    "7learn.com", "sabzlearn.ir", "roocket.ir", "zhaket.com", "rtl-theme.com", "parsonline.com",
    "pishgaman.net", "afranet.com", "respina.net", "asiatech.co", "shatelmobile.ir",
    "arvancloud.com", "parspack.com", "iranhost.com", "iranserver.com", "netafraz.com",
    "hostiran.net", "mihanwebhost.com", "mizbanfa.net", "chabokan.net", "liara.ir",
    "derak.cloud", "abrnoc.com", "sibapp.com", "sibche.com", "anardoni.com", "paziresh24.com",
    "doctoreto.com", "darmankade.com", "darukade.com", "drnext.ir", "blogfa.com",
    "mihanblog.com", "persianblog.ir", "rozblog.com", "picofile.com", "uupload.ir",
    "kavenegar.com", "melipayamak.com", "farazsms.com", "achareh.co", "ostadkar.ir", "sheypoor.ir",
)

IRAN_CORE_IR_DOMAINS: tuple[str, ...] = (
    "samanpr.ir", "bankpasargad.ir", "mellat.ir", "bpm.shaparak.ir", "sep.shaparak.ir",
    "pec.shaparak.ir", "sadadpsp.ir", "asanpardakht.ir", "ap.ir", "pna.shaparak.ir",
    "fcp.shaparak.ir", "idpay.ir", "payping.ir", "nobitex.ir", "wallex.ir", "snappfood.ir",
    "snappbox.ir", "alibaba.ir", "emalls.ir", "technolife.ir", "rubika.ir", "splus.ir",
    "balad.ir", "arvancloud.ir", "iran.ir", "gov.ir", "ac.ir", "co.ir", "org.ir", "net.ir",
    "sch.ir", "tamin.ir", "my.gov.ir", "sana.adliran.ir", "adliran.ir", "post.ir",
    "epolice.ir", "tax.gov.ir", "ssaa.ir", "cbi.ir", "sejam.ir", "codal.ir",
)

IRAN_DIRECT_DOMAINS_FULL: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            "ir",
            "xn--mgba3a4f16a",  # .ایران
            *IRAN_DIRECT_DOMAIN_SUFFIXES,
            *IRAN_CORE_IR_DOMAINS,
            *IRAN_NON_IR_PERSIAN_DOMAINS,
        )
    )
)

# ---------------------------------------------------------------------------
# 3. رنج‌های IPv4 تخصیص‌یافته و میزبانی‌شده داخل ایران (RIPE NCC — تجمیع‌شده)
# ---------------------------------------------------------------------------
_RAW_IRAN_IPV4_CIDRS: tuple[str, ...] = (
    "2.144.0.0/14", "2.176.0.0/12", "5.22.0.0/17", "5.23.112.0/20", "5.52.0.0/16",
    "5.56.128.0/19", "5.62.128.0/17", "5.74.0.0/15", "5.78.0.0/16", "5.106.0.0/16",
    "5.112.0.0/12", "5.134.128.0/19", "5.144.128.0/19", "5.145.112.0/20", "5.159.48.0/20",
    "5.160.0.0/16", "5.190.0.0/16", "5.198.128.0/17", "5.200.0.0/14", "5.208.0.0/14",
    "5.212.0.0/14", "5.216.0.0/14", "5.232.0.0/13", "31.2.128.0/17", "31.7.64.0/19",
    "31.14.80.0/20", "31.24.200.0/21", "31.24.232.0/21", "31.40.0.0/16", "31.47.32.0/19",
    "31.56.0.0/14", "31.7.96.0/19", "31.184.128.0/18", "31.214.128.0/18", "37.10.0.0/16",
    "37.27.0.0/18", "37.32.0.0/16", "37.98.0.0/16", "37.129.0.0/16", "37.137.0.0/16",
    "37.148.0.0/16", "37.152.160.0/19", "37.156.0.0/16", "37.202.0.0/16", "37.228.128.0/17",
    "37.235.0.0/16", "37.254.0.0/15", "46.32.0.0/18", "46.36.0.0/17", "46.38.128.0/18",
    "46.41.128.0/17", "46.51.0.0/18", "46.62.128.0/17", "46.100.0.0/16", "46.102.128.0/18",
    "46.143.0.0/16", "46.148.0.0/18", "46.164.64.0/18", "46.167.128.0/18", "46.182.32.0/19",
    "46.209.0.0/16", "46.224.0.0/15", "46.245.0.0/16", "46.248.32.0/19", "46.249.96.0/19",
    "62.60.128.0/17", "62.102.128.0/19", "62.193.0.0/19", "62.220.96.0/19", "77.36.128.0/18",
    "77.42.0.0/18", "77.77.64.0/18", "77.81.0.0/18", "77.104.64.0/18", "77.237.64.0/18",
    "77.238.96.0/19", "78.38.0.0/15", "78.109.192.0/20", "78.110.112.0/20", "78.111.0.0/18",
    "78.154.32.0/19", "78.157.32.0/19", "78.158.160.0/19", "79.127.0.0/17", "79.132.192.0/19",
    "79.175.128.0/18", "80.191.0.0/16", "80.210.0.0/17", "80.253.144.0/20", "81.12.0.0/17",
    "81.16.112.0/20", "81.28.32.0/19", "81.31.160.0/19", "81.91.128.0/19", "82.99.192.0/18",
    "82.115.0.0/19", "83.120.0.0/14", "84.241.0.0/18", "85.9.64.0/18", "85.15.0.0/18",
    "85.133.128.0/17", "85.185.0.0/16", "86.55.0.0/16", "86.57.0.0/18", "86.104.0.0/16",
    "87.107.0.0/16", "87.247.160.0/19", "87.248.128.0/19", "89.32.0.0/16", "89.42.192.0/18",
    "89.144.128.0/18", "89.165.0.0/17", "89.196.0.0/14", "89.219.0.0/16", "89.221.64.0/18",
    "89.235.64.0/18", "91.92.128.0/17", "91.98.0.0/15", "91.107.128.0/17", "91.108.128.0/18",
    "91.133.128.0/17", "91.184.64.0/18", "91.185.128.0/18", "91.216.216.0/22", "91.245.128.0/17",
    "91.251.0.0/16", "92.50.0.0/18", "92.61.176.0/20", "92.114.0.0/17", "92.119.48.0/20",
    "92.242.192.0/18", "93.110.0.0/16", "93.113.0.0/16", "93.114.96.0/19", "93.115.0.0/16",
    "93.117.0.0/16", "93.118.96.0/19", "93.119.208.0/20", "93.126.0.0/18", "94.74.128.0/18",
    "94.101.176.0/20", "94.139.160.0/19", "94.182.0.0/15", "94.184.0.0/16", "94.232.160.0/19",
    "95.38.0.0/16", "95.64.0.0/17", "95.80.128.0/17", "95.81.64.0/18", "95.82.0.0/17",
    "109.108.128.0/17", "109.122.192.0/18", "109.125.128.0/17", "109.162.128.0/17",
    "109.206.64.0/18", "109.230.64.0/18", "113.203.0.0/17", "130.185.72.0/21", "141.11.0.0/16",
    "151.232.0.0/13", "151.240.0.0/13", "164.138.128.0/18", "164.215.128.0/18", "176.62.128.0/18",
    "176.65.192.0/18", "176.101.48.0/20", "176.102.192.0/18", "176.221.64.0/19", "178.22.120.0/21",
    "178.131.0.0/16", "178.215.64.0/18", "178.252.128.0/18", "178.253.0.0/17", "185.4.28.0/22",
    "185.8.172.0/22", "185.10.72.0/22", "185.12.100.0/22", "185.14.124.0/22", "185.20.160.0/22",
    "185.24.252.0/22", "185.37.52.0/22", "185.47.48.0/22", "185.49.84.0/22", "185.51.200.0/22",
    "185.53.140.0/22", "185.55.224.0/22", "185.73.0.0/22", "185.79.96.0/22", "185.81.96.0/22",
    "185.88.152.0/22", "185.94.96.0/22", "185.97.116.0/22", "185.105.236.0/22", "185.110.188.0/22",
    "185.112.32.0/22", "185.120.220.0/22", "185.126.0.0/22", "185.128.136.0/22", "185.141.104.0/22",
    "185.143.232.0/22", "185.147.176.0/22", "185.162.232.0/22", "185.166.104.0/22", "185.173.104.0/22",
    "185.190.20.0/22", "185.204.196.0/22", "185.208.172.0/22", "185.211.56.0/22", "185.213.164.0/22",
    "185.215.232.0/22", "185.226.116.0/22", "185.231.112.0/22", "185.235.40.0/22", "185.239.104.0/22",
    "185.252.28.0/22", "185.255.88.0/22", "188.121.96.0/19", "188.136.128.0/17", "188.158.0.0/15",
    "188.208.0.0/15", "188.210.0.0/15", "188.212.0.0/15", "188.214.0.0/16", "188.229.0.0/17",
    "188.245.0.0/17", "188.253.0.0/16", "192.15.0.0/16", "194.5.176.0/20", "194.225.0.0/16",
    "195.146.32.0/19", "195.248.240.0/21", "212.16.64.0/19", "212.33.192.0/19", "212.80.0.0/19",
    "213.108.240.0/20", "213.176.0.0/17", "213.207.192.0/18", "213.217.32.0/19", "213.233.160.0/19",
    "217.11.16.0/20", "217.25.48.0/20", "217.60.0.0/16", "217.66.192.0/20", "217.146.208.0/20",
    "217.218.0.0/15",
)

IRAN_DIRECT_IPV4_CIDRS: tuple[str, ...] = tuple(
    str(net)
    for net in ipaddress.collapse_addresses(
        [ipaddress.IPv4Network(c, strict=False) for c in _RAW_IRAN_IPV4_CIDRS]
    )
)


def _normalize_domain(raw: str) -> str:
    d = (raw or "").strip().lower().lstrip("*.")
    if not d or " " in d or "/" in d or len(d) > 160 or d.startswith("#"):
        return ""
    return d


def _parse_extra_list(raw: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, str):
        return [x.strip() for x in re.split(r"[\s,;]+", raw) if x.strip()]
    return [str(x).strip() for x in raw if str(x).strip()]


def load_iran_direct_rule_data(
    *,
    output_dir: Path | None = None,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
    compact_ir_subdomains: bool = True,
) -> tuple[list[str], list[str]]:
    """بارگذاری یکپارچه فهرست دامنه‌ها و رنج‌های IPv4 مستقیم ایران (+ ادغام خودکار لیست جامعه)."""
    raw_domains: list[str] = list(IRAN_DIRECT_DOMAINS_FULL)

    if output_dir is not None:
        synced_json = output_dir / "rules" / "iran_direct.json"
        if synced_json.is_file():
            try:
                doc = orjson.loads(synced_json.read_bytes())
                for rule in doc.get("rules", []) if isinstance(doc, dict) else []:
                    if isinstance(rule, dict):
                        for d in rule.get("domain_suffix", []) or []:
                            nd = _normalize_domain(str(d))
                            if nd:
                                raw_domains.append(nd)
            except Exception:
                pass

    for d in _parse_extra_list(extra_domains):
        nd = _normalize_domain(d)
        if nd:
            raw_domains.append(nd)

    seen_d: set[str] = set()
    domains: list[str] = []
    for d in raw_domains:
        if compact_ir_subdomains and d != "ir" and d.endswith(".ir"):
            continue
        if d not in seen_d:
            seen_d.add(d)
            domains.append(d)

    v4_nets: list[ipaddress.IPv4Network] = [ipaddress.IPv4Network(c) for c in IRAN_DIRECT_IPV4_CIDRS]
    v6_nets: list[ipaddress.IPv6Network] = []
    for c in _parse_extra_list(extra_cidrs):
        try:
            net = ipaddress.ip_network(c, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                v4_nets.append(net)
            else:
                v6_nets.append(net)
        except ValueError:
            continue

    cidrs: list[str] = [str(n) for n in ipaddress.collapse_addresses(v4_nets)]
    if v6_nets:
        cidrs.extend(str(n) for n in ipaddress.collapse_addresses(v6_nets))

    return domains, cidrs


def _sanitize_filename(raw: str, fallback: str = "proxy") -> str:
    s = _SAFE_NAME_RE.sub("_", (raw or "").strip()).strip("._-")
    return s[:40] if s else fallback


def _extract_uri_and_remark(proxy: HealthyProxyRecord | dict[str, Any] | str) -> tuple[str, str]:
    if isinstance(proxy, str):
        uri = proxy.strip()
        remark = uri.rsplit("#", 1)[1].strip() if "#" in uri else ""
        return uri, remark
    if isinstance(proxy, dict):
        uri = str(proxy.get("working_uri") or proxy.get("revived_uri") or proxy.get("uri") or proxy.get("raw_uri") or "").strip()
        remark = str(proxy.get("remark") or "").strip()
        return uri, remark
    uri = (proxy.working_uri or proxy.revived_uri or proxy.raw_uri or "").strip()
    remark = (proxy.remark or proxy.outbound_tag or "").strip()
    return uri, remark


# ---------------------------------------------------------------------------
# 4. سازنده‌های مشترک و بدون تکرار برای سخت‌سازی Xray / Chocolate4U
# ---------------------------------------------------------------------------
def harden_xray_outbound(outbound: dict[str, Any], *, harden_tls: bool = True, tag: str | None = None) -> dict[str, Any]:
    """سخت‌سازی امنیتی Outbound Xray: حذف allowInsecure، تزریق uTLS fingerprint در صورت نبود، و فعال‌سازی tcpNoDelay."""
    ob = orjson.loads(orjson.dumps(outbound))
    if tag is not None:
        ob["tag"] = tag
    stream = ob.get("streamSettings")
    if isinstance(stream, dict):
        sockopt = stream.setdefault("sockopt", {})
        if isinstance(sockopt, dict):
            sockopt.setdefault("tcpNoDelay", True)
        if harden_tls:
            sec = str(stream.get("security") or "").lower()
            if sec == "tls":
                tls = stream.setdefault("tlsSettings", {})
                if isinstance(tls, dict):
                    tls.pop("allowInsecure", None)
                    tls["allowInsecure"] = False
                    if not tls.get("fingerprint"):
                        tls["fingerprint"] = "chrome"
            elif sec == "reality":
                rel = stream.get("realitySettings")
                if isinstance(rel, dict) and not rel.get("fingerprint"):
                    rel["fingerprint"] = "chrome"
    return ob


def build_chocolate4u_xray_dns(*, block_ipv6: bool = True) -> dict[str, Any]:
    """تنظیمات DNS ضدنشت و سخت‌سازی‌شده برای Xray/v2rayNG با فایل‌های Chocolate4U."""
    return {
        "servers": [
            "https+local://1.1.1.1/dns-query",
            "https+local://8.8.8.8/dns-query",
            {
                "address": "localhost",
                "domains": ["geosite:private", "geosite:ir", "domain:ir", "domain:xn--mgba3a4f16a"],
                "skipFallback": True,
            },
        ],
        "disableFallback": True,
        "disableFallbackIfMatch": True,
        "queryStrategy": "UseIPv4" if block_ipv6 else "UseIP",
    }


def build_chocolate4u_xray_inbounds(
    *,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
) -> list[dict[str, Any]]:
    """اینباندهای استاندارد و ایمن SOCKS5 + HTTP با sniffing کامل و غیرفعال بودن Transparent Proxy."""
    listen_host = "0.0.0.0" if allow_lan else "127.0.0.1"
    socks_settings: dict[str, Any] = {"auth": "noauth", "udp": True}
    if not allow_lan:
        socks_settings["ip"] = "127.0.0.1"
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False}
    return [
        {
            "tag": "socks-in",
            "listen": listen_host,
            "port": int(socks_port),
            "protocol": "socks",
            "settings": socks_settings,
            "sniffing": dict(sniff),
        },
        {
            "tag": "http-in",
            "listen": listen_host,
            "port": int(http_port),
            "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": dict(sniff),
        },
    ]


def _build_chocolate4u_rule_specs(
    sec: SecurityProfile,
    *,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """منبع واحد قوانین امنیتی و دایرکت ایران Chocolate4U (مورد استفاده مشترک در Xray و v2rayNG ruleset)."""
    direct_domains: list[str] = ["geosite:private", "geosite:ir", "domain:ir", "domain:xn--mgba3a4f16a"]
    for d in _parse_extra_list(extra_domains):
        nd = _normalize_domain(d)
        if nd and f"domain:{nd}" not in direct_domains:
            direct_domains.append(f"domain:{nd}")

    direct_ips: list[str] = ["geoip:private", "geoip:ir"]
    for c in _parse_extra_list(extra_cidrs):
        try:
            net = str(ipaddress.ip_network(c, strict=False))
            if net not in direct_ips:
                direct_ips.append(net)
        except ValueError:
            continue

    specs: list[dict[str, Any]] = []
    if sec.block_malware:
        specs.append({
            "remarks": "Block Malware, Phishing & Cryptominers (Chocolate4U)",
            "outboundTag": "block",
            "domain": ["geosite:malware", "geosite:phishing", "geosite:cryptominers"],
        })
        specs.append({
            "remarks": "Block Malware & Phishing IPs (Chocolate4U)",
            "outboundTag": "block",
            "ip": ["geoip:malware", "geoip:phishing"],
        })
    if sec.block_ads:
        specs.append({
            "remarks": "Block Ads & Trackers (Chocolate4U)",
            "outboundTag": "block",
            "domain": ["geosite:category-ads-all"],
        })
    if sec.block_bittorrent:
        specs.append({
            "remarks": "Block BitTorrent / P2P Leak",
            "outboundTag": "block",
            "protocol": ["bittorrent"],
        })
    if sec.block_webrtc_stun:
        specs.append({
            "remarks": "Block WebRTC / STUN Real-IP Leak (UDP)",
            "outboundTag": "block",
            "network": "udp",
            "port": WEBRTC_STUN_PORTS_STR,
        })
    if sec.block_quic:
        specs.append({
            "remarks": "Block QUIC UDP/443 Bypass (Force TCP/TLS)",
            "outboundTag": "block",
            "network": "udp",
            "port": "443",
        })
    if sec.block_risky_ports:
        specs.append({
            "remarks": "Block Risky Cleartext & LAN Leak Ports (SMTP/SMB/NetBIOS/mDNS)",
            "outboundTag": "block",
            "port": RISKY_LEAK_PORTS_STR,
        })
    if sec.block_ipv6:
        specs.append({
            "remarks": "Block Public IPv6 Leak (Keep Local ::1 Safe)",
            "outboundTag": "block",
            "ip": [PUBLIC_IPV6_CIDR],
        })
    specs.append({
        "remarks": "Iran Direct Domains (.ir + .ایران + Persian + Iran-Hosted)",
        "outboundTag": "direct",
        "domain": direct_domains,
    })
    specs.append({
        "remarks": "Iran & Private LAN Direct IPs",
        "outboundTag": "direct",
        "ip": direct_ips,
    })
    return specs


def build_chocolate4u_xray_routing_rules(
    sec: SecurityProfile = DEFAULT_SECURITY_PROFILE,
    *,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
    default_balancer_tag: str = "",
) -> list[dict[str, Any]]:
    """تبدیل قوانین مرجع Chocolate4U به لیست استاندارد `routing.rules` در Xray-core."""
    rules: list[dict[str, Any]] = []
    for sp in _build_chocolate4u_rule_specs(sec, extra_domains=extra_domains, extra_cidrs=extra_cidrs):
        r = {k: v for k, v in sp.items() if k != "remarks"}
        r["type"] = "field"
        rules.append(r)
    if default_balancer_tag:
        rules.append({"type": "field", "network": "tcp,udp", "balancerTag": default_balancer_tag})
    return rules


def build_multi_proxy_xray_chocolate4u_lite(
    outbounds: list[dict[str, Any]],
    *,
    remarks: str = "Iran-Direct Lite · Chocolate4U",
    selector_prefix: str = "proxy-",
    balancer_tag: str = "c4u-auto-balancer",
    balancer_strategy: str = "leastPing",
    probe_interval: str = "30s",
    security: SecurityProfile = DEFAULT_SECURITY_PROFILE,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
    extra_outbounds: list[dict[str, Any]] | None = None,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """سازنده یکپارچه کانفیگ Xray/v2rayNG فوق‌سبک و سخت‌سازی‌شده (Chocolate4U) برای تمام اکسپورترهای چندنودی."""
    hardened_obs: list[dict[str, Any]] = []
    for idx, ob in enumerate(outbounds, start=1):
        tag = str(ob.get("tag") or f"{selector_prefix}{idx:02d}")
        hardened_obs.append(harden_xray_outbound(ob, harden_tls=security.harden_tls, tag=tag))

    extra_h = [harden_xray_outbound(o, harden_tls=security.harden_tls) for o in (extra_outbounds or ())]
    has_nodes = bool(hardened_obs)
    rules = build_chocolate4u_xray_routing_rules(
        security,
        extra_domains=extra_domains,
        extra_cidrs=extra_cidrs,
        default_balancer_tag=(balancer_tag if has_nodes else ""),
    )
    if not has_nodes:
        rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})

    balancers: list[dict[str, Any]] = []
    if has_nodes:
        fb_tag = hardened_obs[1]["tag"] if len(hardened_obs) >= 2 else hardened_obs[0]["tag"]
        balancers.append(
            {
                "tag": balancer_tag,
                "selector": [selector_prefix],
                "strategy": {"type": balancer_strategy},
                "fallbackTag": fb_tag,
            }
        )

    cfg: dict[str, Any] = {
        "remarks": remarks,
        "iran_direct_meta": {
            "mode": "xray-chocolate4u-lite",
            "geo_source": "Chocolate4U/Iran-v2ray-rules",
            "nodes_count": len(hardened_obs),
            "security_profile": security.to_dict(),
        },
        "log": {"loglevel": "warning"},
        "dns": build_chocolate4u_xray_dns(block_ipv6=security.block_ipv6),
        "inbounds": build_chocolate4u_xray_inbounds(
            socks_port=socks_port,
            http_port=http_port,
            allow_lan=allow_lan,
        ),
        "outbounds": [
            *hardened_obs,
            *extra_h,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": balancers,
            "rules": rules,
        },
    }
    if has_nodes:
        cfg["observatory"] = {
            "subjectSelector": [selector_prefix],
            "probeURL": "http://cp.cloudflare.com/generate_204",
            "probeInterval": probe_interval,
            "enableConcurrency": True,
        }
    return cfg


def build_xray_chocolate4u_from_records(
    recs: list[HealthyProxyRecord],
    *,
    remarks: str = "Xray Balanced [Iran-Direct Lite · Chocolate4U]",
    security: SecurityProfile = DEFAULT_SECURITY_PROFILE,
    max_nodes: int = 80,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
) -> dict[str, Any]:
    """تولید کانفیگ متوازن چندنودی سبک Chocolate4U از فهرست HealthyProxyRecordها."""
    obs: list[dict[str, Any]] = []
    for idx, h in enumerate(recs[: max(1, int(max_nodes))], start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        if not u:
            continue
        try:
            _, ob = parse_uri(u, json_filename="export_c4u", enable_dual_core=False, force_core=CoreEngine.XRAY)
            ob["tag"] = f"proxy-{idx:03d}"
            obs.append(ob)
        except Exception:
            continue
    return build_multi_proxy_xray_chocolate4u_lite(
        obs,
        remarks=remarks,
        selector_prefix="proxy-",
        balancer_tag="c4u-auto-balancer",
        probe_interval="45s",
        security=security,
        socks_port=socks_port,
        http_port=http_port,
        allow_lan=allow_lan,
    )


# ---------------------------------------------------------------------------
# 5. صادرکننده‌های تک‌فایله پراکسی سالم (Chocolate4U Lite / Full Xray / sing-box / Clash)
# ---------------------------------------------------------------------------
def _build_single_xray_outbounds_with_warp_before(
    ob_clean: dict[str, Any],
    warp_cfg: Any | None,
    entry_mode: str = "masque",
    *,
    aether_socks: str = "127.0.0.1:1819",
    use_fragment: bool | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str]:
    """واسط سازگار با عقب برای قرار دادن WARP/Aether قبل از پراکسی (تفویض به warp_chainer)."""
    from utils.warp_chainer import build_single_xray_warp_outbounds

    obs, pol, _, wb_lbl = build_single_xray_warp_outbounds(
        ob_clean,
        warp_config=warp_cfg,
        warp_before=True,
        warp_before_mode=entry_mode,
        aether_socks=aether_socks,
        use_fragment=use_fragment,
    )
    return obs, pol, wb_lbl


def _build_single_xray_outbounds_with_optional_warp(
    ob_clean: dict[str, Any],
    rec: Any,
    warp_cfg: Any | None,
    warp_mode: str = "auto",
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str]:
    """واسط سازگار با عقب برای قرار دادن WARP بعد از پراکسی (تفویض به warp_chainer)."""
    from utils.warp_chainer import build_single_xray_warp_outbounds

    obs, pol, wa_lbl, _ = build_single_xray_warp_outbounds(
        ob_clean,
        rec,
        warp_config=warp_cfg,
        warp_after=(warp_cfg is not None),
        warp_mode=warp_mode,
    )
    return obs, pol, wa_lbl


def build_single_proxy_xray_chocolate4u_lite(
    proxy: HealthyProxyRecord | dict[str, Any] | str,
    *,
    block_ads: bool = True,
    block_malware: bool = True,
    block_bittorrent: bool = True,
    block_webrtc_stun: bool = True,
    block_quic: bool = True,
    block_risky_ports: bool = True,
    block_ipv6: bool = True,
    harden_tls: bool = True,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
    warp_config: Any | None = None,
    warp_mode: str = "auto",
    warp_before: bool = False,
    warp_before_mode: str = "masque",
    aether_socks: str = "127.0.0.1:1819",
) -> dict[str, Any]:
    """تولید فایل واحد فوق‌سبک (~2.8KB) و سخت‌سازی‌شده امنیتی اختصاصی v2rayNG / Xray با Chocolate4U (+ WARP قبل یا بعد)."""
    uri, remark = _extract_uri_and_remark(proxy)
    if not uri:
        raise ValueError("لینک پراکسی برای اکسپورت خالی است.")

    rec, ob = parse_uri(uri, json_filename="single_chocolate4u_lite", enable_dual_core=False, force_core=CoreEngine.XRAY)
    sec = SecurityProfile(
        block_ads=block_ads,
        block_malware=block_malware,
        block_bittorrent=block_bittorrent,
        block_webrtc_stun=block_webrtc_stun,
        block_quic=block_quic,
        block_risky_ports=block_risky_ports,
        block_ipv6=block_ipv6,
        harden_tls=harden_tls,
    )
    ob_clean = harden_xray_outbound(ob, harden_tls=sec.harden_tls, tag="proxy")
    eff_remark = remark or rec.remark or f"{rec.protocol}@{rec.server_host}"
    rules = build_chocolate4u_xray_routing_rules(sec, extra_domains=extra_domains, extra_cidrs=extra_cidrs)

    direct_doms = next((r.get("domain", []) for r in rules if r.get("outboundTag") == "direct" and "domain" in r), [])
    direct_ips = next((r.get("ip", []) for r in rules if r.get("outboundTag") == "direct" and "ip" in r), [])
    warp_before_used = ""
    warp_used = ""
    if warp_before:
        proxy_obs, wg_policy, warp_before_used = _build_single_xray_outbounds_with_warp_before(
            ob_clean, warp_config, warp_before_mode, aether_socks=aether_socks
        )
        warp_tag_txt = f" [WARP-Before:{warp_before_used}]"
    else:
        proxy_obs, wg_policy, warp_used = _build_single_xray_outbounds_with_optional_warp(
            ob_clean, rec, warp_config, warp_mode
        )
        warp_tag_txt = f" + WARP({warp_used})" if warp_used else ""

    doc: dict[str, Any] = {
        "remarks": f"{eff_remark}{warp_tag_txt} [Iran-Direct Secure Lite · Chocolate4U]",
        "raw_proxy": uri,
        "iran_direct_meta": {
            "mode": "xray-chocolate4u-lite",
            "geo_source": "Chocolate4U/Iran-v2ray-rules",
            "security_profile": sec.to_dict(),
            "block_ads": sec.block_ads,
            "block_malware": sec.block_malware,
            "direct_domains": direct_doms,
            "direct_ips": direct_ips,
            "warp_after": warp_used or None,
            "warp_before": warp_before_used or None,
            "warp_entry_endpoint": (
                aether_socks if warp_before_used == "aether" else (
                    (warp_config.endpoint if warp_before_used.startswith("wireguard") else warp_config.masque_endpoint)
                    if (warp_before_used and warp_config is not None) else None
                )
            ),
            "warp_entry_endpoint_source": (
                "aether_socks" if warp_before_used == "aether" else (
                    (warp_config.endpoint_source if warp_before_used.startswith("wireguard") else warp_config.masque_endpoint_source) or "default"
                    if (warp_before_used and warp_config is not None) else None
                )
            ),
        },
        "log": {"loglevel": "warning"},
        "dns": build_chocolate4u_xray_dns(block_ipv6=sec.block_ipv6),
        "inbounds": build_chocolate4u_xray_inbounds(
            socks_port=socks_port,
            http_port=http_port,
            allow_lan=allow_lan,
        ),
        "outbounds": [
            *proxy_obs,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
        },
    }
    if wg_policy is not None:
        doc["policy"] = wg_policy
    if warp_before:
        from utils.warp_chainer import apply_xray_warp_before_failover_routing
        fo_on = apply_xray_warp_before_failover_routing(doc, proxy_obs, warp_config=warp_config)
        eff_eps = (
            [aether_socks]
            if warp_before_used == "aether"
            else (warp_config.get_effective_before_endpoints(warp_before_mode) if warp_config is not None else [])
        )
        doc["iran_direct_meta"]["warp_entry_endpoints"] = eff_eps
        doc["iran_direct_meta"]["warp_entry_failover_count"] = len(eff_eps)
        doc["iran_direct_meta"]["warp_entry_failover_active"] = bool(fo_on)
    return doc


def build_single_proxy_xray_iran_direct(
    proxy: HealthyProxyRecord | dict[str, Any] | str,
    *,
    output_dir: Path | None = None,
    block_ads: bool = True,
    block_bittorrent: bool = True,
    block_webrtc_stun: bool = True,
    block_quic: bool = False,
    block_risky_ports: bool = True,
    block_ipv6: bool = True,
    harden_tls: bool = False,
    include_geo_tags: bool = False,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
    warp_config: Any | None = None,
    warp_mode: str = "auto",
    warp_before: bool = False,
    warp_before_mode: str = "masque",
    aether_socks: str = "127.0.0.1:1819",
) -> dict[str, Any]:
    """تولید فایل واحد و ۱۰۰٪ آفلاین (خودکفا بدون نیاز به geoip/geosite.dat) برای Xray / v2rayNG / Hiddify (+ WARP اختیاری)."""
    uri, remark = _extract_uri_and_remark(proxy)
    if not uri:
        raise ValueError("لینک پراکسی برای اکسپورت خالی است.")

    rec, ob = parse_uri(uri, json_filename="single_iran_direct", enable_dual_core=False, force_core=CoreEngine.XRAY)
    ob_clean = harden_xray_outbound(ob, harden_tls=harden_tls, tag="proxy")
    eff_remark = remark or rec.remark or f"{rec.protocol}@{rec.server_host}"

    ir_domains, ir_cidrs = load_iran_direct_rule_data(
        output_dir=output_dir,
        extra_domains=extra_domains,
        extra_cidrs=extra_cidrs,
        compact_ir_subdomains=True,
    )

    xray_ir_domains = [f"domain:{d}" for d in ir_domains]
    if include_geo_tags:
        xray_ir_domains.append("geosite:ir")

    xray_ir_ips = list(ir_cidrs)
    if include_geo_tags:
        xray_ir_ips.append("geoip:ir")

    rules: list[dict[str, Any]] = []
    if block_ads:
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES], "outboundTag": "block"})
    if block_bittorrent:
        rules.append({"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"})
    if block_webrtc_stun:
        rules.append({"type": "field", "network": "udp", "port": WEBRTC_STUN_PORTS_STR, "outboundTag": "block"})
    if block_quic:
        rules.append({"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
    if block_risky_ports:
        rules.append({"type": "field", "port": RISKY_LEAK_PORTS_STR, "outboundTag": "block"})
    if block_ipv6:
        rules.append({"type": "field", "ip": [PUBLIC_IPV6_CIDR], "outboundTag": "block"})
    rules.append({"type": "field", "ip": list(PRIVATE_LAN_CIDRS), "outboundTag": "direct"})
    rules.append({"type": "field", "domain": xray_ir_domains, "outboundTag": "direct"})
    rules.append({"type": "field", "ip": xray_ir_ips, "outboundTag": "direct"})

    from utils.warp_chainer import build_single_xray_warp_outbounds

    proxy_obs, wg_policy, warp_used, warp_before_used = build_single_xray_warp_outbounds(
        ob_clean,
        rec,
        warp_config=warp_config,
        warp_after=(warp_config is not None and not warp_before),
        warp_mode=warp_mode,
        warp_before=warp_before,
        warp_before_mode=warp_before_mode,
        aether_socks=aether_socks,
    )
    w_tag = f" [WARP-Before:{warp_before_used}]" if warp_before_used else (f" + WARP({warp_used})" if warp_used else "")
    doc: dict[str, Any] = {
        "remarks": f"{eff_remark}{w_tag} [Iran-Direct Single-File]",
        "raw_proxy": uri,
        "iran_direct_meta": {
            "mode": "iran-direct-single-file",
            "domains_count": len(ir_domains),
            "iran_ipv4_cidrs_count": len(ir_cidrs),
            "private_cidrs_count": len(PRIVATE_LAN_CIDRS),
            "include_geo_tags": bool(include_geo_tags),
            "block_ads": bool(block_ads),
            "block_bittorrent": bool(block_bittorrent),
            "block_webrtc_stun": bool(block_webrtc_stun),
            "block_quic": bool(block_quic),
            "block_risky_ports": bool(block_risky_ports),
            "block_ipv6": bool(block_ipv6),
            "harden_tls": bool(harden_tls),
            "warp_after": warp_used or None,
            "warp_before": warp_before_used or None,
            "warp_entry_endpoint": (
                aether_socks if warp_before_used == "aether" else (
                    (warp_config.endpoint if warp_before_used.startswith("wireguard") else warp_config.masque_endpoint)
                    if (warp_before_used and warp_config is not None) else None
                )
            ),
            "warp_entry_endpoint_source": (
                "aether_socks" if warp_before_used == "aether" else (
                    (warp_config.endpoint_source if warp_before_used.startswith("wireguard") else warp_config.masque_endpoint_source) or "default"
                    if (warp_before_used and warp_config is not None) else None
                )
            ),
        },
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": [
                {"address": "https+local://1.1.1.1/dns-query", "domains": ["domain:cloudflare.com", "domain:google.com"]},
                "https+local://8.8.8.8/dns-query",
                {"address": "localhost", "domains": [f"domain:{d}" for d in ir_domains[:250]], "skipFallback": True},
            ],
            "disableFallback": True,
            "disableFallbackIfMatch": True,
            "queryStrategy": "UseIPv4" if block_ipv6 else "UseIP",
        },
        "inbounds": build_chocolate4u_xray_inbounds(socks_port=socks_port, http_port=http_port, allow_lan=allow_lan),
        "outbounds": [
            *proxy_obs,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
        },
    }
    if wg_policy is not None:
        doc["policy"] = wg_policy
    if warp_before:
        from utils.warp_chainer import apply_xray_warp_before_failover_routing
        fo_on = apply_xray_warp_before_failover_routing(doc, proxy_obs, warp_config=warp_config)
        eff_eps = (
            [aether_socks]
            if warp_before_used == "aether"
            else (warp_config.get_effective_before_endpoints(warp_before_mode) if warp_config is not None else [])
        )
        doc["iran_direct_meta"]["warp_entry_endpoints"] = eff_eps
        doc["iran_direct_meta"]["warp_entry_failover_count"] = len(eff_eps)
        doc["iran_direct_meta"]["warp_entry_failover_active"] = bool(fo_on)
    return doc


def build_single_proxy_singbox_iran_direct(
    proxy: HealthyProxyRecord | dict[str, Any] | str,
    *,
    output_dir: Path | None = None,
    enable_tun: bool = False,
    block_ads: bool = True,
    block_bittorrent: bool = True,
    block_webrtc_stun: bool = True,
    block_quic: bool = False,
    block_risky_ports: bool = True,
    block_ipv6: bool = True,
    harden_tls: bool = False,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """تولید یک فایل واحد ۱۰۰٪ استاندارد sing-box 1.14+ سخت‌سازی‌شده امنیتی (+ قوانین کامل دایرکت ایران)."""
    uri, _ = _extract_uri_and_remark(proxy)
    if not uri:
        raise ValueError("لینک پراکسی برای اکسپورت خالی است.")

    ob_clean: dict[str, Any] | None = None
    if uri.lower().startswith("vless://") and "security=reality" in uri.lower():
        ob_clean = _build_singbox_standard_reality_outbound(uri, "proxy")
    if ob_clean is None:
        _, ob = parse_uri(uri, json_filename="single_iran_direct", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
        ob_clean = orjson.loads(orjson.dumps(ob))
    ob_clean.pop("domain_strategy", None)
    ob_clean.pop("detour", None)
    ob_clean.pop("domain_resolver", None)
    ob_clean["tag"] = "proxy"
    if harden_tls and isinstance(ob_clean.get("tls"), dict):
        ob_clean["tls"].pop("insecure", None)

    ir_domains, ir_cidrs = load_iran_direct_rule_data(
        output_dir=output_dir,
        extra_domains=extra_domains,
        extra_cidrs=extra_cidrs,
        compact_ir_subdomains=True,
    )

    listen_host = "0.0.0.0" if allow_lan else "127.0.0.1"
    inbounds: list[dict[str, Any]] = [
        {"type": "socks", "tag": "socks-in", "listen": listen_host, "listen_port": int(socks_port)},
        {"type": "http", "tag": "http-in", "listen": listen_host, "listen_port": int(http_port)},
    ]
    if enable_tun:
        inbounds.insert(
            0,
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "xray-tun",
                "address": ["172.19.0.1/30"],
                "mtu": 9000,
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed",
            },
        )

    route_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if block_ads:
        route_rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})
    if block_bittorrent:
        route_rules.append({"protocol": "bittorrent", "action": "reject"})
    if block_webrtc_stun:
        route_rules.append({"network": "udp", "port": list(WEBRTC_STUN_PORTS), "action": "reject"})
    if block_quic:
        route_rules.append({"network": "udp", "port": [443], "action": "reject"})
    if block_risky_ports:
        route_rules.append({"port": list(RISKY_LEAK_PORTS), "action": "reject"})
    if block_ipv6:
        route_rules.append({"ip_cidr": [PUBLIC_IPV6_CIDR], "action": "reject"})
    route_rules.append({"ip_is_private": True, "outbound": "direct"})
    route_rules.append({"domain_suffix": ir_domains, "outbound": "direct"})
    route_rules.append({"ip_cidr": ir_cidrs, "outbound": "direct"})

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
            "rules": [{"domain_suffix": ir_domains, "server": "dns_local"}],
            "final": "dns_remote",
            "strategy": "ipv4_only" if block_ipv6 else "prefer_ipv4",
        },
        "inbounds": inbounds,
        "outbounds": [ob_clean, {"type": "direct", "tag": "direct"}],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "dns_local",
            "final": "proxy",
            "rules": route_rules,
        },
    }


def build_single_proxy_clash_iran_direct(
    proxy: HealthyProxyRecord | dict[str, Any] | str,
    *,
    output_dir: Path | None = None,
    block_ads: bool = True,
    block_webrtc_stun: bool = True,
    block_quic: bool = False,
    block_risky_ports: bool = True,
    block_ipv6: bool = True,
    harden_tls: bool = False,
    allow_lan: bool = False,
    mixed_port: int = 7890,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
) -> str:
    """تولید یک فایل واحد Clash / Mihomo / FlClash YAML سخت‌سازی‌شده امنیتی + قوانین دایرکت ایران."""
    uri, remark = _extract_uri_and_remark(proxy)
    if not uri:
        raise ValueError("لینک پراکسی برای اکسپورت خالی است.")

    proxy_name = _sanitize_filename(remark or "Proxy-Node", "Proxy-Node")
    cd = _uri_to_clash_dict(uri, proxy_name)
    if cd is None:
        raise ValueError("پروتکل این پراکسی در فرمت Clash/Mihomo پشتیبانی نمی‌شود (از فرمت Xray یا sing-box استفاده کنید).")
    if harden_tls:
        cd.pop("skip-cert-verify", None)

    ir_domains, ir_cidrs = load_iran_direct_rule_data(
        output_dir=output_dir,
        extra_domains=extra_domains,
        extra_cidrs=extra_cidrs,
        compact_ir_subdomains=True,
    )

    lines: list[str] = [
        "# Xray Proxy Engine — Single-File Hardened Proxy + Comprehensive Iran Direct Routes",
        f"# Proxy: {proxy_name} | Iran Domains: {len(ir_domains)} | Iran IPv4 CIDRs: {len(ir_cidrs)}",
        f"mixed-port: {int(mixed_port)}",
        f"allow-lan: {'true' if allow_lan else 'false'}",
        f"ipv6: {'false' if block_ipv6 else 'true'}",
        "mode: rule",
        "log-level: warning",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  nameserver:",
        "    - https://1.1.1.1/dns-query",
        "    - https://8.8.8.8/dns-query",
        "  nameserver-policy:",
        "    '+.ir': system",
        "proxies:",
        "  - " + orjson.dumps(cd).decode("utf-8"),
        "proxy-groups:",
        "  - name: PROXY",
        "    type: select",
        "    proxies:",
        f'      - "{cd["name"]}"',
        "      - DIRECT",
        "rules:",
    ]
    if block_ads:
        for ad in AD_BLOCK_DOMAIN_SUFFIXES:
            lines.append(f"  - DOMAIN-SUFFIX,{ad},REJECT")
    if block_webrtc_stun:
        for sp in WEBRTC_STUN_PORTS:
            lines.append(f"  - AND,((NETWORK,UDP),(DST-PORT,{sp})),REJECT")
    if block_quic:
        lines.append("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
    if block_risky_ports:
        for rp in RISKY_LEAK_PORTS:
            lines.append(f"  - DST-PORT,{rp},REJECT")
    if block_ipv6:
        lines.append(f"  - IP-CIDR6,{PUBLIC_IPV6_CIDR},REJECT,no-resolve")
    for p_cidr in PRIVATE_LAN_CIDRS:
        lines.append(f"  - {'IP-CIDR6' if ':' in p_cidr else 'IP-CIDR'},{p_cidr},DIRECT,no-resolve")
    for d in ir_domains:
        lines.append(f"  - DOMAIN-SUFFIX,{d},DIRECT")
    for cidr in ir_cidrs:
        lines.append(f"  - {'IP-CIDR6' if ':' in cidr else 'IP-CIDR'},{cidr},DIRECT,no-resolve")
    lines.extend(["  - GEOIP,IR,DIRECT,no-resolve", "  - GEOIP,PRIVATE,DIRECT,no-resolve", "  - MATCH,PROXY", ""])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 6. صادرکننده مستقل یک‌فایله کل قوانین دایرکت ایران و امنیت
# ---------------------------------------------------------------------------
def render_iran_direct_rules_file(
    fmt: str = "chocolate4u",
    *,
    output_dir: Path | None = None,
    security: SecurityProfile = DEFAULT_SECURITY_PROFILE,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
) -> tuple[bytes, str, str]:
    """
    تولید یک فایل واحد شامل قوانین امنیتی + دایرکت ایران:
    - `chocolate4u`: فایل سبک (~1.3KB) استاندارد v2rayNG Routing Rules (تولید مستقیم از `_build_chocolate4u_rule_specs`)
    - `singbox` / `xray` / `clash` / `txt`: فایل‌های کامل آفلاین بدون نیاز به دیتابیس خارجی
    """
    eff_fmt = (fmt or "chocolate4u").strip().lower()
    if eff_fmt in {"chocolate4u", "xray-chocolate4u", "xray-lite", "v2rayng-lite"}:
        v2rayng_rules = [
            {"enabled": True, **sp}
            for sp in _build_chocolate4u_rule_specs(security, extra_domains=extra_domains, extra_cidrs=extra_cidrs)
        ]
        return (
            orjson.dumps(v2rayng_rules, option=orjson.OPT_INDENT_2),
            "application/json; charset=utf-8",
            "v2rayng_chocolate4u_iran_direct_rules.json",
        )

    ir_domains, ir_cidrs = load_iran_direct_rule_data(
        output_dir=output_dir,
        extra_domains=extra_domains,
        extra_cidrs=extra_cidrs,
        compact_ir_subdomains=True,
    )

    if eff_fmt in {"singbox", "sing-box", "srs", "json"}:
        doc = {"version": 2, "rules": [{"domain_suffix": ir_domains, "ip_cidr": [*PRIVATE_LAN_CIDRS, *ir_cidrs]}]}
        return orjson.dumps(doc, option=orjson.OPT_INDENT_2), "application/json; charset=utf-8", "iran_direct_rules_singbox.json"

    if eff_fmt in {"xray", "v2ray", "v2rayng"}:
        doc = {
            "name": "Iran Direct Route Rules (Single File)",
            "domains_count": len(ir_domains),
            "iran_ipv4_cidrs_count": len(ir_cidrs),
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "ip": list(PRIVATE_LAN_CIDRS), "outboundTag": "direct"},
                    {"type": "field", "domain": [f"domain:{d}" for d in ir_domains], "outboundTag": "direct"},
                    {"type": "field", "ip": list(ir_cidrs), "outboundTag": "direct"},
                ],
            },
        }
        return orjson.dumps(doc, option=orjson.OPT_INDENT_2), "application/json; charset=utf-8", "iran_direct_rules_xray.json"

    if eff_fmt in {"clash", "mihomo", "yaml"}:
        lines = [
            f"# Xray Proxy Engine — Unified Iran Direct Route Rules ({len(ir_domains)} domains + {len(ir_cidrs)} IPv4 CIDRs)",
            "payload:",
            *(f"  - DOMAIN-SUFFIX,{d}" for d in ir_domains),
            *(f"  - {'IP-CIDR6' if ':' in c else 'IP-CIDR'},{c},no-resolve" for c in PRIVATE_LAN_CIDRS),
            *(f"  - {'IP-CIDR6' if ':' in c else 'IP-CIDR'},{c},no-resolve" for c in ir_cidrs),
            "",
        ]
        return "\n".join(lines).encode("utf-8"), "text/yaml; charset=utf-8", "iran_direct_rules_clash.yaml"

    lines = [
        "# Xray Proxy Engine — Iran Direct Route Rules (Single File)",
        f"# Domains: {len(ir_domains)} | Iran IPv4 CIDRs: {len(ir_cidrs)} | Private CIDRs: {len(PRIVATE_LAN_CIDRS)}",
        "", "[DOMAINS]", *ir_domains,
        "", "[PRIVATE_CIDRS]", *PRIVATE_LAN_CIDRS,
        "", "[IRAN_HOSTED_IPV4_CIDRS]", *ir_cidrs, "",
    ]
    return "\n".join(lines).encode("utf-8"), "text/plain; charset=utf-8", "iran_direct_rules.txt"


def export_single_proxy_with_iran_direct(
    proxy: HealthyProxyRecord | dict[str, Any] | str,
    *,
    fmt: str = "xray-chocolate4u",
    output_dir: Path | None = None,
    enable_tun: bool = False,
    block_ads: bool = True,
    block_malware: bool = True,
    block_bittorrent: bool = True,
    block_webrtc_stun: bool = True,
    block_quic: bool = True,
    block_risky_ports: bool = True,
    block_ipv6: bool = True,
    harden_tls: bool = True,
    include_geo_tags: bool = False,
    socks_port: int = 10808,
    http_port: int = 10809,
    allow_lan: bool = False,
    extra_domains: str | list[str] | tuple[str, ...] | None = None,
    extra_cidrs: str | list[str] | tuple[str, ...] | None = None,
    warp_config: Any | None = None,
    warp_mode: str = "auto",
    warp_before: bool = False,
    warp_before_mode: str = "masque",
    aether_socks: str = "127.0.0.1:1819",
) -> dict[str, Any]:
    """واسط یکپارچه تولید فایل واحد برای هر پراکسی سالم به‌همراه قوانین امنیتی، دایرکت ایران و WARP اختیاری (قبل/بعد)."""
    eff_fmt = (fmt or "xray-chocolate4u").strip().lower()
    if eff_fmt in {"xray-chocolate4u", "chocolate4u", "xray-lite", "v2rayng-lite"}:
        eff_fmt = "xray-chocolate4u"
    elif eff_fmt in {"sing-box", "sb"}:
        eff_fmt = "singbox"
    elif eff_fmt in {"mihomo", "flclash", "yaml"}:
        eff_fmt = "clash"
    elif eff_fmt not in {"xray", "xray-chocolate4u", "singbox", "clash"}:
        raise ValueError(f"فرمت اکسپورت نامعتبر است: {fmt} (مقادیر مجاز: xray-chocolate4u, xray, singbox, clash)")

    uri, remark = _extract_uri_and_remark(proxy)
    safe_base = _sanitize_filename(remark or "proxy", "proxy")
    sec_dict = SecurityProfile(
        block_ads=block_ads,
        block_malware=block_malware,
        block_bittorrent=block_bittorrent,
        block_webrtc_stun=block_webrtc_stun,
        block_quic=block_quic,
        block_risky_ports=block_risky_ports,
        block_ipv6=block_ipv6,
        harden_tls=harden_tls,
    ).to_dict()

    if eff_fmt == "xray-chocolate4u":
        doc = build_single_proxy_xray_chocolate4u_lite(
            proxy,
            block_ads=block_ads,
            block_malware=block_malware,
            block_bittorrent=block_bittorrent,
            block_webrtc_stun=block_webrtc_stun,
            block_quic=block_quic,
            block_risky_ports=block_risky_ports,
            block_ipv6=block_ipv6,
            harden_tls=harden_tls,
            socks_port=socks_port,
            http_port=http_port,
            allow_lan=allow_lan,
            extra_domains=extra_domains,
            extra_cidrs=extra_cidrs,
            warp_config=warp_config,
            warp_mode=warp_mode,
            warp_before=warp_before,
            warp_before_mode=warp_before_mode,
            aether_socks=aether_socks,
        )
        content_bytes = orjson.dumps(doc, option=orjson.OPT_INDENT_2)
        meta = doc.get("iran_direct_meta", {})
        w_suf = "_warp_before" if warp_before else ("_warp" if warp_config is not None else "")
        return {
            "format": eff_fmt,
            "filename": f"{safe_base}{w_suf}_iran_direct_chocolate4u_lite.json",
            "content_type": "application/json; charset=utf-8",
            "content_bytes": content_bytes,
            "content_text": content_bytes.decode("utf-8", errors="replace"),
            "proxy_uri": uri,
            "proxy_remark": remark or safe_base,
            "iran_domains_count": len(meta.get("direct_domains") or []),
            "iran_cidrs_count": len(meta.get("direct_ips") or []),
            "private_cidrs_count": 1,
            "enable_tun": False,
            "block_ads": bool(block_ads),
            "block_malware": bool(block_malware),
            "security_profile": sec_dict,
            "lite_mode": True,
        }

    ir_domains, ir_cidrs = load_iran_direct_rule_data(
        output_dir=output_dir,
        extra_domains=extra_domains,
        extra_cidrs=extra_cidrs,
        compact_ir_subdomains=True,
    )

    if eff_fmt == "xray":
        doc = build_single_proxy_xray_iran_direct(
            proxy,
            output_dir=output_dir,
            block_ads=block_ads,
            block_bittorrent=block_bittorrent,
            block_webrtc_stun=block_webrtc_stun,
            block_quic=block_quic,
            block_risky_ports=block_risky_ports,
            block_ipv6=block_ipv6,
            harden_tls=harden_tls,
            include_geo_tags=include_geo_tags,
            socks_port=socks_port,
            http_port=http_port,
            allow_lan=allow_lan,
            extra_domains=extra_domains,
            extra_cidrs=extra_cidrs,
            warp_config=warp_config,
            warp_mode=warp_mode,
            warp_before=warp_before,
            warp_before_mode=warp_before_mode,
            aether_socks=aether_socks,
        )
        content_bytes = orjson.dumps(doc, option=orjson.OPT_INDENT_2)
        content_type = "application/json; charset=utf-8"
        w_suf_x = "_warp_before" if warp_before else ("_warp" if warp_config is not None else "")
        filename = f"{safe_base}{w_suf_x}_iran_direct_xray.json"
    elif eff_fmt == "singbox":
        doc = build_single_proxy_singbox_iran_direct(
            proxy,
            output_dir=output_dir,
            enable_tun=enable_tun,
            block_ads=block_ads,
            block_bittorrent=block_bittorrent,
            block_webrtc_stun=block_webrtc_stun,
            block_quic=block_quic,
            block_risky_ports=block_risky_ports,
            block_ipv6=block_ipv6,
            harden_tls=harden_tls,
            socks_port=socks_port,
            http_port=http_port,
            allow_lan=allow_lan,
            extra_domains=extra_domains,
            extra_cidrs=extra_cidrs,
        )
        content_bytes = orjson.dumps(doc, option=orjson.OPT_INDENT_2)
        content_type = "application/json; charset=utf-8"
        filename = f"{safe_base}_iran_direct_singbox{'_tun' if enable_tun else ''}.json"
    else:
        yaml_txt = build_single_proxy_clash_iran_direct(
            proxy,
            output_dir=output_dir,
            block_ads=block_ads,
            block_webrtc_stun=block_webrtc_stun,
            block_quic=block_quic,
            block_risky_ports=block_risky_ports,
            block_ipv6=block_ipv6,
            harden_tls=harden_tls,
            allow_lan=allow_lan,
            extra_domains=extra_domains,
            extra_cidrs=extra_cidrs,
        )
        content_bytes = yaml_txt.encode("utf-8")
        content_type = "text/yaml; charset=utf-8"
        filename = f"{safe_base}_iran_direct_clash.yaml"

    return {
        "format": eff_fmt,
        "filename": filename,
        "content_type": content_type,
        "content_bytes": content_bytes,
        "content_text": content_bytes.decode("utf-8", errors="replace"),
        "proxy_uri": uri,
        "proxy_remark": remark or safe_base,
        "iran_domains_count": len(ir_domains),
        "iran_cidrs_count": len(ir_cidrs),
        "private_cidrs_count": len(PRIVATE_LAN_CIDRS),
        "enable_tun": bool(enable_tun) if eff_fmt == "singbox" else False,
        "block_ads": bool(block_ads),
        "block_malware": bool(block_malware),
        "security_profile": sec_dict,
        "lite_mode": False,
    }


def write_iran_direct_single_exports(
    output_dir: Path,
    best_proxy: HealthyProxyRecord | dict[str, Any] | str | None,
    *,
    block_ads: bool = True,
) -> dict[str, Any]:
    """ذخیره اتمیک فایل‌های یکپارچه دایرکت ایران و فایل سبک Chocolate4U در `output/exports/`."""
    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    sec = SecurityProfile(block_ads=block_ads)

    for fmt, out_override in (
        ("chocolate4u", "iran_direct_rules_chocolate4u.json"),
        ("xray", None),
        ("singbox", None),
        ("clash", None),
        ("txt", None),
    ):
        raw_b, _, fname = render_iran_direct_rules_file(fmt, output_dir=output_dir, security=sec)
        p = exp_dir / (out_override or fname)
        atomic_write_bytes(p, raw_b, fsync=False)
        written[f"rules_{fmt}"] = str(p)

    if best_proxy is not None:
        for fmt, out_name in (
            ("xray-chocolate4u", "best_proxy_iran_direct_chocolate4u.json"),
            ("xray", "best_proxy_iran_direct_xray.json"),
            ("singbox", "best_proxy_iran_direct_singbox.json"),
            ("clash", "best_proxy_iran_direct_clash.yaml"),
        ):
            try:
                res = export_single_proxy_with_iran_direct(
                    best_proxy,
                    fmt=fmt,
                    output_dir=output_dir,
                    enable_tun=False,
                    block_ads=block_ads,
                )
                p = exp_dir / out_name
                atomic_write_bytes(p, res["content_bytes"], fsync=False)
                written[f"best_{fmt}"] = str(p)
            except Exception:
                continue

    domains, cidrs = load_iran_direct_rule_data(output_dir=output_dir)
    return {
        "iran_domains_count": len(domains),
        "iran_cidrs_count": len(cidrs),
        "files": written,
    }
