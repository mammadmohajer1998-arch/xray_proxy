"""Comprehensive Iran Bypass Studio & Pure-Python Protobuf `.dat` Builder (v108).

Features:
1) 100% Pure-Python Xray-core / v2rayNG Protobuf binary encoder & decoder for:
   - `geosite.dat` (`GeoSiteList` -> `IR`, `IRAN-APPS`, `IRAN-CUSTOM`, `IRAN-BANKS`,
     `IRAN-GOV`, `IRAN-SHOP`, `IRAN-MEDIA`, `IRAN-MESSENGERS`, `CATEGORY-ADS-ALL`, `PRIVATE`)
   - `geoip.dat` (`GeoIPList` -> `IR` collapsed IPv4/IPv6 CIDRs + `PRIVATE` LAN CIDRs)
   Zero external `protobuf` dependency — works identically on Windows 11 & unrooted Android 16 Termux.
2) Ultra-comprehensive offline seed catalog:
   - 380+ Iranian & Persian websites, banking/payment gateways, crypto exchanges, government portals,
     universities, media, e-commerce, ride-hailing, ISPs & Iranian app API domains
   - 170+ Iranian Android package IDs (for v2rayNG Per-App Proxy bypass)
   - 75+ Iranian Windows desktop executables (for v2rayN / Clash / sing-box process bypass)
   - Collapsed RIPE Iranian IPv4 CIDRs + Private LAN CIDRs
3) Smart Local Device Scanner:
   - Windows 11: scans Uninstall Registry keys (HKLM/HKCU/WOW6432Node), Program Files,
     LocalAppData, and running processes to detect installed Iranian apps & map their domains.
   - Android 16 (unrooted Termux): scans `pm list packages` / `cmd package list packages`
     with `/sdcard/Android/data` fallback to detect installed Iranian apps & map their domains.
4) Multi-Source Async Crawler (`crawl_iran_bypass_sources`):
   - Crawls community Iranian domain/IP/app lists (Chocolate4U, bootmortis, v2fly, ipverse,
     herrbischoff + custom user URLs) with `--upstream` support, deduplication & safe validation.
5) Full Manual Customization Store (`output/iran_bypass/custom_bypass.json`):
   - Add/remove custom domains (`domain:`, `full:`, `keyword:`, `regexp:`), CIDRs,
     Android package IDs, Windows `.exe` names, excluded/force-proxy domains, and custom crawler URLs.
6) Complete Output Bundle:
   - `geosite.dat`, `geoip.dat`, `iran_bypass_android_packages.txt`,
     `iran_bypass_windows_processes.txt`, `iran_bypass_v2rayng_routing.json`,
     `iran_bypass_singbox_rules.json`, `iran_bypass_clash_rules.yaml`, `iran_bypass_bundle.zip`
   - Optional 1-click install of `geosite.dat` & `geoip.dat` directly into `bin/`.
"""
from __future__ import annotations

import asyncio
import bisect
import ipaddress
import os
import re
import socket
import subprocess
import time
import zipfile
from urllib.parse import quote, urlsplit
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from models.schemas import PRIVATE_LAN_CIDRS, PRIVATE_LAN_IPV4_CIDRS
from storage.multi_exporter import AD_BLOCK_DOMAIN_SUFFIXES
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines
from utils.iran_direct_rules import (
    IRAN_DIRECT_DOMAINS_FULL,
    IRAN_DIRECT_IPV4_CIDRS,
    IRAN_NON_IR_PERSIAN_DOMAINS,
    load_iran_direct_rule_data,
)


def get_iran_direct_domains(output_dir: Path | None = None) -> tuple[str, ...]:
    if output_dir is not None:
        try:
            doms, _ = load_iran_direct_rule_data(output_dir=output_dir)
            if doms:
                return tuple(doms)
        except Exception:
            pass
    return IRAN_DIRECT_DOMAINS_FULL


def get_iran_direct_ipv4_cidrs() -> tuple[str, ...]:
    return IRAN_DIRECT_IPV4_CIDRS
from utils.net_socket import http_fetch_raw
from utils.upstream import UpstreamProxy

# =============================================================================
# 1. Pure-Python Protobuf Wire-Format Encoder / Decoder for geosite.dat & geoip.dat
#    Matches Xray-core `app/router/routercommon/common.proto` bit-for-bit.
# =============================================================================

DOMAIN_TYPE_PLAIN = 0       # keyword substring
DOMAIN_TYPE_REGEX = 1       # regular expression
DOMAIN_TYPE_ROOT = 2        # domain suffix (matches domain + subdomains)
DOMAIN_TYPE_FULL = 3        # exact domain match

_DOMAIN_PREFIX_TO_TYPE: dict[str, int] = {
    "keyword:": DOMAIN_TYPE_PLAIN,
    "plain:": DOMAIN_TYPE_PLAIN,
    "regexp:": DOMAIN_TYPE_REGEX,
    "regex:": DOMAIN_TYPE_REGEX,
    "domain:": DOMAIN_TYPE_ROOT,
    "full:": DOMAIN_TYPE_FULL,
}

_TYPE_TO_PREFIX: dict[int, str] = {
    DOMAIN_TYPE_PLAIN: "keyword:",
    DOMAIN_TYPE_REGEX: "regexp:",
    DOMAIN_TYPE_ROOT: "domain:",
    DOMAIN_TYPE_FULL: "full:",
}

_VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def _pb_varint(n: int) -> bytes:
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_read_varint(buf: memoryview | bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
        if shift > 70:
            raise ValueError("Invalid protobuf varint")
    raise ValueError("Truncated protobuf varint")


def _pb_tag(field_num: int, wire_type: int) -> bytes:
    return _pb_varint((field_num << 3) | wire_type)


def _pb_bytes(field_num: int, payload: bytes) -> bytes:
    return _pb_tag(field_num, 2) + _pb_varint(len(payload)) + payload


def _pb_str(field_num: int, text: str) -> bytes:
    return _pb_bytes(field_num, text.encode("utf-8"))


def _pb_uint(field_num: int, val: int) -> bytes:
    return _pb_tag(field_num, 0) + _pb_varint(val)


def normalize_domain_rule(raw: str) -> tuple[int, str] | None:
    """نرمال‌سازی یک قاعده دامنه به `(Domain.Type, value)` استاندارد Xray."""
    s = (raw or "").strip()
    if not s or s.startswith(("#", "//", ";")):
        return None
    # حذف کامنت انتهای خط
    for sep in (" #", "\t#", " //"):
        if sep in s:
            s = s.split(sep, 1)[0].strip()
    if not s:
        return None
    low = s.lower()
    for pfx, dtype in _DOMAIN_PREFIX_TO_TYPE.items():
        if low.startswith(pfx):
            val = s[len(pfx) :].strip()
            if not val:
                return None
            if dtype != DOMAIN_TYPE_REGEX:
                val = val.lower().strip(".")
            return (dtype, val) if val else None
    # فرمت ساده‌ی `.ir` یا دامنه مستقیم
    if low.startswith("http://") or low.startswith("https://"):
        from urllib.parse import urlsplit
        low = (urlsplit(low).hostname or "").strip().lower()
    val = low.lstrip("*.").rstrip(".")
    if not val or " " in val or "/" in val:
        return None
    if not _VALID_DOMAIN_RE.match(val):
        return None
    return DOMAIN_TYPE_ROOT, val


def encode_geosite_dat(categories: dict[str, list[tuple[int, str]]]) -> bytes:
    """
    کدگذاری باینری استاندارد Xray-core / v2rayNG `geosite.dat` (GeoSiteList):
    `categories`: نگاشت `COUNTRY_CODE -> [(domain_type, value), ...]`
    """
    out = bytearray()
    for code in sorted(categories.keys()):
        cc = code.strip().upper()
        if not cc:
            continue
        raw_items = categories[code]
        seen: set[tuple[int, str]] = set()
        site_buf = bytearray()
        site_buf.extend(_pb_str(1, cc))
        for dtype, val in raw_items:
            key = (int(dtype), str(val))
            if not key[1] or key in seen:
                continue
            seen.add(key)
            dom_buf = bytearray()
            if key[0] != 0:
                dom_buf.extend(_pb_uint(1, key[0]))
            dom_buf.extend(_pb_str(2, key[1]))
            site_buf.extend(_pb_bytes(2, bytes(dom_buf)))
        if seen:
            out.extend(_pb_bytes(1, bytes(site_buf)))
    return bytes(out)


def decode_geosite_dat(raw: bytes) -> dict[str, list[tuple[int, str]]]:
    """دیکودر خالص پایتون برای خواندن و اعتبارسنجی هر فایل باینری `geosite.dat`."""
    mv = memoryview(raw)
    pos = 0
    n = len(mv)
    result: dict[str, list[tuple[int, str]]] = {}

    def _skip(wire_type: int, p: int) -> int:
        if wire_type == 0:
            _, p = _pb_read_varint(mv, p)
            return p
        if wire_type == 1:
            return p + 8
        if wire_type == 2:
            ln, p = _pb_read_varint(mv, p)
            return p + ln
        if wire_type == 5:
            return p + 4
        raise ValueError(f"Unsupported wire type {wire_type}")

    def _parse_domain(sub: memoryview) -> tuple[int, str] | None:
        p2, n2 = 0, len(sub)
        dtype = 0
        val = ""
        while p2 < n2:
            tag, p2 = _pb_read_varint(sub, p2)
            fn, wt = tag >> 3, tag & 7
            if fn == 1 and wt == 0:
                dtype, p2 = _pb_read_varint(sub, p2)
            elif fn == 2 and wt == 2:
                ln, p2 = _pb_read_varint(sub, p2)
                val = bytes(sub[p2 : p2 + ln]).decode("utf-8", errors="ignore")
                p2 += ln
            else:
                if wt == 0:
                    _, p2 = _pb_read_varint(sub, p2)
                elif wt == 2:
                    ln, p2 = _pb_read_varint(sub, p2)
                    p2 += ln
                elif wt == 1:
                    p2 += 8
                elif wt == 5:
                    p2 += 4
                else:
                    break
        return (dtype, val) if val else None

    while pos < n:
        tag, pos = _pb_read_varint(mv, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 1 and wt == 2:
            ln, pos = _pb_read_varint(mv, pos)
            site_view = mv[pos : pos + ln]
            pos += ln
            p1, n1 = 0, len(site_view)
            cc = ""
            doms: list[tuple[int, str]] = []
            while p1 < n1:
                t1, p1 = _pb_read_varint(site_view, p1)
                f1, w1 = t1 >> 3, t1 & 7
                if f1 == 1 and w1 == 2:
                    l1, p1 = _pb_read_varint(site_view, p1)
                    cc = bytes(site_view[p1 : p1 + l1]).decode("utf-8", errors="ignore").upper()
                    p1 += l1
                elif f1 == 2 and w1 == 2:
                    l1, p1 = _pb_read_varint(site_view, p1)
                    d = _parse_domain(site_view[p1 : p1 + l1])
                    if d is not None:
                        doms.append(d)
                    p1 += l1
                else:
                    if w1 == 0:
                        _, p1 = _pb_read_varint(site_view, p1)
                    elif w1 == 2:
                        l1, p1 = _pb_read_varint(site_view, p1)
                        p1 += l1
                    elif w1 == 1:
                        p1 += 8
                    elif w1 == 5:
                        p1 += 4
                    else:
                        break
            if cc:
                result.setdefault(cc, []).extend(doms)
        else:
            pos = _skip(wt, pos)
    return result


def encode_geoip_dat(categories: dict[str, list[str]]) -> bytes:
    """
    کدگذاری باینری استاندارد Xray-core / v2rayNG `geoip.dat` (GeoIPList):
    `categories`: نگاشت `COUNTRY_CODE -> [cidr_str, ...]` (پشتیبانی کامل IPv4 و IPv6 + تجمیع خودکار CIDR).
    """
    out = bytearray()
    for code in sorted(categories.keys()):
        cc = code.strip().upper()
        if not cc:
            continue
        v4_nets: list[ipaddress.IPv4Network] = []
        v6_nets: list[ipaddress.IPv6Network] = []
        for raw_c in categories[code]:
            s = (raw_c or "").strip()
            if not s or s.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(s, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    v4_nets.append(net)
                else:
                    v6_nets.append(net)
            except ValueError:
                continue
        collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
        collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []
        all_nets = [*collapsed_v4, *collapsed_v6]
        if not all_nets:
            continue
        geo_buf = bytearray()
        geo_buf.extend(_pb_str(1, cc))
        for net in all_nets:
            c_buf = bytearray()
            c_buf.extend(_pb_bytes(1, net.network_address.packed))
            c_buf.extend(_pb_uint(2, net.prefixlen))
            geo_buf.extend(_pb_bytes(2, bytes(c_buf)))
        out.extend(_pb_bytes(1, bytes(geo_buf)))
    return bytes(out)


def decode_geoip_dat(raw: bytes) -> dict[str, list[str]]:
    """دیکودر خالص پایتون برای خواندن و اعتبارسنجی هر فایل باینری `geoip.dat`."""
    mv = memoryview(raw)
    pos = 0
    n = len(mv)
    result: dict[str, list[str]] = {}
    while pos < n:
        tag, pos = _pb_read_varint(mv, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 1 and wt == 2:
            ln, pos = _pb_read_varint(mv, pos)
            gv = mv[pos : pos + ln]
            pos += ln
            p1, n1 = 0, len(gv)
            cc = ""
            cidrs: list[str] = []
            while p1 < n1:
                t1, p1 = _pb_read_varint(gv, p1)
                f1, w1 = t1 >> 3, t1 & 7
                if f1 == 1 and w1 == 2:
                    l1, p1 = _pb_read_varint(gv, p1)
                    cc = bytes(gv[p1 : p1 + l1]).decode("utf-8", errors="ignore").upper()
                    p1 += l1
                elif f1 == 2 and w1 == 2:
                    l1, p1 = _pb_read_varint(gv, p1)
                    cv = gv[p1 : p1 + l1]
                    p1 += l1
                    p2, n2 = 0, len(cv)
                    ip_b = b""
                    pfx = 0
                    while p2 < n2:
                        t2, p2 = _pb_read_varint(cv, p2)
                        f2, w2 = t2 >> 3, t2 & 7
                        if f2 == 1 and w2 == 2:
                            l2, p2 = _pb_read_varint(cv, p2)
                            ip_b = bytes(cv[p2 : p2 + l2])
                            p2 += l2
                        elif f2 == 2 and w2 == 0:
                            pfx, p2 = _pb_read_varint(cv, p2)
                        else:
                            if w2 == 0:
                                _, p2 = _pb_read_varint(cv, p2)
                            elif w2 == 2:
                                l2, p2 = _pb_read_varint(cv, p2)
                                p2 += l2
                            else:
                                break
                    if len(ip_b) in (4, 16):
                        addr = ipaddress.ip_address(ip_b)
                        cidrs.append(f"{addr}/{pfx}")
                else:
                    if w1 == 0:
                        _, p1 = _pb_read_varint(gv, p1)
                    elif w1 == 2:
                        l1, p1 = _pb_read_varint(gv, p1)
                        p1 += l1
                    else:
                        break
            if cc:
                result.setdefault(cc, []).extend(cidrs)
        else:
            if wt == 0:
                _, pos = _pb_read_varint(mv, pos)
            elif wt == 2:
                ln, pos = _pb_read_varint(mv, pos)
                pos += ln
            elif wt == 1:
                pos += 8
            elif wt == 5:
                pos += 4
            else:
                break
    return result


# =============================================================================
# 2. Comprehensive Curated Catalog of Iranian Sites, Banks, Messengers,
#    Android Packages (170+) & Windows Desktop Apps (75+)
# =============================================================================

IRAN_EXTRA_CATEGORIES: dict[str, tuple[str, ...]] = {
    "IRAN-BANKS": (
        "shaparak.ir", "bmi.ir", "baam.bmi.ir", "bankmellat.ir", "ebanking.bankmellat.ir",
        "tejaratbank.ir", "bsi.ir", "banksepah.ir", "bki.ir", "refah-bank.ir", "bank-maskan.ir",
        "sb24.ir", "sb24.com", "bpi.ir", "bpi.com", "parsian-bank.ir", "pec.ir", "enbank.ir",
        "karafarinbank.ir", "sinabank.ir", "bank-day.ir", "shahr-bank.ir", "tourismbank.ir",
        "ba24.ir", "middleeastbank.ir", "izbank.ir", "postbank.ir", "qmb.ir", "rqbank.ir",
        "blubank.com", "blu.bank", "wepod.ir", "bankino.digital", "abam.ir", "hibank.ir",
        "zarinpal.com", "behpardakht.com", "sep.ir", "sadadpsp.com", "asanpardakht.ir",
        "asanpardakht.com", "ap.ir", "724.ir", "mydigipay.com", "digipay.com", "vandar.io",
        "idpay.ir", "zibal.ir", "payping.ir", "nextpay.org", "sepehrpay.com", "paystar.ir",
        "top.ir", "ewano.app", "sekeh.behpardakht.com", "jibit.ir", "bitpay.ir",
        "nobitex.ir", "wallex.ir", "ramzinex.com", "bitpin.ir", "bitpin.org", "tabdeal.org",
        "tetherland.com", "abantether.com", "ompfinex.com", "exir.io", "bit24.cash", "sarmayex.com",
        "tsetmc.com", "tsetmc.ir", "codal.ir", "sejam.ir", "csdiran.ir", "farabourse.com",
        "emofid.com", "mofidonline.com", "agah.com", "exirbroker.com", "charisma.ir", "tadbirrlc.com",
    ),
    "IRAN-MESSENGERS": (
        "rubika.ir", "rubino.ir", "eitaa.com", "eitaa.ir", "eitaayar.ir", "bale.ai", "ble.ir",
        "splus.ir", "sapp.ir", "igap.net", "gap.im", "shad.ir", "medu.ir", "skyroom.online",
        "gharar.ir", "alocom.co", "roomeet.ir",
    ),
    "IRAN-SHOP": (
        "digikala.com", "digistyle.com", "digiclub.ir", "fidibo.com", "komodaa.com",
        "snapp.ir", "snapp.cab", "snappfood.ir", "snapp.market", "snapp.express", "snapp.doctor",
        "snapptrip.com", "snappbox.com", "snapppay.ir", "tapsi.ir", "tapsi.cab", "alopeyk.com",
        "divar.ir", "sheypoor.com", "torob.com", "emalls.ir", "basalam.com", "technolife.ir",
        "banimode.com", "okala.com", "khanoumi.com", "timcheh.com", "esam.ir", "ponisha.ir",
        "karlancer.com", "jobinja.ir", "jobvision.ir", "e-estekhdam.com", "irantalent.com",
        "alibaba.ir", "mrbilit.com", "flytoday.ir", "ghasedak24.com", "jabama.com", "jajiga.com",
        "otaghak.com", "mihmansho.com", "safarmarket.com", "raja.ir", "payaneha.ir",
        "cafebazaar.ir", "myket.ir", "sibche.com", "sibapp.com", "anardoni.com", "farsroid.com",
    ),
    "IRAN-MEDIA": (
        "aparat.com", "filimo.com", "filimomadres.com", "namava.ir", "filmnet.ir", "telewebion.com",
        "irib.ir", "iribnews.ir", "tamasha.com", "lenz.ir", "rubika.ir", "gapfilm.ir", "sheyda.com",
        "varzesh3.com", "tarafdari.com", "footballi.net", "antenn.ir", "digikalamag.com",
        "zoomit.ir", "digiato.com", "khabaronline.ir", "isna.ir", "irna.ir", "tasnimnews.com",
        "farsnews.ir", "mehrnews.com", "tabnak.ir", "asriran.com", "entekhab.ir", "eghtesadnews.com",
        "donya-e-eqtesad.com", "soft98.ir", "yasdl.com", "p30download.ir", "downloadha.com",
        "sarzamindownload.com", "par30games.net", "vgdl.ir", "tinymoviez.ir", "taaghche.com",
        "ketabrah.ir", "shenoto.com", "namlik.me", "castbox.ir", "beeptunes.com",
    ),
    "IRAN-GOV": (
        "gov.ir", "my.gov.ir", "adliran.ir", "sana.adliran.ir", "tax.gov.ir", "intamedia.ir",
        "tamin.ir", "es.tamin.ir", "sakha.epolice.ir", "epolice.ir", "rahvar120.ir",
        "post.ir", "tracking.post.ir", "sabteahval.ir", "ssaa.ir", "sanjesh.org", "azmoon.org",
        "iau.ir", "edu.iau.ac.ir", "lms.ir", "golestan.ir", "mci.ir", "irancell.ir", "rightel.ir",
        "shatel.ir", "asiatech.ir", "tci.ir", "mokhaberat.ir", "parsonline.com", "hiweb.ir",
        "zi-tel.com", "mobinnet.ir", "arvancloud.ir", "arvancloud.com", "parspack.com",
        "iranhost.com", "bertina.ir", "limoo.host", "neshan.org", "balad.ir", "naji.ir",
    ),
}

# کاتالوگ جامع اپلیکیشن‌های ایرانی (نام، دسته، پکیج‌های اندروید، پروسه‌های ویندوز، دامنه‌های مرتبط)
IRAN_APPS_CATALOG: tuple[dict[str, Any], ...] = (
    # پیام‌رسان‌ها و آموزش
    {"name": "Rubika (روبیکا)", "cat": "messenger", "android": ["app.rbmain.a", "ir.resaneh1.iptv", "app.rbmain.b"], "windows": ["rubika.exe", "rubika-desktop.exe"], "domains": ["rubika.ir", "rubino.ir", "iranlms.ir"]},
    {"name": "Eitaa (ایتا)", "cat": "messenger", "android": ["ir.eitaa.messenger", "ir.eitaa.messenger.web"], "windows": ["eitaa.exe", "eitaadesktop.exe"], "domains": ["eitaa.com", "eitaa.ir", "eitaayar.ir"]},
    {"name": "Bale (بله)", "cat": "messenger", "android": ["ir.nasim", "ai.bale.messenger"], "windows": ["bale.exe", "bale-desktop.exe"], "domains": ["bale.ai", "ble.ir"]},
    {"name": "Soroush+ (سروش پلاس)", "cat": "messenger", "android": ["mobi.mmdt.ottplus", "ir.soroush.messenger"], "windows": ["soroush.exe", "soroushplus.exe"], "domains": ["splus.ir", "sapp.ir"]},
    {"name": "iGap (آی‌گپ)", "cat": "messenger", "android": ["net.igap", "net.igap.messenger"], "windows": ["igap.exe"], "domains": ["igap.net"]},
    {"name": "Gap (گپ)", "cat": "messenger", "android": ["com.gapafzar.gap"], "windows": ["gap.exe"], "domains": ["gap.im"]},
    {"name": "Shad (شاد)", "cat": "education", "android": ["ir.medu.shad"], "windows": ["shad.exe", "shad-desktop.exe"], "domains": ["shad.ir", "medu.ir"]},
    {"name": "Skyroom (اسکای‌روم)", "cat": "education", "android": ["online.skyroom.app"], "windows": ["skyroom.exe"], "domains": ["skyroom.online"]},
    # فروشگاه‌ها، مارکت‌ها و تاکسی اینترنتی
    {"name": "Digikala (دیجی‌کالا)", "cat": "shop", "android": ["com.digikala", "com.digikala.seller", "com.digistyle"], "windows": [], "domains": ["digikala.com", "digistyle.com", "digiclub.ir"]},
    {"name": "Snapp (اسنپ)", "cat": "ride", "android": ["cab.snapp.passenger", "cab.snapp.passenger.play", "cab.snapp.driver", "com.snappfood", "com.zoodfood.android", "com.snappmarket", "com.snappbox.customer", "com.snapptrip", "ir.snapp.pay"], "windows": [], "domains": ["snapp.ir", "snapp.cab", "snappfood.ir", "snapp.market", "snapp.express", "snapptrip.com", "snappbox.com", "snapppay.ir"]},
    {"name": "Tapsi (تپسی)", "cat": "ride", "android": ["taxi.tap30.passenger", "taxi.tap30.driver", "ir.tapsi.passenger"], "windows": [], "domains": ["tapsi.ir", "tapsi.cab"]},
    {"name": "Divar (دیوار)", "cat": "shop", "android": ["ir.divar"], "windows": [], "domains": ["divar.ir"]},
    {"name": "Sheypoor (شیپور)", "cat": "shop", "android": ["com.sheypoor.mobile", "ir.sheypoor"], "windows": [], "domains": ["sheypoor.com"]},
    {"name": "Torob (ترب)", "cat": "shop", "android": ["ir.torob", "com.torob.android"], "windows": [], "domains": ["torob.com"]},
    {"name": "Basalam (باسلام)", "cat": "shop", "android": ["com.basalam.app", "ir.basalam"], "windows": [], "domains": ["basalam.com"]},
    {"name": "Cafe Bazaar (کافه‌بازار)", "cat": "store", "android": ["com.farsitel.bazaar"], "windows": [], "domains": ["cafebazaar.ir"]},
    {"name": "Myket (مایکت)", "cat": "store", "android": ["ir.mservices.market"], "windows": [], "domains": ["myket.ir"]},
    {"name": "Alibaba (علی‌بابا)", "cat": "travel", "android": ["ir.alibaba", "com.alibaba.ir"], "windows": [], "domains": ["alibaba.ir"]},
    {"name": "MrBilit (مستر بلیط)", "cat": "travel", "android": ["ir.mrbilit"], "windows": [], "domains": ["mrbilit.com"]},
    {"name": "FlyToday (فلای‌تودی)", "cat": "travel", "android": ["ir.flytoday"], "windows": [], "domains": ["flytoday.ir"]},
    {"name": "Jabama & Jajiga", "cat": "travel", "android": ["ir.jabama.android", "com.jajiga.app", "ir.otaghak.app"], "windows": [], "domains": ["jabama.com", "jajiga.com", "otaghak.com"]},
    {"name": "Okala / Banimode / Technolife", "cat": "shop", "android": ["com.okala.app", "com.banimode.app", "ir.technolife.app", "ir.khanoumi.app"], "windows": [], "domains": ["okala.com", "banimode.com", "technolife.ir", "khanoumi.com"]},
    # مسیریاب‌ها
    {"name": "Neshan (نشان)", "cat": "map", "android": ["org.rajman.neshan.traffic.navigator"], "windows": [], "domains": ["neshan.org"]},
    {"name": "Balad (بلد)", "cat": "map", "android": ["ir.balad"], "windows": [], "domains": ["balad.ir"]},
    # رسانه، ویدیو و کتاب
    {"name": "Aparat (آپارات)", "cat": "media", "android": ["com.aparat", "com.aparat.kids"], "windows": [], "domains": ["aparat.com"]},
    {"name": "Filimo (فیلیمو)", "cat": "media", "android": ["com.sabaidea.filimo", "com.aparat.filimo"], "windows": [], "domains": ["filimo.com"]},
    {"name": "Namava (نماوا)", "cat": "media", "android": ["ir.namava.app", "com.shatelland.namava.mobile"], "windows": [], "domains": ["namava.ir"]},
    {"name": "Filmnet (فیلم‌نت)", "cat": "media", "android": ["ir.filmnet.android"], "windows": [], "domains": ["filmnet.ir"]},
    {"name": "Telewebion (تلوبیون)", "cat": "media", "android": ["com.telewebion", "ir.telewebion"], "windows": [], "domains": ["telewebion.com"]},
    {"name": "Varzesh3 & Anten (ورزش۳ و آنتن)", "cat": "media", "android": ["com.varzesh3.app", "ir.anten.app"], "windows": [], "domains": ["varzesh3.com", "anten.ir"]},
    {"name": "Fidibo / Taaghche / Ketabrah", "cat": "media", "android": ["com.fidibo.app", "ir.mci.taaghche", "ir.taaghche", "ir.ketabrah"], "windows": ["fidibo.exe", "taaghche.exe"], "domains": ["fidibo.com", "taaghche.com", "ketabrah.ir"]},
    # بانک‌ها، نئوبانک‌ها و پرداخت
    {"name": "BluBank (بلوبانک)", "cat": "bank", "android": ["com.samanpr.blu"], "windows": [], "domains": ["blubank.com", "blu.bank", "sb24.ir"]},
    {"name": "Bank Melli / Baam (بام ملی)", "cat": "bank", "android": ["com.bmi.bam", "ir.bmi.melli", "ir.bmi.bale"], "windows": ["baam.exe"], "domains": ["bmi.ir", "baam.bmi.ir"]},
    {"name": "Bank Mellat (همراه‌بانک ملت)", "cat": "bank", "android": ["com.pmb.mobile", "ir.bankmellat.mobilebank"], "windows": ["mellatbank.exe"], "domains": ["bankmellat.ir", "behpardakht.com"]},
    {"name": "Bank Tejarat (تجارت)", "cat": "bank", "android": ["ir.tejaratbank.tata.mobile.android.tejarat", "com.tejarat.mobile"], "windows": [], "domains": ["tejaratbank.ir"]},
    {"name": "Bank Saderat (صادرات)", "cat": "bank", "android": ["com.saderat.mobile", "ir.bsi.mobilebank"], "windows": [], "domains": ["bsi.ir"]},
    {"name": "Bank Sepah (سپه)", "cat": "bank", "android": ["com.sepah.mobile", "ir.banksepah.mobilebank"], "windows": [], "domains": ["banksepah.ir"]},
    {"name": "Bank Pasargad & WePod (پاسارگاد و ویپاد)", "cat": "bank", "android": ["com.bpi.mobile", "ir.bpi.mobilebank", "ir.pod.wepod"], "windows": [], "domains": ["bpi.ir", "bpi.com", "wepod.ir"]},
    {"name": "Bank Saman (سامان)", "cat": "bank", "android": ["com.samanpr.mobilebank", "ir.sb24.mobilebank"], "windows": [], "domains": ["sb24.ir", "sb24.com"]},
    {"name": "Bank Parsian (پارسیان)", "cat": "bank", "android": ["com.parsian.mobile", "ir.pec.mobilebank"], "windows": [], "domains": ["parsian-bank.ir", "pec.ir"]},
    {"name": "Bank Keshavarzi (کشاورزی)", "cat": "bank", "android": ["com.keshavarzi.mobile", "ir.bki.mobilebank"], "windows": [], "domains": ["bki.ir"]},
    {"name": "Bank Maskan (مسکن)", "cat": "bank", "android": ["ir.bankmaskan.mobilebank"], "windows": [], "domains": ["bank-maskan.ir"]},
    {"name": "Bank Refah (رفاه)", "cat": "bank", "android": ["com.refah.mobile", "ir.refahbank.mobilebank"], "windows": [], "domains": ["refah-bank.ir"]},
    {"name": "Bank Shahr (شهر)", "cat": "bank", "android": ["com.shahr.mobile", "ir.shahrbank.mobilebank"], "windows": [], "domains": ["shahr-bank.ir"]},
    {"name": "Bank Ayandeh / Abank (آینده)", "cat": "bank", "android": ["com.ayandeh.mobile", "ir.ba24.abank"], "windows": [], "domains": ["ba24.ir"]},
    {"name": "Bank Mehr Iran (مهر ایران)", "cat": "bank", "android": ["com.qmb.mobile", "ir.qmb.mobilebank"], "windows": [], "domains": ["qmb.ir"]},
    {"name": "Bank Resalat (رسالت)", "cat": "bank", "android": ["com.resalat.mobile", "ir.rqbank.mobilebank"], "windows": [], "domains": ["rqbank.ir"]},
    {"name": "Bank Eghtesad Novin / Sina / Day / Karafarin / Post", "cat": "bank", "android": ["com.enbank.mobile", "com.sinabank.mobile", "com.daybank.mobile", "ir.karafarinbank.mobilebank", "com.postbank.mobile", "ir.tourismbank.mobilebank", "ir.middleeastbank.mobile"], "windows": [], "domains": ["enbank.ir", "sinabank.ir", "bank-day.ir", "karafarinbank.ir", "postbank.ir", "tourismbank.ir", "middleeastbank.ir"]},
    {"name": "AsanPardakht / آپ", "cat": "payment", "android": ["ir.ap.app", "com.asanpardakht.android"], "windows": [], "domains": ["asanpardakht.ir", "asanpardakht.com", "ap.ir"]},
    {"name": "724 (هفت‌بیست‌وچهار)", "cat": "payment", "android": ["ir.sep.android.mobilebanking", "ir.sep.app724"], "windows": [], "domains": ["724.ir", "sep.ir"]},
    {"name": "DigiPay (دیجی‌پی)", "cat": "payment", "android": ["com.mydigipay.app"], "windows": [], "domains": ["mydigipay.com", "digipay.com"]},
    {"name": "TOP / Ewano / Sekeh / Sadad", "cat": "payment", "android": ["ir.top.app", "ir.ewano.app", "com.bpm.sekeh", "ir.sadad.iva"], "windows": [], "domains": ["top.ir", "ewano.app", "behpardakht.com", "sadadpsp.com"]},
    # صرافی‌ها و بورس ایران
    {"name": "Nobitex (نوبیتکس)", "cat": "finance", "android": ["ir.nobitex", "com.nobitex.app"], "windows": ["nobitex.exe"], "domains": ["nobitex.ir"]},
    {"name": "Wallex / Ramzinex / Bitpin / Tabdeal / Tetherland", "cat": "finance", "android": ["ir.wallex", "com.ramzinex", "ir.bitpin", "ir.tabdeal", "ir.tetherland", "ir.abantether", "com.ompfinex", "ir.exir"], "windows": ["easytrader.exe", "mofidtrader.exe", "agah.exe", "metatrader_mofid.exe"], "domains": ["wallex.ir", "ramzinex.com", "bitpin.ir", "tabdeal.org", "tetherland.com", "abantether.com", "ompfinex.com", "exir.io", "emofid.com", "agah.com"]},
    # اپراتورها و خدمات دولتی
    {"name": "MyMCI (همراه من)", "cat": "isp", "android": ["ir.mci.ecareapp"], "windows": [], "domains": ["mci.ir"]},
    {"name": "MyIrancell (ایرانسل من)", "cat": "isp", "android": ["com.mtnirancell.myirancell", "ir.irancell.myirancell"], "windows": [], "domains": ["irancell.ir"]},
    {"name": "MyRightel / MyShatel / Asiatech / Mokhaberat", "cat": "isp", "android": ["ir.rightel.myrightel", "ir.shatel.myshatel", "ir.asiatech.myasiatech", "ir.tci.mytci"], "windows": [], "domains": ["rightel.ir", "shatel.ir", "asiatech.ir", "tci.ir"]},
    {"name": "MyGov / Tamin / Police / Post / Azki / Bimebazar", "cat": "gov", "android": ["ir.gov.my", "ir.tamin.es", "ir.epolice.policeman", "ir.post.tracking", "ir.azki", "ir.bimebazar"], "windows": ["rahkaran.exe", "holoo.exe", "sepidar.exe", "mahak.exe", "parsian_hesabdari.exe", "didar.exe", "hamkaran.exe", "adobeconnect.exe"], "domains": ["my.gov.ir", "tamin.ir", "epolice.ir", "post.ir", "azki.com", "bimebazar.com"]},
)

# منابع معتبر و تخصصی گیت‌هاب برای خزش خودکار سایت‌ها، رنج IP ایران و لیست فیلترشده‌ها (v109 Pro Crawler)
DEFAULT_IRAN_CRAWL_SOURCES: tuple[dict[str, str], ...] = (
    {
        "id": "chocolate4u_direct",
        "name": "Chocolate4U/Iran-v2ray-rules (Direct Domains)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/main/src/custom-direct.txt",
    },
    {
        "id": "bootmortis_ir_hosted",
        "name": "bootmortis/iran-hosted-domains (domains.txt)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/main/domains.txt",
    },
    {
        "id": "samadipour_ir_hosted",
        "name": "SamadiPour/iran-hosted-domains (domains.txt)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/SamadiPour/iran-hosted-domains/main/domains.txt",
    },
    {
        "id": "v2fly_category_ir",
        "name": "v2fly/domain-list-community (category-ir)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-ir",
    },
    {
        "id": "v2fly_bank_ir",
        "name": "v2fly/domain-list-community (category-bank-ir)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-bank-ir",
    },
    {
        "id": "v2fly_gov_ir",
        "name": "v2fly/domain-list-community (category-gov-ir)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-gov-ir",
    },
    {
        "id": "v2fly_shopping_ir",
        "name": "v2fly/domain-list-community (category-shopping-ir)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-shopping-ir",
    },
    {
        "id": "v2fly_tech_ir",
        "name": "v2fly/domain-list-community (category-tech-ir)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-tech-ir",
    },
    {
        "id": "v2fly_media_ir",
        "name": "v2fly/domain-list-community (category-media-ir)",
        "kind": "domains",
        "url": "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-media-ir",
    },
    {
        "id": "ipverse_ir_v4",
        "name": "ipverse/rir-ip (Iran IPv4 Aggregated)",
        "kind": "cidrs",
        "url": "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ir/ipv4-aggregated.txt",
    },
    {
        "id": "ipverse_ir_v6",
        "name": "ipverse/rir-ip (Iran IPv6 Aggregated)",
        "kind": "cidrs",
        "url": "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ir/ipv6-aggregated.txt",
    },
    {
        "id": "herrbischoff_ir_v4",
        "name": "herrbischoff/country-ip-blocks (Iran IPv4)",
        "kind": "cidrs",
        "url": "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/ir.cidr",
    },
    {
        "id": "herrbischoff_ir_v6",
        "name": "herrbischoff/country-ip-blocks (Iran IPv6)",
        "kind": "cidrs",
        "url": "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv6/ir.cidr",
    },
    {
        "id": "chocolate4u_proxy_blocked",
        "name": "Chocolate4U/Iran-v2ray-rules (Filtered/Force-Proxy Guard)",
        "kind": "blocked",
        "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/main/src/custom-proxy.txt",
    },
)

# لیست قطعی سایت‌های فارسی‌زبان یا بین‌المللی فیلترشده در ایران که هرگز نباید وارد Bypass شوند
# (مثلاً BBC فارسی، ایران‌اینترنشنال، رادیو فردا، تلگرام، یوتیوب و... حتی با وجود محتوای فارسی باید از VPN عبور کنند)
BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS: frozenset[str] = frozenset({
    # رسانه‌ها و سایت‌های فارسی‌زبان فیلترشده
    "bbc.com", "bbc.co.uk", "bbcpersian.com", "bbci.co.uk",
    "iranintl.com", "iranintltv.com", "radiofarda.com", "rferl.org",
    "voanews.com", "voafarsi.com", "dw.com", "euronews.com",
    "independentpersian.com", "manototv.com", "manoto.news", "manoto1.com",
    "radiozamaneh.com", "iranwire.com", "kayhan.london", "roozonline.com",
    "gooya.com", "news.gooya.com", "balatarin.com", "peykeiran.com",
    "radiojavan.com", "rjapp.io", "persian.rfi.fr", "rfi.fr",
    "hrana.org", "hra-news.org", "amnesty.org", "hrw.org",
    "filterwatch.org", "miangroup.org", "article19.org",
    # شبکه‌های اجتماعی، پیام‌رسان‌ها و سرویس‌های جهانی فیلترشده در ایران
    "telegram.org", "t.me", "telegram.me", "tdesktop.com", "telegra.ph",
    "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
    "instagram.com", "cdninstagram.com", "threads.net",
    "facebook.com", "fb.com", "fbcdn.net", "messenger.com",
    "twitter.com", "x.com", "twimg.com", "t.co",
    "whatsapp.com", "whatsapp.net", "signal.org", "viber.com", "line.me",
    "discord.com", "discord.gg", "discordapp.com",
    "tiktok.com", "tiktokcdn.com", "snapchat.com", "pinterest.com",
    "reddit.com", "redd.it", "medium.com", "substack.com",
    "soundcloud.com", "spotify.com", "netflix.com", "twitch.tv", "vimeo.com",
    "clubhouse.com", "bsky.app", "mastodon.social",
    "openai.com", "chatgpt.com", "claude.ai", "anthropic.com",
    "gemini.google.com", "perplexity.ai", "grok.com", "x.ai",
    "paypal.com", "stripe.com", "wise.com", "binance.com", "coinbase.com",
    "kraken.com", "kucoin.com", "bybit.com", "okx.com",
    "dropbox.com", "mega.nz", "patreon.com", "onlyfans.com",
})

# کاندیداهای پرکاربرد فارسی و ایرانی برای راستی‌آزمایی زنده (فارسی + دسترسی مستقیم بدون فیلتر)
PERSIAN_DIRECT_VERIFY_SEEDS: tuple[str, ...] = (
    "bmi.ir", "bankmellat.ir", "bsi.ir", "tejaratbank.ir", "banksepah.ir",
    "bpi.ir", "sb24.ir", "blu.bank", "shaparak.ir", "zarinpal.com",
    "digikala.com", "divar.ir", "snapp.ir", "tapsi.ir", "torob.com",
    "basalam.com", "aparat.com", "filimo.com", "namava.ir", "varzesh3.com",
    "cafebazaar.ir", "myket.ir", "zoomit.ir", "digiato.com", "soft98.ir",
    "faradars.org", "quera.org", "tasnimnews.com", "mehrnews.com", "tgju.org",
)

_PERSIAN_UNIQUE_CHAR_RE = re.compile(r"[پچژگکی]")
_HTML_LANG_FA_RE = re.compile(r"""(?:<html[^>]*\b(?:xml:)?lang\s*=\s*["']?fa(?:-[a-z]{2})?\b|content=["'][^"']*\bfa(?:[_-]ir)?\b)""", re.IGNORECASE)
_IRAN_BLOCKPAGE_MARKERS: tuple[str, ...] = (
    "peyvandha.ir",
    "internet.ir/blocked",
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    "دسترسی به این سایت امکان پذیر نمی باشد",
    "دسترسی به سایت مورد نظر امکان پذیر نمی باشد",
    "مشترک گرامی دسترسی به این سایت",
    "کارگروه تعیین مصادیق محتوای مجرمانه",
)
_IRAN_CRAWL_GH_QUERIES: tuple[str, ...] = (
    "iran-v2ray-rules OR iran-hosted-domains OR iran-domains in:name,description",
    "geosite iran OR geoip iran v2ray OR clash in:name,description",
)

# کلیدواژه‌های تشخیص هوشمند برنامه‌های ایرانی نصب‌شده در ویندوز و اندروید
_IRAN_APP_KEYWORDS: tuple[str, ...] = (
    "rubika", "eitaa", "bale", "soroush", "igap", "shad", "digikala", "snapp", "tapsi",
    "divar", "sheypoor", "torob", "basalam", "aparat", "filimo", "namava", "telewebion",
    "cafebazaar", "myket", "neshan", "balad", "nobitex", "wallex", "ramzinex", "bitpin",
    "tabdeal", "tetherland", "mofid", "easytrader", "agah", "blubank", "bankmellat",
    "bankmelli", "tejaratbank", "saderat", "banksepah", "parsian", "pasargad", "keshavarzi",
    "refah", "shahrbank", "ayandeh", "asanpardakht", "digipay", "zarinpal", "irancell",
    "hamrah", "rightel", "shatel", "asiatech", "mokhaberat", "arvan", "holoo", "sepidar",
    "rahkaran", "mahak", "fidibo", "taaghche", "varzesh3", "skyroom", "iran", "farsi", "persian",
)
_PERSIAN_CHAR_RE = re.compile(r"[\u0600-\u06FF]")


@dataclass(slots=True)
class DetectedAppEntry:
    platform: str          # windows | android
    identifier: str        # exe name or android package id
    display_name: str
    category: str = "detected"
    source: str = ""
    domains: list[str] = field(default_factory=list)
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _bypass_dir(output_dir: Path) -> Path:
    d = output_dir / "iran_bypass"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _state_path(output_dir: Path) -> Path:
    return _bypass_dir(output_dir) / "custom_bypass.json"


def default_bypass_store() -> dict[str, Any]:
    return {
        "manual_domains": [],
        "manual_cidrs": [],
        "manual_android_packages": [],
        "manual_windows_processes": [],
        "excluded_domains": [],
        "custom_crawl_urls": [],
        "crawled_domains": [],
        "crawled_cidrs": [],
        "crawled_blocked_domains": [],
        "crawled_sources_meta": [],
        "verified_direct_domains": [],
        "verified_filtered_domains": [],
        "verified_probe_log": [],
        "last_crawl_at": "",
        "detected_apps": [],
        "last_device_scan_at": "",
        "last_build_meta": {},
    }


def load_bypass_store(output_dir: Path) -> dict[str, Any]:
    base = default_bypass_store()
    p = _state_path(output_dir)
    if p.is_file():
        try:
            raw = orjson.loads(p.read_bytes())
            if isinstance(raw, dict):
                for k in base:
                    if k in raw:
                        base[k] = raw[k]
        except Exception:
            pass
    return base


def save_bypass_store(output_dir: Path, data: dict[str, Any]) -> dict[str, Any]:
    base = default_bypass_store()
    for k in base:
        if k in data:
            base[k] = data[k]
    # Deduplicate string lists cleanly
    for lk in (
        "manual_domains", "manual_cidrs", "manual_android_packages",
        "manual_windows_processes", "excluded_domains", "custom_crawl_urls",
        "crawled_domains", "crawled_cidrs", "crawled_blocked_domains",
        "verified_direct_domains", "verified_filtered_domains",
    ):
        vals = base.get(lk) or []
        clean_list: list[str] = []
        seen: set[str] = set()
        for item in vals:
            s = str(item or "").strip()
            if not s or s.startswith("#"):
                continue
            low = s.lower()
            if low not in seen:
                seen.add(low)
                clean_list.append(s)
        base[lk] = clean_list
    atomic_write_bytes(_state_path(output_dir), orjson.dumps(base, option=orjson.OPT_INDENT_2), fsync=False)
    return base


def _lookup_catalog_by_pkg_or_exe(identifier: str, display_name: str = "") -> dict[str, Any] | None:
    low_id = (identifier or "").strip().lower()
    low_dn = (display_name or "").strip().lower()
    for entry in IRAN_APPS_CATALOG:
        if low_id in {p.lower() for p in entry["android"]} or low_id in {w.lower() for w in entry["windows"]}:
            return entry
    for entry in IRAN_APPS_CATALOG:
        en_low = entry["name"].lower().split("(")[0].strip()
        if en_low and len(en_low) >= 4 and (en_low in low_id or en_low in low_dn):
            return entry
    return None


def _is_likely_iranian_app(identifier: str, display_name: str = "", publisher: str = "", url_info: str = "") -> bool:
    if _lookup_catalog_by_pkg_or_exe(identifier, display_name) is not None:
        return True
    low_id = (identifier or "").strip().lower()
    if low_id.startswith("ir.") or ".ir." in low_id or low_id.endswith(".ir"):
        return True
    blob = f"{low_id} {display_name} {publisher} {url_info}".lower()
    if ".ir/" in blob or blob.endswith(".ir"):
        return True
    if _PERSIAN_CHAR_RE.search(f"{display_name} {publisher}"):
        return True
    return any(kw in blob for kw in _IRAN_APP_KEYWORDS)


def scan_installed_iranian_apps(
    *,
    platform_override: str = "auto",
    simulated_packages: list[str] | None = None,
    simulated_windows_entries: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """
    بررسی هوشمند برنامه‌های ایرانی نصب‌شده روی دستگاه کاربر (Windows 11 و Android 16 بدون روت):
    - در Windows 11: بررسی کلیدهای Registry (HKLM/HKCU Uninstall)، پوشه‌های Program Files / LocalAppData و پروسه‌های فعال.
    - در Android 16 (Termux بدون روت): بررسی `pm list packages` / `cmd package list packages` و فهرست `/sdcard/Android/data`.
    - همچنین امکان تست/تزریق فهرست پکیج (مثلاً از گوشی کاربر) را دارد.
    """
    detected: dict[tuple[str, str], DetectedAppEntry] = {}
    scanned_sources: list[str] = []
    eff_plat = platform_override.lower().strip()
    if eff_plat == "auto":
        if os.name == "nt":
            eff_plat = "windows"
        elif os.environ.get("ANDROID_ROOT") or os.environ.get("TERMUX_VERSION") or Path("/system/build.prop").exists():
            eff_plat = "android"
        else:
            eff_plat = "linux"

    def _add(plat: str, ident: str, dname: str, src: str, extra_domains: list[str] | None = None) -> None:
        key = (plat, ident.lower())
        cat_match = _lookup_catalog_by_pkg_or_exe(ident, dname)
        doms = list(dict.fromkeys([*(cat_match["domains"] if cat_match else []), *(extra_domains or [])]))
        cat_name = cat_match["cat"] if cat_match else "detected"
        label = (cat_match["name"] if cat_match else "") or dname or ident
        if key not in detected:
            detected[key] = DetectedAppEntry(
                platform=plat, identifier=ident, display_name=label,
                category=cat_name, source=src, domains=doms, enabled=True,
            )
        else:
            existing = detected[key]
            existing.domains = list(dict.fromkeys([*existing.domains, *doms]))

    # --- 1) Windows 11 Discovery ---
    if simulated_windows_entries is not None:
        scanned_sources.append("windows_entries")
        for row in simulated_windows_entries:
            exe = str(row.get("exe") or row.get("name") or "").strip()
            dname = str(row.get("display_name") or exe).strip()
            pub = str(row.get("publisher") or "").strip()
            url_i = str(row.get("url") or "").strip()
            if exe and _is_likely_iranian_app(exe, dname, pub, url_i):
                extra_d: list[str] = []
                nd = normalize_domain_rule(url_i)
                if nd is not None and nd[1].endswith(".ir"):
                    extra_d.append(nd[1])
                _add("windows", exe, dname, "windows_registry", extra_d)
    elif eff_plat == "windows" and os.name == "nt":
        try:
            import winreg  # type: ignore[import-not-found]
            reg_paths = (
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            )
            scanned_sources.append("windows_registry")
            for hive, subkey in reg_paths:
                try:
                    with winreg.OpenKey(hive, subkey) as root_k:
                        i = 0
                        while True:
                            try:
                                sk_name = winreg.EnumKey(root_k, i)
                                i += 1
                            except OSError:
                                break
                            try:
                                with winreg.OpenKey(root_k, sk_name) as app_k:
                                    def _rv(nm: str) -> str:
                                        try:
                                            v, _ = winreg.QueryValueEx(app_k, nm)
                                            return str(v or "").strip()
                                        except OSError:
                                            return ""
                                    dname = _rv("DisplayName")
                                    pub = _rv("Publisher")
                                    url_i = _rv("URLInfoAbout") or _rv("HelpLink")
                                    icon_p = _rv("DisplayIcon")
                                    inst_loc = _rv("InstallLocation")
                                    exe_name = ""
                                    for cand_p in (icon_p, inst_loc):
                                        if ".exe" in cand_p.lower():
                                            exe_name = Path(cand_p.split(",")[0].strip().strip('"')).name
                                            break
                                    if not exe_name and inst_loc and Path(inst_loc).is_dir():
                                        for ex in list(Path(inst_loc).glob("*.exe"))[:4]:
                                            if "unins" not in ex.name.lower():
                                                exe_name = ex.name
                                                break
                                    ident = exe_name or sk_name
                                    if _is_likely_iranian_app(ident, dname, pub, url_i):
                                        extra_d = []
                                        nd = normalize_domain_rule(url_i)
                                        if nd is not None:
                                            extra_d.append(nd[1])
                                        _add("windows", ident, dname or ident, "windows_registry", extra_d)
                            except OSError:
                                continue
                except OSError:
                    continue
        except Exception:
            pass

        # پروسه‌های در حال اجرا در ویندوز
        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=4.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode == 0 and proc.stdout:
                scanned_sources.append("windows_tasklist")
                for ln in proc.stdout.splitlines():
                    parts = ln.strip().split('","')
                    if parts:
                        exe = parts[0].strip('"').strip()
                        if exe.lower().endswith(".exe") and _is_likely_iranian_app(exe):
                            _add("windows", exe, exe, "windows_running_process")
        except Exception:
            pass

    # --- 2) Android 16 (Termux Unrooted) Discovery ---
    pkgs_found: list[str] = []
    if simulated_packages is not None:
        scanned_sources.append("android_packages_input")
        pkgs_found.extend(simulated_packages)
    elif eff_plat == "android":
        for cmd in (["pm", "list", "packages"], ["cmd", "package", "list", "packages"]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0)
                if proc.returncode == 0 and proc.stdout:
                    scanned_sources.append(" ".join(cmd[:2]))
                    for ln in proc.stdout.splitlines():
                        ln = ln.strip()
                        if ln.startswith("package:"):
                            ln = ln[len("package:") :].strip()
                        if ln:
                            pkgs_found.append(ln)
                    if pkgs_found:
                        break
            except Exception:
                continue
        # Fallback روی /sdcard/Android/data وقتی SELinux اندروید ۱۶ دسترسی pm را ببندد
        for data_dir in (Path("/sdcard/Android/data"), Path("/storage/emulated/0/Android/data")):
            try:
                if data_dir.is_dir():
                    scanned_sources.append(str(data_dir))
                    for ch in data_dir.iterdir():
                        if ch.is_dir() and "." in ch.name:
                            pkgs_found.append(ch.name)
                    break
            except OSError:
                continue

    for pkg in pkgs_found:
        pkg_s = str(pkg or "").strip()
        if pkg_s and _is_likely_iranian_app(pkg_s):
            _add("android", pkg_s, pkg_s, "android_installed")

    # در محیط لینوکس دسکتاپ/سرور، بررسی پروسه‌های جاری و فایل‌های .desktop محلی
    if eff_plat == "linux" and simulated_packages is None and simulated_windows_entries is None:
        scanned_sources.append("linux_desktop_entries")
        for app_dir in (Path.home() / ".local/share/applications", Path("/usr/share/applications")):
            if not app_dir.is_dir():
                continue
            try:
                for df in list(app_dir.glob("*.desktop"))[:400]:
                    nm = df.stem
                    if _is_likely_iranian_app(nm):
                        _add("windows", nm, nm, "desktop_entry")
            except OSError:
                continue

    items = [e.to_dict() for e in sorted(detected.values(), key=lambda x: (x.platform, x.display_name.lower()))]
    return {
        "platform": eff_plat,
        "scanned_sources": scanned_sources,
        "detected_count": len(items),
        "detected_apps": items,
        "catalog_android_total": sum(len(x["android"]) for x in IRAN_APPS_CATALOG),
        "catalog_windows_total": sum(len(x["windows"]) for x in IRAN_APPS_CATALOG),
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def is_iran_dns_poison_ip(ip_str: str) -> bool:
    """تشخیص آی‌پی‌های مسموم‌سازی DNS سانسور در ایران (10.10.34.34–36 و رنج 10.10.34.0/24)."""
    s = (ip_str or "").strip()
    if not s:
        return False
    return s.startswith("10.10.34.")


def is_domain_blocked_in_iran(domain: str, extra_blocked: set[str] | frozenset[str] = frozenset()) -> bool:
    """بررسی اینکه دامنه یا دامنه والد آن در لیست سایت‌های فیلترشده/منع بایپس (مثل bbc.com) قرار دارد."""
    d = (domain or "").strip().lower().strip(".")
    if not d:
        return False
    for pfx in ("domain:", "full:", "keyword:", "plain:", "regexp:", "regex:"):
        if d.startswith(pfx):
            d = d[len(pfx):].strip(".")
            break
    if d.startswith("www."):
        d = d[4:]
    parts = d.split(".")
    for i in range(len(parts)):
        suf = ".".join(parts[i:])
        if suf in BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS or suf in extra_blocked:
            return True
    return False


class IranIpRangeIndex:
    """جست‌وجوی فوق‌سریع O(log N) با binary-search برای بررسی قرارگیری IP/CIDR در رنج ایران (IPv4 + IPv6)."""

    __slots__ = ("_v4_starts", "_v4_ends", "_v4_cidrs", "_v6_starts", "_v6_ends", "_v6_cidrs")

    def __init__(self, cidrs: list[str] | tuple[str, ...]) -> None:
        v4_nets: list[ipaddress.IPv4Network] = []
        v6_nets: list[ipaddress.IPv6Network] = []
        for raw in cidrs:
            try:
                net = ipaddress.ip_network(str(raw).strip(), strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    v4_nets.append(net)
                else:
                    v6_nets.append(net)
            except ValueError:
                continue
        c4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
        c6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []
        self._v4_starts = [int(n.network_address) for n in c4]
        self._v4_ends = [int(n.broadcast_address) for n in c4]
        self._v4_cidrs = [str(n) for n in c4]
        self._v6_starts = [int(n.network_address) for n in c6]
        self._v6_ends = [int(n.broadcast_address) for n in c6]
        self._v6_cidrs = [str(n) for n in c6]

    @property
    def ipv4_count(self) -> int:
        return len(self._v4_cidrs)

    @property
    def ipv6_count(self) -> int:
        return len(self._v6_cidrs)

    def match_ip(self, ip_str: str) -> str | None:
        try:
            obj = ipaddress.ip_address((ip_str or "").strip())
        except ValueError:
            return None
        val = int(obj)
        if isinstance(obj, ipaddress.IPv4Address):
            idx = bisect.bisect_right(self._v4_starts, val) - 1
            if idx >= 0 and val <= self._v4_ends[idx]:
                return self._v4_cidrs[idx]
            return None
        idx = bisect.bisect_right(self._v6_starts, val) - 1
        if idx >= 0 and val <= self._v6_ends[idx]:
            return self._v6_cidrs[idx]
        return None

    def contains_ip(self, ip_str: str) -> bool:
        return self.match_ip(ip_str) is not None

    def contains_cidr(self, cidr_str: str) -> bool:
        try:
            net = ipaddress.ip_network((cidr_str or "").strip(), strict=False)
        except ValueError:
            return False
        s_val = int(net.network_address)
        e_val = int(net.broadcast_address)
        if isinstance(net, ipaddress.IPv4Network):
            idx = bisect.bisect_right(self._v4_starts, s_val) - 1
            return idx >= 0 and e_val <= self._v4_ends[idx]
        idx = bisect.bisect_right(self._v6_starts, s_val) - 1
        return idx >= 0 and e_val <= self._v6_ends[idx]


def build_iran_ip_index(
    output_dir: Path | None = None,
    extra_cidrs: list[str] | tuple[str, ...] = (),
) -> IranIpRangeIndex:
    """ساخت ایندکس جامع رنج‌های IPv4/IPv6 ایران از پایگاه پایه + خزش‌شده + دستی."""
    cidrs: list[str] = list(get_iran_direct_ipv4_cidrs())
    if output_dir is not None:
        st = load_bypass_store(output_dir)
        cidrs.extend(st.get("crawled_cidrs", []))
        cidrs.extend(st.get("manual_cidrs", []))
    if extra_cidrs:
        cidrs.extend(extra_cidrs)
    return IranIpRangeIndex(cidrs)


def detect_persian_language_html(
    html_text: str,
    headers: dict[str, str] | None = None,
) -> tuple[bool, list[str]]:
    """تشخیص دقیق زبان فارسی یک صفحه وب (Content-Language / html lang=fa / کاراکترهای اختصاصی پ چ ژ گ ک ی)."""
    signals: list[str] = []
    hdrs = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    cl = hdrs.get("content-language", "")
    if re.search(r"\bfa(?:-[a-z]{2})?\b", cl):
        signals.append("header:content-language=fa")

    sample = (html_text or "")[:32768]
    if _HTML_LANG_FA_RE.search(sample[:4096]):
        signals.append("html:lang=fa")

    # حذف اسکریپت و استایل برای سنجش متن واقعی صفحه
    cleaned = re.sub(r"<(?:script|style)[^>]*>.*?</(?:script|style)>", " ", sample, flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    fa_chars = _PERSIAN_CHAR_RE.findall(cleaned)
    unique_fa_chars = _PERSIAN_UNIQUE_CHAR_RE.findall(cleaned)
    if len(unique_fa_chars) >= 3 and len(fa_chars) >= 12:
        signals.append(f"persian_text:{len(fa_chars)}ch")
    elif len(fa_chars) >= 25 and ('dir="rtl"' in sample[:4096].lower() or "dir='rtl'" in sample[:4096].lower()):
        signals.append(f"rtl_fa_text:{len(fa_chars)}ch")

    # تایید فارسی: یا هدر/تگ زبان صریح `fa` همراه با متن فارسی، یا وجود کاراکترهای اختصاصی فارسی در بدنه
    has_explicit_fa = any(s.startswith(("header:", "html:")) for s in signals)
    has_text_fa = any(s.startswith(("persian_text:", "rtl_fa_text:")) for s in signals)
    is_persian = bool(has_text_fa or (has_explicit_fa and len(fa_chars) >= 4))
    return is_persian, signals


def is_iran_block_page(status: int, headers: dict[str, str] | None, body_text: str) -> bool:
    """تشخیص صفحات مسدودسازی و فیلترینگ ایران (پیوندها، 10.10.34.x، پیام کارگروه)."""
    hdrs = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    loc = hdrs.get("location", "")
    if any(m in loc for m in ("peyvandha.ir", "10.10.34.", "internet.ir/blocked")):
        return True
    low_body = (body_text or "")[:16384].lower()
    if any(m in low_body for m in _IRAN_BLOCKPAGE_MARKERS):
        return True
    if status == 451 and ("censored" in low_body or "blocked" in low_body or "مجرمانه" in low_body):
        return True
    return False


async def _default_resolve_host_ips(domain: str, timeout_sec: float = 3.0) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, None, type=socket.SOCK_STREAM),
            timeout=timeout_sec,
        )
        ips: list[str] = []
        seen: set[str] = set()
        for info in infos:
            ip_s = str(info[4][0]).strip()
            if ip_s and ip_s not in seen:
                seen.add(ip_s)
                ips.append(ip_s)
        return ips
    except Exception:
        return []


async def verify_domain_or_ip_for_iran_bypass(
    raw_target: str,
    *,
    iran_ip_index: IranIpRangeIndex,
    blocked_domains: set[str] | frozenset[str] = frozenset(),
    timeout_sec: float = 4.5,
    resolve_fn: Any = None,
    direct_fetch_fn: Any = None,
) -> dict[str, Any]:
    """
    تشخیص هوشمند و حرفه‌ای اینکه آیا یک دامنه یا آی‌پی باید وارد لیست Bypass ایران شود یا نه:
    1) اگر IP/CIDR در رنج IP ایران باشد -> ✅ Bypass (`iran_ip_range`).
    2) اگر دامنه در لیست فیلترشده‌ها (مثل `bbc.com`, `iranintl.com`, `radiofarda.com`, `custom-proxy.txt`) باشد -> 🚫 رد (`filtered_denylist`).
    3) حل DNS مستقیم:
       - اگر IP مسموم سانسور (`10.10.34.x`) برگردد -> 🚫 رد (`filtered_dns_poison`).
       - اگر IP واقعی دامنه در رنج IP ایران باشد -> ✅ Bypass (`iran_ip_range`).
    4) بررسی مستقیم بدون فیلترشکن (Direct HTTP/HTTPS بدون Upstream):
       - اگر صفحه فیلتر پیوندها / Reset / Timeout دهد -> 🚫 رد (`filtered_blockpage` / `filtered_direct_unreachable`).
       - اگر مستقیم و بدون فیلتر باز شود و زبان صفحه **فارسی** باشد (مثل بانک ملی `bmi.ir`) -> ✅ Bypass (`persian_direct_unfiltered`).
    """
    t0 = time.perf_counter()
    raw = (raw_target or "").strip()
    if "://" in raw:
        raw = (urlsplit(raw).hostname or raw).strip()
    target = raw.lower().strip(".")
    if not target:
        return {"target": raw_target, "kind": "invalid", "should_bypass": False, "reason": "empty", "label_fa": "ورودی خالی"}

    # 1) بررسی ورودی IP یا CIDR
    try:
        ip_obj = ipaddress.ip_address(target)
        matched = iran_ip_index.match_ip(str(ip_obj))
        return {
            "target": str(ip_obj),
            "kind": "ip",
            "should_bypass": matched is not None,
            "in_iran_ip_range": matched is not None,
            "matched_cidr": matched or "",
            "resolved_ips": [str(ip_obj)],
            "direct_reachable": None,
            "is_persian": None,
            "reason": "iran_ip_range" if matched else "non_iran_ip",
            "label_fa": f"رنج IP ایران ({matched})" if matched else "خارج از رنج IP ایران",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }
    except ValueError:
        pass

    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
            in_ir = iran_ip_index.contains_cidr(str(net))
            return {
                "target": str(net),
                "kind": "cidr",
                "should_bypass": in_ir,
                "in_iran_ip_range": in_ir,
                "matched_cidr": str(net) if in_ir else "",
                "resolved_ips": [],
                "direct_reachable": None,
                "is_persian": None,
                "reason": "iran_ip_range" if in_ir else "non_iran_cidr",
                "label_fa": "رنج CIDR داخل ایران" if in_ir else "رنج CIDR خارج از ایران",
                "ms": round((time.perf_counter() - t0) * 1000.0, 1),
            }
        except ValueError:
            pass

    norm = normalize_domain_rule(target)
    if norm is None:
        return {"target": raw_target, "kind": "invalid", "should_bypass": False, "reason": "invalid_domain", "label_fa": "دامنه نامعتبر"}
    dom = norm[1]

    # 2) گارد فوری سایت‌های فیلترشده فارسی و جهانی (مثل BBC فارسی)
    if is_domain_blocked_in_iran(dom, blocked_domains):
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": False,
            "in_iran_ip_range": False,
            "matched_cidr": "",
            "resolved_ips": [],
            "direct_reachable": False,
            "is_persian": None,
            "reason": "filtered_denylist",
            "label_fa": "فیلترشده (منع بایپس · همیشه از VPN)",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    # 3) حل DNS مستقیم + بررسی مسمومیت DNS و رنج IP ایران
    resolver = resolve_fn or _default_resolve_host_ips
    resolved_ips: list[str] = []
    try:
        resolved_ips = list(await resolver(dom, min(3.0, timeout_sec)) or [])
    except Exception:
        resolved_ips = []

    if any(is_iran_dns_poison_ip(ip_s) for ip_s in resolved_ips):
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": False,
            "in_iran_ip_range": False,
            "matched_cidr": "",
            "resolved_ips": resolved_ips,
            "direct_reachable": False,
            "is_persian": None,
            "reason": "filtered_dns_poison",
            "label_fa": "فیلترشده (مسمومیت DNS 10.10.34.x)",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    matched_cidr = ""
    for ip_s in resolved_ips:
        mc = iran_ip_index.match_ip(ip_s)
        if mc:
            matched_cidr = mc
            break

    # 4) تست دسترسی مستقیم (بدون VPN/Upstream) و تشخیص زبان فارسی + عدم وجود صفحه فیلتر
    fetcher = direct_fetch_fn or http_fetch_raw
    http_status = 0
    http_hdrs: dict[str, str] = {}
    body_text = ""
    fetch_err = ""
    for scheme in ("https", "http"):
        try:
            st, hdrs, body_b, err = await fetcher(
                "GET",
                f"{scheme}://{dom}/",
                timeout=timeout_sec,
                max_bytes=40_960,
                upstream=None,  # الزامی: تست فیلترنبودن باید کاملاً مستقیم بدون پراکسی باشد
                max_redirects=2,
            )
            if err and not body_b and st == 0:
                fetch_err = err
                continue
            http_status = int(st or 0)
            http_hdrs = hdrs or {}
            body_text = (body_b or b"").decode("utf-8", errors="ignore")
            fetch_err = ""
            break
        except Exception as exc:
            fetch_err = str(exc)[:120]
            continue

    if http_status > 0 and is_iran_block_page(http_status, http_hdrs, body_text):
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": False,
            "in_iran_ip_range": bool(matched_cidr),
            "matched_cidr": matched_cidr,
            "resolved_ips": resolved_ips,
            "direct_reachable": False,
            "is_persian": None,
            "reason": "filtered_blockpage",
            "label_fa": "فیلترشده (صفحه پیوندها/مسدودسازی)",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    direct_ok = 200 <= http_status < 400
    is_persian, lang_signals = detect_persian_language_html(body_text, http_hdrs) if direct_ok else (False, [])

    # اگر آی‌پی در رنج ایران باشد -> بایپس (اگرچه فیلترنبودن نیز تایید شده)
    if matched_cidr:
        lbl = f"رنج IP ایران ({matched_cidr})" + (" · فارسی مستقیم" if is_persian else "")
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": True,
            "in_iran_ip_range": True,
            "matched_cidr": matched_cidr,
            "resolved_ips": resolved_ips,
            "direct_reachable": direct_ok,
            "is_persian": is_persian,
            "lang_signals": lang_signals,
            "reason": "iran_ip_range",
            "label_fa": lbl,
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    if not direct_ok:
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": False,
            "in_iran_ip_range": False,
            "matched_cidr": "",
            "resolved_ips": resolved_ips,
            "direct_reachable": False,
            "is_persian": False,
            "reason": "filtered_direct_unreachable",
            "label_fa": f"فیلتر یا عدم دسترسی مستقیم ({fetch_err or f'http_{http_status}'})",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    if is_persian:
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": True,
            "in_iran_ip_range": False,
            "matched_cidr": "",
            "resolved_ips": resolved_ips,
            "direct_reachable": True,
            "is_persian": True,
            "lang_signals": lang_signals,
            "reason": "persian_direct_unfiltered",
            "label_fa": "فارسی و مستقیم بدون فیلتر ✅",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    if dom == "ir" or dom.endswith(".ir") or dom.endswith(".xn--mgba3a4f16a"):
        return {
            "target": dom,
            "kind": "domain",
            "should_bypass": True,
            "in_iran_ip_range": False,
            "matched_cidr": "",
            "resolved_ips": resolved_ips,
            "direct_reachable": True,
            "is_persian": False,
            "reason": "iran_tld_direct",
            "label_fa": "دامنه .ir مستقیم بدون فیلتر ✅",
            "ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    return {
        "target": dom,
        "kind": "domain",
        "should_bypass": False,
        "in_iran_ip_range": False,
        "matched_cidr": "",
        "resolved_ips": resolved_ips,
        "direct_reachable": True,
        "is_persian": False,
        "reason": "non_persian_foreign",
        "label_fa": "خارجی / غیرفارسی (عبور از VPN)",
        "ms": round((time.perf_counter() - t0) * 1000.0, 1),
    }


async def verify_candidates_for_iran_bypass(
    candidates: list[str],
    *,
    output_dir: Path,
    timeout_sec: float = 4.5,
    concurrency: int = 8,
    save_to_store: bool = True,
    resolve_fn: Any = None,
    direct_fetch_fn: Any = None,
) -> dict[str, Any]:
    """بررسی موازی مجموعه‌ای از دامنه‌ها/آی‌پی‌ها: تفکیک فارسیِ بدون فیلتر و رنج IP ایران از سایت‌های فیلترشده."""
    store = load_bypass_store(output_dir)
    iran_idx = build_iran_ip_index(output_dir)
    blocked = {d.lower() for d in store.get("crawled_blocked_domains", [])}
    blocked.update(d.lower() for d in store.get("excluded_domains", []))

    clean_cands: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        s = str(c or "").strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            clean_cands.append(s)

    sem = asyncio.Semaphore(max(1, min(16, int(concurrency))))

    async def _one(tgt: str) -> dict[str, Any]:
        async with sem:
            return await verify_domain_or_ip_for_iran_bypass(
                tgt,
                iran_ip_index=iran_idx,
                blocked_domains=blocked,
                timeout_sec=timeout_sec,
                resolve_fn=resolve_fn,
                direct_fetch_fn=direct_fetch_fn,
            )

    items = list(await asyncio.gather(*(_one(c) for c in clean_cands)))
    approved_doms = [x["target"] for x in items if x.get("should_bypass") and x.get("kind") == "domain"]
    approved_ips = [x["target"] for x in items if x.get("should_bypass") and x.get("kind") in {"ip", "cidr"}]
    rejected_filtered = [
        x["target"]
        for x in items
        if (not x.get("should_bypass")) and x.get("kind") == "domain" and str(x.get("reason") or "").startswith("filtered_")
    ]

    if save_to_store:
        cur_direct = [d for d in store.get("verified_direct_domains", []) if d not in set(rejected_filtered)]
        cur_filt = [d for d in store.get("verified_filtered_domains", []) if d not in set(approved_doms)]
        store["verified_direct_domains"] = list(dict.fromkeys([*cur_direct, *approved_doms]))
        store["verified_filtered_domains"] = list(dict.fromkeys([*cur_filt, *rejected_filtered]))
        if approved_ips:
            store["manual_cidrs"] = list(dict.fromkeys([*store.get("manual_cidrs", []), *approved_ips]))
        store["verified_probe_log"] = items[:120]
        save_bypass_store(output_dir, store)

    return {
        "ok": True,
        "tested_count": len(items),
        "approved_count": len(approved_doms) + len(approved_ips),
        "approved_domains": approved_doms,
        "approved_ips": approved_ips,
        "rejected_filtered_count": len(rejected_filtered),
        "rejected_filtered_domains": rejected_filtered,
        "items": items,
    }


def _parse_crawled_domains(text: str) -> list[str]:
    """استخراج هوشمند دامنه‌ها از فرمت‌های مختلف (domain-list-community، Chocolate4U، Clash، sing-box JSON، Plain)."""
    out: list[str] = []
    seen: set[str] = set()
    stripped = (text or "").lstrip()

    # پشتیبانی از sing-box / Xray JSON rule-sets
    if stripped.startswith("{"):
        try:
            doc = orjson.loads(text.encode("utf-8"))
            if isinstance(doc, dict):
                raw_cand: list[str] = []
                rules = doc.get("rules") if isinstance(doc.get("rules"), list) else []
                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    for k in ("domain_suffix", "domain"):
                        vals = rule.get(k)
                        if isinstance(vals, list):
                            pfx = "full:" if k == "domain" else ""
                            raw_cand.extend(f"{pfx}{v}" for v in vals if isinstance(v, str))
                    for k in ("domain_keyword",):
                        vals = rule.get(k)
                        if isinstance(vals, list):
                            raw_cand.extend(f"keyword:{v}" for v in vals if isinstance(v, str))
                for cand in raw_cand:
                    norm = normalize_domain_rule(cand)
                    if norm is None:
                        continue
                    dtype, val = norm
                    tok = f"{_TYPE_TO_PREFIX[dtype]}{val}" if dtype != DOMAIN_TYPE_ROOT else val
                    if tok not in seen:
                        seen.add(tok)
                        out.append(tok)
                if out:
                    return out
        except Exception:
            pass

    for raw_ln in text.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith(("#", "//", ";", "include:")):
            continue
        # حذف تگ‌های @ads و @cn در domain-list-community
        if " @" in s:
            if "@ads" in s.lower():
                continue
            s = s.split(" @", 1)[0].strip()
        # فرمت Clash: DOMAIN-SUFFIX,example.com یا - '+.example.com'
        if s.startswith("- "):
            s = s[2:].strip().strip("'\"")
        if s.startswith("+."):
            s = s[2:].strip()
        for c_pfx in ("DOMAIN-SUFFIX,", "DOMAIN,", "DOMAIN-KEYWORD,"):
            if s.upper().startswith(c_pfx):
                rhs = s.split(",", 1)[1].split(",", 1)[0].strip()
                if c_pfx == "DOMAIN,":
                    s = f"full:{rhs}"
                elif c_pfx == "DOMAIN-KEYWORD,":
                    s = f"keyword:{rhs}"
                else:
                    s = f"domain:{rhs}"
                break
        norm = normalize_domain_rule(s)
        if norm is None:
            continue
        dtype, val = norm
        tok = f"{_TYPE_TO_PREFIX[dtype]}{val}" if dtype != DOMAIN_TYPE_ROOT else val
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def _parse_crawled_cidrs(text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    stripped = (text or "").lstrip()

    # پشتیبانی از sing-box JSON rule-sets حاوی ip_cidr
    if stripped.startswith("{"):
        try:
            doc = orjson.loads(text.encode("utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
                for rule in doc["rules"]:
                    if isinstance(rule, dict) and isinstance(rule.get("ip_cidr"), list):
                        for c in rule["ip_cidr"]:
                            try:
                                ns = str(ipaddress.ip_network(str(c).strip(), strict=False))
                                if ns not in seen:
                                    seen.add(ns)
                                    out.append(ns)
                            except ValueError:
                                continue
                if out:
                    return out
        except Exception:
            pass

    for raw_ln in text.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith(("#", "//", ";")):
            continue
        if s.startswith("- "):
            s = s[2:].strip().strip("'\"")
        for c_pfx in ("IP-CIDR,", "IP-CIDR6,"):
            if s.upper().startswith(c_pfx):
                s = s.split(",", 1)[1].split(",", 1)[0].strip()
                break
        if " " in s:
            s = s.split()[0]
        try:
            net = ipaddress.ip_network(s, strict=False)
            ns = str(net)
            if ns not in seen:
                seen.add(ns)
                out.append(ns)
        except ValueError:
            continue
    return out


async def discover_github_iran_bypass_sources(
    *,
    github_token: str = "",
    upstream: UpstreamProxy | None = None,
    timeout_sec: float = 10.0,
    max_discovered: int = 6,
    fetch_fn: Any = None,
) -> list[dict[str, str]]:
    """
    کشف خودکار مخازن فعال و تازه آپدیت‌شده گیت‌هاب مرتبط با سایت‌ها و رنج‌های IP ایران:
    درخت فایل مخازن مرتبط را اسکن کرده و فایل‌های Raw دامنه‌ها/CIDRهای ایران را استخراج می‌کند.
    """
    fetcher = fetch_fn or http_fetch_raw
    known_urls = {s["url"].lower() for s in DEFAULT_IRAN_CRAWL_SOURCES}
    hdrs: dict[str, str] = {"Accept": "application/vnd.github+json"}
    if github_token.strip():
        hdrs["Authorization"] = f"Bearer {github_token.strip()}"

    repos: list[tuple[str, str]] = []
    seen_repos: set[str] = set()

    for q in _IRAN_CRAWL_GH_QUERIES:
        url = f"https://api.github.com/search/repositories?q={quote(q)}&sort=updated&order=desc&per_page=8"
        try:
            st, _, body_b, err = await fetcher("GET", url, headers=hdrs, timeout=timeout_sec, max_bytes=512 * 1024, upstream=upstream)
            if err or st != 200 or not body_b:
                continue
            doc = orjson.loads(body_b)
            for it in (doc.get("items") or []) if isinstance(doc, dict) else []:
                if not isinstance(it, dict):
                    continue
                fn = str(it.get("full_name") or "").strip()
                br = str(it.get("default_branch") or "main").strip() or "main"
                if fn and fn.lower() not in seen_repos:
                    seen_repos.add(fn.lower())
                    repos.append((fn, br))
        except Exception:
            continue

    discovered: list[dict[str, str]] = []
    cap = max(1, min(12, int(max_discovered)))

    for full_name, branch in repos[:10]:
        if len(discovered) >= cap:
            break
        tree_url = f"https://api.github.com/repos/{full_name}/git/trees/{branch}?recursive=1"
        try:
            st, _, body_b, err = await fetcher("GET", tree_url, headers=hdrs, timeout=timeout_sec, max_bytes=2 * 1024 * 1024, upstream=upstream)
            if err or st != 200 or not body_b:
                continue
            doc = orjson.loads(body_b)
            tree = doc.get("tree") if isinstance(doc, dict) else []
            if not isinstance(tree, list):
                continue
            for node in tree:
                if len(discovered) >= cap:
                    break
                if not isinstance(node, dict) or node.get("type") != "blob":
                    continue
                pth = str(node.get("path") or "").strip()
                low_p = pth.lower()
                if not low_p.endswith((".txt", ".cidr", ".list", ".yaml", ".yml", ".json")):
                    continue
                if any(bad in low_p for bad in ("readme", "license", "package", "workflow", "ads", "malware", "phishing", "proxy", "blocked", "gfw", "cn.")):
                    continue
                is_cidr = any(k in low_p for k in ("cidr", "ipv4", "ipv6", "ir-ip", "iran_ip", "iran-ip", "geoip"))
                is_dom = any(k in low_p for k in ("domain", "direct", "iran", "ir.txt", "/ir.", "category-ir", "persian"))
                if not (is_cidr or is_dom):
                    continue
                raw_u = f"https://raw.githubusercontent.com/{full_name}/{branch}/{pth}"
                if raw_u.lower() in known_urls:
                    continue
                known_urls.add(raw_u.lower())
                kind = "cidrs" if is_cidr else "domains"
                discovered.append({
                    "id": f"gh_{len(discovered) + 1}",
                    "name": f"GitHub Auto: {full_name}/{pth}",
                    "kind": kind,
                    "url": raw_u,
                })
        except Exception:
            continue
    return discovered


async def crawl_iran_bypass_sources(
    *,
    output_dir: Path,
    custom_urls: list[str] | None = None,
    upstream: UpstreamProxy | None = None,
    timeout_sec: float = 12.0,
    fetch_fn: Any = None,
    discover_github_repos: bool = False,
    github_token: str = "",
    verify_direct_persian: bool = False,
    candidate_domains: list[str] | None = None,
    max_verify: int = 24,
    resolve_fn: Any = None,
    direct_fetch_fn: Any = None,
) -> dict[str, Any]:
    """
    خزنده موازی و حرفه‌ای منابع معتبر دامنه‌ها و رنج IP ایران:
    1) خزش ۱۴ منبع گیت‌هاب معتبر (Chocolate4U + bootmortis + SamadiPour + v2fly ir/bank/gov/shop/tech/media + ipverse + herrbischoff + لیست فیلترشده‌ها)
    2) کشف خودکار مخازن جدید گیت‌هاب مرتبط با سایت‌ها و IPهای ایران (در صورت `discover_github_repos=True`)
    3) پاک‌سازی خودکار سایت‌های فیلترشده (مثل BBC فارسی، ایران‌اینترنشنال و لیست `custom-proxy.txt`)
    4) راستی‌آزمایی مستقیم (بدون فیلترشکن) دامنه‌های فارسی و رنج IP ایران (در صورت `verify_direct_persian=True`)
    """
    fetcher = fetch_fn or http_fetch_raw
    sources: list[dict[str, str]] = list(DEFAULT_IRAN_CRAWL_SOURCES)

    gh_discovered: list[dict[str, str]] = []
    if discover_github_repos:
        gh_discovered = await discover_github_iran_bypass_sources(
            github_token=github_token,
            upstream=upstream,
            timeout_sec=min(10.0, timeout_sec),
            fetch_fn=fetcher,
        )
        sources.extend(gh_discovered)

    for idx, u in enumerate(custom_urls or (), start=1):
        us = str(u or "").strip()
        if us.lower().startswith(("http://", "https://")):
            kind = "cidrs" if any(k in us.lower() for k in ("cidr", "ipv4", "ipv6", "geoip", "ip-block")) else "domains"
            sources.append({"id": f"custom_{idx}", "name": f"منبع سفارشی #{idx}", "kind": kind, "url": us})

    async def _fetch_one(src: dict[str, str]) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            st, _, body_b, err = await fetcher(
                "GET", src["url"], timeout=timeout_sec, max_bytes=6 * 1024 * 1024, upstream=upstream
            )
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if err or st != 200 or not body_b:
                return {"id": src["id"], "name": src["name"], "url": src["url"], "kind": src["kind"], "ok": False, "count": 0, "ms": ms, "error": err or f"http_{st}", "items": []}
            text = body_b.decode("utf-8", errors="ignore")
            items = _parse_crawled_cidrs(text) if src["kind"] == "cidrs" else _parse_crawled_domains(text)
            return {"id": src["id"], "name": src["name"], "url": src["url"], "kind": src["kind"], "ok": True, "count": len(items), "ms": ms, "error": "", "items": items}
        except Exception as exc:
            return {"id": src["id"], "name": src["name"], "url": src["url"], "kind": src["kind"], "ok": False, "count": 0, "ms": round((time.perf_counter() - t0) * 1000.0, 1), "error": str(exc)[:140], "items": []}

    results = await asyncio.gather(*(_fetch_one(s) for s in sources))
    all_doms: list[str] = []
    all_cidrs: list[str] = []
    all_blocked: list[str] = []
    meta_list: list[dict[str, Any]] = []
    ok_sources = 0

    for r in results:
        if r["ok"]:
            ok_sources += 1
            if r["kind"] == "cidrs":
                all_cidrs.extend(r["items"])
            elif r["kind"] == "blocked":
                all_blocked.extend(r["items"])
            else:
                all_doms.extend(r["items"])
        meta_list.append({k: r[k] for k in ("id", "name", "url", "kind", "ok", "count", "ms", "error")})

    store = load_bypass_store(output_dir)
    blocked_set = {d.lower() for d in [*store.get("crawled_blocked_domains", []), *all_blocked]}
    blocked_set.update(d.lower() for d in store.get("excluded_domains", []))

    # حذف خودکار دامنه‌های فیلترشده (مثل bbc.com و custom-proxy.txt) از لیست خزش‌شده
    filtered_out_cnt = 0
    clean_doms: list[str] = []
    for d in all_doms:
        if is_domain_blocked_in_iran(d, blocked_set):
            filtered_out_cnt += 1
            continue
        clean_doms.append(d)

    if all_blocked:
        store["crawled_blocked_domains"] = list(dict.fromkeys([*store.get("crawled_blocked_domains", []), *all_blocked]))
    if clean_doms:
        prev_clean = [d for d in store.get("crawled_domains", []) if not is_domain_blocked_in_iran(d, blocked_set)]
        store["crawled_domains"] = list(dict.fromkeys([*prev_clean, *clean_doms]))
    if all_cidrs:
        store["crawled_cidrs"] = list(dict.fromkeys([*store.get("crawled_cidrs", []), *all_cidrs]))
    store["crawled_sources_meta"] = meta_list
    store["last_crawl_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    saved = save_bypass_store(output_dir, store)

    verify_summary: dict[str, Any] | None = None
    if verify_direct_persian:
        cands = list(candidate_domains or ())
        if not cands:
            cands = list(PERSIAN_DIRECT_VERIFY_SEEDS)
            # افزودن نمونه دامنه‌های غیر .ir خزش‌شده برای راستی‌آزمایی مستقیم فارسی/بدون فیلتر
            for d in saved["crawled_domains"]:
                if len(cands) >= max_verify:
                    break
                if ":" not in d and not d.endswith(".ir") and d not in cands:
                    cands.append(d)
        verify_summary = await verify_candidates_for_iran_bypass(
            cands[: max(1, int(max_verify))],
            output_dir=output_dir,
            timeout_sec=min(4.5, timeout_sec),
            save_to_store=True,
            resolve_fn=resolve_fn,
            direct_fetch_fn=direct_fetch_fn,
        )
        saved = load_bypass_store(output_dir)

    return {
        "ok": True,
        "sources_total": len(sources),
        "sources_ok": ok_sources,
        "github_discovered_count": len(gh_discovered),
        "crawled_domains_total": len(saved["crawled_domains"]),
        "crawled_cidrs_total": len(saved["crawled_cidrs"]),
        "blocked_guard_total": len(BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS) + len(saved.get("crawled_blocked_domains", [])),
        "filtered_out_count": filtered_out_cnt,
        "verify_summary": verify_summary,
        "sources": meta_list,
        "crawled_at": saved["last_crawl_at"],
    }


def build_iran_bypass_dat_bundle(
    output_dir: Path,
    *,
    project_root: Path | None = None,
    install_to_bin: bool = False,
    include_catalog_apps: bool = True,
) -> dict[str, Any]:
    """
    ساخت کامل و جامع فایل‌های باینری Protobuf (`geosite.dat` و `geoip.dat`) + فهرست برنامه‌های اندروید و ویندوز
    + قوانین آماده v2rayNG / sing-box / Clash و فایل ZIP یکجا.
    """
    bdir = _bypass_dir(output_dir)
    store = load_bypass_store(output_dir)

    # دامنه‌های مستثنی‌شده + سایت‌های فیلترشده فارسی/جهانی (هرگز وارد بایپس نمی‌شوند مگر کاربر صریحاً دستی اضافه کند)
    excluded: set[str] = set()
    for ex in store.get("excluded_domains", []):
        nr = normalize_domain_rule(ex)
        if nr is not None:
            excluded.add(nr[1].lower())
    auto_blocked: set[str] = set(excluded)
    for blk in (*store.get("crawled_blocked_domains", []), *store.get("verified_filtered_domains", [])):
        nr = normalize_domain_rule(blk)
        if nr is not None:
            auto_blocked.add(nr[1].lower())

    def _collect_rules(
        raw_items: list[str] | tuple[str, ...],
        *,
        enforce_blocked_guard: bool = True,
    ) -> list[tuple[int, str]]:
        out_r: list[tuple[int, str]] = []
        seen_r: set[tuple[int, str]] = set()
        for raw in raw_items:
            nr = normalize_domain_rule(raw)
            if nr is None:
                continue
            low_v = nr[1].lower()
            if low_v in excluded:
                continue
            if enforce_blocked_guard and is_domain_blocked_in_iran(low_v, auto_blocked):
                continue
            if nr not in seen_r:
                seen_r.add(nr)
                out_r.append(nr)
        return out_r

    # 1. دامنه‌های پایه + خزش‌شده + دسته‌بندی‌شده + اپلیکیشن‌ها + دستی
    base_ir_domains = list(get_iran_direct_domains(output_dir))
    base_ir_domains.extend(IRAN_NON_IR_PERSIAN_DOMAINS)
    base_ir_domains.extend(["ir", "xn--mgba3a4f16a"])  # کل پسوند .ir و .ایران

    app_domains: list[str] = []
    android_pkgs: list[str] = []
    windows_procs: list[str] = []

    if include_catalog_apps:
        for app in IRAN_APPS_CATALOG:
            app_domains.extend(app["domains"])
            android_pkgs.extend(app["android"])
            windows_procs.extend(app["windows"])

    # برنامه‌های کشف‌شده از دستگاه کاربر (Windows / Android)
    for det in store.get("detected_apps", []):
        if not isinstance(det, dict) or not det.get("enabled", True):
            continue
        ident = str(det.get("identifier") or "").strip()
        if det.get("platform") == "android" and ident:
            android_pkgs.append(ident)
        elif ident:
            windows_procs.append(ident)
        for d in det.get("domains") or []:
            app_domains.append(str(d))

    # موارد دستی کاربر
    manual_domains_raw = list(store.get("manual_domains", []))
    android_pkgs.extend(store.get("manual_android_packages", []))
    windows_procs.extend(store.get("manual_windows_processes", []))

    android_pkgs = sorted({p.strip() for p in android_pkgs if str(p or "").strip()})
    windows_procs = sorted({w.strip() for w in windows_procs if str(w or "").strip()}, key=str.lower)

    crawled_domains_raw = list(store.get("crawled_domains", []))

    # ساخت دسته‌بندی‌های دقیق درون geosite.dat
    cat_banks = _collect_rules(IRAN_EXTRA_CATEGORIES["IRAN-BANKS"])
    cat_mess = _collect_rules(IRAN_EXTRA_CATEGORIES["IRAN-MESSENGERS"])
    cat_shop = _collect_rules(IRAN_EXTRA_CATEGORIES["IRAN-SHOP"])
    cat_media = _collect_rules(IRAN_EXTRA_CATEGORIES["IRAN-MEDIA"])
    cat_gov = _collect_rules(IRAN_EXTRA_CATEGORIES["IRAN-GOV"])
    cat_apps = _collect_rules(app_domains)
    cat_custom = _collect_rules(manual_domains_raw, enforce_blocked_guard=False)
    verified_direct_raw = list(store.get("verified_direct_domains", []))
    cat_verified_direct = _collect_rules(verified_direct_raw)
    cat_ads = _collect_rules(list(AD_BLOCK_DOMAIN_SUFFIXES))
    cat_private = _collect_rules(["localhost", "local", "lan", "home.arpa", "intranet", "internal"])

    # دسته اصلی IR = تجمیع جامع همه دامنه‌های ایرانی + برنامه‌ها + خزش‌شده + دستی (برای geosite:ir)
    all_ir_raw = [
        *base_ir_domains,
        *IRAN_EXTRA_CATEGORIES["IRAN-BANKS"],
        *IRAN_EXTRA_CATEGORIES["IRAN-MESSENGERS"],
        *IRAN_EXTRA_CATEGORIES["IRAN-SHOP"],
        *IRAN_EXTRA_CATEGORIES["IRAN-MEDIA"],
        *IRAN_EXTRA_CATEGORIES["IRAN-GOV"],
        *app_domains,
        *crawled_domains_raw,
        *verified_direct_raw,
    ]
    cat_ir = _collect_rules(all_ir_raw)
    if cat_custom:
        seen_ir = set(cat_ir)
        for item_c in cat_custom:
            if item_c not in seen_ir:
                seen_ir.add(item_c)
                cat_ir.append(item_c)

    geosite_categories: dict[str, list[tuple[int, str]]] = {
        "IR": cat_ir,
        "CATEGORY-IR": cat_ir,
        "IRAN-APPS": cat_apps,
        "IRAN-BANKS": cat_banks,
        "IRAN-MESSENGERS": cat_mess,
        "IRAN-SHOP": cat_shop,
        "IRAN-MEDIA": cat_media,
        "IRAN-GOV": cat_gov,
        "CATEGORY-ADS-ALL": cat_ads,
        "PRIVATE": cat_private,
    }
    if cat_verified_direct:
        geosite_categories["IRAN-VERIFIED-DIRECT"] = cat_verified_direct
    if cat_custom:
        geosite_categories["IRAN-CUSTOM"] = cat_custom

    geosite_bytes = encode_geosite_dat(geosite_categories)

    # 2. ساخت geoip.dat (رنج‌های IPv4/IPv6 ایران + خزش‌شده + دستی + Private LAN)
    ir_cidrs_all = [
        *list(get_iran_direct_ipv4_cidrs()),
        *list(store.get("crawled_cidrs", [])),
        *list(store.get("manual_cidrs", [])),
    ]
    geoip_categories: dict[str, list[str]] = {
        "IR": ir_cidrs_all,
        "PRIVATE": [*list(PRIVATE_LAN_IPV4_CIDRS), *list(PRIVATE_LAN_CIDRS)],
    }
    geoip_bytes = encode_geoip_dat(geoip_categories)

    # تایید خودکار باینری ساخته‌شده با دیکودر داخلی (Zero-Defect Verification)
    dec_gs = decode_geosite_dat(geosite_bytes)
    dec_gi = decode_geoip_dat(geoip_bytes)
    ir_domain_count = len(dec_gs.get("IR", []))
    ir_cidr_count = len(dec_gi.get("IR", []))

    geosite_path = bdir / "geosite.dat"
    geoip_path = bdir / "geoip.dat"
    atomic_write_bytes(geosite_path, geosite_bytes, fsync=False)
    atomic_write_bytes(geoip_path, geoip_bytes, fsync=False)

    # نصب اختیاری در bin/ برای استفاده مستقیم Xray محلی
    installed_bin_paths: list[str] = []
    if install_to_bin and project_root is not None:
        bin_d = project_root / "bin"
        bin_d.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(bin_d / "geosite.dat", geosite_bytes, fsync=False)
        atomic_write_bytes(bin_d / "geoip.dat", geoip_bytes, fsync=False)
        installed_bin_paths = [str(bin_d / "geosite.dat"), str(bin_d / "geoip.dat")]

    # 3. ذخیره لیست برنامه‌های اندروید و ویندوز + قوانین آماده کلاینت‌ها
    android_txt = bdir / "iran_bypass_android_packages.txt"
    windows_txt = bdir / "iran_bypass_windows_processes.txt"
    atomic_write_lines(android_txt, android_pkgs)
    atomic_write_lines(windows_txt, windows_procs)

    v2rayng_routing = {
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {"type": "field", "outboundTag": "block", "domain": ["geosite:category-ads-all"]},
            {"type": "field", "outboundTag": "direct", "domain": ["geosite:private", "geosite:ir", "geosite:iran-apps"] + (["geosite:iran-custom"] if cat_custom else [])},
            {"type": "field", "outboundTag": "direct", "ip": ["geoip:private", "geoip:ir"]},
        ],
    }
    v2rayng_path = bdir / "iran_bypass_v2rayng_routing.json"
    atomic_write_bytes(v2rayng_path, orjson.dumps(v2rayng_routing, option=orjson.OPT_INDENT_2), fsync=False)

    singbox_rules = {
        "route": {
            "rules": [
                {"ip_is_private": True, "outbound": "direct"},
                {"domain_suffix": sorted({v for t, v in cat_ir if t == DOMAIN_TYPE_ROOT})[:4000], "outbound": "direct"},
                {"ip_cidr": dec_gi.get("IR", []), "outbound": "direct"},
                *([{"package_name": android_pkgs, "outbound": "direct"}] if android_pkgs else []),
                *([{"process_name": windows_procs, "outbound": "direct"}] if windows_procs else []),
            ]
        }
    }
    sb_path = bdir / "iran_bypass_singbox_rules.json"
    atomic_write_bytes(sb_path, orjson.dumps(singbox_rules, option=orjson.OPT_INDENT_2), fsync=False)

    clash_lines = ["# Xray Proxy Engine — Comprehensive Iran Bypass Rules (Sites + Apps)", "payload:"]
    for t, v in cat_ir:
        if t == DOMAIN_TYPE_ROOT:
            clash_lines.append(f"  - DOMAIN-SUFFIX,{v}")
        elif t == DOMAIN_TYPE_FULL:
            clash_lines.append(f"  - DOMAIN,{v}")
        elif t == DOMAIN_TYPE_PLAIN:
            clash_lines.append(f"  - DOMAIN-KEYWORD,{v}")
    for wp in windows_procs:
        clash_lines.append(f"  - PROCESS-NAME,{wp}")
    for cidr in dec_gi.get("IR", []):
        clash_lines.append(f"  - IP-CIDR,{cidr},no-resolve")
    clash_path = bdir / "iran_bypass_clash_rules.yaml"
    atomic_write_lines(clash_path, clash_lines)

    # بسته ZIP یکجا شامل geosite.dat + geoip.dat + لیست برنامه‌های اندروید و ویندوز + راهنمای نصب در v2rayNG
    bundle_zip = bdir / "iran_bypass_bundle.zip"
    readme_txt = (
        "Xray Proxy Engine — Comprehensive Iran Bypass .dat Asset Bundle\n"
        "===============================================================\n"
        "1) v2rayNG (Android):\n"
        "   - Settings -> Asset files -> '+' -> Import `geosite.dat` and `geoip.dat`.\n"
        "   - Settings -> Per-app proxy -> Bypass mode -> select apps from `iran_bypass_android_packages.txt`.\n"
        "   - Routing -> Import `iran_bypass_v2rayng_routing.json` (uses geosite:ir, geosite:iran-apps, geoip:ir).\n"
        "2) v2rayN / Xray-core (Windows 11):\n"
        "   - Copy `geosite.dat` and `geoip.dat` into your v2rayN/bin folder.\n"
        "   - Use `iran_bypass_windows_processes.txt` or `iran_bypass_singbox_rules.json` for process bypass.\n"
    )
    with zipfile.ZipFile(bundle_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fp in (geosite_path, geoip_path, android_txt, windows_txt, v2rayng_path, sb_path, clash_path):
            zf.write(fp, arcname=fp.name)
        zf.writestr("README_INSTALL.txt", readme_txt.encode("utf-8"))

    meta = {
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "geosite_size_bytes": len(geosite_bytes),
        "geoip_size_bytes": len(geoip_bytes),
        "geosite_categories": {k: len(v) for k, v in dec_gs.items()},
        "geoip_categories": {k: len(v) for k, v in dec_gi.items()},
        "ir_domains_total": ir_domain_count,
        "ir_cidrs_total": ir_cidr_count,
        "android_packages_total": len(android_pkgs),
        "windows_processes_total": len(windows_procs),
        "manual_domains_count": len(cat_custom),
        "installed_to_bin": bool(installed_bin_paths),
        "installed_bin_paths": installed_bin_paths,
        "files": {
            "geosite_dat": str(geosite_path),
            "geoip_dat": str(geoip_path),
            "android_packages": str(android_txt),
            "windows_processes": str(windows_txt),
            "v2rayng_routing": str(v2rayng_path),
            "singbox_rules": str(sb_path),
            "clash_rules": str(clash_path),
            "bundle_zip": str(bundle_zip),
        },
    }
    store["last_build_meta"] = meta
    save_bypass_store(output_dir, store)
    return {"ok": True, **meta}


def get_iran_bypass_overview(output_dir: Path) -> dict[str, Any]:
    """خلاصه کامل وضعیت لیست‌های بایپس ایران برای نمایش در تب وب‌پنل."""
    store = load_bypass_store(output_dir)
    bdir = _bypass_dir(output_dir)
    gs_p = bdir / "geosite.dat"
    gi_p = bdir / "geoip.dat"
    return {
        "ok": True,
        "store": store,
        "seed_stats": {
            "seed_domains": len(get_iran_direct_domains(output_dir)),
            "seed_cidrs": len(get_iran_direct_ipv4_cidrs()),
            "blocked_guard_domains": len(BLOCKED_PERSIAN_AND_GLOBAL_DOMAINS) + len(store.get("crawled_blocked_domains", [])),
            "catalog_apps": len(IRAN_APPS_CATALOG),
            "catalog_android_packages": sum(len(x["android"]) for x in IRAN_APPS_CATALOG),
            "catalog_windows_processes": sum(len(x["windows"]) for x in IRAN_APPS_CATALOG),
            "default_crawl_sources": list(DEFAULT_IRAN_CRAWL_SOURCES),
        },
        "dat_ready": gs_p.is_file() and gi_p.is_file(),
        "geosite_size_bytes": gs_p.stat().st_size if gs_p.is_file() else 0,
        "geoip_size_bytes": gi_p.stat().st_size if gi_p.is_file() else 0,
        "last_build_meta": store.get("last_build_meta") or {},
    }
