"""Same-Country / Same-Region Failover Batch Builder & Multi-Core Exporter (v89).

Groups N healthy proxies (default: 5) that ALL belong strictly to ONE country,
preferring proxies from the SAME region/city/colo while maximizing server/subnet
independence so that if one proxy stops working, the remaining proxies keep the
connection alive automatically via:
  - Xray-core v26+:  observatory (25s concurrent health probes) + leastPing / fallbackTag balancer
  - sing-box 1.14+:  urltest (30s tolerance 50ms) + selector + strict typed DNS
  - Clash / Mihomo:  fallback + url-test groups with Iran-Smart routing
  - Plain URIs / Base64 + JSON manifest
"""
from __future__ import annotations

import base64
import ipaddress
import math
import re
import sqlite3
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from models.schemas import IRAN_ENTRY_ROUTES as _IRAN_DIRECT_ROUTES, CoreEngine, HealthyProxyRecord, ScanRoute
from parsers.registry import parse_uri
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    _uri_to_clash_dict,
)
from utils import json_compat as orjson
from utils.country_meta import (
    country_code_to_flag,
    get_country_full_name,
    is_valid_country_code as _is_valid_country,
    normalize_country_code,
)
from utils.banking_vault import haversine_km as _haversine_km
from utils.io_helpers import atomic_write_bytes, atomic_write_lines
from utils.vpn_client import (
    VpnClientConfig,
    build_singbox_client_config,
    build_xray_multinode_client_config,
)

MIN_REGIONAL_BATCH_SIZE: int = 2
MAX_REGIONAL_BATCH_SIZE: int = 50


def normalize_regional_batch_size(raw: Any, default: int = 5) -> int:
    try:
        n = int(raw)
    except (TypeError, ValueError):
        n = default
    return max(MIN_REGIONAL_BATCH_SIZE, min(MAX_REGIONAL_BATCH_SIZE, n))

# نگاشت آفلاین کد فرودگاهی Cloudflare (colo) به (نام منطقه/ایالت، نام شهر)
COLO_TO_REGION_CITY: dict[str, tuple[str, str]] = {
    # Germany (DE)
    "FRA": ("Hesse", "Frankfurt"),
    "MUC": ("Bavaria", "Munich"),
    "DUS": ("North Rhine-Westphalia", "Dusseldorf"),
    "HAM": ("Hamburg", "Hamburg"),
    "TXL": ("Berlin", "Berlin"),
    "BER": ("Berlin", "Berlin"),
    "STR": ("Baden-Wurttemberg", "Stuttgart"),
    # Netherlands (NL)
    "AMS": ("North Holland", "Amsterdam"),
    # United Kingdom (GB)
    "LHR": ("England-London", "London"),
    "MAN": ("England-North", "Manchester"),
    "EDI": ("Scotland", "Edinburgh"),
    # France (FR)
    "CDG": ("Ile-de-France", "Paris"),
    "MRS": ("Provence", "Marseille"),
    "LYS": ("Auvergne-Rhone-Alpes", "Lyon"),
    # Switzerland / Austria / Nordics / Central Europe
    "ZRH": ("Zurich", "Zurich"),
    "GVA": ("Geneva", "Geneva"),
    "VIE": ("Vienna", "Vienna"),
    "ARN": ("Stockholm", "Stockholm"),
    "GOT": ("Gothenburg", "Gothenburg"),
    "HEL": ("Uusimaa", "Helsinki"),
    "OSL": ("Oslo", "Oslo"),
    "CPH": ("Capital Region", "Copenhagen"),
    "WAW": ("Masovia", "Warsaw"),
    "PRG": ("Prague", "Prague"),
    "BRU": ("Brussels", "Brussels"),
    "DUB": ("Leinster", "Dublin"),
    "LUX": ("Luxembourg", "Luxembourg"),
    "MXP": ("Lombardy", "Milan"),
    "FCO": ("Lazio", "Rome"),
    "MAD": ("Madrid", "Madrid"),
    "BCN": ("Catalonia", "Barcelona"),
    "LIS": ("Lisbon", "Lisbon"),
    "BUD": ("Budapest", "Budapest"),
    "OTP": ("Bucharest", "Bucharest"),
    "SOF": ("Sofia", "Sofia"),
    "ATH": ("Attica", "Athens"),
    "TLL": ("Harju", "Tallinn"),
    "RIX": ("Riga", "Riga"),
    "VNO": ("Vilnius", "Vilnius"),
    # Turkey & Middle East
    "IST": ("Istanbul", "Istanbul"),
    "ADB": ("Izmir", "Izmir"),
    "DXB": ("Dubai", "Dubai"),
    "MCT": ("Muscat", "Muscat"),
    "DOH": ("Doha", "Doha"),
    "BAH": ("Manama", "Manama"),
    "KWI": ("Kuwait City", "Kuwait"),
    # United States (US)
    "IAD": ("Virginia-East", "Ashburn"),
    "EWR": ("New York-East", "Newark"),
    "JFK": ("New York-East", "New York"),
    "BOS": ("Massachusetts-East", "Boston"),
    "PHL": ("Pennsylvania-East", "Philadelphia"),
    "ATL": ("Georgia-Southeast", "Atlanta"),
    "MIA": ("Florida-Southeast", "Miami"),
    "ORD": ("Illinois-Midwest", "Chicago"),
    "DTW": ("Michigan-Midwest", "Detroit"),
    "DFW": ("Texas-Central", "Dallas"),
    "IAH": ("Texas-Central", "Houston"),
    "DEN": ("Colorado-Mountain", "Denver"),
    "PHX": ("Arizona-West", "Phoenix"),
    "LAX": ("California-South", "Los Angeles"),
    "SJC": ("California-North", "San Jose"),
    "SFO": ("California-North", "San Francisco"),
    "SEA": ("Washington-Northwest", "Seattle"),
    # Canada (CA)
    "YYZ": ("Ontario", "Toronto"),
    "YUL": ("Quebec", "Montreal"),
    "YVR": ("British Columbia", "Vancouver"),
    "YYC": ("Alberta", "Calgary"),
    # Asia-Pacific
    "SIN": ("Singapore", "Singapore"),
    "HKG": ("Hong Kong", "Hong Kong"),
    "NRT": ("Tokyo", "Tokyo"),
    "KIX": ("Osaka", "Osaka"),
    "ICN": ("Seoul", "Seoul"),
    "TPE": ("Taipei", "Taipei"),
    "KUL": ("Kuala Lumpur", "Kuala Lumpur"),
    "BKK": ("Bangkok", "Bangkok"),
    "BOM": ("Maharashtra", "Mumbai"),
    "DEL": ("Delhi", "New Delhi"),
    "SYD": ("New South Wales", "Sydney"),
    "MEL": ("Victoria", "Melbourne"),
    "AKL": ("Auckland", "Auckland"),
    # South America
    "GRU": ("Sao Paulo", "Sao Paulo"),
    "GIG": ("Rio de Janeiro", "Rio de Janeiro"),
    "EZE": ("Buenos Aires", "Buenos Aires"),
    "SCL": ("Santiago", "Santiago"),
}

_ROUTE_RANK: dict[str, int] = {
    ScanRoute.IRAN.value: 0,
    ScanRoute.IRAN_CLEAN_CF.value: 1,
    ScanRoute.IRAN_FRAGMENT.value: 2,
    ScanRoute.IRAN_NOISE.value: 3,
    ScanRoute.PROXY.value: 4,
}
_BAD_SECURITY_STATUSES: frozenset[str] = frozenset({"mitm", "tampered", "dns_leak"})
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")


def _slugify(raw: str, max_len: int = 24) -> str:
    s = _SLUG_CLEAN_RE.sub("_", (raw or "").strip().lower()).strip("_")
    return s[:max_len] or "any"


def _ipv4_prefix(ip_s: str, octets: int = 3) -> str:
    try:
        obj = ipaddress.ip_address((ip_s or "").strip())
        if isinstance(obj, ipaddress.IPv4Address):
            parts = str(obj).split(".")
            return ".".join(parts[:octets])
        return ":".join(obj.exploded.split(":")[: max(1, min(4, octets))])
    except ValueError:
        return ""


def load_ip_geo_lookup_from_sqlite(db_path: Path | None) -> dict[str, dict[str, Any]]:
    """خواندن سریع متادیتای منطقه/شهر/مختصات از جدول `ip_intelligence` (بدون هیچ تماس شبکه)."""
    if db_path is None or not db_path.is_file():
        return {}
    out: dict[str, dict[str, Any]] = {}
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=3.0)
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(ip_intelligence)").fetchall()}
        if "ip" not in cols:
            return {}
        want = [c for c in ("ip", "country_code", "region_name", "city_name", "latitude", "longitude", "timezone_olson") if c in cols]
        rows = conn.execute(f"SELECT {', '.join(want)} FROM ip_intelligence").fetchall()
        for row in rows:
            rec = dict(zip(want, row))
            ip_k = str(rec.get("ip") or "").strip()
            if ip_k:
                out[ip_k] = rec
    except Exception:
        return {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return out


def resolve_node_region(
    node: dict[str, Any],
    *,
    ip_geo_map: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, str, float | None, float | None]:
    """
    تشخیص دقیق منطقه جغرافیایی هر پراکسی با اولویت:
      1) region_name / city_name (مستقیم روی نود یا از جدول SQLite ip_intelligence)
      2) کد فرودگاهی Cloudflare (colo -> منطقه/شهر)
      3) Timezone IANA (kyc_timezone / timezone_olson)
      4) پیشوند /16 آی‌پی خروجی (هم‌جواری شبکه‌ای در همان کشور)
    خروجی: (region_key, region_label, region_source, latitude, longitude)
    """
    exit_ip = str(node.get("exit_ipv4") or "").strip()
    geo = (ip_geo_map or {}).get(exit_ip) or {}

    region_name = str(node.get("region_name") or geo.get("region_name") or "").strip()
    city_name = str(node.get("city_name") or geo.get("city_name") or "").strip()
    lat = node.get("latitude") if node.get("latitude") is not None else geo.get("latitude")
    lon = node.get("longitude") if node.get("longitude") is not None else geo.get("longitude")
    lat_f = float(lat) if isinstance(lat, (int, float)) and not isinstance(lat, bool) and math.isfinite(lat) else None
    lon_f = float(lon) if isinstance(lon, (int, float)) and not isinstance(lon, bool) and math.isfinite(lon) else None

    if region_name or city_name:
        if city_name and region_name and city_name.lower() != region_name.lower():
            lbl = f"{city_name} ({region_name})"
            key = _slugify(f"{region_name}_{city_name}", 36)
        else:
            lbl = city_name or region_name
            key = _slugify(lbl, 36)
        return key, lbl, "ip_intel", lat_f, lon_f

    colo = str(node.get("colo") or "").strip().upper()
    if colo:
        mapped = COLO_TO_REGION_CITY.get(colo)
        if mapped is not None:
            reg, city = mapped
            lbl = f"{city} ({reg} · {colo})" if city.lower() != reg.lower() else f"{city} ({colo})"
            return _slugify(f"{reg}_{city}", 36), lbl, "colo", lat_f, lon_f
        return f"colo_{colo.lower()}", f"Colo {colo}", "colo", lat_f, lon_f

    tz = str(node.get("kyc_timezone") or geo.get("timezone_olson") or "").strip()
    if tz and "/" in tz:
        city_part = tz.split("/")[-1].replace("_", " ").strip()
        if city_part and city_part.lower() != "utc":
            return f"tz_{_slugify(tz, 32)}", f"{city_part} (TZ)", "timezone", lat_f, lon_f

    p16 = _ipv4_prefix(exit_ip, 2)
    if p16:
        return f"net_{p16.replace('.', '_')}", f"Subnet {p16}.x.x", "ip16", lat_f, lon_f

    return "country_general", "عمومی کشور", "country_only", lat_f, lon_f


def _normalize_pool_item(
    item: HealthyProxyRecord | dict[str, Any],
    ip_geo_map: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if isinstance(item, dict):
        uri = str(item.get("uri") or item.get("working_uri") or item.get("revived_uri") or item.get("raw_uri") or "").strip()
        cc = normalize_country_code(str(item.get("country_code") or ""))
        exit_ip = str(item.get("exit_ipv4") or "").strip()
        if not _is_valid_country(cc) and exit_ip and ip_geo_map and exit_ip in ip_geo_map:
            cc = normalize_country_code(str(ip_geo_map[exit_ip].get("country_code") or ""))
        srv_raw = str(item.get("server") or item.get("server_host") or "").strip()
        if srv_raw.startswith("[") and "]:" in srv_raw:
            srv_host = srv_raw.rsplit(":", 1)[0].strip("[]")
        elif srv_raw.count(":") == 1:
            srv_host = srv_raw.rsplit(":", 1)[0].strip()
        else:
            srv_host = srv_raw.strip("[]")
        nd = {
            "canonical_hash": str(item.get("canonical_hash") or uri),
            "uri": uri,
            "protocol": str(item.get("protocol") or ""),
            "transport": str(item.get("transport") or ""),
            "security": str(item.get("security") or ""),
            "remark": str(item.get("remark") or ""),
            "server": srv_raw,
            "server_host": srv_host,
            "resolved_ip": str(item.get("resolved_ip") or srv_host),
            "exit_ipv4": exit_ip,
            "country_code": cc,
            "country_name": str(item.get("country_name") or (get_country_full_name(cc) if _is_valid_country(cc) else "")),
            "colo": str(item.get("colo") or "").strip().upper(),
            "region_name": str(item.get("region_name") or ""),
            "city_name": str(item.get("city_name") or ""),
            "kyc_timezone": str(item.get("kyc_timezone") or ""),
            "scan_route": str(item.get("scan_route") or ScanRoute.IRAN.value),
            "core_engine": str(item.get("core_engine") or "xray"),
            "ping_ms": float(item.get("ping_ms") or 9999.0),
            "speed_kbps": item.get("real_speed_kbps") if item.get("real_speed_kbps") is not None else item.get("speed_kbps"),
            "clean_score": item.get("clean_score"),
            "is_clean_residential": bool(item.get("is_clean_residential", False)),
            "kyc_score": item.get("kyc_score"),
            "kyc_grade": str(item.get("kyc_grade") or ""),
            "dpi_status": str(item.get("dpi_status") or ""),
            "dpi_cut_passed": item.get("dpi_cut_passed"),
            "security_status": str(item.get("security_status") or "").lower(),
            "uptime_pct": item.get("uptime_pct"),
            "latitude": item.get("latitude"),
            "longitude": item.get("longitude"),
        }
    else:
        uri = (item.working_uri or item.revived_uri or item.raw_uri or "").strip()
        cc = normalize_country_code(item.country_code)
        exit_ip = (item.exit_ipv4 or "").strip()
        if not _is_valid_country(cc) and exit_ip and ip_geo_map and exit_ip in ip_geo_map:
            cc = normalize_country_code(str(ip_geo_map[exit_ip].get("country_code") or ""))
        nd = {
            "canonical_hash": item.canonical_hash or uri,
            "uri": uri,
            "protocol": item.protocol,
            "transport": item.transport,
            "security": item.security,
            "remark": item.remark,
            "server": f"{item.server_host}:{item.server_port}",
            "server_host": item.server_host,
            "resolved_ip": item.resolved_ip or item.server_host,
            "exit_ipv4": exit_ip,
            "country_code": cc,
            "country_name": item.country_name or (get_country_full_name(cc) if _is_valid_country(cc) else ""),
            "colo": (item.colo or "").strip().upper(),
            "region_name": "",
            "city_name": "",
            "kyc_timezone": item.kyc_timezone or "",
            "scan_route": item.scan_route or ScanRoute.IRAN.value,
            "core_engine": item.core_engine or "xray",
            "ping_ms": float(item.ping_ms or 9999.0),
            "speed_kbps": item.real_speed_kbps if item.real_speed_kbps is not None else item.speed_kbps,
            "clean_score": item.clean_score,
            "is_clean_residential": bool(item.is_clean_residential),
            "kyc_score": item.kyc_score,
            "kyc_grade": item.kyc_grade or "",
            "dpi_status": item.dpi_status or "",
            "dpi_cut_passed": item.dpi_cut_passed,
            "security_status": (item.security_status or "").lower(),
            "uptime_pct": item.uptime_pct,
            "latitude": None,
            "longitude": None,
        }

    r_key, r_lbl, r_src, lat_f, lon_f = resolve_node_region(nd, ip_geo_map=ip_geo_map)
    nd["region_key"] = r_key
    nd["region_label"] = r_lbl
    nd["region_source"] = r_src
    nd["latitude"] = lat_f
    nd["longitude"] = lon_f
    return nd


def _node_quality_key(nd: dict[str, Any]) -> tuple[int, int, int, float, float]:
    """کلید رتبه‌بندی کیفیت هر پراکسی برای اولویت ورود به Batch ۵تایی."""
    rt_rank = _ROUTE_RANK.get(str(nd.get("scan_route") or ""), 5)
    dpi_ok = 0 if (nd.get("dpi_cut_passed") is True or nd.get("dpi_status") == "ok") else 1
    clean_bonus = 0 if nd.get("is_clean_residential") else 1
    clean_sc = -float(nd.get("clean_score") or 0.0)
    ping_v = float(nd.get("ping_ms") or 9999.0)
    if ping_v <= 0:
        ping_v = 9999.0
    return (dpi_ok, rt_rank, clean_bonus, clean_sc, ping_v)


def _filter_eligible_nodes(
    pool: list[HealthyProxyRecord] | list[dict[str, Any]],
    *,
    ip_geo_map: dict[str, dict[str, Any]] | None = None,
    direct_iran_only: bool = False,
    clean_only: bool = False,
) -> list[dict[str, Any]]:
    seen_hash: set[str] = set()
    seen_uri: set[str] = set()
    eligible: list[dict[str, Any]] = []
    for raw in pool:
        nd = _normalize_pool_item(raw, ip_geo_map=ip_geo_map)
        if not nd["uri"] or nd["uri"] in seen_uri or nd["canonical_hash"] in seen_hash:
            continue
        if nd["dpi_cut_passed"] is False or nd["dpi_status"] == "dpi_cut":
            continue
        if nd["security_status"] in _BAD_SECURITY_STATUSES:
            continue
        if not _is_valid_country(nd["country_code"]):
            continue
        if direct_iran_only and nd["scan_route"] not in _IRAN_DIRECT_ROUTES:
            continue
        if clean_only and not nd["is_clean_residential"]:
            continue
        seen_hash.add(nd["canonical_hash"])
        seen_uri.add(nd["uri"])
        eligible.append(nd)
    return eligible


@dataclass(slots=True)
class RegionalFailoverBatch:
    """یک Batch پایدار (پیش‌فرض ۵ پراکسی سالم) از یک کشور واحد و ترجیحاً یک منطقه واحد."""

    batch_id: str
    country_code: str
    country_name: str
    country_flag: str
    primary_region_key: str
    primary_region_label: str
    region_match_mode: str         # exact_region | region_plus_country | country_only
    same_region_count: int
    total_nodes: int
    unique_servers: int
    unique_subnets24: int
    unique_exit_ips: int
    independence_score: int        # 0..100 (بالاتر = ریسک خرابی هم‌زمان کمتر)
    avg_ping_ms: float
    fastest_ping_ms: float
    strategy: str = "leastPing"    # leastPing | fallback
    nodes: list[dict[str, Any]] = field(default_factory=list)
    exported_files: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def list_country_region_catalog(
    pool: list[HealthyProxyRecord] | list[dict[str, Any]],
    *,
    batch_size: int = 5,
    ip_geo_map: dict[str, dict[str, Any]] | None = None,
    direct_iran_only: bool = False,
    clean_only: bool = False,
) -> list[dict[str, Any]]:
    """فهرست کشورها و مناطق موجود در استخر سالم فعلی برای نمایش و انتخاب در رابط کاربری."""
    bs = normalize_regional_batch_size(batch_size)
    eligible = _filter_eligible_nodes(
        pool, ip_geo_map=ip_geo_map, direct_iran_only=direct_iran_only, clean_only=clean_only
    )
    by_cc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for nd in eligible:
        by_cc[nd["country_code"]].append(nd)

    catalog: list[dict[str, Any]] = []
    for cc, items in by_cc.items():
        items.sort(key=_node_quality_key)
        by_reg: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for nd in items:
            by_reg[nd["region_key"]].append(nd)

        regions_list: list[dict[str, Any]] = []
        for rk, r_items in by_reg.items():
            r_items.sort(key=_node_quality_key)
            avg_r = round(sum(x["ping_ms"] for x in r_items[:bs]) / max(1, len(r_items[:bs])), 1)
            uniq_s = len({x["server_host"] or x["resolved_ip"] or x["canonical_hash"] for x in r_items})
            regions_list.append(
                {
                    "region_key": rk,
                    "region_label": r_items[0]["region_label"],
                    "region_source": r_items[0]["region_source"],
                    "count": len(r_items),
                    "unique_servers": uniq_s,
                    "avg_ping_ms": avg_r,
                    "fastest_ping_ms": round(r_items[0]["ping_ms"], 1),
                }
            )
        regions_list.sort(
            key=lambda r: (
                0 if r["region_source"] != "country_only" else 1,
                -min(bs, r["count"]),
                -r["unique_servers"],
                r["avg_ping_ms"],
            )
        )
        top_bs = items[:bs]
        catalog.append(
            {
                "country_code": cc,
                "country_name": get_country_full_name(cc),
                "country_flag": country_code_to_flag(cc),
                "count": len(items),
                "unique_servers": len({x["server_host"] or x["resolved_ip"] or x["canonical_hash"] for x in items}),
                "top5_avg_ping_ms": round(sum(x["ping_ms"] for x in top_bs) / max(1, len(top_bs)), 1),
                "fastest_ping_ms": round(top_bs[0]["ping_ms"], 1),
                "regions": regions_list,
            }
        )

    catalog.sort(key=lambda c: (-min(bs, c["count"]), -c["count"], c["top5_avg_ping_ms"]))
    return catalog


def _pick_diverse_nodes(
    candidates: list[dict[str, Any]],
    needed: int,
    *,
    used_servers: set[str],
    used_subnets24: set[str],
    used_exits: set[str],
    used_hashes: set[str],
) -> list[dict[str, Any]]:
    """
    انتخاب ضدخرابی هم‌زمان (Anti-Correlated Failover):
    پاس ۱: سرور مستقل + ساب‌نت /24 مستقل + IP خروجی مستقل
    پاس ۲: سرور مستقل + IP خروجی مستقل
    پاس ۳: هر نود سالم باقی‌مانده از همان مجموعه
    """
    chosen: list[dict[str, Any]] = []
    if needed <= 0 or not candidates:
        return chosen

    def _keys(nd: dict[str, Any]) -> tuple[str, str, str]:
        srv = (nd.get("server_host") or nd.get("resolved_ip") or "").lower()
        s24 = _ipv4_prefix(nd.get("resolved_ip") or nd.get("exit_ipv4") or "", 3)
        ex = (nd.get("exit_ipv4") or "").strip()
        if ex in {"204_ok_ip_blocked", "ipv6_only_exit"}:
            ex = ""
        return srv, s24, ex

    for pass_lvl in (1, 2, 3):
        for nd in candidates:
            if len(chosen) >= needed:
                break
            h = nd["canonical_hash"]
            if h in used_hashes:
                continue
            srv, s24, ex = _keys(nd)
            if pass_lvl == 1:
                if (srv and srv in used_servers) or (s24 and s24 in used_subnets24) or (ex and ex in used_exits):
                    continue
            elif pass_lvl == 2:
                if (srv and srv in used_servers) or (ex and ex in used_exits):
                    continue
            chosen.append(nd)
            used_hashes.add(h)
            if srv:
                used_servers.add(srv)
            if s24:
                used_subnets24.add(s24)
            if ex:
                used_exits.add(ex)
    return chosen


def _build_one_batch_from_country(
    cc: str,
    country_items: list[dict[str, Any]],
    *,
    batch_index: int,
    batch_size: int,
    preferred_region: str = "",
    strategy: str = "leastPing",
) -> RegionalFailoverBatch | None:
    if not country_items:
        return None
    by_reg: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for nd in country_items:
        by_reg[nd["region_key"]].append(nd)
    for r_list in by_reg.values():
        r_list.sort(key=_node_quality_key)

    pref_low = (preferred_region or "").strip().lower()
    chosen_reg_key = ""
    if pref_low:
        for rk, r_list in by_reg.items():
            lbl_low = r_list[0]["region_label"].lower()
            if pref_low == rk.lower() or pref_low in rk.lower() or pref_low in lbl_low:
                chosen_reg_key = rk
                break

    if not chosen_reg_key:
        # انتخاب بهترین منطقه داخل کشور:
        # ۱) منطقه جغرافیایی واقعی (نه country_only)
        # ۲) ترجیح منطقه‌ای که کل ظرفیت batch_size را به‌تنهایی پر کند (exact_region)
        # ۳) بیشترین تعداد نود و بیشترین تعداد سرور مستقل تا سقف batch_size
        # ۴) کمترین میانگین پینگ
        def _reg_score(rk: str) -> tuple[int, int, int, int, float]:
            r_list = by_reg[rk]
            is_real = 0 if r_list[0]["region_source"] != "country_only" else 1
            can_fill_exact = 0 if len(r_list) >= batch_size else 1
            uniq_srv = len({x["server_host"] or x["resolved_ip"] or x["canonical_hash"] for x in r_list})
            top_slice = r_list[:batch_size]
            avg_p = sum(x["ping_ms"] for x in top_slice) / max(1, len(top_slice))
            return (is_real, can_fill_exact, -min(batch_size, len(r_list)), -min(batch_size, uniq_srv), avg_p)

        chosen_reg_key = min(by_reg.keys(), key=_reg_score)

    primary_nodes = by_reg[chosen_reg_key]
    primary_label = primary_nodes[0]["region_label"]
    primary_src = primary_nodes[0]["region_source"]
    ref_lat = next((x["latitude"] for x in primary_nodes if x.get("latitude") is not None), None)
    ref_lon = next((x["longitude"] for x in primary_nodes if x.get("longitude") is not None), None)

    used_servers: set[str] = set()
    used_subnets24: set[str] = set()
    used_exits: set[str] = set()
    used_hashes: set[str] = set()

    # گام ۱: پر کردن تا سقف batch_size از دقیقاً همین منطقه با اولویت سرور/ساب‌نت مستقل
    selected = _pick_diverse_nodes(
        primary_nodes,
        batch_size,
        used_servers=used_servers,
        used_subnets24=used_subnets24,
        used_exits=used_exits,
        used_hashes=used_hashes,
    )
    same_region_cnt = len(selected)

    # گام ۲: اگر منطقه اصلی کمتر از batch_size نود داشت، تکمیل از سایر مناطق همین کشور (نزدیک‌ترین فاصله جغرافیایی اول)
    if len(selected) < batch_size:
        other_country = [x for x in country_items if x["canonical_hash"] not in used_hashes]

        def _topup_sort_key(nd: dict[str, Any]) -> tuple[float, tuple[int, int, int, float, float]]:
            if ref_lat is not None and ref_lon is not None and nd.get("latitude") is not None and nd.get("longitude") is not None:
                dist_bucket = round(_haversine_km(ref_lat, ref_lon, nd["latitude"], nd["longitude"]) / 150.0, 0)
            else:
                dist_bucket = 999.0
            return (dist_bucket, _node_quality_key(nd))

        other_country.sort(key=_topup_sort_key)
        topup = _pick_diverse_nodes(
            other_country,
            batch_size - len(selected),
            used_servers=used_servers,
            used_subnets24=used_subnets24,
            used_exits=used_exits,
            used_hashes=used_hashes,
        )
        selected.extend(topup)

    selected.sort(key=lambda x: (0 if x["region_key"] == chosen_reg_key else 1, _node_quality_key(x)))
    n_tot = len(selected)
    if primary_src == "country_only":
        match_mode = "country_only"
        same_region_cnt = 0
    elif same_region_cnt == n_tot:
        match_mode = "exact_region"
    else:
        match_mode = "region_plus_country"

    uniq_srv = len({x["server_host"] or x["resolved_ip"] or x["canonical_hash"] for x in selected})
    uniq_s24 = len({_ipv4_prefix(x["resolved_ip"] or x["exit_ipv4"], 3) or x["canonical_hash"] for x in selected})
    uniq_ex = len({(x["exit_ipv4"] if x["exit_ipv4"] not in {"", "204_ok_ip_blocked", "ipv6_only_exit"} else x["canonical_hash"]) for x in selected})
    # امتیاز استقلال (ضدخرابی هم‌زمان): ۷۰٪ وزن سرور مستقل + ۳۰٪ وزن ساب‌نت /24 مستقل
    indep_score = int(round((0.70 * (uniq_srv / max(1, n_tot)) + 0.30 * (uniq_s24 / max(1, n_tot))) * 100.0))

    pings = [x["ping_ms"] for x in selected if 0 < x["ping_ms"] < 9000.0]
    avg_p = round(sum(pings) / len(pings), 1) if pings else 0.0
    fast_p = round(min(pings), 1) if pings else 0.0
    reg_slug = _slugify(primary_label if primary_src != "country_only" else "all", 18)
    bid = f"{cc.lower()}_{reg_slug}_b{batch_index}"

    return RegionalFailoverBatch(
        batch_id=bid,
        country_code=cc,
        country_name=get_country_full_name(cc),
        country_flag=country_code_to_flag(cc),
        primary_region_key=chosen_reg_key,
        primary_region_label=primary_label,
        region_match_mode=match_mode,
        same_region_count=same_region_cnt,
        total_nodes=n_tot,
        unique_servers=uniq_srv,
        unique_subnets24=uniq_s24,
        unique_exit_ips=uniq_ex,
        independence_score=max(0, min(100, indep_score)),
        avg_ping_ms=avg_p,
        fastest_ping_ms=fast_p,
        strategy=strategy if strategy in {"leastPing", "fallback"} else "leastPing",
        nodes=selected,
    )


def build_regional_failover_batches(
    pool: list[HealthyProxyRecord] | list[dict[str, Any]],
    *,
    batch_size: int = 5,
    min_nodes: int = 2,
    max_batches: int = 12,
    country_code: str = "",
    preferred_region: str = "",
    strategy: str = "leastPing",
    direct_iran_only: bool = False,
    clean_only: bool = False,
    ip_geo_map: dict[str, dict[str, Any]] | None = None,
) -> list[RegionalFailoverBatch]:
    """
    ساخت خودکار یک یا چند Batch پایدار (پیش‌فرض ۵ پراکسی سالم در هر Batch):
    - هر Batch منحصراً از یک کشور واحد است.
    - ترجیحاً تمام ۵ نود از یک منطقه واحد انتخاب می‌شوند (با اولویت سرورهای مستقل جهت Failover واقعی).
    - در صورت مشخص کردن `country_code`، فقط از همان کشور Batch ساخته می‌شود؛ در غیر این صورت از تمام
      کشورهای واجدشرایط (به ترتیب بهترین کشورها و مناطق) تا سقف `max_batches` تولید می‌گردد.
    """
    bs = normalize_regional_batch_size(batch_size)
    min_n = max(2, min(bs, int(min_nodes or 2)))
    cap = max(1, min(64, int(max_batches or 12)))
    eff_strat = strategy if strategy in {"leastPing", "fallback"} else "leastPing"

    eligible = _filter_eligible_nodes(
        pool, ip_geo_map=ip_geo_map, direct_iran_only=direct_iran_only, clean_only=clean_only
    )
    if not eligible:
        return []

    by_cc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for nd in eligible:
        by_cc[nd["country_code"]].append(nd)

    req_cc = normalize_country_code(country_code) if country_code else ""
    if req_cc:
        if req_cc not in by_cc:
            return []
        target_ccs = [req_cc]
    else:
        # اولویت کشورهایی که حداقل batch_size نود سالم دارند، سپس بیشترین تعداد و کمترین پینگ
        def _cc_rank(cc_k: str) -> tuple[int, int, float]:
            items = sorted(by_cc[cc_k], key=_node_quality_key)
            top_s = items[:bs]
            avg_p = sum(x["ping_ms"] for x in top_s) / max(1, len(top_s))
            return (0 if len(items) >= bs else 1, -len(items), avg_p)

        target_ccs = sorted(by_cc.keys(), key=_cc_rank)

    batches: list[RegionalFailoverBatch] = []
    # دور ۱: یک Batch اصلی (بهترین منطقه) برای هر کشور واجدشرایط
    remaining_by_cc: dict[str, list[dict[str, Any]]] = {}
    batch_num_by_cc: dict[str, int] = defaultdict(int)

    for cc in target_ccs:
        if len(batches) >= cap:
            break
        rem = list(by_cc[cc])
        if len(rem) < min_n:
            continue
        batch_num_by_cc[cc] += 1
        b = _build_one_batch_from_country(
            cc,
            rem,
            batch_index=batch_num_by_cc[cc],
            batch_size=bs,
            preferred_region=preferred_region if (req_cc == cc or not req_cc) else "",
            strategy=eff_strat,
        )
        if b is not None and b.total_nodes >= min_n:
            batches.append(b)
            used_h = {n["canonical_hash"] for n in b.nodes}
            remaining_by_cc[cc] = [x for x in rem if x["canonical_hash"] not in used_h]

    # دور ۲: اگر کشورها نودهای مازاد (>= batch_size) داشتند، Batchهای اضافی ۵تایی هم بساز (مثلاً DE_b2)
    progressed = True
    while len(batches) < cap and progressed:
        progressed = False
        for cc in target_ccs:
            if len(batches) >= cap:
                break
            rem = remaining_by_cc.get(cc) or []
            if len(rem) < bs:
                continue
            batch_num_by_cc[cc] += 1
            b = _build_one_batch_from_country(
                cc,
                rem,
                batch_index=batch_num_by_cc[cc],
                batch_size=bs,
                preferred_region="",
                strategy=eff_strat,
            )
            if b is not None and b.total_nodes >= min_n:
                batches.append(b)
                used_h = {n["canonical_hash"] for n in b.nodes}
                remaining_by_cc[cc] = [x for x in rem if x["canonical_hash"] not in used_h]
                progressed = True

    return batches


def build_regional_batch_xray_config(
    batch: RegionalFailoverBatch,
    client_cfg: VpnClientConfig | None = None,
) -> dict[str, Any]:
    """
    تولید کانفیگ آماده Xray-core v26+ برای یک Batch هم‌کشور/هم‌منطقه (۵ نود):
    - پایش زنده موازی Observatory هر ۲۵ ثانیه روی هر ۵ نود
    - بالانسر Failover خودکار (`leastPing` یا `fallback`) با `fallbackTag` روی نود بعدی
    - اگر ۱ یا حتی ۴ پراکسی قطع شوند، اتصال به‌صورت خودکار روی پراکسی‌های سالم باقی‌مانده ادامه می‌یابد.
    """
    cfg = client_cfg or VpnClientConfig(mode="proxy", routing_mode="iran-smart", block_ads=True)
    xr_obs: list[dict[str, Any]] = []
    for nd in batch.nodes:
        u = str(nd.get("uri") or "").strip()
        if not u:
            continue
        try:
            _, ob = parse_uri(u, json_filename="region_batch", enable_dual_core=False, force_core=CoreEngine.XRAY)
            xr_obs.append(ob)
        except Exception:
            continue
    if not xr_obs:
        raise ValueError(f"هیچ نود سازگار با Xray-core در دسته {batch.batch_id} یافت نشد.")

    doc = build_xray_multinode_client_config(xr_obs, cfg)
    # بازنویسی تگ‌ها و Observatory با بازه سریع ۲۵ ثانیه و برچسب دقیق Batch
    tagged_obs: list[dict[str, Any]] = []
    for idx, ob in enumerate(xr_obs, start=1):
        c = dict(ob)
        c["tag"] = f"rb-node-{idx:02d}"
        tagged_obs.append(c)
    tail_obs = [o for o in doc["outbounds"] if not str(o.get("tag", "")).startswith("mn-node-")]
    doc["outbounds"] = [*tagged_obs, *tail_obs]
    doc["observatory"] = {
        "subjectSelector": ["rb-node-"],
        "probeURL": "http://cp.cloudflare.com/generate_204",
        "probeInterval": "25s",
        "enableConcurrency": True,
    }
    bal_type = "leastPing"
    bal_tag = f"rb-failover-{batch.country_code.lower()}"
    routing = doc.setdefault("routing", {})
    routing["balancers"] = [
        {
            "tag": bal_tag,
            "selector": ["rb-node-"],
            "strategy": {"type": bal_type},
            "fallbackTag": tagged_obs[1]["tag"] if len(tagged_obs) >= 2 else tagged_obs[0]["tag"],
        }
    ]
    for rule in routing.get("rules", []):
        if rule.get("balancerTag") == "mn-least-ping":
            rule["balancerTag"] = bal_tag
    return doc


def build_regional_batch_xray_chocolate4u_config(
    batch: RegionalFailoverBatch,
    client_cfg: VpnClientConfig | None = None,
) -> dict[str, Any]:
    """تولید کانفیگ سبک و سخت‌سازی‌شده امنیتی Xray/v2rayNG (Chocolate4U) برای کل Batch هم‌کشور/هم‌منطقه."""
    from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

    cfg = client_cfg or VpnClientConfig(mode="proxy", routing_mode="iran-smart", block_ads=True)
    tagged_obs: list[dict[str, Any]] = []
    for nd in batch.nodes:
        u = str(nd.get("uri") or "").strip()
        if not u:
            continue
        try:
            _, ob = parse_uri(u, json_filename="region_batch_c4u", enable_dual_core=False, force_core=CoreEngine.XRAY)
            ob["tag"] = f"rb-node-{len(tagged_obs) + 1:02d}"
            tagged_obs.append(ob)
        except Exception:
            continue
    if not tagged_obs:
        raise ValueError(f"هیچ نود سازگار با Xray-core در دسته {batch.batch_id} یافت نشد.")
    return build_multi_proxy_xray_chocolate4u_lite(
        tagged_obs,
        remarks=f"{batch.country_flag} {batch.country_code} {batch.primary_region_label} ({len(tagged_obs)}x) [Chocolate4U Secure Lite]",
        selector_prefix="rb-node-",
        balancer_tag=f"rb-failover-{batch.country_code.lower()}",
        balancer_strategy="leastPing",
        probe_interval="25s",
        security=SecurityProfile(block_ads=bool(cfg.block_ads)),
        socks_port=int(cfg.socks_port),
        http_port=int(cfg.http_port),
        allow_lan=bool(cfg.allow_lan),
    )


def build_regional_batch_singbox_config(
    batch: RegionalFailoverBatch,
    client_cfg: VpnClientConfig | None = None,
    *,
    enable_tun: bool = False,
) -> dict[str, Any]:
    """تولید کانفیگ استاندارد sing-box 1.14+ با `urltest` خودترمیم روی ۵ نود هم‌کشور/هم‌منطقه."""
    cfg = client_cfg or VpnClientConfig(mode="proxy", routing_mode="iran-smart", block_ads=True)
    sb_obs: list[dict[str, Any]] = []
    for nd in batch.nodes:
        if str(nd.get("security") or "").lower() == "reality":
            # در sing-box استاندارد اگر MLKEM/pqv باشد ممکن است ناسازگار باشد؛ پارس امن
            if "pqv=" in str(nd.get("uri") or "").lower():
                continue
        u = str(nd.get("uri") or "").strip()
        if not u:
            continue
        try:
            _, ob = parse_uri(u, json_filename="region_batch", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
            sb_obs.append(ob)
        except Exception:
            continue
    if not sb_obs:
        raise ValueError(f"هیچ نود سازگار با sing-box در دسته {batch.batch_id} یافت نشد.")

    base = build_singbox_client_config(sb_obs[0], cfg, enable_tun=enable_tun)
    tagged_obs: list[dict[str, Any]] = []
    tags: list[str] = []
    for idx, ob in enumerate(sb_obs, start=1):
        c = dict(ob)
        c.pop("domain_strategy", None)
        c.pop("detour", None)
        t = f"rb-node-{idx:02d}"
        c["tag"] = t
        tagged_obs.append(c)
        tags.append(t)
    tail_obs = [o for o in base["outbounds"] if o.get("tag") != "proxy"]
    base["outbounds"] = [
        {"type": "selector", "tag": "proxy", "outbounds": ["rb-auto", *tags]},
        {
            "type": "urltest",
            "tag": "rb-auto",
            "outbounds": list(tags),
            "url": "http://cp.cloudflare.com/generate_204",
            "interval": "30s",
            "tolerance": 50,
            "idle_timeout": "10m",
        },
        *tagged_obs,
        *tail_obs,
    ]
    return base


def build_regional_batch_clash_yaml(
    batch: RegionalFailoverBatch,
    *,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> tuple[str, int]:
    """تولید پروفایل Clash / Mihomo YAML با گروه Failover (`fallback`) + `url-test` روی ۵ نود هم‌کشور/هم‌منطقه."""
    proxies_yaml: list[str] = []
    names: list[str] = []
    for idx, nd in enumerate(batch.nodes, start=1):
        u = str(nd.get("uri") or "").strip()
        nm = f"{batch.country_code}-{idx:02d}-{_slugify(nd.get('region_label') or 'reg', 12)}-{int(round(nd.get('ping_ms') or 0))}ms"
        cd = _uri_to_clash_dict(u, nm)
        if cd is not None:
            proxies_yaml.append("  - " + orjson.dumps(cd).decode("utf-8"))
            names.append(nm)

    if not names:
        return "", 0

    group_primary = f"{batch.country_flag} {batch.country_code} Failover-{batch.total_nodes}"
    group_fast = f"⚡ {batch.country_code} Auto-Fastest"
    default_order = [group_primary, group_fast, *names] if batch.strategy == "fallback" else [group_fast, group_primary, *names]
    lines = [
        f"# Xray Proxy Engine v89 — Regional Failover Batch ({batch.batch_id})",
        f"# Country: {batch.country_name} ({batch.country_code}) | Region: {batch.primary_region_label} ({batch.region_match_mode})",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  nameserver:",
        "    - https://1.1.1.1/dns-query",
        "    - https://8.8.8.8/dns-query",
        "proxies:",
        *proxies_yaml,
        "proxy-groups:",
        "  - name: PROXY",
        "    type: select",
        "    proxies:",
        *(f'      - "{n}"' for n in default_order),
        f'  - name: "{group_primary}"',
        "    type: fallback",
        "    url: http://cp.cloudflare.com/generate_204",
        "    interval: 30",
        "    proxies:",
        *(f'      - "{n}"' for n in names),
        f'  - name: "{group_fast}"',
        "    type: url-test",
        "    url: http://cp.cloudflare.com/generate_204",
        "    interval: 45",
        "    tolerance: 50",
        "    proxies:",
        *(f'      - "{n}"' for n in names),
        "rules:",
    ]
    if block_ads:
        for ad in AD_BLOCK_DOMAIN_SUFFIXES[:15]:
            lines.append(f"  - DOMAIN-SUFFIX,{ad},REJECT")
    if routing_mode == "iran-smart":
        for ir in IRAN_DIRECT_DOMAIN_SUFFIXES:
            lines.append(f"  - DOMAIN-SUFFIX,{ir},DIRECT")
        lines.append("  - GEOIP,IR,DIRECT,no-resolve")
    lines.extend(["  - GEOIP,PRIVATE,DIRECT,no-resolve", "  - MATCH,PROXY", ""])
    return "\n".join(lines), len(names)


def export_regional_failover_batches(
    batches: list[RegionalFailoverBatch],
    *,
    output_dir: Path,
    client_cfg: VpnClientConfig | None = None,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """ذخیره اتمیک تمام Batchهای هم‌کشور/هم‌منطقه در `output/exports/region_batches/` + لینک‌های سریع سطح بالا."""
    exp_dir = output_dir / "exports"
    rb_dir = exp_dir / "region_batches"
    rb_dir.mkdir(parents=True, exist_ok=True)

    primary_files: dict[str, str] = {}
    for idx, batch in enumerate(batches):
        b_dir = rb_dir / batch.batch_id
        b_dir.mkdir(parents=True, exist_ok=True)
        files_map: dict[str, str] = {}

        uris = [str(n.get("uri") or "") for n in batch.nodes if n.get("uri")]
        p_txt = b_dir / "batch_uris.txt"
        atomic_write_lines(p_txt, uris, fsync=False)
        files_map["uris_txt"] = str(p_txt)

        p_b64 = b_dir / "batch_base64.txt"
        b64_bytes = base64.b64encode("\n".join(uris).encode("utf-8")) if uris else b""
        atomic_write_bytes(p_b64, b64_bytes, fsync=False)
        files_map["base64_txt"] = str(p_b64)

        xr_bytes: bytes | None = None
        try:
            xr_doc = build_regional_batch_xray_config(batch, client_cfg)
            xr_bytes = orjson.dumps(xr_doc, option=orjson.OPT_INDENT_2)
            p_xr = b_dir / "xray_batch.json"
            atomic_write_bytes(p_xr, xr_bytes, fsync=False)
            files_map["xray_json"] = str(p_xr)
        except Exception:
            pass

        c4u_bytes: bytes | None = None
        try:
            c4u_doc = build_regional_batch_xray_chocolate4u_config(batch, client_cfg)
            c4u_bytes = orjson.dumps(c4u_doc, option=orjson.OPT_INDENT_2)
            p_c4u = b_dir / "xray_chocolate4u_batch.json"
            atomic_write_bytes(p_c4u, c4u_bytes, fsync=False)
            files_map["xray_chocolate4u_json"] = str(p_c4u)
        except Exception:
            pass

        sb_bytes: bytes | None = None
        try:
            sb_doc = build_regional_batch_singbox_config(batch, client_cfg)
            sb_bytes = orjson.dumps(sb_doc, option=orjson.OPT_INDENT_2)
            p_sb = b_dir / "singbox_batch.json"
            atomic_write_bytes(p_sb, sb_bytes, fsync=False)
            files_map["singbox_json"] = str(p_sb)
        except Exception:
            pass

        cl_txt, cl_cnt = build_regional_batch_clash_yaml(batch, routing_mode=routing_mode, block_ads=block_ads)
        if cl_cnt > 0 and cl_txt:
            p_cl = b_dir / "clash_batch.yaml"
            atomic_write_bytes(p_cl, cl_txt.encode("utf-8"), fsync=False)
            files_map["clash_yaml"] = str(p_cl)

        batch.exported_files = files_map

        # کپی Batch برتر (اول) به مسیرهای استاندارد `exports/region_batch_*` جهت دسترسی یک‌کلیکه و ساب محلی
        if idx == 0:
            atomic_write_lines(exp_dir / "region_batch_uris.txt", uris, fsync=False)
            primary_files["uris_txt"] = str(exp_dir / "region_batch_uris.txt")
            atomic_write_bytes(exp_dir / "region_batch_base64.txt", b64_bytes, fsync=False)
            primary_files["base64_txt"] = str(exp_dir / "region_batch_base64.txt")
            if xr_bytes is not None:
                atomic_write_bytes(exp_dir / "region_batch_xray.json", xr_bytes, fsync=False)
                primary_files["xray_json"] = str(exp_dir / "region_batch_xray.json")
            if c4u_bytes is not None:
                atomic_write_bytes(exp_dir / "region_batch_xray_chocolate4u.json", c4u_bytes, fsync=False)
                primary_files["xray_chocolate4u_json"] = str(exp_dir / "region_batch_xray_chocolate4u.json")
            if sb_bytes is not None:
                atomic_write_bytes(exp_dir / "region_batch_singbox.json", sb_bytes, fsync=False)
                primary_files["singbox_json"] = str(exp_dir / "region_batch_singbox.json")
            if cl_cnt > 0 and cl_txt:
                atomic_write_bytes(exp_dir / "region_batch_clash.yaml", cl_txt.encode("utf-8"), fsync=False)
                primary_files["clash_yaml"] = str(exp_dir / "region_batch_clash.yaml")

    manifest = {
        "total_batches": len(batches),
        "primary_batch_id": batches[0].batch_id if batches else "",
        "primary_files": primary_files,
        "batches": [b.to_dict() for b in batches],
    }
    p_man = exp_dir / "regional_batches_manifest.json"
    atomic_write_bytes(p_man, orjson.dumps(manifest, option=orjson.OPT_INDENT_2), fsync=False)
    manifest["manifest_path"] = str(p_man)
    return manifest
