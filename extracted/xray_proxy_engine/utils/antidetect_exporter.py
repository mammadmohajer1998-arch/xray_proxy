from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes

# نقشه IANA Timezone پیش‌فرض برای کشورهای پرکاربرد در مرورگرهای Anti-Detect
COUNTRY_DEFAULT_TIMEZONE: dict[str, str] = {
    "US": "America/New_York",
    "CA": "America/Toronto",
    "GB": "Europe/London",
    "UK": "Europe/London",
    "DE": "Europe/Berlin",
    "NL": "Europe/Amsterdam",
    "FR": "Europe/Paris",
    "CH": "Europe/Zurich",
    "AT": "Europe/Vienna",
    "SE": "Europe/Stockholm",
    "NO": "Europe/Oslo",
    "FI": "Europe/Helsinki",
    "DK": "Europe/Copenhagen",
    "PL": "Europe/Warsaw",
    "CZ": "Europe/Prague",
    "IT": "Europe/Rome",
    "ES": "Europe/Madrid",
    "PT": "Europe/Lisbon",
    "IE": "Europe/Dublin",
    "BE": "Europe/Brussels",
    "RO": "Europe/Bucharest",
    "TR": "Europe/Istanbul",
    "AE": "Asia/Dubai",
    "SG": "Asia/Singapore",
    "JP": "Asia/Tokyo",
    "KR": "Asia/Seoul",
    "HK": "Asia/Hong_Kong",
    "AU": "Australia/Sydney",
    "BR": "America/Sao_Paulo",
    "IN": "Asia/Kolkata",
}


def resolve_iana_timezone(rec: HealthyProxyRecord) -> str:
    tz = (rec.kyc_timezone or "").strip()
    if tz:
        return tz
    cc = (rec.country_code or "").upper()
    return COUNTRY_DEFAULT_TIMEZONE.get(cc, "UTC")


def build_antidetect_profile_items(
    records: list[HealthyProxyRecord],
    *,
    gateway_host: str = "127.0.0.1",
    gateway_port: int = 10888,
    max_nodes: int = 100,
    bank_ready_first: bool = True,
) -> list[dict[str, Any]]:
    """ساخت لیست استاندارد پروفایل‌های آماده Anti-Detect با Timezone، IP خروجی و متادیتای KYC."""
    active = [h for h in records if h.dpi_cut_passed is not False and h.dpi_status != "dpi_cut"]
    if bank_ready_first:
        active.sort(
            key=lambda h: (
                0 if h.kyc_grade == "Bank-Ready" else 1,
                0 if h.is_clean_residential else 1,
                -(h.kyc_score or 0),
                -(h.clean_score or 0),
                h.ping_ms,
            )
        )
    out: list[dict[str, Any]] = []
    for idx, h in enumerate(active[: max(1, int(max_nodes))], start=1):
        cc = (h.country_code or "XX").upper()
        tz = resolve_iana_timezone(h)
        uri = h.working_uri or h.revived_uri or h.raw_uri
        grade_lbl = h.kyc_grade or h.clean_grade or "Proxy"
        name = f"{cc}-{idx:02d}-{grade_lbl}-{int(round(h.ping_ms or 0))}ms"
        out.append(
            {
                "index": idx,
                "name": name,
                "country": cc,
                "timezone": tz,
                "exit_ip": h.exit_ipv4 or "",
                "isp": h.ip_isp or "",
                "protocol": h.protocol,
                "proxy_uri": uri,
                "gateway_socks5": f"socks5://{gateway_host}:{gateway_port}",
                "gateway_http": f"http://{gateway_host}:{gateway_port}",
                "gateway_host": gateway_host,
                "gateway_port": int(gateway_port),
                "ping_ms": round(float(h.ping_ms or 0.0), 1),
                "clean_score": h.clean_score,
                "is_clean_residential": bool(h.is_clean_residential),
                "kyc_score": h.kyc_score,
                "kyc_grade": h.kyc_grade or "",
                "nat_type": h.nat_type or "",
                "site_unlocks": h.site_unlocks or "",
                "notes": (
                    f"ExitIP={h.exit_ipv4 or '-'} | TZ={tz} | Clean={h.clean_score if h.clean_score is not None else '-'} | "
                    f"KYC={h.kyc_grade or '-'}({h.kyc_score if h.kyc_score is not None else '-'}) | Unlocks={h.site_unlocks or '-'}"
                ),
            }
        )
    return out


def render_dolphin_csv(items: list[dict[str, Any]]) -> str:
    """تولید CSV استاندارد واردسازی گروهی برای Dolphin{anty}."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Profile name", "Proxy type", "Proxy", "Timezone", "Exit IP", "Country", "Notes"])
    for it in items:
        writer.writerow(
            [
                it["name"],
                "socks5",
                f"{it['gateway_host']}:{it['gateway_port']}",
                it["timezone"],
                it["exit_ip"],
                it["country"],
                it["notes"],
            ]
        )
    return buf.getvalue()


def render_adspower_csv(items: list[dict[str, Any]]) -> str:
    """تولید CSV استاندارد واردسازی گروهی برای AdsPower."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["name", "remark", "proxytype", "proxy", "country", "timezone", "proxy_uri"])
    for it in items:
        writer.writerow(
            [
                it["name"],
                it["notes"],
                "socks5",
                f"{it['gateway_host']}:{it['gateway_port']}",
                it["country"],
                it["timezone"],
                it["proxy_uri"],
            ]
        )
    return buf.getvalue()


def render_gologin_json(items: list[dict[str, Any]]) -> bytes:
    """تولید JSON آماده واردسازی برای GoLogin (شامل timezone و WebRTC altered)."""
    profiles = []
    for it in items:
        profiles.append(
            {
                "name": it["name"],
                "notes": it["notes"],
                "os": "win",
                "proxyEnabled": True,
                "proxy": {
                    "mode": "socks5",
                    "host": it["gateway_host"],
                    "port": it["gateway_port"],
                    "username": "",
                    "password": "",
                },
                "timezone": {"enabled": True, "fillBasedOnIp": False, "timezone": it["timezone"]},
                "webRTC": {"mode": "alerted", "enabled": True, "fillBasedOnIp": True},
                "meta": {
                    "exit_ip": it["exit_ip"],
                    "country": it["country"],
                    "clean_score": it["clean_score"],
                    "kyc_score": it["kyc_score"],
                    "kyc_grade": it["kyc_grade"],
                    "proxy_uri": it["proxy_uri"],
                },
            }
        )
    return orjson.dumps({"profiles": profiles}, option=orjson.OPT_INDENT_2)


def export_antidetect_bundle(
    output_dir: Path,
    records: list[HealthyProxyRecord],
    *,
    gateway_host: str = "127.0.0.1",
    gateway_port: int = 10888,
    max_nodes: int = 100,
) -> dict[str, Any]:
    """ذخیره یکپارچه ۴ فایل Anti-Detect در `output/exports/` (Dolphin / AdsPower / GoLogin / Bundle JSON)."""
    items = build_antidetect_profile_items(
        records, gateway_host=gateway_host, gateway_port=gateway_port, max_nodes=max_nodes
    )
    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(exp_dir / "antidetect_dolphin.csv", render_dolphin_csv(items).encode("utf-8"), fsync=False)
    atomic_write_bytes(exp_dir / "antidetect_adspower.csv", render_adspower_csv(items).encode("utf-8"), fsync=False)
    atomic_write_bytes(exp_dir / "antidetect_gologin.json", render_gologin_json(items), fsync=False)
    atomic_write_bytes(exp_dir / "antidetect_profiles.json", orjson.dumps(items, option=orjson.OPT_INDENT_2), fsync=False)
    return {
        "count": len(items),
        "files": [
            "exports/antidetect_dolphin.csv",
            "exports/antidetect_adspower.csv",
            "exports/antidetect_gologin.json",
            "exports/antidetect_profiles.json",
        ],
    }
