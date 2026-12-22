from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord
from storage.multi_exporter import (
    VALID_ROUTING_MODES,
    build_singbox_from_records,
    build_xray_from_records,
    render_clash_from_records,
)
from utils import json_compat as orjson
from utils.country_meta import apply_remark_to_uri, country_code_to_flag, get_country_full_name
from utils.io_helpers import atomic_write_bytes

VALID_SUB_FORMATS: frozenset[str] = frozenset({"plain", "base64", "clash", "singbox", "xray", "xray-chocolate4u", "shadowrocket", "surge", "quanx"})
VALID_SORT_BY: frozenset[str] = frozenset({"balanced", "ping", "clean", "speed", "kyc"})
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_MULTI_SEP_RE = re.compile(r"(?:\s*\|\s*){2,}")


def sanitize_slug(raw: str) -> str:
    s = _SLUG_RE.sub("-", (raw or "").strip().lower()).strip("-_")
    return s[:48] if s else ""


def _parse_csv_tokens(raw: Any, *, upper: bool = False, lower: bool = False) -> list[str]:
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw if str(x).strip()]
    elif isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[,\r\n;]+", raw) if x.strip()]
    else:
        items = []
    out: list[str] = []
    for it in items:
        v = it.upper() if upper else (it.lower() if lower else it)
        if v not in out:
            out.append(v)
    return out


def _opt_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _opt_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


@dataclass(slots=True)
class CustomSubProfile:
    """پروفایل اشتراک سفارشی به سبک Sub-Store (قابل دسترسی زنده روی `/sub/custom/<slug>`)."""

    slug: str
    name: str
    description: str = ""
    format: str = "base64"                      # plain | base64 | clash | singbox | xray
    routing_mode: str = "iran-smart"            # iran-smart | global
    block_ads: bool = True
    countries_include: list[str] = field(default_factory=list)
    countries_exclude: list[str] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)
    min_clean_score: int | None = None
    clean_residential_only: bool = False
    min_kyc_score: int | None = None
    bank_ready_only: bool = False
    max_ping_ms: float | None = None
    min_speed_kbps: float | None = None
    unlock_contains: list[str] = field(default_factory=list)
    nat_types: list[str] = field(default_factory=list)
    max_nodes: int = 50
    sort_by: str = "balanced"                   # balanced | ping | clean | speed | kyc
    rename_template: str = "{{flag}} {{cc}} | {{proto}} | {{ping}}ms | S{{clean}} | {{unlock}}"
    unique_exit_ip: bool = False
    relay_only: bool = False
    min_uptime_pct: float | None = None
    max_ip_churn: int | None = None
    exclude_security_risks: bool = True

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> CustomSubProfile:
        slug = sanitize_slug(str(d.get("slug") or d.get("name") or ""))
        if not slug:
            raise ValueError("شناسه پروفایل (slug) باید شامل حروف یا اعداد انگلیسی باشد")
        fmt = str(d.get("format") or "base64").strip().lower()
        if fmt not in VALID_SUB_FORMATS:
            fmt = "base64"
        rmode = str(d.get("routing_mode") or "iran-smart").strip().lower()
        if rmode not in VALID_ROUTING_MODES:
            rmode = "iran-smart"
        sby = str(d.get("sort_by") or "balanced").strip().lower()
        if sby not in VALID_SORT_BY:
            sby = "balanced"
        return cls(
            slug=slug,
            name=str(d.get("name") or slug).strip()[:80],
            description=str(d.get("description") or "").strip()[:240],
            format=fmt,
            routing_mode=rmode,
            block_ads=bool(d.get("block_ads", True)),
            countries_include=_parse_csv_tokens(d.get("countries_include"), upper=True),
            countries_exclude=_parse_csv_tokens(d.get("countries_exclude"), upper=True),
            protocols=_parse_csv_tokens(d.get("protocols"), lower=True),
            routes=_parse_csv_tokens(d.get("routes")),
            min_clean_score=_opt_int(d.get("min_clean_score")),
            clean_residential_only=bool(d.get("clean_residential_only", False)),
            min_kyc_score=_opt_int(d.get("min_kyc_score")),
            bank_ready_only=bool(d.get("bank_ready_only", False)),
            max_ping_ms=_opt_float(d.get("max_ping_ms")),
            min_speed_kbps=_opt_float(d.get("min_speed_kbps")),
            unlock_contains=_parse_csv_tokens(d.get("unlock_contains")),
            nat_types=_parse_csv_tokens(d.get("nat_types")),
            max_nodes=max(1, min(500, int(d.get("max_nodes") or 50))),
            sort_by=sby,
            rename_template=str(d.get("rename_template") if d.get("rename_template") is not None else "{{flag}} {{cc}} | {{proto}} | {{ping}}ms").strip()[:160],
            unique_exit_ip=bool(d.get("unique_exit_ip", False)),
            relay_only=bool(d.get("relay_only", False)),
            min_uptime_pct=_opt_float(d.get("min_uptime_pct")),
            max_ip_churn=_opt_int(d.get("max_ip_churn")),
            exclude_security_risks=bool(d.get("exclude_security_risks", True)),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_preset_profiles() -> list[CustomSubProfile]:
    """۴ پروفایل آماده و کاربردی (قابل ویرایش و شخصی‌سازی در داشبورد)."""
    return [
        CustomSubProfile(
            slug="iran-smart-clean",
            name="ایران هوشمند — آی‌پی تمیز (Clash)",
            description="نودهای خانگی تمیز با مسیریابی هوشمند ایران (.ir و بانک‌ها مستقیم + بلاک تبلیغات)",
            format="clash",
            routing_mode="iran-smart",
            block_ads=True,
            min_clean_score=70,
            clean_residential_only=True,
            max_nodes=40,
            sort_by="clean",
            rename_template="{{flag}} {{cc}} | {{proto}} | {{ping}}ms | S{{clean}}",
        ),
        CustomSubProfile(
            slug="paypal-kyc",
            name="بانکی / PayPal (Bank-Ready)",
            description="فقط نودهای آماده کارهای حساس و KYC در کشورهای معتبر (DE/NL/GB/US/CA)",
            format="plain",
            routing_mode="iran-smart",
            countries_include=["DE", "NL", "GB", "US", "CA", "FR", "CH", "SE"],
            min_kyc_score=80,
            bank_ready_only=False,
            max_ping_ms=600.0,
            max_nodes=25,
            sort_by="kyc",
            rename_template="{{flag}} {{cc}} | KYC:{{kyc}} | S{{clean}} | {{ping}}ms",
        ),
        CustomSubProfile(
            slug="ai-ultra",
            name="هوش مصنوعی (GPT / Claude / Gemini)",
            description="نودهای سریع دارای آنلاک ChatGPT / Claude / Gemini",
            format="base64",
            routing_mode="iran-smart",
            unlock_contains=["GPT", "Claude", "Gemini"],
            max_ping_ms=500.0,
            max_nodes=35,
            sort_by="speed",
            rename_template="{{flag}} {{cc}} | {{unlock}} | {{ping}}ms | {{speed}}",
        ),
        CustomSubProfile(
            slug="gaming-udp",
            name="گیمینگ و تماس (FullCone UDP)",
            description="پینگ پایین با NAT کامل (FullCone) برای بازی آنلاین و تماس صوتی/تصویری",
            format="singbox",
            routing_mode="iran-smart",
            nat_types=["FullCone"],
            max_ping_ms=250.0,
            max_nodes=30,
            sort_by="ping",
            rename_template="{{flag}} {{cc}} | {{nat}} | {{ping}}ms | {{proto}}",
        ),
    ]


def format_node_remark(rec: HealthyProxyRecord, template: str, index: int = 1) -> str:
    """موتور نام‌گذاری با الگو (Template Renamer) با پاک‌سازی خودکار جداکننده‌های خالی."""
    tpl = (template or "").strip()
    if not tpl:
        return rec.remark or f"{rec.country_code or 'XX'}-{rec.protocol}-{index}"

    cc = (rec.country_code or "XX").upper()
    flag = country_code_to_flag(cc) if (len(cc) == 2 and cc.isalpha() and cc != "XX") else ""
    eff_speed = rec.real_speed_kbps if rec.real_speed_kbps is not None else rec.speed_kbps
    speed_txt = (
        f"{eff_speed / 1024.0:.1f}MB/s"
        if (eff_speed is not None and eff_speed >= 1024.0)
        else (f"{int(round(eff_speed))}KB/s" if eff_speed is not None else "")
    )
    tokens: dict[str, str] = {
        "{{flag}}": flag,
        "{{cc}}": cc,
        "{{country}}": get_country_full_name(cc) if cc != "XX" else "",
        "{{proto}}": (rec.protocol or "").upper(),
        "{{ping}}": str(int(round(rec.ping_ms or 0))),
        "{{speed}}": speed_txt,
        "{{clean}}": str(rec.clean_score) if rec.clean_score is not None else "-",
        "{{grade}}": rec.clean_grade or "",
        "{{kyc}}": str(rec.kyc_score) if rec.kyc_score is not None else "-",
        "{{kyc_grade}}": rec.kyc_grade or "",
        "{{unlock}}": (rec.site_unlocks or "").replace(",", "+"),
        "{{nat}}": rec.nat_type or "",
        "{{route}}": rec.scan_route or "",
        "{{ip}}": rec.exit_ipv4 or "",
        "{{relay}}": (f"{rec.entry_country}→{cc}" if (rec.is_relay and rec.entry_country and rec.entry_country != cc) else ("Relay" if rec.is_relay else "")),
        "{{uptime}}": (f"Up:{rec.uptime_pct:.0f}%" if rec.uptime_pct is not None else ""),
        "{{index}}": str(index),
        "{{remark}}": rec.remark or "",
    }
    res = tpl
    for k, v in tokens.items():
        res = res.replace(k, v)
    res = _MULTI_SEP_RE.sub(" | ", res)
    res = re.sub(r"\s{2,}", " ", res).strip(" |-")
    return res or f"{cc}-{rec.protocol}-{index}"


def filter_and_sort_records(
    records: list[HealthyProxyRecord],
    profile: CustomSubProfile,
) -> list[HealthyProxyRecord]:
    """فیلتر چندبعدی و مرتب‌سازی پراکسی‌های سالم مطابق قوانین CustomSubProfile."""
    inc_cc = set(profile.countries_include)
    exc_cc = set(profile.countries_exclude)
    protos = set(profile.protocols)
    routes_low = {r.lower() for r in profile.routes}
    unlock_low = [u.lower() for u in profile.unlock_contains]
    nat_low = {n.lower() for n in profile.nat_types}

    matched: list[HealthyProxyRecord] = []
    seen_hashes: set[str] = set()

    for h in records:
        if h.canonical_hash in seen_hashes:
            continue
        if h.dpi_cut_passed is False or h.dpi_status == "dpi_cut":
            continue

        cc = (h.country_code or "").upper()
        if inc_cc and cc not in inc_cc:
            continue
        if exc_cc and cc in exc_cc:
            continue
        if protos and (h.protocol or "").lower() not in protos:
            continue
        if routes_low and (h.scan_route or "").lower() not in routes_low:
            continue
        if profile.clean_residential_only and not bool(h.is_clean_residential):
            continue
        if profile.min_clean_score is not None:
            if h.clean_score is None or h.clean_score < profile.min_clean_score:
                continue
        if profile.bank_ready_only and h.kyc_grade != "Bank-Ready":
            continue
        if profile.min_kyc_score is not None:
            if h.kyc_score is None or h.kyc_score < profile.min_kyc_score:
                continue
        if profile.max_ping_ms is not None and profile.max_ping_ms > 0:
            if h.ping_ms <= 0 or h.ping_ms > profile.max_ping_ms:
                continue
        if profile.min_speed_kbps is not None and profile.min_speed_kbps > 0:
            eff_spd = h.real_speed_kbps if h.real_speed_kbps is not None else (h.speed_kbps or 0.0)
            if eff_spd < profile.min_speed_kbps:
                continue
        if unlock_low:
            u_str = (h.site_unlocks or "").lower()
            if not any(tok in u_str for tok in unlock_low):
                continue
        if nat_low:
            if (h.nat_type or "").lower() not in nat_low:
                continue
        if profile.relay_only and not h.is_relay:
            continue
        if profile.min_uptime_pct is not None and (h.uptime_pct is None or h.uptime_pct < profile.min_uptime_pct):
            continue
        if profile.max_ip_churn is not None and h.ip_churn_count > profile.max_ip_churn:
            continue
        if profile.exclude_security_risks and h.security_status in {"mitm", "tampered", "dns_leak"}:
            continue

        seen_hashes.add(h.canonical_hash)
        matched.append(h)

    if profile.sort_by == "ping":
        matched.sort(key=lambda h: (h.ping_ms, -(h.clean_score or 0)))
    elif profile.sort_by == "clean":
        matched.sort(key=lambda h: (0 if h.is_clean_residential else 1, -(h.clean_score or 0), h.ping_ms))
    elif profile.sort_by == "speed":
        matched.sort(key=lambda h: (-(h.real_speed_kbps or h.speed_kbps or 0.0), h.ping_ms))
    elif profile.sort_by == "kyc":
        matched.sort(key=lambda h: (0 if h.kyc_grade == "Bank-Ready" else 1, -(h.kyc_score or 0), -(h.clean_score or 0), h.ping_ms))
    else:
        matched.sort(
            key=lambda h: (
                0 if h.is_clean_residential else 1,
                -(h.clean_score or 0),
                -(h.real_speed_kbps or h.speed_kbps or 0.0),
                h.ping_ms,
            )
        )

    if profile.unique_exit_ip:
        from utils.relay_and_reliability import deduplicate_by_exit_ip
        matched = deduplicate_by_exit_ip(matched)
    return matched[: max(1, profile.max_nodes)]


def render_custom_subscription(
    records: list[HealthyProxyRecord],
    profile: CustomSubProfile,
    *,
    rules_base_url: str = "",
) -> tuple[bytes, str, int, list[dict[str, Any]]]:
    """
    تولید زنده محتوای اشتراک سفارشی در ۵ فرمت (plain / base64 / clash / singbox / xray)
    همراه با اعمال Template Renamer و مسیریابی هوشمند ایران.
    """
    matched = filter_and_sort_records(records, profile)
    renamed_uris: list[str] = []
    custom_names: dict[str, str] = {}
    preview: list[dict[str, Any]] = []

    for idx, h in enumerate(matched, start=1):
        base_uri = h.working_uri or h.revived_uri or h.raw_uri
        if not base_uri:
            continue
        new_name = format_node_remark(h, profile.rename_template, index=idx)
        custom_names[h.canonical_hash] = new_name
        final_uri = apply_remark_to_uri(base_uri, new_name)
        renamed_uris.append(final_uri)
        if len(preview) < 30:
            preview.append(
                {
                    "name": new_name,
                    "protocol": h.protocol,
                    "country_code": h.country_code,
                    "ping_ms": h.ping_ms,
                    "clean_score": h.clean_score,
                    "kyc_score": h.kyc_score,
                    "unlocks": h.site_unlocks,
                    "nat_type": h.nat_type,
                    "uri": final_uri,
                }
            )

    fmt = profile.format
    if fmt == "plain":
        body = ("\n".join(renamed_uris) + ("\n" if renamed_uris else "")).encode("utf-8")
        return body, "text/plain; charset=utf-8", len(renamed_uris), preview

    if fmt == "base64":
        b64 = base64.b64encode("\n".join(renamed_uris).encode("utf-8")) if renamed_uris else b""
        return b64, "text/plain; charset=utf-8", len(renamed_uris), preview

    if fmt == "clash":
        yaml_txt, cnt = render_clash_from_records(
            matched,
            routing_mode=profile.routing_mode,
            block_ads=profile.block_ads,
            custom_names=custom_names,
            rules_base_url=rules_base_url,
        )
        return yaml_txt.encode("utf-8"), "text/yaml; charset=utf-8", cnt, preview

    if fmt == "singbox":
        sb = build_singbox_from_records(
            matched,
            routing_mode=profile.routing_mode,
            block_ads=profile.block_ads,
            max_nodes=profile.max_nodes,
            rules_base_url=rules_base_url,
        )
        cnt = sum(1 for ob in sb.get("outbounds", []) if str(ob.get("tag", "")).startswith("p_"))
        return orjson.dumps(sb, option=orjson.OPT_INDENT_2), "application/json; charset=utf-8", cnt, preview

    if fmt == "shadowrocket":
        from utils.rule_sets import render_shadowrocket_sub
        sr_b = render_shadowrocket_sub(renamed_uris, status_line=f"{profile.name} ({len(renamed_uris)})")
        return sr_b, "text/plain; charset=utf-8", len(renamed_uris), preview

    if fmt == "surge":
        from utils.rule_sets import render_surge_profile
        s_txt, s_cnt = render_surge_profile(
            matched,
            custom_names=custom_names,
            routing_mode=profile.routing_mode,
            block_ads=profile.block_ads,
        )
        return s_txt.encode("utf-8"), "text/plain; charset=utf-8", s_cnt, preview

    if fmt == "quanx":
        from utils.rule_sets import render_quantumultx_list
        q_txt, q_cnt = render_quantumultx_list(matched, custom_names=custom_names)
        return q_txt.encode("utf-8"), "text/plain; charset=utf-8", q_cnt, preview

    if fmt == "xray-chocolate4u":
        from utils.iran_direct_rules import SecurityProfile, build_xray_chocolate4u_from_records

        xr_c4u = build_xray_chocolate4u_from_records(
            matched,
            remarks=f"{profile.name} [Iran-Direct Secure Lite · Chocolate4U]",
            security=SecurityProfile(block_ads=profile.block_ads),
            max_nodes=profile.max_nodes,
        )
        cnt = sum(1 for ob in xr_c4u.get("outbounds", []) if str(ob.get("tag", "")).startswith("proxy-"))
        return orjson.dumps(xr_c4u, option=orjson.OPT_INDENT_2), "application/json; charset=utf-8", cnt, preview

    # xray
    xr = build_xray_from_records(
        matched,
        routing_mode=profile.routing_mode,
        block_ads=profile.block_ads,
        max_nodes=profile.max_nodes,
    )
    cnt = sum(1 for ob in xr.get("outbounds", []) if str(ob.get("tag", "")).startswith("proxy-"))
    return orjson.dumps(xr, option=orjson.OPT_INDENT_2), "application/json; charset=utf-8", cnt, preview


class CustomSubStore:
    """مدیریت ماندگار پروفایل‌های استودیوی ساب سفارشی در `output/custom_subs.json`."""

    def __init__(self, store_path: Path) -> None:
        self._path = store_path

    def list_profiles(self) -> list[CustomSubProfile]:
        if not self._path.is_file():
            presets = default_preset_profiles()
            self._save_all(presets)
            return presets
        try:
            raw = orjson.loads(self._path.read_bytes())
            if isinstance(raw, list):
                out: list[CustomSubProfile] = []
                for item in raw:
                    if isinstance(item, dict):
                        try:
                            out.append(CustomSubProfile.from_dict(item))
                        except ValueError:
                            continue
                return out
        except Exception:
            pass
        return default_preset_profiles()

    def get_profile(self, slug: str) -> CustomSubProfile | None:
        s = sanitize_slug(slug)
        if not s:
            return None
        for p in self.list_profiles():
            if p.slug == s:
                return p
        return None

    def upsert_profile(self, payload: dict[str, Any]) -> CustomSubProfile:
        prof = CustomSubProfile.from_dict(payload)
        profiles = self.list_profiles()
        replaced = False
        for i, existing in enumerate(profiles):
            if existing.slug == prof.slug:
                profiles[i] = prof
                replaced = True
                break
        if not replaced:
            profiles.append(prof)
        self._save_all(profiles)
        return prof

    def delete_profile(self, slug: str) -> bool:
        s = sanitize_slug(slug)
        profiles = self.list_profiles()
        kept = [p for p in profiles if p.slug != s]
        if len(kept) == len(profiles):
            return False
        self._save_all(kept)
        return True

    def _save_all(self, profiles: list[CustomSubProfile]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = [p.to_dict() for p in profiles]
        atomic_write_bytes(self._path, orjson.dumps(payload, option=orjson.OPT_INDENT_2), fsync=True)
