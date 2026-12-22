"""ISP Censorship & Survival Profiler (v85).

Builds a statistical scorecard of how the user's current Iran ISP behaves across
protocols, transports, security modes, ports, CDNs, and combined signatures
(survival rate, DPI-cut rate, median ping, composite score).
Persists to output/isp_survival_profile.json and automatically boosts winning
combinations in future scans via prioritize_records_by_isp_profile().
"""
from __future__ import annotations

import re
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord, ProxyRecord, ScanFailureRecord
from utils import json_compat as orjson
from utils.cdn_detector import annotate_cdn_on_healthy, annotate_cdn_on_proxy_record
from utils.io_helpers import atomic_write_bytes, utc_now_iso


def _bucket_stats(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "alive": 0, "dpi_cut": 0, "failed": 0, "pings": []}
    )
    for e in entries:
        key = str(e["key"] or "unknown")
        g = grouped[key]
        g["total"] += 1
        if e["status"] == "alive":
            g["alive"] += 1
            if e.get("ping_ms") is not None and float(e["ping_ms"]) > 0:
                g["pings"].append(float(e["ping_ms"]))
        elif e["status"] == "dpi_cut":
            g["dpi_cut"] += 1
        else:
            g["failed"] += 1

    rows: list[dict[str, Any]] = []
    for key, g in grouped.items():
        tot = max(1, g["total"])
        surv_pct = round((g["alive"] / tot) * 100.0, 1)
        cut_pct = round((g["dpi_cut"] / tot) * 100.0, 1)
        med_ping = round(statistics.median(g["pings"]), 1) if g["pings"] else None
        smoothed_surv = ((g["alive"] + 0.5) / (tot + 2.0)) * 100.0
        ping_bonus = max(0.0, min(15.0, (450.0 - (med_ping or 450.0)) / 30.0)) if med_ping is not None else 0.0
        score = round(max(0.0, min(100.0, smoothed_surv * 0.88 - cut_pct * 0.35 + ping_bonus)), 1)
        rows.append(
            {
                "key": key,
                "total": g["total"],
                "alive": g["alive"],
                "dpi_cut": g["dpi_cut"],
                "failed": g["failed"],
                "survival_pct": surv_pct,
                "dpi_cut_pct": cut_pct,
                "median_ping_ms": med_ping,
                "score": score,
            }
        )
    rows.sort(key=lambda r: (-r["score"], -r["alive"], r["median_ping_ms"] or 99999.0))
    return rows


def build_isp_survival_profile(
    healthy_records: list[HealthyProxyRecord],
    failure_records: list[ScanFailureRecord] | list[dict[str, Any]],
    *,
    cut_hashes: set[str] | None = None,
    run_id: int = 0,
) -> dict[str, Any]:
    """ساخت کارنامه کامل فیلترینگ و بقای پروتکل‌ها/ترنسپورت‌ها/پورت‌ها/CDNها روی ISP فعلی."""
    cuts = cut_hashes or set()
    by_proto_e: list[dict[str, Any]] = []
    by_trans_e: list[dict[str, Any]] = []
    by_sec_e: list[dict[str, Any]] = []
    by_port_e: list[dict[str, Any]] = []
    by_cdn_e: list[dict[str, Any]] = []
    by_combo_e: list[dict[str, Any]] = []

    seen_hashes: set[str] = set()
    total_alive = 0
    total_cut = 0
    total_failed = 0

    for h in healthy_records:
        annotate_cdn_on_healthy(h)
        seen_hashes.add(h.canonical_hash)
        is_cut = (h.canonical_hash in cuts) or (h.dpi_cut_passed is False) or (h.dpi_status == "dpi_cut")
        st = "dpi_cut" if is_cut else "alive"
        if is_cut:
            total_cut += 1
        else:
            total_alive += 1
        proto = (h.protocol or "other").lower()
        trans = (h.transport or "tcp").lower()
        sec = (h.security or "none").lower()
        port_s = str(int(h.server_port or 0))
        cdn_s = (h.cdn_type or ("Cloudflare" if h.is_cloudflare else "Direct")).strip() or "Direct"
        combo = f"{proto}+{trans}+{sec}|{cdn_s}"
        pm = None if is_cut else float(h.ping_ms or 0.0)
        by_proto_e.append({"key": proto, "status": st, "ping_ms": pm})
        by_trans_e.append({"key": trans, "status": st, "ping_ms": pm})
        by_sec_e.append({"key": sec, "status": st, "ping_ms": pm})
        by_port_e.append({"key": port_s, "status": st, "ping_ms": pm})
        by_cdn_e.append({"key": cdn_s, "status": st, "ping_ms": pm})
        by_combo_e.append({"key": combo, "status": st, "ping_ms": pm})

    for f in failure_records:
        ch = f.canonical_hash if isinstance(f, ScanFailureRecord) else str(f.get("canonical_hash") or "")
        if ch and ch in seen_hashes:
            continue
        if ch:
            seen_hashes.add(ch)
        f_stage = f.failure_stage if isinstance(f, ScanFailureRecord) else str(f.get("failure_stage") or "")
        st = "dpi_cut" if f_stage == "post_handshake_cut" else "failed"
        if st == "dpi_cut":
            total_cut += 1
        else:
            total_failed += 1
        proto = ((f.protocol if isinstance(f, ScanFailureRecord) else f.get("protocol")) or "other").lower()
        trans = ((f.transport if isinstance(f, ScanFailureRecord) else f.get("transport")) or "tcp").lower()
        sec = ((f.security if isinstance(f, ScanFailureRecord) else f.get("security")) or "none").lower()
        port_s = str(int((f.server_port if isinstance(f, ScanFailureRecord) else f.get("server_port")) or 0))
        is_cf = bool(f.is_cloudflare if isinstance(f, ScanFailureRecord) else f.get("is_cloudflare"))
        cdn_s = "Cloudflare" if is_cf else "Direct"
        combo = f"{proto}+{trans}+{sec}|{cdn_s}"
        by_proto_e.append({"key": proto, "status": st, "ping_ms": None})
        by_trans_e.append({"key": trans, "status": st, "ping_ms": None})
        by_sec_e.append({"key": sec, "status": st, "ping_ms": None})
        by_port_e.append({"key": port_s, "status": st, "ping_ms": None})
        by_cdn_e.append({"key": cdn_s, "status": st, "ping_ms": None})
        by_combo_e.append({"key": combo, "status": st, "ping_ms": None})

    by_protocol = _bucket_stats(by_proto_e)
    by_transport = _bucket_stats(by_trans_e)
    by_security = _bucket_stats(by_sec_e)
    by_port = _bucket_stats(by_port_e)[:15]
    by_cdn = _bucket_stats(by_cdn_e)
    by_combo = _bucket_stats(by_combo_e)[:20]

    total_all = max(1, total_alive + total_cut + total_failed)
    overall_surv = round((total_alive / total_all) * 100.0, 1)
    overall_cut = round((total_cut / total_all) * 100.0, 1)

    recs_fa: list[str] = []
    if by_combo:
        top_c = by_combo[0]
        recs_fa.append(
            f"برنده اصلی اینترنت شما: {top_c['key']} با نرخ بقای {top_c['survival_pct']}% و امتیاز {top_c['score']}/100"
        )
    if by_cdn:
        best_cdn = by_cdn[0]
        recs_fa.append(f"بهترین وضعیت CDN/مستقیم: {best_cdn['key']} (بقا {best_cdn['survival_pct']}%)")
    if overall_cut >= 15.0:
        recs_fa.append(f"هشدار DPI شدید: {overall_cut}% نودها پس از هندشیک قطع شدند — FinalMask Fragment و آی‌پی تمیز توصیه می‌شود")
    if by_port:
        best_ports = ", ".join(p["key"] for p in by_port[:3] if p["alive"] > 0)
        if best_ports:
            recs_fa.append(f"پورت‌های دارای بیشترین عبور موفق: {best_ports}")

    return {
        "run_id": int(run_id),
        "updated_at": utc_now_iso(),
        "totals": {
            "total_evaluated": total_alive + total_cut + total_failed,
            "alive": total_alive,
            "dpi_cut": total_cut,
            "failed": total_failed,
            "overall_survival_pct": overall_surv,
            "overall_dpi_cut_pct": overall_cut,
        },
        "by_protocol": by_protocol,
        "by_transport": by_transport,
        "by_security": by_security,
        "by_port": by_port,
        "by_cdn": by_cdn,
        "top_combos": by_combo,
        "recommendations": recs_fa,
    }


_ISP_KEY_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def sanitize_isp_key(raw_key: str) -> str:
    """تبدیل نام/ASN اپراتور به کلید امن فایل برای تفکیک پروفایل‌های Multi-ISP (v86)."""
    cleaned = _ISP_KEY_RE.sub("_", (raw_key or "").strip().lower()).strip("_")
    return cleaned[:48] or "default"


def infer_isp_profile_key(host_ips: frozenset[str] | set[str] | list[str] | None = None, *, explicit_isp: str = "") -> str:
    """استنتاج خودکار شناسه اپراتور فعلی از نام صریح یا پیشوند /16 آی‌پی میزبان (تفکیک Wi-Fi و دیتای موبایل)."""
    if explicit_isp and explicit_isp.strip():
        return sanitize_isp_key(explicit_isp)
    if host_ips:
        for ip in sorted(str(x).strip() for x in host_ips if x):
            parts = ip.split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                return f"isp_{parts[0]}_{parts[1]}"
    return "default"


def save_isp_survival_profile(output_dir: Path, profile: dict[str, Any], *, isp_key: str = "") -> Path:
    prof_to_save = dict(profile)
    eff_key = sanitize_isp_key(isp_key or str(prof_to_save.get("isp_key") or "default"))
    prof_to_save["isp_key"] = eff_key
    payload = orjson.dumps(prof_to_save, option=orjson.OPT_INDENT_2)
    out_path = output_dir / "isp_survival_profile.json"
    atomic_write_bytes(out_path, payload, fsync=False)
    if eff_key and eff_key != "default":
        isp_dir = output_dir / "isp_profiles"
        isp_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(isp_dir / f"{eff_key}.json", payload, fsync=False)
    return out_path


def load_isp_survival_profile(output_dir: Path, *, isp_key: str = "") -> dict[str, Any] | None:
    candidates: list[Path] = []
    if isp_key and isp_key.strip():
        sk = sanitize_isp_key(isp_key)
        if sk != "default":
            candidates.append(output_dir / "isp_profiles" / f"{sk}.json")
    candidates.append(output_dir / "isp_survival_profile.json")
    for p in candidates:
        if not p.is_file():
            continue
        try:
            data = orjson.loads(p.read_bytes())
            if isinstance(data, dict):
                return data
        except Exception:
            continue
    return None


def list_isp_survival_profiles(output_dir: Path) -> list[dict[str, Any]]:
    """فهرست تمام پروفایل‌های ذخیره‌شده اپراتورهای مختلف (Wi-Fi / همراه اول / ایرانسل / ...)."""
    out: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    isp_dir = output_dir / "isp_profiles"
    paths: list[Path] = []
    if isp_dir.is_dir():
        paths.extend(sorted(isp_dir.glob("*.json")))
    main_p = output_dir / "isp_survival_profile.json"
    if main_p.is_file():
        paths.append(main_p)
    for p in paths:
        try:
            d = orjson.loads(p.read_bytes())
            if not isinstance(d, dict):
                continue
            k = sanitize_isp_key(str(d.get("isp_key") or p.stem))
            if k in seen_keys:
                continue
            seen_keys.add(k)
            totals = d.get("totals") or {}
            out.append({
                "isp_key": k,
                "run_id": d.get("run_id", 0),
                "alive": int(totals.get("alive", 0)),
                "failed": int(totals.get("failed", 0)),
                "dpi_cut": int(totals.get("dpi_cut", 0)),
                "top_combo": (d.get("top_combos") or [{}])[0].get("key", ""),
                "file": str(p.name),
            })
        except Exception:
            continue
    return out


def prioritize_records_by_isp_profile(
    records: list[ProxyRecord],
    profile: dict[str, Any] | None,
) -> tuple[list[ProxyRecord], int]:
    """اولویت‌دهی هوشمند رکوردها بر اساس کارنامه بقای ISP در اسکن قبلی (صفر حذف)."""
    if not records or not profile or not isinstance(profile, dict):
        return records, 0
    combo_scores = {str(x["key"]): float(x.get("score") or 0.0) for x in (profile.get("top_combos") or []) if isinstance(x, dict)}
    proto_scores = {str(x["key"]): float(x.get("score") or 0.0) for x in (profile.get("by_protocol") or []) if isinstance(x, dict)}
    cdn_scores = {str(x["key"]): float(x.get("score") or 0.0) for x in (profile.get("by_cdn") or []) if isinstance(x, dict)}
    if not (combo_scores or proto_scores or cdn_scores):
        return records, 0

    scored: list[tuple[float, int, ProxyRecord]] = []
    boosted = 0
    for idx, rec in enumerate(records):
        annotate_cdn_on_proxy_record(rec)
        cdn_s = rec.cdn_type or ("Cloudflare" if rec.is_cloudflare else "Direct")
        combo_k = f"{(rec.protocol or 'other').lower()}+{(rec.transport or 'tcp').lower()}+{(rec.security or 'none').lower()}|{cdn_s}"
        sc = combo_scores.get(combo_k)
        if sc is None:
            sc = (proto_scores.get((rec.protocol or "other").lower(), 35.0) * 0.6) + (cdn_scores.get(cdn_s, 35.0) * 0.4)
        if sc >= 60.0:
            boosted += 1
        scored.append((-sc, idx, rec))

    scored.sort(key=lambda t: (t[2].history_tier, t[0], t[1]))
    return [t[2] for t in scored], boosted
