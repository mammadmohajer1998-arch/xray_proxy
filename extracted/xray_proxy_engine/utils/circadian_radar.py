"""Circadian 24x7 Censorship Radar & Predictive Pre-Warming (v87).

Tracks hourly survival & DPI-cut rates per (isp_key, hour 0..23, combo_key) in SQLite,
renders a 24-hour censorship heatmap, and predicts next-hour censorship transitions so
the VPN client / AutoPilot can pre-warm surviving protocol families 10 minutes ahead.
"""
from __future__ import annotations

import datetime
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord, ScanFailureRecord
from utils import json_compat as orjson
from utils.cdn_detector import annotate_cdn_on_healthy
from utils.io_helpers import atomic_write_bytes, utc_now_iso
from utils.isp_survival_profiler import sanitize_isp_key


def extract_hourly_telemetry_rows(
    healthy_records: list[HealthyProxyRecord],
    failure_records: list[ScanFailureRecord] | list[dict[str, Any]],
    *,
    cut_hashes: set[str] | None = None,
    isp_key: str = "default",
    hour: int | None = None,
) -> list[dict[str, Any]]:
    """استخراج سطرهای تلمتری ساعتی برای درج تجمعی در جدول `isp_hourly_telemetry`."""
    eff_hour = datetime.datetime.now().hour if hour is None else (int(hour) % 24)
    sk = sanitize_isp_key(isp_key)
    cuts = cut_hashes or set()
    buckets: dict[str, dict[str, Any]] = defaultdict(lambda: {"alive": 0, "dpi_cut": 0, "failed": 0, "pings": []})
    seen: set[str] = set()

    for h in healthy_records:
        annotate_cdn_on_healthy(h)
        seen.add(h.canonical_hash)
        is_cut = (h.canonical_hash in cuts) or (h.dpi_cut_passed is False) or (h.dpi_status == "dpi_cut")
        cdn_s = (h.cdn_type or ("Cloudflare" if h.is_cloudflare else "Direct")).strip() or "Direct"
        combo = f"{(h.protocol or 'other').lower()}+{(h.transport or 'tcp').lower()}+{(h.security or 'none').lower()}|{cdn_s}"
        b = buckets[combo]
        if is_cut:
            b["dpi_cut"] += 1
        else:
            b["alive"] += 1
            if h.ping_ms and float(h.ping_ms) > 0:
                b["pings"].append(float(h.ping_ms))

    for f in failure_records:
        ch = f.canonical_hash if isinstance(f, ScanFailureRecord) else str(f.get("canonical_hash") or "")
        if ch and ch in seen:
            continue
        if ch:
            seen.add(ch)
        f_stage = f.failure_stage if isinstance(f, ScanFailureRecord) else str(f.get("failure_stage") or "")
        proto = ((f.protocol if isinstance(f, ScanFailureRecord) else f.get("protocol")) or "other").lower()
        trans = ((f.transport if isinstance(f, ScanFailureRecord) else f.get("transport")) or "tcp").lower()
        sec = ((f.security if isinstance(f, ScanFailureRecord) else f.get("security")) or "none").lower()
        is_cf = bool(f.is_cloudflare if isinstance(f, ScanFailureRecord) else f.get("is_cloudflare"))
        combo = f"{proto}+{trans}+{sec}|{'Cloudflare' if is_cf else 'Direct'}"
        if f_stage == "post_handshake_cut":
            buckets[combo]["dpi_cut"] += 1
        else:
            buckets[combo]["failed"] += 1

    out: list[dict[str, Any]] = []
    for combo_k, g in buckets.items():
        med_p = round(statistics.median(g["pings"]), 1) if g["pings"] else None
        out.append(
            {
                "isp_key": sk,
                "hour": eff_hour,
                "combo_key": combo_k,
                "alive_count": g["alive"],
                "dpi_cut_count": g["dpi_cut"],
                "failed_count": g["failed"],
                "median_ping_ms": med_p,
            }
        )
    return out


def build_circadian_heatmap(
    telemetry_rows: list[dict[str, Any]],
    *,
    isp_key: str = "default",
    current_hour: int | None = None,
) -> dict[str, Any]:
    """ساخت نقشه حرارتی ۲۴ ساعته فیلترینگ (ساعت ۰..۲۳) + شناسایی ساعات پیک سانسور و پیش‌بینی ساعت بعد."""
    sk = sanitize_isp_key(isp_key)
    cur_h = datetime.datetime.now().hour if current_hour is None else (int(current_hour) % 24)

    by_hour: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for row in telemetry_rows:
        if row.get("isp_key") and sanitize_isp_key(str(row["isp_key"])) != sk and sk != "all":
            continue
        hr = int(row.get("hour", 0)) % 24
        by_hour[hr].append(row)

    hours_matrix: list[dict[str, Any]] = []
    peak_censorship_hours: list[int] = []

    for hr in range(24):
        items = by_hour.get(hr, [])
        tot_a = sum(int(x.get("alive_count") or 0) for x in items)
        tot_c = sum(int(x.get("dpi_cut_count") or 0) for x in items)
        tot_f = sum(int(x.get("failed_count") or 0) for x in items)
        tot = tot_a + tot_c + tot_f
        surv_pct = round((tot_a / tot) * 100.0, 1) if tot > 0 else None
        cut_pct = round((tot_c / tot) * 100.0, 1) if tot > 0 else None

        ranked_combos: list[dict[str, Any]] = []
        for x in items:
            a = int(x.get("alive_count") or 0)
            c = int(x.get("dpi_cut_count") or 0)
            f = int(x.get("failed_count") or 0)
            n = max(1, a + c + f)
            sp = round((a / n) * 100.0, 1)
            cp = round((c / n) * 100.0, 1)
            score = round(((a + 0.5) / (n + 2.0)) * 100.0 - cp * 0.35, 1)
            ranked_combos.append(
                {
                    "combo": str(x.get("combo_key") or ""),
                    "alive": a,
                    "total": a + c + f,
                    "survival_pct": sp,
                    "dpi_cut_pct": cp,
                    "score": score,
                    "median_ping_ms": x.get("median_ping_ms"),
                }
            )
        ranked_combos.sort(key=lambda r: (-r["score"], -r["alive"]))

        severity = "no_data"
        if surv_pct is not None and cut_pct is not None:
            if surv_pct < 35.0 or cut_pct >= 30.0:
                severity = "heavy"
                peak_censorship_hours.append(hr)
            elif surv_pct < 65.0 or cut_pct >= 15.0:
                severity = "moderate"
            else:
                severity = "light"

        hours_matrix.append(
            {
                "hour": hr,
                "label": f"{hr:02d}:00",
                "total": tot,
                "alive": tot_a,
                "dpi_cut": tot_c,
                "failed": tot_f,
                "survival_pct": surv_pct,
                "dpi_cut_pct": cut_pct,
                "severity": severity,
                "best_combo": ranked_combos[0]["combo"] if ranked_combos else "",
                "top_combos": ranked_combos[:5],
            }
        )

    prediction = predict_next_hour_strategy(hours_matrix, current_hour=cur_h)
    return {
        "isp_key": sk,
        "updated_at": utc_now_iso(),
        "current_hour": cur_h,
        "peak_censorship_hours": peak_censorship_hours,
        "hours": hours_matrix,
        "next_hour_prediction": prediction,
    }


def predict_next_hour_strategy(
    hours_matrix: list[dict[str, Any]],
    *,
    current_hour: int,
) -> dict[str, Any]:
    """پیش‌بینی الگوی فیلترینگ ساعت آینده و صدور فرمان پیش‌گرمایش ۱۰ دقیقه قبل از تغییر ساعت."""
    cur_h = int(current_hour) % 24
    nxt_h = (cur_h + 1) % 24
    cur_slot = hours_matrix[cur_h] if len(hours_matrix) == 24 else {}
    nxt_slot = hours_matrix[nxt_h] if len(hours_matrix) == 24 else {}

    cur_surv = cur_slot.get("survival_pct")
    nxt_surv = nxt_slot.get("survival_pct")
    nxt_cut = nxt_slot.get("dpi_cut_pct") or 0.0
    recommended_combos = [c["combo"] for c in (nxt_slot.get("top_combos") or [])[:3] if c.get("combo")]

    alert = False
    reason = "ساعت آینده وضعیت پایدار پیش‌بینی می‌شود"
    if nxt_surv is None:
        reason = f"داده تاریخی برای ساعت {nxt_h:02d}:00 هنوز ثبت نشده است"
    elif (cur_surv is not None and (cur_surv - nxt_surv) >= 15.0) or nxt_cut >= 25.0 or nxt_surv < 40.0:
        alert = True
        reason = (
            f"هشدار پیش‌بینانه ساعت {nxt_h:02d}:00: افت نرخ بقا به {nxt_surv}% (برش DPI={nxt_cut}%) — "
            f"پیش‌گرمایش ترکیب‌های برنده ({', '.join(recommended_combos) or 'XHTTP/REALITY'}) توصیه می‌شود"
        )
    elif recommended_combos:
        reason = f"بهترین ترکیب‌های تاریخی ساعت {nxt_h:02d}:00: {', '.join(recommended_combos)}"

    return {
        "current_hour": cur_h,
        "next_hour": nxt_h,
        "next_hour_label": f"{nxt_h:02d}:00",
        "prewarm_alert": alert,
        "expected_survival_pct": nxt_surv,
        "expected_dpi_cut_pct": nxt_slot.get("dpi_cut_pct"),
        "recommended_combos": recommended_combos,
        "recommendation_fa": reason,
    }


def select_prewarm_candidates(
    pool: list[HealthyProxyRecord] | list[dict[str, Any]],
    prediction: dict[str, Any],
    *,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """انتخاب خودکار نودهای آماده برای پیش‌گرمایش بر اساس ترکیب‌های برنده ساعت آینده."""
    rec_combos = set(prediction.get("recommended_combos") or [])
    scored: list[tuple[int, float, dict[str, Any]]] = []
    for item in pool:
        if isinstance(item, dict):
            proto = str(item.get("protocol") or "other").lower()
            trans = str(item.get("transport") or "tcp").lower()
            sec = str(item.get("security") or "none").lower()
            cdn = str(item.get("cdn_type") or ("Cloudflare" if item.get("is_cloudflare") else "Direct"))
            ping = float(item.get("ping_ms") or 9999.0)
            nd = item
        else:
            annotate_cdn_on_healthy(item)
            proto = (item.protocol or "other").lower()
            trans = (item.transport or "tcp").lower()
            sec = (item.security or "none").lower()
            cdn = item.cdn_type or ("Cloudflare" if item.is_cloudflare else "Direct")
            ping = float(item.ping_ms or 9999.0)
            nd = {
                "canonical_hash": item.canonical_hash,
                "uri": item.working_uri or item.revived_uri or item.raw_uri,
                "protocol": proto,
                "country_code": item.country_code,
                "ping_ms": ping,
                "cdn_type": cdn,
            }
        combo = f"{proto}+{trans}+{sec}|{cdn}"
        hit = 0 if (rec_combos and combo in rec_combos) else 1
        scored.append((hit, ping, {**nd, "combo": combo, "matched_prediction": hit == 0}))
    scored.sort(key=lambda t: (t[0], t[1]))
    return [t[2] for t in scored[: max(1, int(limit))]]


def save_circadian_radar(output_dir: Path, heatmap: dict[str, Any]) -> Path:
    out_p = output_dir / "circadian_radar.json"
    atomic_write_bytes(out_p, orjson.dumps(heatmap, option=orjson.OPT_INDENT_2), fsync=False)
    return out_p
