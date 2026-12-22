"""Obfuscation Benchmark Scoring, Delta Computation, Dimension Impact & Markdown/CSV Report Renderers.

Extracted from utils/obfs_benchmark_engine.py; all symbols are re-exported there for backward compatibility.
"""
from __future__ import annotations

import csv
import io
import statistics
from collections import defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from utils.obfs_catalog import DIMENSION_META, DIMENSION_ORDER, _OPTION_LOOKUP, _describe_fragment_id


@dataclass(slots=True)
class ObfsBenchmarkResult:
    variant_id: str
    label: str
    is_baseline: bool
    applied_methods: dict[str, str]
    tags: list[str]
    method_count: int
    fragment_packets: str = ""
    fragment_length: str = ""
    fragment_interval: str = ""
    core_instance_id: str = ""
    status: str = "failed"
    error: str = ""
    exit_ip: str = ""
    country_code: str = ""
    cold_ping_ms: float | None = None
    ping_median_ms: float | None = None
    ping_min_ms: float | None = None
    ping_max_ms: float | None = None
    ping_p95_ms: float | None = None
    jitter_ms: float | None = None
    rounds_total: int = 0
    rounds_passed: int = 0
    stability_pct: float = 0.0
    dpi_64kb_ok: bool = False
    dpi_bytes_read: int = 0
    dpi_ttfb_ms: float | None = None
    speed_kbps: float = 0.0
    speed_mbps: float = 0.0
    speed_bytes: int = 0
    elapsed_sec: float = 0.0
    score: float = 0.0
    speed_delta_pct: float | None = None
    ping_delta_ms: float | None = None
    stability_delta_pct: float | None = None
    badges: list[str] = field(default_factory=list)
    rank: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_obfs_scores_and_deltas(results: list[ObfsBenchmarkResult]) -> None:
    """محاسبه امتیاز بهینگی ترکیبی (0..100)، تفاضل نسبت به Baseline و برچسب‌های برنده."""
    ok_rows = [r for r in results if r.status == "ok"]
    base_row = next((r for r in results if r.is_baseline), None)

    max_speed = max((r.speed_kbps for r in ok_rows if r.speed_kbps > 0), default=0.0)
    valid_pings = [r.ping_median_ms for r in ok_rows if r.ping_median_ms is not None and r.ping_median_ms > 0]
    min_ping = min(valid_pings) if valid_pings else 100.0
    max_ping = max(valid_pings) if valid_pings else 1000.0

    for r in results:
        r.badges = []
        if r.status != "ok":
            r.score = 0.0
        else:
            stab_part = (max(0.0, min(100.0, r.stability_pct)) / 100.0) * 28.0
            dpi_part = 10.0 if r.dpi_64kb_ok else 0.0
            jit = float(r.jitter_ms if r.jitter_ms is not None else 80.0)
            jitter_part = max(0.0, 1.0 - min(jit, 250.0) / 250.0) * 7.0

            if max_speed > 0 and r.speed_kbps > 0:
                speed_part = min(1.0, r.speed_kbps / max_speed) * 35.0
            else:
                speed_part = 0.0

            p_med = float(r.ping_median_ms or r.cold_ping_ms or 1500.0)
            if max_ping > min_ping:
                ping_norm = 1.0 - max(0.0, min(1.0, (p_med - min_ping) / max(1.0, max_ping - min_ping)))
            else:
                ping_norm = 1.0 if p_med < 500 else max(0.2, 1.0 - p_med / 2000.0)
            ping_part = (0.35 + 0.65 * ping_norm) * 20.0

            r.score = round(min(100.0, stab_part + dpi_part + jitter_part + speed_part + ping_part), 1)

        if base_row is not None and not r.is_baseline and r.status == "ok" and base_row.status == "ok":
            if base_row.speed_kbps > 0:
                r.speed_delta_pct = round(((r.speed_kbps - base_row.speed_kbps) / base_row.speed_kbps) * 100.0, 1)
            if base_row.ping_median_ms and r.ping_median_ms:
                r.ping_delta_ms = round(r.ping_median_ms - base_row.ping_median_ms, 1)
            r.stability_delta_pct = round(r.stability_pct - base_row.stability_pct, 1)

    results.sort(
        key=lambda r: (
            0 if r.status == "ok" else 1,
            -r.score,
            -r.stability_pct,
            -r.speed_kbps,
            r.ping_median_ms if r.ping_median_ms is not None else 99999.0,
        )
    )
    for idx, r in enumerate(results, 1):
        r.rank = idx

    ok_sorted = [r for r in results if r.status == "ok"]
    if ok_sorted:
        ok_sorted[0].badges.append("🏆 بهینه‌ترین")
        fastest = max(ok_sorted, key=lambda r: (r.speed_kbps, r.score))
        if fastest.speed_kbps > 0:
            fastest.badges.append("🚀 پرسرعت‌ترین")
        most_stable = max(
            ok_sorted,
            key=lambda r: (
                r.stability_pct,
                1 if r.dpi_64kb_ok else 0,
                -(r.jitter_ms if r.jitter_ms is not None else 9999.0),
                r.score,
            ),
        )
        most_stable.badges.append("🛡️ پایدارترین")
        lowest_p = min(
            ok_sorted,
            key=lambda r: (r.ping_median_ms if r.ping_median_ms is not None else 99999.0, -r.score),
        )
        lowest_p.badges.append("⚡ کم‌پینگ‌ترین")


def compute_dimension_impact(results: list[ObfsBenchmarkResult]) -> dict[str, list[dict[str, Any]]]:
    """تحلیل آماری اثر هر روش مخفی‌سازی + تفکیک دقیق طول (length) و تاخیر (interval) فرگمنت."""
    impact: dict[str, list[dict[str, Any]]] = {}

    def _summarize(dim_key: str, buckets: dict[str, list[ObfsBenchmarkResult]], label_fn: Callable[[str], tuple[str, str]]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for opt_id, items in buckets.items():
            ok_items = [x for x in items if x.status == "ok"]
            short_l, full_l = label_fn(opt_id)
            avg_spd = round(statistics.mean(x.speed_kbps for x in ok_items), 1) if ok_items else 0.0
            avg_stab = round(statistics.mean(x.stability_pct for x in ok_items), 1) if ok_items else 0.0
            pings = [x.ping_median_ms for x in ok_items if x.ping_median_ms is not None]
            avg_ping = round(statistics.mean(pings), 1) if pings else None
            avg_sc = round(statistics.mean(x.score for x in ok_items), 1) if ok_items else 0.0
            rows.append(
                {
                    "dimension": dim_key,
                    "option_id": opt_id,
                    "label_fa": full_l,
                    "short_label": short_l,
                    "tested": len(items),
                    "passed": len(ok_items),
                    "pass_rate_pct": round((len(ok_items) / max(1, len(items))) * 100.0, 1),
                    "avg_speed_kbps": avg_spd,
                    "avg_stability_pct": avg_stab,
                    "avg_ping_ms": avg_ping,
                    "avg_score": avg_sc,
                }
            )
        rows.sort(key=lambda x: (-x["avg_score"], -x["pass_rate_pct"], -x["avg_speed_kbps"]))
        return rows

    for dim in DIMENSION_ORDER:
        buckets: dict[str, list[ObfsBenchmarkResult]] = defaultdict(list)
        for r in results:
            val = r.applied_methods.get(dim, DIMENSION_META[dim]["none_id"])
            buckets[val].append(r)
        if len(buckets) <= 1:
            continue
        if dim == "fragment":
            impact[dim] = _summarize(dim, buckets, _describe_fragment_id)
        else:
            impact[dim] = _summarize(
                dim,
                buckets,
                lambda oid, d=dim: (
                    (_OPTION_LOOKUP[(d, oid)].short_label, _OPTION_LOOKUP[(d, oid)].label_fa)
                    if (d, oid) in _OPTION_LOOKUP
                    else (oid, oid)
                ),
            )

    # تحلیل تفکیکی مستقل برای پارامترهای length و interval فرگمنت
    len_buckets: dict[str, list[ObfsBenchmarkResult]] = defaultdict(list)
    int_buckets: dict[str, list[ObfsBenchmarkResult]] = defaultdict(list)
    for r in results:
        if r.fragment_length:
            len_buckets[r.fragment_length].append(r)
        if r.fragment_interval:
            int_buckets[r.fragment_interval].append(r)
    if len(len_buckets) >= 2:
        impact["fragment_length"] = _summarize("fragment_length", len_buckets, lambda v: (f"len={v}B", f"طول قطعه {v} بایت"))
    if len(int_buckets) >= 2:
        impact["fragment_interval"] = _summarize("fragment_interval", int_buckets, lambda v: (f"int={v}ms", f"فاصله ارسال {v} میلی‌ثانیه"))
    return impact


def _build_recommendations_fa(
    results: list[ObfsBenchmarkResult],
    dim_impact: dict[str, list[dict[str, Any]]],
) -> list[str]:
    recs: list[str] = []
    ok_rows = [r for r in results if r.status == "ok"]
    base = next((r for r in results if r.is_baseline), None)
    if not ok_rows:
        recs.append("هیچ‌یک از جایگشت‌ها روی این پراکسی موفق به عبور داده نشدند؛ یک پراکسی سالم دیگر انتخاب کنید یا تایم‌اوت را افزایش دهید.")
        return recs

    win = ok_rows[0]
    fastest = max(ok_rows, key=lambda r: r.speed_kbps)
    stable = max(ok_rows, key=lambda r: (r.stability_pct, 1 if r.dpi_64kb_ok else 0, -(r.jitter_ms or 9999.0)))

    recs.append(
        f"بهینه‌ترین روش کلی روی اینترنت فعلی شما: «{win.label}» با امتیاز {win.score}/100 "
        f"(سرعت {win.speed_kbps:.1f} KB/s، پایداری {win.stability_pct:.0f}%، پینگ میانه {win.ping_median_ms or 0:.0f}ms)."
    )
    if base is not None:
        if base.status != "ok":
            recs.append(
                f"حالت پایه (بدون مخفی‌سازی) روی اینترنت شما ناموفق بود ({base.error or base.status})، "
                f"اما روش «{win.label}» اتصال را کاملاً احیا و پایدار کرد!"
            )
        elif not base.dpi_64kb_ok and win.dpi_64kb_ok:
            recs.append(
                f"حالت پایه در تست ۶۴KB ضد-DPI دچار برش شد، ولی «{win.label}» بدون قطعی از فیلترینگ عبور کرد."
            )
        elif win.variant_id != base.variant_id:
            sd = f"{win.speed_delta_pct:+.1f}%" if win.speed_delta_pct is not None else "—"
            pd = f"{win.ping_delta_ms:+.0f}ms" if win.ping_delta_ms is not None else "—"
            recs.append(
                f"مقایسه برنده با حالت پایه (Baseline): تغییر سرعت {sd} | تغییر پینگ {pd} | "
                f"پایداری {win.stability_pct:.0f}% در برابر {base.stability_pct:.0f}%."
            )
        else:
            recs.append("روی این پراکسی و اپراتور فعلی، حالت پایه (بدون مخفی‌سازی اضافی) کمترین سربار و بالاترین بازده را داشت.")

    if fastest.variant_id != win.variant_id and fastest.speed_kbps > 0:
        recs.append(
            f"برای دانلود حجیم، پرسرعت‌ترین ترکیب «{fastest.label}» با سرعت {fastest.speed_kbps:.1f} KB/s "
            f"({fastest.speed_mbps:.2f} MB/s) است."
        )
    if stable.variant_id != win.variant_id:
        recs.append(
            f"برای کارهای حساس (ترید/بانکی/تماس)، پایدارترین حالت «{stable.label}» با پایداری {stable.stability_pct:.0f}% "
            f"و جیتر ±{stable.jitter_ms or 0:.0f}ms است."
        )

    if "fragment_length" in dim_impact and dim_impact["fragment_length"]:
        bl = dim_impact["fragment_length"][0]
        recs.append(f"بهینه‌ترین طول فرگمنت (length): «{bl['option_id']}» بایت (میانگین امتیاز {bl['avg_score']} | سرعت {bl['avg_speed_kbps']:.0f} KB/s).")
    if "fragment_interval" in dim_impact and dim_impact["fragment_interval"]:
        bi = dim_impact["fragment_interval"][0]
        recs.append(f"بهینه‌ترین فاصله فرگمنت (interval): «{bi['option_id']}» میلی‌ثانیه (میانگین امتیاز {bi['avg_score']} | پایداری {bi['avg_stability_pct']:.0f}%).")

    for dim in DIMENSION_ORDER:
        rows = dim_impact.get(dim)
        if rows and rows[0]["passed"] > 0:
            best_d = rows[0]
            if best_d["option_id"] != DIMENSION_META[dim]["none_id"]:
                recs.append(
                    f"در بُعد {DIMENSION_META[dim]['short_fa']}: بهترین عملکرد میانگین متعلق به «{best_d['label_fa']}» "
                    f"(میانگین امتیاز {best_d['avg_score']} | سرعت {best_d['avg_speed_kbps']:.0f} KB/s | پایداری {best_d['avg_stability_pct']:.0f}%)."
                )
    return recs


def render_obfs_report_markdown(report: dict[str, Any]) -> str:
    """تولید گزارش کامل و خوانای Markdown برای ذخیره و اشتراک‌گذاری."""
    pr = report.get("proxy") or {}
    cc = report.get("core_control") or {}
    lines = [
        "# گزارش بنچمارک جامع روش‌های بومی مخفی‌سازی و عبور از فیلترینگ (v99 Obfuscation Lab)",
        "",
        f"- **تاریخ تولید:** {report.get('generated_at', '')}",
        f"- **پراکسی هدف:** `{pr.get('remark', '')}` (`{pr.get('protocol', '')}` · `{pr.get('network', '')}` · `{pr.get('security', '')}` · هسته `{pr.get('core_engine', '')}`)",
        f"- **حالت اجرای هسته‌ها:** هر جایگشت در یک هسته کاملاً جداگانه | کنترل هم‌زمانی: `{cc.get('mode', 'auto')}` ({cc.get('reason_fa', '')})",
        f"- **حالت جایگشت:** `{report.get('mode', '')}` | **تست‌شده:** {report.get('tested_count', 0)} از {report.get('total_planned', 0)} | **موفق:** {report.get('passed_count', 0)}",
        f"- **راندهای پایداری:** {report.get('rounds', 3)} | **حجم تست سرعت:** {round(int(report.get('download_bytes', 0)) / 1024)} KB | **مدت کل:** {report.get('elapsed_sec', 0)} ثانیه",
        "",
        "## توصیه‌ها و جمع‌بندی بهینه‌ترین روش روی اینترنت شما",
    ]
    for rec in (report.get("recommendations_fa") or []):
        lines.append(f"- {rec}")

    lines.extend(
        [
            "",
            "## جدول رتبه‌بندی کامل تمام جایگشت‌ها (سرعت، پایداری و پینگ)",
            "",
            "| رتبه | روش / ترکیب جایگشت | وضعیت | امتیاز | سرعت (KB/s) | Δ سرعت | پایداری (%) | پینگ میانه (ms) | جیتر (ms) | ۶۴KB DPI | برچسب‌ها |",
            "|---:|---|---|---:|---:|---:|---:|---:|---:|:---:|---|",
        ]
    )
    for r in (report.get("results") or []):
        sd = f"{r['speed_delta_pct']:+.1f}%" if r.get("speed_delta_pct") is not None else "—"
        pm = f"{r['ping_median_ms']:.0f}" if r.get("ping_median_ms") is not None else "—"
        jm = f"{r['jitter_ms']:.0f}" if r.get("jitter_ms") is not None else "—"
        dpi = "OK" if r.get("dpi_64kb_ok") else "CUT/NO"
        bdg = " ".join(r.get("badges") or [])
        lines.append(
            f"| {r.get('rank', 0)} | {r.get('label', '')} | {r.get('status', '')} | {r.get('score', 0)} | "
            f"{r.get('speed_kbps', 0):.1f} | {sd} | {r.get('stability_pct', 0):.0f}% ({r.get('rounds_passed', 0)}/{r.get('rounds_total', 0)}) | "
            f"{pm} | {jm} | {dpi} | {bdg} |"
        )

    dim_imp = report.get("dimension_impact") or {}
    extra_titles = {
        "fragment_length": "اثر طول قطعه فرگمنت (Fragment Length)",
        "fragment_interval": "اثر فاصله زمانی فرگمنت (Fragment Interval)",
    }
    if dim_imp:
        lines.extend(["", "## تحلیل آماری اثر هر بُعد مخفی‌سازی و پارامترهای فرگمنت"])
        for dim, rows in dim_imp.items():
            title = (DIMENSION_META.get(dim) or {}).get("title_fa") or extra_titles.get(dim, dim)
            lines.extend(
                [
                    f"\n### {title}",
                    "| گزینه | تست‌شده | نرخ موفقیت | میانگین امتیاز | میانگین سرعت (KB/s) | میانگین پایداری (%) | میانگین پینگ (ms) |",
                    "|---|---:|---:|---:|---:|---:|---:|",
                ]
            )
            for row in rows:
                ap = f"{row['avg_ping_ms']:.0f}" if row.get("avg_ping_ms") is not None else "—"
                lines.append(
                    f"| {row['label_fa']} | {row['tested']} | {row['pass_rate_pct']:.0f}% | "
                    f"{row['avg_score']} | {row['avg_speed_kbps']:.1f} | {row['avg_stability_pct']:.0f}% | {ap} |"
                )
    return "\n".join(lines) + "\n"


def render_obfs_report_csv(report: dict[str, Any]) -> bytes:
    """خروجی اکسل/CSV با UTF-8 BOM."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Rank", "Variant ID", "Combination", "Status", "Score (0-100)",
            "Speed (KB/s)", "Speed (MB/s)", "Speed Delta (%)",
            "Stability (%)", "Rounds Passed", "Rounds Total",
            "Cold Ping (ms)", "Median Ping (ms)", "Min Ping (ms)", "Max Ping (ms)", "Jitter (ms)",
            "64KB Anti-DPI OK", "Frag Packets", "Frag Length", "Frag Interval",
            "Fragment", "Noise", "uTLS", "ALPN", "Sockopt", "Mux",
            "Core Instance ID", "Exit IP", "Country", "Badges", "Error",
        ]
    )
    for r in (report.get("results") or []):
        am = r.get("applied_methods") or {}
        writer.writerow(
            [
                r.get("rank", 0), r.get("variant_id", ""), r.get("label", ""), r.get("status", ""), r.get("score", 0),
                r.get("speed_kbps", 0), r.get("speed_mbps", 0), "" if r.get("speed_delta_pct") is None else r["speed_delta_pct"],
                r.get("stability_pct", 0), r.get("rounds_passed", 0), r.get("rounds_total", 0),
                "" if r.get("cold_ping_ms") is None else r["cold_ping_ms"],
                "" if r.get("ping_median_ms") is None else r["ping_median_ms"],
                "" if r.get("ping_min_ms") is None else r["ping_min_ms"],
                "" if r.get("ping_max_ms") is None else r["ping_max_ms"],
                "" if r.get("jitter_ms") is None else r["jitter_ms"],
                "YES" if r.get("dpi_64kb_ok") else "NO",
                r.get("fragment_packets", ""), r.get("fragment_length", ""), r.get("fragment_interval", ""),
                am.get("fragment", ""), am.get("noise", ""), am.get("utls", ""), am.get("alpn", ""), am.get("sockopt", ""), am.get("mux", ""),
                r.get("core_instance_id", ""), r.get("exit_ip", ""), r.get("country_code", ""),
                " | ".join(r.get("badges") or []), r.get("error", ""),
            ]
        )
    return ("\ufeff" + buf.getvalue()).encode("utf-8")
