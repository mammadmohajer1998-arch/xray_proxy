"""Mathematical Subscription Ecosystem Optimizer — Minimum Set-Cover & Echo-Chamber Detector (v87).

Given per-subscription URI/healthy memberships, computes:
- Exclusive Yield per URL (proxies found ONLY in that subscription)
- Pairwise Jaccard Overlap to expose mirror/echo-chamber pairs (>= 80% overlap)
- Greedy Minimum Set-Cover to pick the smallest set of subscriptions covering
  >= 98% of all unique healthy/clean proxies, plus a safe one-click prune list.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines


@dataclass(slots=True)
class SubOptimizationReport:
    total_subs: int = 0
    total_unique_healthy: int = 0
    minimal_cover_count: int = 0
    coverage_pct: float = 0.0
    redundant_count: int = 0
    minimal_cover_urls: list[str] = field(default_factory=list)
    redundant_urls: list[str] = field(default_factory=list)
    sub_stats: list[dict[str, Any]] = field(default_factory=list)
    echo_chambers: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def optimize_subscription_set_cover(
    sub_to_healthy_ids: dict[str, set[str]],
    *,
    target_coverage_pct: float = 98.0,
    echo_jaccard_threshold: float = 0.80,
) -> SubOptimizationReport:
    """الگوریتم حریصانه پوشش مجموعه‌ای (Greedy Set-Cover) + کشف آینه‌های تکراری (Jaccard Overlap)."""
    cleaned: dict[str, set[str]] = {
        str(u).strip(): {str(x) for x in s if x}
        for u, s in sub_to_healthy_ids.items()
        if str(u).strip()
    }
    if not cleaned:
        return SubOptimizationReport()

    universe: set[str] = set()
    owner_counts: dict[str, int] = defaultdict(int)
    for items in cleaned.values():
        universe.update(items)
        for pid in items:
            owner_counts[pid] += 1

    total_u = len(universe)
    # ۱) محاسبه بازده انحصاری هر لینک ساب
    sub_stats: list[dict[str, Any]] = []
    for url, items in cleaned.items():
        excl = sum(1 for pid in items if owner_counts[pid] == 1)
        sub_stats.append(
            {
                "url": url,
                "healthy_count": len(items),
                "exclusive_count": excl,
                "share_pct": round((len(items) / max(1, total_u)) * 100.0, 1),
            }
        )
    sub_stats.sort(key=lambda r: (-r["exclusive_count"], -r["healthy_count"], r["url"]))

    # ۲) کشف اتاق‌های پژواک / آینه‌های تکراری (Jaccard >= threshold)
    urls_nonempty = [u for u, s in cleaned.items() if len(s) >= 2]
    echoes: list[dict[str, Any]] = []
    for i in range(len(urls_nonempty)):
        u1 = urls_nonempty[i]
        s1 = cleaned[u1]
        for j in range(i + 1, len(urls_nonempty)):
            u2 = urls_nonempty[j]
            s2 = cleaned[u2]
            inter = len(s1 & s2)
            if inter == 0:
                continue
            union = len(s1 | s2)
            jacc = inter / max(1, union)
            if jacc >= echo_jaccard_threshold:
                echoes.append(
                    {
                        "url_a": u1,
                        "url_b": u2,
                        "jaccard_pct": round(jacc * 100.0, 1),
                        "shared_count": inter,
                    }
                )
    echoes.sort(key=lambda e: (-e["jaccard_pct"], -e["shared_count"]))

    # ۳) الگوریتم حریصانه Minimum Set-Cover تا رسیدن به target_coverage_pct (پیش‌فرض ۹۸٪)
    target_n = int((total_u * max(1.0, min(100.0, float(target_coverage_pct)))) / 100.0 + 0.9999) if total_u > 0 else 0
    covered: set[str] = set()
    chosen: list[str] = []
    remaining = {u: set(s) for u, s in cleaned.items() if s}

    while len(covered) < target_n and remaining:
        best_u = max(
            remaining.keys(),
            key=lambda u: (len(remaining[u] - covered), len(remaining[u]), u),
        )
        gain = len(remaining[best_u] - covered)
        if gain == 0:
            break
        chosen.append(best_u)
        covered.update(remaining.pop(best_u))

    chosen_set = set(chosen)
    redundant = [u for u in cleaned.keys() if u not in chosen_set]
    cov_pct = round((len(covered) / max(1, total_u)) * 100.0, 1) if total_u > 0 else 0.0

    for st in sub_stats:
        st["in_minimal_cover"] = st["url"] in chosen_set

    return SubOptimizationReport(
        total_subs=len(cleaned),
        total_unique_healthy=total_u,
        minimal_cover_count=len(chosen),
        coverage_pct=cov_pct,
        redundant_count=len(redundant),
        minimal_cover_urls=chosen,
        redundant_urls=redundant,
        sub_stats=sub_stats,
        echo_chambers=echoes[:50],
    )


def save_sub_optimization_report(output_dir: Path, report: SubOptimizationReport) -> Path:
    p = output_dir / "sub_optimization_report.json"
    atomic_write_bytes(p, orjson.dumps(report.to_dict(), option=orjson.OPT_INDENT_2), fsync=False)
    return p


def prune_redundant_subs_from_file(sub_path: Path, redundant_urls: list[str] | set[str]) -> tuple[int, int]:
    """حذف ایمن لینک‌های ساب افزونه از `sub.txt` (برگشت: removed_count, remaining_count)."""
    if not sub_path.is_file() or not redundant_urls:
        return 0, 0
    bad = {str(u).strip() for u in redundant_urls if str(u).strip()}
    orig = sub_path.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [ln for ln in orig if ln.strip() not in bad]
    removed = len(orig) - len(kept)
    if removed > 0:
        atomic_write_lines(sub_path, kept, preserve_nonempty_if_empty=False)
    return removed, len(kept)
