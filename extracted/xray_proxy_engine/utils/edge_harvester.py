"""Self-Feeding 64KB-Verified CDN Edge Harvester (v87).

During every normal scan, any CDN edge IP (Cloudflare, Fastly, Gcore, CloudFront,
ArvanCloud, BunnyCDN) that actually passes the 64KB Anti-DPI Cut Check is harvested
automatically into SQLite (`isp_harvested_edges`) per ISP and fed back into future
scans & Multi-Edge Failover bundles with ZERO extra scanning time.
"""
from __future__ import annotations

import ipaddress
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord
from utils.cdn_detector import annotate_cdn_on_healthy, detect_cdn_by_ip
from utils.cf_cleaner import CleanCfEndpoint
from utils.io_helpers import utc_now_iso
from utils.isp_survival_profiler import sanitize_isp_key
from utils.multi_cdn_cleaner import CleanCdnEndpoint


def _extract_edge_ip(rec: HealthyProxyRecord) -> str:
    """استخراج آی‌پی لبه واقعی استفاده‌شده برای اتصال به CDN (از dpi_profile یا resolved_ip یا server_host)."""
    dp = (rec.dpi_profile or "").strip()
    if dp.startswith("clean_cf:"):
        parts = dp.split(":")
        if len(parts) >= 2:
            try:
                ipaddress.ip_address(parts[1])
                return parts[1]
            except ValueError:
                pass
    elif dp.startswith("clean_cdn:"):
        parts = dp.split(":")
        if len(parts) >= 3:
            try:
                ipaddress.ip_address(parts[2])
                return parts[2]
            except ValueError:
                pass
    for cand in (rec.resolved_ip, rec.server_host):
        s = (cand or "").strip().strip("[]")
        try:
            ipaddress.ip_address(s)
            return s
        except ValueError:
            continue
    return ""


def harvest_verified_cdn_edges(
    healthy_records: list[HealthyProxyRecord],
    *,
    cut_hashes: set[str] | None = None,
    isp_key: str = "default",
) -> list[dict[str, Any]]:
    """برداشت خودکار آی‌پی‌های لبه CDN که از تست ۶۴KB ضدقطع DPI عبور کرده‌اند."""
    cuts = cut_hashes or set()
    sk = sanitize_isp_key(isp_key)
    grouped: dict[tuple[str, str, int], list[float]] = defaultdict(list)

    for h in healthy_records:
        if h.canonical_hash in cuts:
            continue
        if h.dpi_cut_passed is False or h.dpi_status == "dpi_cut":
            continue
        # فقط آی‌پی‌های تاییدشده ۶۴KB (یا وقتی تست ۶۴KB خاموش باشد نودهای سالم مستقیم)
        is_64k_ok = (h.dpi_cut_passed is True) or (h.dpi_status == "ok")
        if not is_64k_ok:
            continue
        annotate_cdn_on_healthy(h)
        if not h.is_cdn or h.security == "reality":
            continue
        edge_ip = _extract_edge_ip(h)
        if not edge_ip:
            continue
        cdn_name = detect_cdn_by_ip(edge_ip) or ("Cloudflare" if h.cdn_type.startswith("Cloudflare") else h.cdn_type)
        if not cdn_name or cdn_name == "Direct":
            continue
        port = int(h.server_port or 443)
        grouped[(cdn_name, edge_ip, port)].append(float(h.warm_ping_ms or h.ping_ms or 150.0))

    now_iso = utc_now_iso()
    rows: list[dict[str, Any]] = []
    for (cdn_name, ip_s, port), pings in grouped.items():
        avg_p = round(sum(pings) / max(1, len(pings)), 1)
        rows.append(
            {
                "isp_key": sk,
                "cdn_type": cdn_name,
                "ip": ip_s,
                "port": port,
                "latency_ms": avg_p,
                "verified_hits": len(pings),
                "last_verified": now_iso,
            }
        )
    rows.sort(key=lambda r: (r["cdn_type"], r["latency_ms"]))
    return rows


def load_harvested_edges_from_sqlite(
    db_path: Path,
    *,
    isp_key: str = "default",
    max_per_cdn: int = 12,
) -> tuple[list[CleanCfEndpoint], dict[str, list[CleanCdnEndpoint]]]:
    """بارگذاری آی‌پی‌های لبه طلایی برداشت‌شده از اسکن‌های قبلی برای تغذیه خودکار اسکن جدید."""
    if not db_path.is_file():
        return [], {}
    sk = sanitize_isp_key(isp_key)
    cf_out: list[CleanCfEndpoint] = []
    other_out: dict[str, list[CleanCdnEndpoint]] = defaultdict(list)
    con = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        rows = con.execute(
            """
            SELECT cdn_type, ip, port, ewma_latency_ms, verified_hits
            FROM isp_harvested_edges
            WHERE isp_key = ?
            ORDER BY verified_hits DESC, ewma_latency_ms ASC
            """,
            (sk,),
        ).fetchall()
        if not rows and sk != "default":
            rows = con.execute(
                """
                SELECT cdn_type, ip, port, ewma_latency_ms, verified_hits
                FROM isp_harvested_edges
                ORDER BY verified_hits DESC, ewma_latency_ms ASC
                LIMIT 60
                """
            ).fetchall()
        for cdn_t, ip_s, port, lat_ms, _hits in rows:
            cdn_str = str(cdn_t or "")
            if cdn_str.startswith("Cloudflare"):
                if len(cf_out) < max_per_cdn:
                    cf_out.append(CleanCfEndpoint(ip=str(ip_s), port=int(port or 443), latency_ms=float(lat_ms or 80.0)))
            elif cdn_str:
                if len(other_out[cdn_str]) < max_per_cdn:
                    other_out[cdn_str].append(
                        CleanCdnEndpoint(cdn_type=cdn_str, ip=str(ip_s), port=int(port or 443), latency_ms=float(lat_ms or 80.0))
                    )
    except sqlite3.OperationalError:
        return [], {}
    finally:
        con.close()
    return cf_out, dict(other_out)
