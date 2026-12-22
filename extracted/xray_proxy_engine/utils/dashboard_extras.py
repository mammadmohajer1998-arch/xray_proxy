"""Backend Engines for v108 Dashboard Studios (Failure Autopsy, Run Diff & Visual Reports,
Gold Pool, Route Simulator + Hop Flow, Storage/Cache Manager, Output Explorer & Backup/Restore).
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from models.schemas import PRIVATE_LAN_CIDRS, PRIVATE_LAN_IPV4_CIDRS
from storage.multi_exporter import AD_BLOCK_DOMAIN_SUFFIXES
from utils import json_compat as orjson
from utils.failure_explainer import explain_scan_failure
from utils.io_helpers import atomic_write_bytes
from utils.iran_bypass_dat import (
    DOMAIN_TYPE_FULL,
    DOMAIN_TYPE_PLAIN,
    DOMAIN_TYPE_REGEX,
    DOMAIN_TYPE_ROOT,
    IRAN_APPS_CATALOG,
    load_bypass_store,
    normalize_domain_rule,
    save_bypass_store,
)
from utils.iran_bypass_dat import build_iran_ip_index, get_iran_direct_domains, get_iran_direct_ipv4_cidrs, is_domain_blocked_in_iran


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect_ro_or_rw(db_path: Path, *, readonly: bool = True) -> sqlite3.Connection | None:
    if not db_path.is_file():
        return None
    if readonly:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    else:
        conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def _table_cols(conn: sqlite3.Connection, name: str) -> set[str]:
    try:
        return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({name})").fetchall()}
    except sqlite3.Error:
        return set()


# =============================================================================
# 1. Failure Autopsy (scan_failures + parse_errors + Persian explanations)
# =============================================================================
def analyze_scan_failures(db_path: Path, *, run_id: int = 0, limit_samples: int = 120) -> dict[str, Any]:
    conn = _connect_ro_or_rw(db_path, readonly=True)
    if conn is None:
        return {"ok": True, "has_data": False, "run_id": 0, "total_failures": 0, "total_parse_errors": 0, "by_stage": [], "by_reason": [], "samples": [], "parse_samples": [], "recent_runs": []}
    try:
        recent_runs: list[dict[str, Any]] = []
        if _table_exists(conn, "scan_runs"):
            for r in conn.execute(
                "SELECT run_id, started_at, healthy_count, failed_count, parse_error_count FROM scan_runs ORDER BY run_id DESC LIMIT 15"
            ).fetchall():
                recent_runs.append(dict(r))

        eff_rid = int(run_id or 0)
        if eff_rid <= 0 and recent_runs:
            eff_rid = int(recent_runs[0]["run_id"])
        if eff_rid <= 0:
            return {"ok": True, "has_data": False, "run_id": 0, "total_failures": 0, "total_parse_errors": 0, "by_stage": [], "by_reason": [], "samples": [], "parse_samples": [], "recent_runs": recent_runs}

        total_fail = 0
        retryable_cnt = 0
        by_stage: list[dict[str, Any]] = []
        by_reason: list[dict[str, Any]] = []
        samples: list[dict[str, Any]] = []
        non_retryable_stages = {"dns", "poison_config", "parse"}

        if _table_exists(conn, "scan_failures"):
            cols = _table_cols(conn, "scan_failures")
            cause_col = "failure_cause" if "failure_cause" in cols else "'' AS failure_cause"
            route_col = "scan_route" if "scan_route" in cols else "'Iran' AS scan_route"
            rows = conn.execute(
                f"SELECT failure_stage, triage_reason, last_error, {cause_col}, {route_col}, protocol, raw_uri, server_host, server_port, attempts "
                f"FROM scan_failures WHERE run_id = ?",
                (eff_rid,),
            ).fetchall()
            total_fail = len(rows)
            stage_map: dict[str, int] = {}
            reason_map: dict[tuple[str, str], dict[str, Any]] = {}
            for r in rows:
                st = str(r["failure_stage"] or "unknown")
                rs = str(r["triage_reason"] or "unknown")
                err = str(r["last_error"] or "")
                rt = str(r["scan_route"] or "Iran")
                cause = str(r["failure_cause"] or "").strip() or explain_scan_failure(st, rs, err, rt)
                stage_map[st] = stage_map.get(st, 0) + 1
                if st not in non_retryable_stages:
                    retryable_cnt += 1
                rk = (st, rs)
                if rk not in reason_map:
                    reason_map[rk] = {"stage": st, "reason": rs, "count": 0, "explanation": cause, "retryable": st not in non_retryable_stages}
                reason_map[rk]["count"] += 1
                if len(samples) < limit_samples:
                    samples.append({
                        "stage": st,
                        "reason": rs,
                        "protocol": str(r["protocol"] or ""),
                        "host": str(r["server_host"] or ""),
                        "port": int(r["server_port"] or 0),
                        "attempts": int(r["attempts"] or 1),
                        "cause": cause,
                        "raw_uri": str(r["raw_uri"] or ""),
                    })
            for st, cnt in sorted(stage_map.items(), key=lambda kv: -kv[1]):
                pct = round((cnt * 100.0) / max(1, total_fail), 1)
                by_stage.append({"stage": st, "count": cnt, "pct": pct, "retryable": st not in non_retryable_stages})
            for item in sorted(reason_map.values(), key=lambda x: -x["count"])[:20]:
                item["pct"] = round((item["count"] * 100.0) / max(1, total_fail), 1)
                by_reason.append(item)

        total_parse = 0
        parse_samples: list[dict[str, Any]] = []
        if _table_exists(conn, "parse_errors"):
            p_rows = conn.execute(
                "SELECT line_number, error_category, error_message, raw_uri FROM parse_errors WHERE run_id = ? LIMIT 80",
                (eff_rid,),
            ).fetchall()
            total_parse = int(
                conn.execute("SELECT COUNT(*) FROM parse_errors WHERE run_id = ?", (eff_rid,)).fetchone()[0]
            )
            for pr in p_rows:
                parse_samples.append({
                    "line": int(pr["line_number"] or 0),
                    "category": str(pr["error_category"] or ""),
                    "message": str(pr["error_message"] or ""),
                    "raw_line": str(pr["raw_uri"] or "")[:140],
                })

        return {
            "ok": True,
            "has_data": bool(total_fail or total_parse),
            "run_id": eff_rid,
            "total_failures": total_fail,
            "retryable_failures": retryable_cnt,
            "total_parse_errors": total_parse,
            "by_stage": by_stage,
            "by_reason": by_reason,
            "samples": samples,
            "parse_samples": parse_samples,
            "recent_runs": recent_runs,
        }
    finally:
        conn.close()


# =============================================================================
# 2. Run Diff & Visual Report Studio
# =============================================================================
def compute_run_diff(db_path: Path, *, run_a: int = 0, run_b: int = 0) -> dict[str, Any]:
    """مقایسه دقیق دو اجرای ثبت‌شده در SQLite (مانده‌ها، جدیدها، ازدست‌رفته‌ها، تغییر پینگ و کشورها)."""
    conn = _connect_ro_or_rw(db_path, readonly=True)
    if conn is None or not _table_exists(conn, "scan_runs"):
        return {"ok": True, "has_diff": False, "recent_runs": [], "message": "دیتابیس اسکن یافت نشد"}
    try:
        runs = [
            dict(r)
            for r in conn.execute(
                "SELECT run_id, started_at, healthy_count, failed_count FROM scan_runs ORDER BY run_id DESC LIMIT 20"
            ).fetchall()
        ]
        if len(runs) < 2:
            return {"ok": True, "has_diff": False, "recent_runs": runs, "message": "برای مقایسه حداقل ۲ اجرا در دیتابیس لازم است"}

        rb = int(run_b or runs[0]["run_id"])
        ra = int(run_a or next((int(r["run_id"]) for r in runs if int(r["run_id"]) != rb), runs[1]["run_id"]))

        def _load_map(rid: int) -> dict[str, dict[str, Any]]:
            m: dict[str, dict[str, Any]] = {}
            for row in conn.execute(
                "SELECT canonical_hash, raw_uri, working_uri, protocol, country_code, ping_ms, scan_route, exit_ipv4, clean_score "
                "FROM healthy_proxies WHERE run_id = ?",
                (rid,),
            ).fetchall():
                m[str(row["canonical_hash"])] = dict(row)
            return m

        map_a = _load_map(ra)
        map_b = _load_map(rb)
        keys_a = set(map_a.keys())
        keys_b = set(map_b.keys())
        persisted_k = keys_a & keys_b
        added_k = keys_b - keys_a
        died_k = keys_a - keys_b

        persisted_list: list[dict[str, Any]] = []
        ping_deltas: list[float] = []
        for k in persisted_k:
            pa = float(map_a[k].get("ping_ms") or 0)
            pb = float(map_b[k].get("ping_ms") or 0)
            delta = round(pb - pa, 1)
            ping_deltas.append(delta)
            persisted_list.append({
                "hash": k,
                "protocol": map_b[k].get("protocol", ""),
                "country": map_b[k].get("country_code", ""),
                "ping_a": round(pa, 1),
                "ping_b": round(pb, 1),
                "ping_delta": delta,
                "exit_ip": map_b[k].get("exit_ipv4", ""),
                "uri": map_b[k].get("working_uri") or map_b[k].get("raw_uri") or "",
            })
        persisted_list.sort(key=lambda x: x["ping_b"])

        avg_delta = round(sum(ping_deltas) / len(ping_deltas), 1) if ping_deltas else 0.0
        survival_pct = round((len(persisted_k) * 100.0) / max(1, len(keys_a)), 1) if keys_a else 0.0

        return {
            "ok": True,
            "has_diff": True,
            "run_a": ra,
            "run_b": rb,
            "count_a": len(keys_a),
            "count_b": len(keys_b),
            "persisted_count": len(persisted_k),
            "added_count": len(added_k),
            "died_count": len(died_k),
            "survival_pct": survival_pct,
            "avg_ping_delta_ms": avg_delta,
            "persisted_top": persisted_list[:40],
            "added_top": [
                {"protocol": map_b[k]["protocol"], "country": map_b[k]["country_code"], "ping_ms": map_b[k]["ping_ms"], "uri": map_b[k].get("working_uri") or map_b[k]["raw_uri"]}
                for k in sorted(added_k, key=lambda x: float(map_b[x].get("ping_ms") or 9999))[:30]
            ],
            "died_top": [
                {"protocol": map_a[k]["protocol"], "country": map_a[k]["country_code"], "ping_ms": map_a[k]["ping_ms"], "uri": map_a[k].get("working_uri") or map_a[k]["raw_uri"]}
                for k in sorted(died_k, key=lambda x: float(map_a[x].get("ping_ms") or 9999))[:30]
            ],
            "recent_runs": runs,
        }
    finally:
        conn.close()


def generate_visual_report(
    db_path: Path,
    *,
    run_id: int = 0,
    route: str = "all",
    countries: str = "",
    protocols: str = "",
    min_clean_score: int = 0,
    max_ping_ms: float = 0.0,
    clean_only: bool = False,
    kyc_only: bool = False,
    unique_ip: bool = False,
    sort_by: str = "ping",
    limit: int = 200,
    fmt: str = "md",
) -> dict[str, Any]:
    """تولید گزارش سفارشی مستقیم از SQLite در فرمت‌های txt / csv / md / json."""
    conn = _connect_ro_or_rw(db_path, readonly=True)
    if conn is None or not _table_exists(conn, "healthy_proxies"):
        return {"ok": False, "error": "هنوز دیتابیس پراکسی‌های سالم ساخته نشده است"}
    try:
        eff_rid = int(run_id or 0)
        if eff_rid <= 0:
            row = conn.execute("SELECT MAX(run_id) FROM healthy_proxies").fetchone()
            eff_rid = int(row[0] or 0) if row else 0
        if eff_rid <= 0:
            return {"ok": False, "error": "هیچ پراکسی سالمی در دیتابیس ثبت نشده است"}

        cols = _table_cols(conn, "healthy_proxies")
        where = ["run_id = ?"]
        params: list[Any] = [eff_rid]
        if route and route != "all":
            if route == "Iran-All":
                where.append("scan_route IN ('Iran','Iran-CleanCF','Iran-Fragment','Iran-Noise')")
            else:
                where.append("scan_route = ?")
                params.append(route)
        if countries.strip():
            cc_list = [c.strip().upper() for c in countries.split(",") if c.strip()]
            if cc_list:
                where.append("UPPER(country_code) IN (" + ",".join("?" for _ in cc_list) + ")")
                params.extend(cc_list)
        if protocols.strip():
            pr_list = [p.strip().lower() for p in protocols.split(",") if p.strip()]
            if pr_list:
                where.append("LOWER(protocol) IN (" + ",".join("?" for _ in pr_list) + ")")
                params.extend(pr_list)
        if min_clean_score > 0 and "clean_score" in cols:
            where.append("COALESCE(clean_score, 0) >= ?")
            params.append(int(min_clean_score))
        if max_ping_ms > 0:
            where.append("ping_ms <= ?")
            params.append(float(max_ping_ms))
        if clean_only and "is_clean_residential" in cols:
            where.append("is_clean_residential = 1")
        if kyc_only and "kyc_grade" in cols:
            where.append("kyc_grade = 'Bank-Ready'")

        order_map = {
            "ping": "ping_ms ASC",
            "clean": "COALESCE(clean_score, -1) DESC, ping_ms ASC",
            "kyc": "COALESCE(kyc_score, -1) DESC, ping_ms ASC",
            "speed": "COALESCE(real_speed_kbps, speed_kbps, -1) DESC, ping_ms ASC",
        }
        order_sql = order_map.get(sort_by, "ping_ms ASC")
        sql = f"SELECT * FROM healthy_proxies WHERE {' AND '.join(where)} ORDER BY {order_sql}"
        raw_rows = [dict(r) for r in conn.execute(sql, params).fetchall()]

        if unique_ip:
            seen_ip: set[str] = set()
            deduped: list[dict[str, Any]] = []
            for r in raw_rows:
                ipk = str(r.get("exit_ipv4") or "").strip()
                if ipk and ipk in seen_ip:
                    continue
                if ipk:
                    seen_ip.add(ipk)
                deduped.append(r)
            raw_rows = deduped

        rows = raw_rows[: max(1, min(5000, int(limit or 200)))]
        fmt_l = (fmt or "md").strip().lower()

        if fmt_l == "txt":
            content = "\n".join(str(r.get("working_uri") or r.get("raw_uri") or "") for r in rows if (r.get("working_uri") or r.get("raw_uri")))
            mime, ext = "text/plain; charset=utf-8", "txt"
        elif fmt_l == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["route", "protocol", "country", "ping_ms", "exit_ip", "clean_score", "kyc_grade", "speed_kbps", "uri"])
            for r in rows:
                w.writerow([
                    r.get("scan_route", ""), r.get("protocol", ""), r.get("country_code", ""),
                    round(float(r.get("ping_ms") or 0), 1), r.get("exit_ipv4", ""),
                    r.get("clean_score", ""), r.get("kyc_grade", ""),
                    r.get("real_speed_kbps") or r.get("speed_kbps") or "",
                    r.get("working_uri") or r.get("raw_uri") or "",
                ])
            content = buf.getvalue()
            mime, ext = "text/csv; charset=utf-8", "csv"
        elif fmt_l == "json":
            content = orjson.dumps({"run_id": eff_rid, "count": len(rows), "items": rows}, option=orjson.OPT_INDENT_2).decode("utf-8")
            mime, ext = "application/json; charset=utf-8", "json"
        else:
            lines = [
                f"# گزارش اسکن پراکسی (Run #{eff_rid} — {len(rows)} نود)",
                "",
                "| # | مسیر | پروتکل | کشور | پینگ (ms) | امتیاز تمیزی | KYC | IP خروجی |",
                "|---:|---|---|---|---:|---:|---|---|",
            ]
            for idx, r in enumerate(rows, start=1):
                lines.append(
                    f"| {idx} | {r.get('scan_route','')} | {r.get('protocol','')} | {r.get('country_code','')} | "
                    f"{round(float(r.get('ping_ms') or 0), 1)} | {r.get('clean_score','-')} | {r.get('kyc_grade','-')} | `{r.get('exit_ipv4','')}` |"
                )
            content = "\n".join(lines)
            mime, ext = "text/markdown; charset=utf-8", "md"

        return {
            "ok": True,
            "run_id": eff_rid,
            "count": len(rows),
            "format": fmt_l,
            "filename": f"proxy_report_run{eff_rid}.{ext}",
            "mime": mime,
            "content": content,
        }
    finally:
        conn.close()


# =============================================================================
# 3. Pinned Gold Pool ("⭐ پراکسی‌های طلایی من")
# =============================================================================
def _gold_path(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir / "gold_pool.json"


def _uri_hash(uri: str) -> str:
    return hashlib.sha256((uri or "").strip().encode("utf-8")).hexdigest()[:16]


def load_gold_pool(output_dir: Path) -> list[dict[str, Any]]:
    p = _gold_path(output_dir)
    if not p.is_file():
        return []
    try:
        raw = orjson.loads(p.read_bytes())
        return list(raw) if isinstance(raw, list) else []
    except Exception:
        return []


def save_gold_pool(output_dir: Path, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    atomic_write_bytes(_gold_path(output_dir), orjson.dumps(items, option=orjson.OPT_INDENT_2), fsync=False)
    return items


def upsert_gold_node(output_dir: Path, payload: dict[str, Any]) -> list[dict[str, Any]]:
    uri = str(payload.get("uri") or "").strip()
    if not uri:
        raise ValueError("uri is required")
    gid = str(payload.get("id") or _uri_hash(uri)).strip()
    items = load_gold_pool(output_dir)
    entry = {
        "id": gid,
        "uri": uri,
        "tag": str(payload.get("tag") or "⭐ طلایی").strip()[:48],
        "note": str(payload.get("note") or "").strip()[:200],
        "protocol": str(payload.get("protocol") or "").strip(),
        "country_code": str(payload.get("country_code") or "").strip().upper(),
        "exit_ipv4": str(payload.get("exit_ipv4") or "").strip(),
        "ping_ms": payload.get("ping_ms"),
        "clean_score": payload.get("clean_score"),
        "kyc_grade": str(payload.get("kyc_grade") or "").strip(),
        "last_status": str(payload.get("last_status") or "saved"),
        "added_at": str(payload.get("added_at") or _utc_now()),
        "last_checked_at": str(payload.get("last_checked_at") or ""),
    }
    replaced = False
    for i, it in enumerate(items):
        if it.get("id") == gid or it.get("uri") == uri:
            entry["added_at"] = it.get("added_at") or entry["added_at"]
            items[i] = entry
            replaced = True
            break
    if not replaced:
        items.insert(0, entry)
    return save_gold_pool(output_dir, items[:300])


def remove_gold_node(output_dir: Path, node_id: str) -> list[dict[str, Any]]:
    items = [it for it in load_gold_pool(output_dir) if it.get("id") != node_id and it.get("uri") != node_id]
    return save_gold_pool(output_dir, items)


# =============================================================================
# 4. Route Simulator & Visual Hop Flow
# =============================================================================
def simulate_client_route(
    target: str,
    *,
    settings: dict[str, Any],
    output_dir: Path,
    client_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """شبیه‌سازی دقیق تصمیم مسیریابی (DIRECT / PROXY / BLOCK / AI / KYC) + نمودار گرافیکی پرش‌ها."""
    raw = (target or "").strip()
    if not raw:
        return {"ok": False, "error": "لطفاً یک دامنه، آی‌پی، نام برنامه یا پکیج وارد کنید"}

    # تمیزسازی URL اگر کاربر آدرس کامل وارد کرده باشد
    candidate = raw
    if "://" in candidate:
        candidate = (urlsplit(candidate).hostname or candidate).strip()
    candidate_l = candidate.lower().strip(".")

    banking_shield = bool(settings.get("client_banking_shield", False))
    routing_mode = str(settings.get("client_routing_mode") or "iran-smart").lower()
    block_ads = bool(settings.get("client_block_ads", True))
    block_ipv6 = bool(settings.get("client_block_ipv6", False))
    store = load_bypass_store(output_dir)

    action = "PROXY"
    matched_rule = "default:proxy"
    reason_fa = "خارج از فهرست مستقیم ایران؛ از طریق تونل VPN عبور داده می‌شود."

    # 1) بررسی نوع ورودی: IP؟
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(candidate_l)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if ip_obj.version == 6 and (block_ipv6 or banking_shield):
            action, matched_rule, reason_fa = "BLOCK", "security:block_ipv6", "مسدودسازی کامل IPv6 فعال است (جلوگیری از نشت IPv6)."
        elif any(ip_obj in ipaddress.ip_network(c, strict=False) for c in (*PRIVATE_LAN_IPV4_CIDRS, *PRIVATE_LAN_CIDRS)):
            action, matched_rule, reason_fa = "DIRECT", "geoip:private", "آی‌پی شبکه محلی (LAN/Private) همیشه مستقیم عبور می‌کند."
        elif not banking_shield and routing_mode != "global":
            iran_idx = build_iran_ip_index(output_dir)
            matched_c = iran_idx.match_ip(str(ip_obj))
            if matched_c:
                action = "DIRECT"
                matched_rule = f"geoip:ir ({matched_c})"
                reason_fa = f"آی‌پی متعلق به رنج ایران ({matched_c}) است و به‌صورت مستقیم Bypass می‌شود."
    else:
        # 2) بررسی نام پروسه ویندوز یا پکیج اندروید
        all_win = {w.lower() for app in IRAN_APPS_CATALOG for w in app["windows"]}
        all_win.update(w.lower() for w in store.get("manual_windows_processes", []))
        all_and = {p.lower() for app in IRAN_APPS_CATALOG for p in app["android"]}
        all_and.update(p.lower() for p in store.get("manual_android_packages", []))
        for det in store.get("detected_apps", []):
            if isinstance(det, dict) and det.get("enabled", True):
                ident = str(det.get("identifier") or "").strip().lower()
                if det.get("platform") == "android":
                    all_and.add(ident)
                elif ident:
                    all_win.add(ident)

        if candidate_l.endswith(".exe") or candidate_l in all_win:
            if not banking_shield and (candidate_l in all_win or (candidate_l + ".exe") in all_win):
                action, matched_rule, reason_fa = "DIRECT", f"process_name:{candidate_l}", "این برنامه ویندوزی در لیست بایپس برنامه‌های ایرانی قرار دارد (مستقیم)."
            else:
                reason_fa = "برنامه در لیست بایپس ایرانی نیست (یا سپر بانکی Global فعال است)؛ از تونل عبور می‌کند."
        elif candidate_l in all_and:
            if not banking_shield:
                action, matched_rule, reason_fa = "DIRECT", f"package_name:{candidate_l}", "این اپلیکیشن اندرویدی در لیست بایپس برنامه‌های ایرانی قرار دارد (مستقیم)."
            else:
                reason_fa = "سپر بانکی Global فعال است؛ همه ترافیک از VPN عبور می‌کند."
        else:
            # 3) بررسی قوانین سفارشی درگاه محلی (domain=DIRECT|AI|KYC|PROXY)
            custom_hit = False
            for ln in str(settings.get("gateway_custom_rules") or "").splitlines():
                ln = ln.strip()
                if "=" in ln and not ln.startswith("#"):
                    dom_k, act_v = ln.split("=", 1)
                    dk = dom_k.strip().lower().lstrip(".")
                    if dk and (candidate_l == dk or candidate_l.endswith("." + dk)):
                        action = act_v.strip().upper() or "PROXY"
                        matched_rule = f"gateway_custom:{dk}={action}"
                        reason_fa = f"تطابق با قانون سفارشی درگاه محلی ({dk} -> {action})."
                        custom_hit = True
                        break

            # 4) بررسی بلاک تبلیغات
            if not custom_hit and block_ads:
                if any(candidate_l == ad or candidate_l.endswith("." + ad) for ad in AD_BLOCK_DOMAIN_SUFFIXES):
                    action, matched_rule, reason_fa = "BLOCK", "geosite:category-ads-all", "دامنه تبلیغاتی/ردیاب است و توسط Ad-Block مسدود می‌شود."
                    custom_hit = True

            # 5) بررسی لیست مستثنی‌شده (Force Proxy)
            excluded_set = {normalize_domain_rule(x)[1].lower() for x in store.get("excluded_domains", []) if normalize_domain_rule(x)}
            if not custom_hit and any(candidate_l == ex or candidate_l.endswith("." + ex) for ex in excluded_set):
                action, matched_rule, reason_fa = "PROXY", "iran_bypass:excluded_force_proxy", "این دامنه در فهرست مستثنی‌شده (همیشه از VPN) ثبت شده است."
                custom_hit = True

            # 6) بررسی سپر بانکی / Global در برابر ایران دایرکت + لیست جامع geosite.dat
            if not custom_hit:
                if banking_shield or routing_mode == "global":
                    action, matched_rule, reason_fa = "PROXY", "mode:global_or_banking_shield", "حالت Global یا سپر بانکی فعال است؛ تمام دامنه‌ها بدون استثنا از تونل عبور می‌کنند."
                else:
                    # اولویت با لیست دستی کاربر
                    for m_raw in store.get("manual_domains", []):
                        nr = normalize_domain_rule(m_raw)
                        if nr is None:
                            continue
                        dt, dv = nr
                        matched = (
                            (dt == DOMAIN_TYPE_FULL and candidate_l == dv)
                            or (dt == DOMAIN_TYPE_ROOT and (candidate_l == dv or candidate_l.endswith("." + dv)))
                            or (dt == DOMAIN_TYPE_PLAIN and dv in candidate_l)
                        )
                        if matched:
                            action, matched_rule, reason_fa = "DIRECT", f"geosite:iran-custom ({dv})", "تطابق با لیست دستی بایپس ایران کاربر (مسیر مستقیم)."
                            custom_hit = True
                            break
                    blocked_extra = {d.lower() for d in (*store.get("crawled_blocked_domains", []), *store.get("verified_filtered_domains", []))}
                    if not custom_hit and is_domain_blocked_in_iran(candidate_l, blocked_extra):
                        action, matched_rule, reason_fa = "PROXY", "guard:filtered_force_proxy", "این سایت در فهرست سایت‌های فیلترشده در ایران است؛ بنابراین Bypass نمی‌شود و همیشه از VPN عبور می‌کند."
                        custom_hit = True
                    if not custom_hit:
                        if candidate_l == "ir" or candidate_l.endswith(".ir") or candidate_l.endswith(".xn--mgba3a4f16a"):
                            action, matched_rule, reason_fa = "DIRECT", "geosite:ir (TLD .ir)", "پسوند ملی .ir به‌صورت مستقیم (Bypass) مسیریابی می‌شود."
                            custom_hit = True
                        else:
                            ir_doms = set(get_iran_direct_domains(output_dir))
                            ir_doms.update(d.lower() for d in store.get("verified_direct_domains", []))
                            ir_doms.update(d.lower() for app in IRAN_APPS_CATALOG for d in app["domains"])
                            for cd in store.get("crawled_domains", []):
                                nr = normalize_domain_rule(cd)
                                if nr is not None and nr[0] in (DOMAIN_TYPE_ROOT, DOMAIN_TYPE_FULL):
                                    ir_doms.add(nr[1].lower())
                            for d in ir_doms:
                                if candidate_l == d or candidate_l.endswith("." + d):
                                    action, matched_rule, reason_fa = "DIRECT", f"geosite:ir ({d})", f"دامنه در پایگاه جامع سایت‌ها و برنامه‌های ایرانی ({d}) شناسایی شد و مستقیم عبور می‌کند."
                                    custom_hit = True
                                    break

    # ساخت نمودار گرافیکی پرش‌ها (Visual Hop Flow)
    st = client_status or {}
    hops: list[dict[str, str]] = [{"role": "source", "label": "💻 دستگاه شما", "detail": candidate}]
    if action == "BLOCK":
        hops.append({"role": "block", "label": "🚫 مسدود (Blackhole)", "detail": matched_rule})
    elif action == "DIRECT":
        hops.append({"role": "direct", "label": "🇮🇷 اینترنت مستقیم ایران", "detail": matched_rule})
        hops.append({"role": "target", "label": f"🎯 {candidate}", "detail": "بدون سربار VPN"})
    else:
        if settings.get("client_warp_before"):
            wm = str(settings.get("client_warp_before_mode") or "masque").upper()
            hops.append({"role": "entry", "label": f"🚀 ورودی WARP ({wm})", "detail": "عبور ضد-DPI قبل از پراکسی"})
        node_lbl = str(st.get("active_remark") or st.get("active_server") or "پراکسی سالم انتخابی")
        node_cc = str(st.get("active_country") or "--")
        hops.append({"role": "proxy", "label": f"🛡️ نود خروجی ({node_cc})", "detail": node_lbl[:36]})
        if settings.get("client_warp_after"):
            hops.append({"role": "warp", "label": "☁️ خروجی Cloudflare WARP", "detail": "تمیزسازی IP خروجی"})
        hops.append({"role": "target", "label": f"🌍 {candidate}", "detail": "اتصال امن رمزنگاری‌شده"})

    return {
        "ok": True,
        "target": candidate,
        "action": action,
        "matched_rule": matched_rule,
        "reason_fa": reason_fa,
        "banking_shield": banking_shield,
        "routing_mode": routing_mode,
        "hops": hops,
    }


# =============================================================================
# 5. Cache & Storage Maintenance Manager
# =============================================================================
def _dir_stats(p: Path) -> dict[str, Any]:
    if not p.is_dir():
        return {"exists": False, "files": 0, "bytes": 0}
    cnt = 0
    total = 0
    for fp in p.rglob("*"):
        if fp.is_file():
            cnt += 1
            try:
                total += fp.stat().st_size
            except OSError:
                pass
    return {"exists": True, "files": cnt, "bytes": total}


def get_storage_stats(output_dir: Path, db_path: Path) -> dict[str, Any]:
    db_size = db_path.stat().st_size if db_path.is_file() else 0
    wal_size = (db_path.parent / (db_path.name + "-wal")).stat().st_size if (db_path.parent / (db_path.name + "-wal")).is_file() else 0
    tables: dict[str, int] = {}
    conn = _connect_ro_or_rw(db_path, readonly=True)
    if conn is not None:
        try:
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
                tname = str(r[0])
                try:
                    tables[tname] = int(conn.execute(f"SELECT COUNT(*) FROM \"{tname}\"").fetchone()[0])
                except sqlite3.Error:
                    tables[tname] = 0
        finally:
            conn.close()

    folders = {
        "output_total": _dir_stats(output_dir),
        "live_proxies": _dir_stats(output_dir / "live_proxies"),
        "exports": _dir_stats(output_dir / "exports"),
        "iran_bypass": _dir_stats(output_dir / "iran_bypass"),
        "obfs_lab": _dir_stats(output_dir / "obfs_lab"),
        "aether": _dir_stats(output_dir / "aether"),
    }
    return {
        "ok": True,
        "db_path": str(db_path),
        "db_size_bytes": db_size,
        "wal_size_bytes": wal_size,
        "tables": tables,
        "folders": folders,
    }


def run_storage_maintenance(output_dir: Path, db_path: Path, action: str) -> dict[str, Any]:
    act = (action or "").strip().lower()
    removed = 0
    detail = ""

    if act == "clear_live_proxies":
        lp = output_dir / "live_proxies"
        if lp.is_dir():
            for fp in lp.glob("*.json"):
                try:
                    fp.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    pass
        detail = f"{removed} فایل JSON تک‌پراکسی زنده پاک‌سازی شد."
    elif act in {"clear_dns_cache", "clear_fragment_cache", "clear_old_runs", "vacuum_db"}:
        conn = _connect_ro_or_rw(db_path, readonly=False)
        if conn is None:
            return {"ok": False, "error": "دیتابیس SQLite هنوز ایجاد نشده است"}
        try:
            if act == "clear_dns_cache" and _table_exists(conn, "dns_cache"):
                cur = conn.execute("DELETE FROM dns_cache")
                removed = int(cur.rowcount or 0)
                conn.commit()
                detail = f"کش DNS پاک‌سازی شد ({removed} رکورد حذف شد)."
            elif act == "clear_fragment_cache" and _table_exists(conn, "isp_fragment_cache"):
                cur = conn.execute("DELETE FROM isp_fragment_cache")
                removed = int(cur.rowcount or 0)
                conn.commit()
                detail = f"کش گرید Fragment ISP پاک‌سازی شد ({removed} رکورد حذف شد)."
            elif act == "clear_old_runs" and _table_exists(conn, "scan_runs"):
                keep_ids = [
                    int(r[0])
                    for r in conn.execute("SELECT run_id FROM scan_runs ORDER BY run_id DESC LIMIT 5").fetchall()
                ]
                if keep_ids:
                    ph = ",".join("?" for _ in keep_ids)
                    for tbl in ("healthy_proxies", "scan_failures", "parse_errors", "scan_runs"):
                        if _table_exists(conn, tbl):
                            cur = conn.execute(f"DELETE FROM {tbl} WHERE run_id NOT IN ({ph})", keep_ids)
                            removed += int(cur.rowcount or 0)
                    conn.commit()
                detail = f"اجراهای قدیمی‌تر از ۵ اجرای اخیر پاک‌سازی شدند ({removed} ردیف حذف شد)."
            elif act == "vacuum_db":
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
                detail = "فشرده‌سازی VACUUM و تجمیع WAL دیتابیس با موفقیت انجام شد."
        finally:
            conn.close()
    else:
        return {"ok": False, "error": f"اقدام نگهداری نامعتبر: {act}"}

    return {"ok": True, "action": act, "removed": removed, "detail": detail, "stats": get_storage_stats(output_dir, db_path)}


# =============================================================================
# 6. Output Explorer & Full Output ZIP Exporter
# =============================================================================
_PREVIEWABLE_EXTS: frozenset[str] = frozenset({".txt", ".json", ".yaml", ".yml", ".csv", ".md", ".conf", ".toml", ".bat", ".sh", ".js", ".jsonl"})


def list_output_files(output_dir: Path, *, max_files: int = 300) -> dict[str, Any]:
    if not output_dir.is_dir():
        return {"ok": True, "files": [], "total_bytes": 0}
    items: list[dict[str, Any]] = []
    total_b = 0
    for fp in sorted(output_dir.rglob("*"), key=lambda x: x.stat().st_mtime if x.is_file() else 0, reverse=True):
        if not fp.is_file():
            continue
        rel = fp.relative_to(output_dir).as_posix()
        if rel.startswith(".") or fp.suffix.lower() in {".db-shm", ".db-wal", ".tmp"}:
            continue
        st = fp.stat()
        total_b += st.st_size
        cat = rel.split("/", 1)[0] if "/" in rel else "root"
        items.append({
            "path": rel,
            "name": fp.name,
            "category": cat,
            "size_bytes": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
            "previewable": fp.suffix.lower() in _PREVIEWABLE_EXTS,
        })
        if len(items) >= max_files:
            break
    return {"ok": True, "files": items, "total_count": len(items), "total_bytes": total_b}


def resolve_safe_output_file(output_dir: Path, rel_path: str) -> Path | None:
    clean = (rel_path or "").strip().replace("\\", "/").lstrip("/")
    if not clean or ".." in clean.split("/"):
        return None
    root_res = output_dir.resolve()
    cand = (root_res / clean).resolve()
    try:
        cand.relative_to(root_res)
    except ValueError:
        return None
    return cand if cand.is_file() else None


def build_all_outputs_zip_bytes(output_dir: Path, *, max_total_bytes: int = 25 * 1024 * 1024) -> bytes:
    buf = io.BytesIO()
    used = 0
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        if output_dir.is_dir():
            for fp in sorted(output_dir.rglob("*")):
                if not fp.is_file():
                    continue
                rel = fp.relative_to(output_dir).as_posix()
                if rel.startswith(".") or fp.suffix.lower() in {".db", ".db-wal", ".db-shm", ".tmp", ".zip"}:
                    continue
                sz = fp.stat().st_size
                if used + sz > max_total_bytes:
                    continue
                zf.write(fp, arcname=f"output/{rel}")
                used += sz
    return buf.getvalue()


# =============================================================================
# 7. Settings Backup, Restore & Diff vs Defaults
# =============================================================================
def diff_settings_vs_defaults(current: dict[str, Any], defaults: dict[str, Any], secret_keys: set[str]) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for k in sorted(defaults.keys()):
        if k in secret_keys:
            continue
        if current.get(k) != defaults.get(k):
            diffs.append({"key": k, "default": defaults.get(k), "current": current.get(k)})
    return diffs


def build_full_backup_payload(
    *,
    settings_store: Any,
    output_dir: Path,
    secret_keys: set[str],
) -> dict[str, Any]:
    cur = settings_store.load()
    defs = settings_store.default_settings()
    safe_settings = {k: v for k, v in cur.items() if k not in secret_keys}

    sub_profiles_p = output_dir / "custom_subs.json"
    vault_p = output_dir / "banking_vault.json"
    sub_profiles = orjson.loads(sub_profiles_p.read_bytes()) if sub_profiles_p.is_file() else []
    vault_data = orjson.loads(vault_p.read_bytes()) if vault_p.is_file() else {}

    return {
        "schema": "xray_proxy_engine_backup_v1",
        "exported_at": _utc_now(),
        "settings": safe_settings,
        "diff_count": len(diff_settings_vs_defaults(cur, defs, secret_keys)),
        "gold_pool": load_gold_pool(output_dir),
        "iran_bypass": load_bypass_store(output_dir),
        "custom_subs": sub_profiles,
        "banking_vault": vault_data,
    }


def restore_full_backup_payload(
    payload: dict[str, Any],
    *,
    settings_store: Any,
    output_dir: Path,
    secret_keys: set[str],
) -> dict[str, Any]:
    if not isinstance(payload, dict) or not isinstance(payload.get("settings"), dict):
        return {"ok": False, "error": "فرمت فایل بکاپ نامعتبر است"}
    restored_parts: list[str] = []
    safe_in = {k: v for k, v in payload["settings"].items() if k not in secret_keys}
    new_settings = settings_store.save(safe_in)
    restored_parts.append(f"settings({len(safe_in)})")

    if isinstance(payload.get("gold_pool"), list):
        save_gold_pool(output_dir, payload["gold_pool"])
        restored_parts.append(f"gold_pool({len(payload['gold_pool'])})")
    if isinstance(payload.get("iran_bypass"), dict):
        save_bypass_store(output_dir, payload["iran_bypass"])
        restored_parts.append("iran_bypass")
    if isinstance(payload.get("custom_subs"), list):
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(output_dir / "custom_subs.json", orjson.dumps(payload["custom_subs"], option=orjson.OPT_INDENT_2), fsync=False)
        restored_parts.append(f"custom_subs({len(payload['custom_subs'])})")
    if isinstance(payload.get("banking_vault"), dict) and payload["banking_vault"]:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(output_dir / "banking_vault.json", orjson.dumps(payload["banking_vault"], option=orjson.OPT_INDENT_2), fsync=False)
        restored_parts.append("banking_vault")

    return {"ok": True, "restored": restored_parts, "settings": new_settings}
