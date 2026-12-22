from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from utils import json_compat as orjson
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from models.schemas import CoreEngine
from parsers.registry import parse_uri
from utils.country_meta import apply_remark_to_uri, format_remark_with_country, get_country_full_name
from utils.io_helpers import atomic_write_bytes as _atomic_write_bytes, ensure_utf8_console as _ensure_utf8_console


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Professional Reporter & Exporter v7 for proxy_scanner.db"
    )
    parser.add_argument("--db", type=Path, default=Path("output/proxy_scanner.db"), help="SQLite database path")
    parser.add_argument("--run-id", type=int, default=None, help="Specific scan run_id (default: latest)")
    parser.add_argument("--all-runs", action="store_true", help="Include proxies from all scan runs")
    parser.add_argument(
        "--route",
        choices=["all", "Iran", "Iran-CleanCF", "Iran-Fragment", "Iran-Noise", "Iran-All", "Proxy"],
        default="all",
        help="Filter by scan_route ('Iran-All' includes Iran, Iran-CleanCF, Iran-Fragment, Iran-Noise)",
    )
    parser.add_argument("--iran-direct-only", action="store_true", help="Alias for --route Iran")
    parser.add_argument("--upstream-only", action="store_true", help="Alias for --route Proxy")
    parser.add_argument("--countries", type=str, default="", help="Comma-separated country codes, e.g. DE,NL,US,FI")
    parser.add_argument("--exclude-countries", type=str, default="", help="Comma-separated country codes to exclude")
    parser.add_argument("--protocols", type=str, default="", help="Comma-separated protocols, e.g. vless,trojan,hysteria2")
    parser.add_argument("--security", type=str, default="", help="Filter security: reality, tls, none")
    parser.add_argument("--core", choices=["all", "xray", "singbox"], default="all", help="Filter by core engine")
    parser.add_argument(
        "--rescue-status",
        choices=["all", "pass1", "rescued", "timeout_rescued", "cert_rescued", "proxy_rescued", "clean_cf", "finalmask"],
        default="all",
        help="Filter by rescue layer",
    )
    parser.add_argument("--min-ping", type=float, default=None, help="Minimum ping_ms")
    parser.add_argument("--max-ping", type=float, default=None, help="Maximum ping_ms")
    parser.add_argument("--max-warm-ping", type=float, default=None, help="Maximum warm_ping_ms")
    parser.add_argument("--min-speed", type=float, default=None, help="Minimum download speed_kbps (from 64KB test)")
    parser.add_argument("--no-dpi-cut", action="store_true", help="Only keep proxies that explicitly passed (dpi_cut_passed=1) the 64KB anti-DPI-cut test")
    parser.add_argument("--include-dpi-cut", action="store_true", help="Include proxies that failed 64KB anti-DPI-cut (excluded by default)")
    parser.add_argument("--valid-ipv4-only", action="store_true", help="Exclude 204-fallback / ipv6-only rows")
    parser.add_argument("--unique-ip", action="store_true", help="Keep only fastest proxy per unique exit_ipv4")
    parser.add_argument("--cloudflare-only", action="store_true", help="Only proxies behind Cloudflare IP ranges")
    parser.add_argument("--cdn-only", action="store_true", help="Only CDN-backed proxies (Cloudflare, Fastly, Gcore, ArvanCloud, etc.)")
    parser.add_argument("--cdn-type", type=str, default="", help="Comma-separated CDN types, e.g. Cloudflare,Cloudflare-Workers,Fastly,Direct")
    parser.add_argument("--direct-only", action="store_true", help="Exclude CDN/Cloudflare proxies")
    parser.add_argument(
        "--use-raw-uri",
        action="store_true",
        help="Export original raw_uri instead of revived_uri (by default CleanCF rows export ready-to-use revived_uri)",
    )
    parser.add_argument("--min-clean-score", type=int, default=None, help="Minimum 0-100 IP cleanliness score")
    parser.add_argument("--clean-residential-only", action="store_true", help="Only keep verified Clean Residential IPs (is_clean_residential=1)")
    parser.add_argument("--max-fraud-score", type=int, default=None, help="Maximum IP2Proxy fraud_score (e.g. 10)")
    parser.add_argument("--min-kyc-score", type=int, default=None, help="Minimum 0-100 free KYC/Banking readiness score")
    parser.add_argument("--bank-ready-only", action="store_true", help="Only keep Bank-Ready proxies (kyc_grade='Bank-Ready')")
    parser.add_argument(
        "--sort-by",
        choices=["ping", "warm_ping", "tcp_ms", "speed", "clean", "kyc"],
        default="ping",
        help="Sort metric (default: ping ascending; speed and clean are descending)",
    )
    parser.add_argument("--limit", type=int, default=0, help="Export only top N proxies (0 = all)")
    parser.add_argument("--out-txt", type=Path, default=Path("output/filtered_proxies.txt"), help="Output .txt URI list")
    parser.add_argument("--out-json", type=Path, default=Path("output/filtered_proxies.json"), help="Output .json path")
    parser.add_argument("--export-failures-json", type=Path, default=None, help="Export failed proxies with failure_cause")
    parser.add_argument("--json-format", choices=["metadata", "outbounds"], default="metadata")
    parser.add_argument("--no-export", action="store_true", help="Only display terminal tables")
    parser.add_argument("--show-errors", action="store_true", help="Print parse_errors and scan_failures tables")
    return parser.parse_args()


def _split_csv(val: str, upper: bool = False) -> list[str]:
    if not val:
        return []
    items = [x.strip() for x in val.split(",") if x.strip()]
    return [x.upper() if upper else x.lower() for x in items]


def _resolve_target_run(conn: sqlite3.Connection, args: argparse.Namespace) -> int | None:
    if args.all_runs:
        return None
    if args.run_id is not None:
        return args.run_id
    row = conn.execute("SELECT MAX(run_id) FROM scan_runs").fetchone()
    return int(row[0]) if row and row[0] is not None else None


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _build_query(
    args: argparse.Namespace,
    run_id: int | None,
    hp_cols: set[str] | None = None,
) -> tuple[str, list]:
    clauses: list[str] = []
    params: list = []

    cols = hp_cols if hp_cols is not None else {
        "scan_route", "is_cloudflare", "is_cdn", "cdn_type", "transport_layer", "sni", "host_header",
        "has_finalmask", "iran_failure_reason", "working_uri", "revived_uri", "country_name", "speed_kbps",
        "dpi_cut_passed", "dpi_status", "dpi_profile", "ping_type",
        "clean_score", "clean_grade", "fraud_score", "is_clean_residential",
        "ip_isp", "ip_usage_type", "ip_risk_flags", "ip_status_reason",
        "ip_providers_checked", "ip_consensus_summary",
    }
    has_scan_route = "scan_route" in cols
    # رفع P-06: استفاده مستقیم از ستون NOT NULL scan_route جهت فعال‌سازی ایندکس idx_healthy_run_route
    route_expr = (
        "scan_route"
        if has_scan_route
        else "CASE WHEN COALESCE(iran_direct, 1) = 1 THEN 'Iran' ELSE 'Proxy' END"
    )

    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)

    target_route = getattr(args, "route", "all")
    if getattr(args, "iran_direct_only", False):
        target_route = "Iran"
    elif getattr(args, "upstream_only", False):
        target_route = "Proxy"

    if target_route == "Iran-All":
        clauses.append(f"{route_expr} IN ('Iran', 'Iran-CleanCF', 'Iran-Fragment', 'Iran-Noise')")
    elif target_route != "all":
        clauses.append(f"{route_expr} = ?")
        params.append(target_route)

    inc_countries = _split_csv(args.countries, upper=True)
    if inc_countries:
        placeholders = ",".join("?" for _ in inc_countries)
        clauses.append(f"UPPER(COALESCE(country_code, '')) IN ({placeholders})")
        params.extend(inc_countries)

    exc_countries = _split_csv(args.exclude_countries, upper=True)
    if exc_countries:
        placeholders = ",".join("?" for _ in exc_countries)
        clauses.append(f"UPPER(COALESCE(country_code, '')) NOT IN ({placeholders})")
        params.extend(exc_countries)

    protocols = _split_csv(args.protocols, upper=False)
    if protocols:
        placeholders = ",".join("?" for _ in protocols)
        clauses.append(f"LOWER(protocol) IN ({placeholders})")
        params.extend(protocols)

    securities = _split_csv(args.security, upper=False)
    if securities:
        placeholders = ",".join("?" for _ in securities)
        clauses.append(f"LOWER(COALESCE(security, '')) IN ({placeholders})")
        params.extend(securities)

    if args.core != "all":
        clauses.append("LOWER(core_engine) = ?")
        params.append(args.core)

    rs = args.rescue_status
    if rs == "pass1":
        clauses.append("rescue_pass = 0")
    elif rs == "rescued":
        clauses.append("rescue_pass > 0")
    elif rs == "timeout_rescued":
        clauses.append("rescue_pass = 1")
    elif rs == "cert_rescued":
        clauses.append("rescue_pass = 2")
    elif rs == "proxy_rescued":
        clauses.append("rescue_pass = 3")
    elif rs == "clean_cf":
        clauses.append("rescue_pass = 4")
    elif rs == "finalmask":
        clauses.append("rescue_pass = 5")

    if args.min_ping is not None:
        clauses.append("ping_ms >= ?")
        params.append(args.min_ping)
    if args.max_ping is not None:
        clauses.append("ping_ms <= ?")
        params.append(args.max_ping)
    if args.max_warm_ping is not None:
        clauses.append("warm_ping_ms IS NOT NULL AND warm_ping_ms <= ?")
        params.append(args.max_warm_ping)
    if getattr(args, "min_speed", None) is not None and "speed_kbps" in cols:
        clauses.append("speed_kbps IS NOT NULL AND speed_kbps >= ?")
        params.append(args.min_speed)
    if "dpi_cut_passed" in cols:
        if getattr(args, "no_dpi_cut", False):
            clauses.append("dpi_cut_passed = 1")
        elif not getattr(args, "include_dpi_cut", False):
            # رفع N-03: حذف پیش‌فرض ردیف‌های قطع‌شده قطعی توسط DPI (dpi_cut_passed=0) هم‌راستا با proxy_scan_overview
            clauses.append("COALESCE(dpi_cut_passed, 1) != 0")

    if args.valid_ipv4_only:
        clauses.append("exit_ipv4 NOT IN ('', '204_ok_ip_blocked', 'ipv6_only_exit')")
    if args.cloudflare_only:
        clauses.append("COALESCE(is_cloudflare, 0) = 1")
    if getattr(args, "cdn_only", False):
        if "is_cdn" in cols:
            clauses.append("COALESCE(is_cdn, is_cloudflare, 0) = 1")
        else:
            clauses.append("COALESCE(is_cloudflare, 0) = 1")
    cdn_types = _split_csv(getattr(args, "cdn_type", ""), upper=False)
    if cdn_types and "cdn_type" in cols:
        ph_cdn = ",".join("?" for _ in cdn_types)
        clauses.append(f"LOWER(COALESCE(cdn_type, 'direct')) IN ({ph_cdn})")
        params.extend(cdn_types)
    if args.direct_only:
        if "is_cdn" in cols:
            clauses.append("COALESCE(is_cdn, is_cloudflare, 0) = 0")
        else:
            clauses.append("COALESCE(is_cloudflare, 0) = 0")
    if getattr(args, "min_clean_score", None) is not None and "clean_score" in cols:
        clauses.append("clean_score IS NOT NULL AND clean_score >= ?")
        params.append(int(args.min_clean_score))
    if getattr(args, "clean_residential_only", False) and "is_clean_residential" in cols:
        clauses.append("COALESCE(is_clean_residential, 0) = 1")
    if getattr(args, "max_fraud_score", None) is not None and "fraud_score" in cols:
        clauses.append("fraud_score IS NOT NULL AND fraud_score <= ?")
        params.append(int(args.max_fraud_score))
    if getattr(args, "min_kyc_score", None) is not None and "kyc_score" in cols:
        clauses.append("kyc_score IS NOT NULL AND kyc_score >= ?")
        params.append(int(args.min_kyc_score))
    if getattr(args, "bank_ready_only", False) and "kyc_grade" in cols:
        clauses.append("kyc_grade = 'Bank-Ready'")
    if getattr(args, "relay_only", False) and "is_relay" in cols:
        clauses.append("COALESCE(is_relay, 0) = 1")
    if getattr(args, "min_uptime", None) is not None and "uptime_pct" in cols:
        clauses.append("uptime_pct IS NOT NULL AND uptime_pct >= ?")
        params.append(float(args.min_uptime))
    if getattr(args, "exclude_security_risks", False) and "security_status" in cols:
        clauses.append("COALESCE(security_status, '') NOT IN ('mitm', 'tampered', 'dns_leak')")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    if args.sort_by == "kyc" and "kyc_score" in cols:
        order_sql = "ORDER BY (kyc_score IS NULL) ASC, COALESCE(kyc_score, -1) DESC, ping_ms ASC"
    elif args.sort_by == "clean" and "clean_score" in cols:
        order_sql = "ORDER BY (clean_score IS NULL) ASC, COALESCE(clean_score, -1) DESC, ping_ms ASC"
    elif args.sort_by == "warm_ping":
        order_sql = "ORDER BY (warm_ping_ms IS NULL) ASC, COALESCE(warm_ping_ms, ping_ms) ASC, ping_ms ASC"
    elif args.sort_by == "tcp_ms":
        order_sql = "ORDER BY COALESCE(tcp_ms, 999999) ASC, ping_ms ASC"
    elif args.sort_by == "speed" and "speed_kbps" in cols:
        order_sql = "ORDER BY COALESCE(speed_kbps, -1) DESC, ping_ms ASC"
    else:
        order_sql = "ORDER BY ping_ms ASC, COALESCE(warm_ping_ms, 999999) ASC"

    wrk_expr = "COALESCE(working_uri, '') AS working_uri" if "working_uri" in cols else "'' AS working_uri"
    rev_expr = "COALESCE(revived_uri, '') AS revived_uri" if "revived_uri" in cols else "'' AS revived_uri"
    cname_expr = "COALESCE(country_name, '') AS country_name" if "country_name" in cols else "'' AS country_name"
    tl_expr = "COALESCE(transport_layer, 'tcp') AS transport_layer" if "transport_layer" in cols else "'tcp' AS transport_layer"
    sni_expr = "COALESCE(sni, '') AS sni" if "sni" in cols else "'' AS sni"
    hh_expr = "COALESCE(host_header, '') AS host_header" if "host_header" in cols else "'' AS host_header"
    fm_expr = "COALESCE(has_finalmask, 0) AS has_finalmask" if "has_finalmask" in cols else "0 AS has_finalmask"
    cf_expr = "COALESCE(is_cloudflare, 0) AS is_cloudflare" if "is_cloudflare" in cols else "0 AS is_cloudflare"
    cdn_b_expr = "COALESCE(is_cdn, is_cloudflare, 0) AS is_cdn" if "is_cdn" in cols else "COALESCE(is_cloudflare, 0) AS is_cdn"
    cdn_t_expr = "COALESCE(cdn_type, CASE WHEN COALESCE(is_cloudflare, 0) = 1 THEN 'Cloudflare' ELSE 'Direct' END) AS cdn_type" if "cdn_type" in cols else "CASE WHEN COALESCE(is_cloudflare, 0) = 1 THEN 'Cloudflare' ELSE 'Direct' END AS cdn_type"
    ifr_expr = "COALESCE(iran_failure_reason, '') AS iran_failure_reason" if "iran_failure_reason" in cols else "'' AS iran_failure_reason"
    spd_expr = "speed_kbps" if "speed_kbps" in cols else "NULL AS speed_kbps"
    dpi_expr = "dpi_cut_passed" if "dpi_cut_passed" in cols else "NULL AS dpi_cut_passed"
    ds_expr = "COALESCE(dpi_status, '') AS dpi_status" if "dpi_status" in cols else "'' AS dpi_status"
    dp_expr = "COALESCE(dpi_profile, '') AS dpi_profile" if "dpi_profile" in cols else "'' AS dpi_profile"
    pt_expr = "COALESCE(ping_type, 'unknown') AS ping_type" if "ping_type" in cols else "'unknown' AS ping_type"
    cs_expr = "clean_score" if "clean_score" in cols else "NULL AS clean_score"
    cg_expr = "COALESCE(clean_grade, '') AS clean_grade" if "clean_grade" in cols else "'' AS clean_grade"
    fs_expr = "fraud_score" if "fraud_score" in cols else "NULL AS fraud_score"
    icr_expr = "is_clean_residential" if "is_clean_residential" in cols else "NULL AS is_clean_residential"
    isp_expr = "COALESCE(ip_isp, '') AS ip_isp" if "ip_isp" in cols else "'' AS ip_isp"
    ut_expr = "COALESCE(ip_usage_type, '') AS ip_usage_type" if "ip_usage_type" in cols else "'' AS ip_usage_type"
    rf_expr = "COALESCE(ip_risk_flags, '') AS ip_risk_flags" if "ip_risk_flags" in cols else "'' AS ip_risk_flags"
    isr_expr = "COALESCE(ip_status_reason, '') AS ip_status_reason" if "ip_status_reason" in cols else "'' AS ip_status_reason"
    ipc_expr = "COALESCE(ip_providers_checked, 0) AS ip_providers_checked" if "ip_providers_checked" in cols else "0 AS ip_providers_checked"
    ics_expr = "COALESCE(ip_consensus_summary, '') AS ip_consensus_summary" if "ip_consensus_summary" in cols else "'' AS ip_consensus_summary"
    ks_expr = "kyc_score" if "kyc_score" in cols else "NULL AS kyc_score"
    kg_expr = "COALESCE(kyc_grade, '') AS kyc_grade" if "kyc_grade" in cols else "'' AS kyc_grade"
    ktz_expr = "COALESCE(kyc_timezone, '') AS kyc_timezone" if "kyc_timezone" in cols else "'' AS kyc_timezone"
    kf_expr = "COALESCE(kyc_flags, '') AS kyc_flags" if "kyc_flags" in cols else "'' AS kyc_flags"

    sql = f"""
        SELECT
            run_id, canonical_hash, raw_uri, {wrk_expr}, {rev_expr}, protocol, remark,
            server_host, resolved_ip, server_port, transport, {tl_expr}, security,
            {sni_expr}, {hh_expr}, allow_insecure, {fm_expr},
            core_engine, json_filename, outbound_tag,
            exit_ipv4, country_code, {cname_expr}, colo, tcp_ms, ping_ms, {pt_expr}, warm_ping_ms,
            {spd_expr}, {dpi_expr}, {ds_expr}, {dp_expr},
            {cs_expr}, {cg_expr}, {fs_expr}, {icr_expr}, {isp_expr}, {ut_expr}, {rf_expr}, {isr_expr}, {ipc_expr}, {ics_expr},
            {ks_expr}, {kg_expr}, {ktz_expr}, {kf_expr},
            probe_source, rescue_pass, {cf_expr}, {cdn_b_expr}, {cdn_t_expr}, {route_expr} AS scan_route,
            {ifr_expr}, scanned_at
        FROM healthy_proxies
        {where_sql}
        {order_sql}
    """
    return sql, params


def _print_breakdowns(console: Console, rows: list[sqlite3.Row], run_info: sqlite3.Row | None) -> None:
    if run_info is not None:
        rdict = dict(run_info)
        console.print(
            Panel(
                f"[cyan]Run ID:[/] #{rdict['run_id']}  |  "
                f"[green]Iran:[/] {rdict.get('iran_healthy_count', 0):,}  |  "
                f"[cyan]CleanCF:[/] {rdict.get('clean_cf_rescued_count', 0):,}  |  "
                f"[yellow]FinalMask:[/] {rdict.get('finalmask_rescued_count', 0):,}  |  "
                f"[magenta]Proxy:[/] {rdict.get('proxy_healthy_count', 0):,}  |  "
                f"[red]Failed:[/] {rdict.get('failed_count', 0):,}",
                title="[bold white]Proxy Scanner Database Report (v7)",
                border_style="cyan",
            )
        )

    if not rows:
        console.print("[yellow]No proxies matched your filter criteria.[/]")
        return

    country_stats: dict[str, list[float]] = {}
    proto_stats: dict[str, int] = {}
    route_stats: dict[str, int] = {}

    for r in rows:
        cc = (r["country_code"] or "UNK").upper()
        country_stats.setdefault(cc, []).append(float(r["ping_ms"]))
        proto = r["protocol"]
        proto_stats[proto] = proto_stats.get(proto, 0) + 1
        rt = r["scan_route"] or "Iran"
        route_stats[rt] = route_stats.get(rt, 0) + 1

    c_tbl = Table(title=f"Matched Proxies: {len(rows):,} | Top Countries", show_lines=False)
    c_tbl.add_column("Country", style="yellow")
    c_tbl.add_column("Count", justify="right", style="bold white")
    c_tbl.add_column("Min Ping (ms)", justify="right", style="green")
    c_tbl.add_column("Avg Ping (ms)", justify="right", style="cyan")
    for cc, pings in sorted(country_stats.items(), key=lambda kv: len(kv[1]), reverse=True)[:12]:
        c_tbl.add_row(cc, f"{len(pings):,}", f"{min(pings):.1f}", f"{sum(pings)/len(pings):.1f}")
    console.print(c_tbl)

    p_tbl = Table(title="Protocol & 5-Layer Route Distribution", show_lines=False)
    p_tbl.add_column("Category", style="cyan")
    p_tbl.add_column("Count", justify="right", style="bold white")
    for proto, cnt in sorted(proto_stats.items(), key=lambda kv: kv[1], reverse=True):
        p_tbl.add_row(proto, f"{cnt:,}")
    p_tbl.add_section()
    for rt, cnt in sorted(route_stats.items(), key=lambda kv: kv[1], reverse=True):
        p_tbl.add_row(f"[yellow]Route: {rt}[/]", f"{cnt:,}")
    console.print(p_tbl)

    top_tbl = Table(title="Top 15 Filtered Proxies", show_lines=False)
    top_tbl.add_column("#", justify="right", style="dim")
    top_tbl.add_column("Proto", style="cyan")
    top_tbl.add_column("Exit IPv4", style="green")
    top_tbl.add_column("CC", style="yellow")
    top_tbl.add_column("Ping", justify="right", style="bold green")
    top_tbl.add_column("KiB/s", justify="right", style="cyan")
    top_tbl.add_column("64KB", justify="center")
    top_tbl.add_column("Clean", justify="right")
    top_tbl.add_column("Route", justify="center")
    top_tbl.add_column("Remark", max_width=34)

    for idx, r in enumerate(rows[:15], start=1):
        spd = f"{r['speed_kbps']:.0f}" if r["speed_kbps"] is not None else "-"
        ds = (r["dpi_status"] or "").lower()
        if ds == "slow":
            dpi_s = "[yellow]SLOW[/]"
        elif ds == "unconfirmed_cut":
            dpi_s = "[yellow]UNK[/]"
        elif r["dpi_cut_passed"] is None:
            dpi_s = "-"
        else:
            dpi_s = "[green]OK[/]" if r["dpi_cut_passed"] else "[red]CUT[/]"
        cs_val = r["clean_score"]
        if cs_val is None:
            clean_s = "-"
        elif cs_val >= 75:
            clean_s = f"[bold green]{cs_val}[/]"
        elif cs_val >= 55:
            clean_s = f"[yellow]{cs_val}[/]"
        else:
            clean_s = f"[red]{cs_val}[/]"
        top_tbl.add_row(
            str(idx),
            r["protocol"],
            r["exit_ipv4"],
            r["country_code"] or "-",
            f"{r['ping_ms']:.1f}",
            spd,
            dpi_s,
            clean_s,
            r["scan_route"] or "Iran",
            format_remark_with_country(r["remark"], r["country_code"])[:34],
        )
    console.print(top_tbl)


def _print_error_tables(console: Console, conn: sqlite3.Connection, run_id: int | None) -> None:
    where = "WHERE run_id = ?" if run_id is not None else ""
    params = [run_id] if run_id is not None else []

    pe_cols = _table_columns(conn, "parse_errors")
    pe_cause_expr = "COALESCE(failure_cause, '') AS failure_cause" if "failure_cause" in pe_cols else "'' AS failure_cause"
    pe_rows = conn.execute(
        f"SELECT error_category, detected_protocol, {pe_cause_expr}, COUNT(*) AS cnt FROM parse_errors {where} GROUP BY error_category, detected_protocol, failure_cause ORDER BY cnt DESC LIMIT 20",
        params,
    ).fetchall()
    if pe_rows:
        t1 = Table(title="Parse Errors Breakdown (DB: parse_errors)")
        t1.add_column("Category", style="red")
        t1.add_column("Protocol", style="cyan")
        t1.add_column("Cause", style="yellow")
        t1.add_column("Count", justify="right", style="bold white")
        for r in pe_rows:
            t1.add_row(r["error_category"], r["detected_protocol"] or "-", r["failure_cause"] or "-", f"{r['cnt']:,}")
        console.print(t1)

    sf_cols = _table_columns(conn, "scan_failures")
    sf_route_expr = "COALESCE(scan_route, 'Iran') AS scan_route" if "scan_route" in sf_cols else "'Iran' AS scan_route"
    sf_cause_expr = "COALESCE(failure_cause, '') AS failure_cause" if "failure_cause" in sf_cols else "'' AS failure_cause"
    sf_rows = conn.execute(
        f"SELECT {sf_route_expr}, failure_stage, triage_reason, {sf_cause_expr}, COUNT(*) AS cnt FROM scan_failures {where} GROUP BY scan_route, failure_stage, triage_reason, failure_cause ORDER BY cnt DESC LIMIT 25",
        params,
    ).fetchall()
    if sf_rows:
        t2 = Table(title="Scan Failures Breakdown (DB: scan_failures)")
        t2.add_column("Route", style="magenta")
        t2.add_column("Stage", style="yellow")
        t2.add_column("Reason", style="red")
        t2.add_column("Failure Cause", style="white")
        t2.add_column("Count", justify="right", style="bold white")
        for r in sf_rows:
            t2.add_row(r["scan_route"], r["failure_stage"], r["triage_reason"] or "-", (r["failure_cause"] or "-")[:60], f"{r['cnt']:,}")
        console.print(t2)



def _export_failures_json(conn: sqlite3.Connection, run_id: int | None, out_path: Path, console: Console) -> None:
    where = "WHERE run_id = ?" if run_id is not None else ""
    params = [run_id] if run_id is not None else []
    rows = conn.execute(f"SELECT * FROM scan_failures {where} ORDER BY id ASC", params).fetchall()
    payload = [dict(r) for r in rows]
    _atomic_write_bytes(out_path, orjson.dumps(payload, option=orjson.OPT_INDENT_2))
    console.print(f"[yellow]Exported {len(payload):,} failed proxies with causes ->[/] [cyan]{out_path}[/]")


def _export_results(rows: list[sqlite3.Row], args: argparse.Namespace, console: Console) -> None:
    if not rows:
        return

    def _effective_uri_for_row(r: sqlite3.Row) -> str:
        if args.use_raw_uri:
            return r["raw_uri"]
        if r["working_uri"]:
            return r["working_uri"]
        enriched_rem = format_remark_with_country(r["remark"], r["country_code"])
        base_uri = r["revived_uri"] or r["raw_uri"]
        return apply_remark_to_uri(base_uri, enriched_rem)

    txt_payload = ("\n".join(_effective_uri_for_row(r) for r in rows) + "\n").encode("utf-8")
    _atomic_write_bytes(args.out_txt, txt_payload)

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    if args.json_format == "metadata":
        payload = [
            {
                "run_id": r["run_id"],
                "effective_uri": _effective_uri_for_row(r),
                "working_uri": r["working_uri"] or _effective_uri_for_row(r),
                "raw_uri": r["raw_uri"],
                "revived_uri": r["revived_uri"],
                "protocol": r["protocol"],
                "remark": format_remark_with_country(r["remark"], r["country_code"]),
                "country_name": r["country_name"] or get_country_full_name(r["country_code"]),
                "server_host": r["server_host"],
                "resolved_ip": r["resolved_ip"],
                "server_port": r["server_port"],
                "transport": r["transport"],
                "transport_layer": r["transport_layer"],
                "security": r["security"],
                "sni": r["sni"],
                "host_header": r["host_header"],
                "allow_insecure": bool(r["allow_insecure"]),
                "has_finalmask": bool(r["has_finalmask"]),
                "core_engine": r["core_engine"],
                "json_filename": r["json_filename"],
                "outbound_tag": r["outbound_tag"],
                "exit_ipv4": r["exit_ipv4"],
                "country_code": r["country_code"],
                "colo": r["colo"],
                "tcp_ms": r["tcp_ms"],
                "ping_ms": r["ping_ms"],
                "ping_type": r["ping_type"],
                "warm_ping_ms": r["warm_ping_ms"],
                "speed_kbps": r["speed_kbps"],
                "dpi_cut_passed": None if r["dpi_cut_passed"] is None else bool(r["dpi_cut_passed"]),
                "dpi_status": r["dpi_status"],
                "dpi_profile": r["dpi_profile"],
                "probe_source": r["probe_source"],
                "rescue_pass": r["rescue_pass"],
                "is_cloudflare": bool(r["is_cloudflare"]),
                "is_cdn": bool(r["is_cdn"]),
                "cdn_type": r["cdn_type"] or ("Cloudflare" if r["is_cloudflare"] else "Direct"),
                "scan_route": r["scan_route"],
                "clean_score": r["clean_score"],
                "clean_grade": r["clean_grade"],
                "fraud_score": r["fraud_score"],
                "is_clean_residential": None if r["is_clean_residential"] is None else bool(r["is_clean_residential"]),
                "ip_providers_checked": r["ip_providers_checked"],
                "ip_consensus_summary": r["ip_consensus_summary"],
                "ip_risk_flags": r["ip_risk_flags"],
                "iran_failure_reason": r["iran_failure_reason"],
                "scanned_at": r["scanned_at"],
            }
            for r in rows
        ]
        _atomic_write_bytes(args.out_json, orjson.dumps(payload, option=orjson.OPT_INDENT_2))
    else:
        xray_outbounds: list[dict] = []
        singbox_outbounds: list[dict] = []
        for r in rows:
            engine = CoreEngine.SINGBOX if r["core_engine"] == "singbox" else CoreEngine.XRAY
            uri = _effective_uri_for_row(r)
            try:
                _, ob = parse_uri(uri, json_filename=r["json_filename"], enable_dual_core=True, force_core=engine)
                if engine == CoreEngine.XRAY:
                    xray_outbounds.append(ob)
                else:
                    singbox_outbounds.append(ob)
            except Exception:
                continue
        _atomic_write_bytes(
            args.out_json,
            orjson.dumps({"xray_outbounds": xray_outbounds, "singbox_outbounds": singbox_outbounds}, option=orjson.OPT_INDENT_2),
        )

    console.print(
        f"\n[bold green]Exported {len(rows):,} proxies:[/]\n"
        f"  • TXT : [cyan]{args.out_txt}[/]\n"
        f"  • JSON: [cyan]{args.out_json}[/] (format={args.json_format})"
    )


def main() -> None:
    _ensure_utf8_console()
    args = _parse_args()
    console = Console()

    if not args.db.exists():
        console.print(f"[bold red]Database not found:[/] {args.db}")
        sys.exit(1)

    # رفع BUG-V31-04: استفاده از as_uri() جهت ایمنی مسیرهای دارای # یا ? یا فاصله روی ویندوز
    db_uri = args.db.resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(db_uri, uri=True, timeout=15.0)
    except sqlite3.OperationalError:
        conn = sqlite3.connect(db_uri + "&immutable=1", uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        run_id = _resolve_target_run(conn, args)
        run_info = (
            conn.execute("SELECT * FROM scan_runs WHERE run_id = ?", (run_id,)).fetchone()
            if run_id is not None
            else None
        )
        hp_cols = _table_columns(conn, "healthy_proxies")
        sql, params = _build_query(args, run_id, hp_cols=hp_cols)
        rows = conn.execute(sql, params).fetchall()

        if args.unique_ip:
            # رفع M-3: مقادیر نگهبان (بدون IP تاییدشده) نباید با یکدیگر یکتاسازی و حذف شوند
            _SENTINEL_IPS = {"", "204_ok_ip_blocked", "ipv6_only_exit"}
            deduped: list[sqlite3.Row] = []
            seen_ips: set[str] = set()
            for r in rows:
                ip = (r["exit_ipv4"] or "").strip()
                if ip not in _SENTINEL_IPS:
                    if ip in seen_ips:
                        continue
                    seen_ips.add(ip)
                deduped.append(r)
            rows = deduped

        if args.limit and args.limit > 0:
            rows = rows[: args.limit]

        _print_breakdowns(console, rows, run_info)
        if args.show_errors:
            _print_error_tables(console, conn, run_id)
        if not args.no_export:
            _export_results(rows, args, console)
        if args.export_failures_json is not None:
            _export_failures_json(conn, run_id, args.export_failures_json, console)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
