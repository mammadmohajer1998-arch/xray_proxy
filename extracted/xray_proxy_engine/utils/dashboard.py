from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table

from config import ENGINE_VERSION
from models.schemas import HealthyProxyRecord, ScanRoute, ScanRunStats


class Dashboard:
    """رابط ترمینال زنده نسخه v7 با Rich برای رصد قیف ۵ لایه‌ای ضد‌فیلترینگ ایران."""

    def __init__(self) -> None:
        self.console = Console()

    def print_banner(
        self,
        input_file: str,
        json_file: str,
        db_file: str,
        xray_ver: str,
        singbox_ver: str,
        dns_mode: str = "doh",
        upstream_label: str = "Disabled (Iran Direct Only)",
        auto_tune_label: str = "",
        live_json_dir: str = "",
        platform_label: str = "",
    ) -> None:
        extra_lines = ""
        if platform_label:
            extra_lines += f"\n[bold green]Platform:[/] {platform_label}"
        if auto_tune_label:
            extra_lines += f"\n[bold cyan]Auto-Tuner:[/] {auto_tune_label}"
        if live_json_dir:
            extra_lines += f"\n[bold green]Live Single-Proxy JSON Dir:[/] {live_json_dir}"
        body = (
            f"[bold cyan]Input File:[/] {input_file}\n"
            f"[bold cyan]Unified JSON:[/] {json_file}\n"
            f"[bold cyan]SQLite (WAL):[/] {db_file}\n"
            f"[bold green]Xray Core:[/] {xray_ver}\n"
            f"[bold magenta]sing-box Core:[/] {singbox_ver}\n"
            f"[bold yellow]DNS Resolver:[/] {dns_mode.upper()}  |  [bold yellow]Upstream Chain:[/] {upstream_label}"
            f"{extra_lines}"
        )
        self.console.print(
            Panel(
                body,
                title=f"[bold white]Dual-Core Xray Proxy Engine {ENGINE_VERSION} (Layered Pipeline Architecture + Resumable Stages + Unified Auto-Tuner)",
                border_style="cyan",
            )
        )

    def print_live_healthy(self, rec: HealthyProxyRecord, json_path: Path | None = None) -> None:
        """نمایش لحظه‌ای هر پراکسی سالم در ترمینال حین اسکن همراه با مسیر فایل JSON آماده Import."""
        route_color = {
            "Iran": "green",
            "Iran-CleanCF": "cyan",
            "Iran-Fragment": "yellow",
            "Iran-Noise": "yellow",
            "Proxy": "magenta",
        }.get(rec.scan_route, "white")
        cc = rec.country_code or "--"
        eff_uri = rec.working_uri or rec.revived_uri or rec.raw_uri
        uri_disp = eff_uri if len(eff_uri) <= 96 else (eff_uri[:93] + "...")
        score_part = ""
        if rec.clean_score is not None:
            sc_color = "bold green" if rec.clean_score >= 75 else ("yellow" if rec.clean_score >= 55 else "red")
            score_part = f" | [{sc_color}]Clean={rec.clean_score}/100({rec.clean_grade})[/]"
        json_part = f" | [dim]JSON:[/] [cyan]{json_path.name}[/]" if json_path is not None else ""
        cdn_badge = f"[cyan]CDN:{rec.cdn_type}[/]" if (rec.is_cdn and rec.cdn_type and rec.cdn_type != "Direct") else "[dim]Direct[/]"
        self.console.print(
            f"[bold green][ALIVE][/] [{route_color}]{rec.scan_route}[/] | {cdn_badge} | "
            f"[yellow]{cc}[/] | [cyan]{rec.protocol}[/]({rec.core_engine}) | "
            f"[bold]{rec.ping_ms:.0f}ms[/] | {rec.exit_ipv4}{score_part}{json_part}\n"
            f"  [dim]↳[/] {uri_disp}",
            highlight=False,
        )

    def print_autotune_event(self, ev: object) -> None:
        """گزارش لحظه‌ای وضعیت و اعداد فعلی پارامترهای تنظیم‌شده توسط AutoTuner."""
        action = str(getattr(ev, "action", "hold"))
        reason = str(getattr(ev, "reason", ""))
        snap = getattr(ev, "snapshot", None)
        p = getattr(ev, "params", None)
        if snap is None or p is None:
            return
        err_pct = float(getattr(ev, "error_rate_pct", 0.0) or 0.0)
        lag_ms = float(getattr(ev, "loop_lag_ms", 0.0) or 0.0)
        net_valid = bool(getattr(snap, "net_valid", True))
        net_txt = (
            (f"{snap.net_kbps / 1024.0:.2f}MB/s" if snap.net_kbps >= 1024.0 else f"{snap.net_kbps:.0f}KB/s")
            if net_valid
            else "SELinux-N/A"
        )
        style = {
            "up": "bold green",
            "down": "bold yellow",
            "rollback": "bold red",
            "hold": "dim cyan",
        }.get(action, "cyan")
        sym = {"up": "↑", "down": "↓", "rollback": "⇊ ROLLBACK", "hold": "•"}.get(action, "•")
        pps = float(getattr(ev, "throughput_pps", 0.0) or 0.0)
        lat_ms = float(getattr(ev, "latency_ms", 0.0) or 0.0)
        rate_part = f" rate={pps:.0f}p/s" if pps >= 1.0 else ""
        lat_part = f" lat={lat_ms:.0f}ms" if lat_ms >= 1.0 else ""
        self.console.print(
            f"[{style}][AutoTuner {sym} {reason}][/] "
            f"CPU={snap.cpu_pct:.0f}% RAM={snap.ram_pct:.0f}%({snap.ram_avail_mb:.0f}MB free) "
            + (f"NIC={net_txt}({snap.net_util_pct:.0f}%)" if net_valid else f"NIC={net_txt}")
            + f" lag={lag_ms:.0f}ms err={err_pct:.1f}%{rate_part}{lat_part} "
            + f"-> [bold]conc={p.probe_concurrency} xray={p.xray_instances} sb={p.singbox_instances} "
            f"tcp={p.tcp_concurrency} batch={p.batch_size}[/]",
            highlight=False,
        )

    def create_progress(self) -> Progress:
        return Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=32),
            TaskProgressColumn(),
            MofNCompleteColumn(),
            TextColumn("• [green]{task.fields[info]}"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=self.console,
            refresh_per_second=6,
        )

    def print_final_summary(
        self,
        stats: ScanRunStats,
        elapsed_sec: float,
        top_healthy: list[HealthyProxyRecord],
    ) -> None:
        total_healthy = (
            stats.iran_healthy_count
            + stats.clean_cf_rescued_count
            + stats.finalmask_rescued_count
            + stats.proxy_healthy_count
        )

        funnel = Table(title=f"Scan Run #{stats.run_id} Summary ({elapsed_sec:.1f}s)", show_lines=False)
        funnel.add_column("Stage / Metric", style="cyan", no_wrap=True)
        funnel.add_column("Count", justify="right", style="bold white")
        funnel.add_column("Notes", style="dim")

        funnel.add_row("1. Raw Input Lines", f"{stats.total_lines:,}", "UTF-8 / Base64 normalized")
        funnel.add_row("   Parse Errors (DB: parse_errors)", f"{stats.parse_error_count:,}", "Saved with line number & cause")
        funnel.add_row("   Canonical Duplicates Removed", f"{stats.duplicate_count:,}", "Identity SHA-256 without remark")
        funnel.add_row("   Unique Valid -> Single JSON", f"{stats.unique_valid:,}", "Exported to all_proxies.json")
        if stats.resumed_skipped:
            funnel.add_row("   Skipped by --resume", f"{stats.resumed_skipped:,}", "Already scanned in SQLite")
        funnel.add_row(
            "2. DNS Passed (DoH + TTL Cache)",
            f"{stats.dns_passed:,}",
            f"SQLite cache hits: {stats.dns_cache_hits:,}",
        )
        funnel.add_row(
            "3. TCP Passed (+ UDP Bypassed)",
            f"{stats.tcp_passed:,}",
            f"UDP bypassed: {stats.udp_bypassed:,} | /24 quarantined: {stats.subnet_quarantined_count:,}",
        )
        funnel.add_row(
            "L1. Healthy Route = 'Iran'",
            f"[bold green]{stats.iran_healthy_count:,}[/]",
            f"Pass1={stats.healthy_pass1:,}, Rescued={stats.rescued_count:,}",
        )
        if stats.clean_cf_rescued_count:
            funnel.add_row(
                "L2. Revived Route = 'Iran-CleanCF'",
                f"[bold cyan]{stats.clean_cf_rescued_count:,}[/]",
                "Revived with clean Cloudflare IP (revived_uri saved)",
            )
        if stats.finalmask_rescued_count:
            funnel.add_row(
                "L3. Rescued Route = 'Iran-Fragment/Noise'",
                f"[bold yellow]{stats.finalmask_rescued_count:,}[/]",
                "Bypassed Iran DPI via FinalMask TCP/UDP",
            )
        if stats.proxy_healthy_count:
            funnel.add_row(
                "L5. Healthy Route = 'Proxy'",
                f"[bold magenta]{stats.proxy_healthy_count:,}[/]",
                "Filtered on Iran, alive via dialerProxy/detour",
            )
        if stats.stuck_batches_rescued:
            funnel.add_row("   Stuck Batches Watchdog", f"[yellow]{stats.stuck_batches_rescued:,}[/]", "Auto-killed hung transport & rescued unfinished")
        funnel.add_row("Failed Proxies (DB: scan_failures)", f"[bold red]{stats.final_failed_count:,}[/]", "Saved with exact failure_cause & metadata")
        if stats.ip_quality_analyzed_count or stats.clean_residential_count:
            funnel.add_row(
                "   Clean Residential IPs (0-100)",
                f"[bold cyan]{stats.clean_residential_count:,}[/]",
                f"Analyzed={stats.ip_quality_analyzed_count:,} | saved -> clean_residential.txt",
            )
        funnel.add_row("TOTAL HEALTHY PROXIES", f"[bold green]{total_healthy:,}[/]", "SQLite (healthy_proxies + proxy_scan_overview)")
        self.console.print()
        self.console.print(funnel)

        if top_healthy:
            route_order = {
                ScanRoute.IRAN.value: 0,
                ScanRoute.IRAN_CLEAN_CF.value: 1,
                ScanRoute.IRAN_FRAGMENT.value: 2,
                ScanRoute.IRAN_NOISE.value: 3,
                ScanRoute.PROXY.value: 4,
            }
            top_sorted = sorted(top_healthy, key=lambda r: (route_order.get(r.scan_route, 9), r.ping_ms))[:10]
            top_tbl = Table(title="Top 10 Fastest Healthy Proxies", show_lines=False)
            top_tbl.add_column("#", justify="right", style="dim")
            top_tbl.add_column("Proto", style="cyan")
            top_tbl.add_column("Core", style="magenta")
            top_tbl.add_column("Exit IPv4", style="green")
            top_tbl.add_column("CC", style="yellow")
            top_tbl.add_column("Ping", justify="right", style="bold green")
            top_tbl.add_column("Route", justify="center")
            top_tbl.add_column("CDN", justify="center")
            top_tbl.add_column("Pass", justify="center")
            top_tbl.add_column("Remark", max_width=36)

            for i, rec in enumerate(top_sorted, start=1):
                color = {
                    "Iran": "green",
                    "Iran-CleanCF": "cyan",
                    "Iran-Fragment": "yellow",
                    "Iran-Noise": "yellow",
                    "Proxy": "magenta",
                }.get(rec.scan_route, "white")
                top_tbl.add_row(
                    str(i),
                    rec.protocol,
                    rec.core_engine,
                    rec.exit_ipv4,
                    rec.country_code or "-",
                    f"{rec.ping_ms:.1f}",
                    f"[{color}]{rec.scan_route}[/]",
                    f"[cyan]{rec.cdn_type}[/]" if rec.is_cdn else "[dim]Direct[/]",
                    "P1" if rec.rescue_pass == 0 else f"R{rec.rescue_pass}",
                    rec.remark[:36] if rec.remark else "-",
                )
            self.console.print(top_tbl)

    def print_subscription_summary(self, summary: object, max_rows: int = 20) -> None:
        """نمایش جدول فشرده وضعیت دانلود لینک‌های ساب (لینک‌های ناموفق + پربارترین لینک‌های موفق)."""
        items = getattr(summary, "items", None) or []
        if not items:
            return
        tbl = Table(
            title=(
                f"Subscriptions Fetch Summary: "
                f"{getattr(summary, 'succeeded_urls', 0):,}/{getattr(summary, 'total_urls', 0):,} OK | "
                f"Extracted={len(getattr(summary, 'extracted_lines', [])):,} proxies"
            ),
            show_lines=False,
        )
        tbl.add_column("#", justify="right", style="dim")
        tbl.add_column("Status", justify="center")
        tbl.add_column("Proxies", justify="right", style="bold white")
        tbl.add_column("Time", justify="right", style="cyan")
        tbl.add_column("Subscription URL", max_width=64)

        ok_items = [it for it in items if it.ok]
        fail_items = [it for it in items if not it.ok]
        ok_items.sort(key=lambda it: it.proxy_count, reverse=True)
        display_items = ok_items[: max(1, max_rows - min(len(fail_items), max_rows // 2))] + fail_items[: max(1, max_rows // 2)]
        display_items = display_items[:max_rows]

        for idx, it in enumerate(display_items, start=1):
            st_txt = "[bold green]OK[/]" if it.ok else f"[bold red]{it.status}[/]"
            url_disp = it.url if len(it.url) <= 64 else (it.url[:61] + "...")
            tbl.add_row(str(idx), st_txt, f"{it.proxy_count:,}", f"{it.elapsed_ms:.0f}ms", url_disp)

        if len(items) > len(display_items):
            tbl.add_row("...", "[dim]+more[/]", "-", "-", f"{len(items) - len(display_items):,} additional URL(s) omitted")
        self.console.print(tbl)
