from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from config import AppConfig
from cores.base_runner import CoreRunnerBase
from cores.batch_builder import prepare_outbound_for_runtime
from cores.singbox_runner import SingBoxRunner
from cores.xray_runner import XrayRunner
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, TransportLayer, TriageClass
from parsers.registry import parse_uri
from scanner.ip_prober import IpProber, _make_basic_auth_header
from storage.multi_exporter import MultiFormatExporter
from storage.sqlite_manager import SQLiteManager
from utils.async_helpers import gather_or_cancel
from utils.io_helpers import atomic_write_lines
from utils.port_pool import PortPool, PortPoolExhausted
from utils.upstream import UPSTREAM_OUTBOUND_TAG, UpstreamProxy


@dataclass(slots=True)
class RecheckReport:
    """گزارش بازتست فوق‌سریع فقط-سالم‌ها (Keep-Alive Pool)."""

    source: str = "sqlite"            # sqlite | verified_txt | empty
    total_candidates: int = 0
    alive_count: int = 0
    dead_count: int = 0
    clean_alive_count: int = 0
    kyc_alive_count: int = 0
    avg_ping_ms: float | None = None
    fastest_ms: float | None = None
    elapsed_sec: float = 0.0
    alive_records: list[HealthyProxyRecord] = field(default_factory=list)
    export_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # در پاسخ JSON خلاصه، فقط ۲۰ نود برتر به‌عنوان پیش‌نمایش ارسال می‌شوند
        d["alive_records"] = [
            {
                "canonical_hash": h.canonical_hash,
                "uri": h.working_uri or h.revived_uri or h.raw_uri,
                "protocol": h.protocol,
                "country_code": h.country_code,
                "ping_ms": h.ping_ms,
                "exit_ipv4": h.exit_ipv4,
                "clean_score": h.clean_score,
                "is_clean_residential": h.is_clean_residential,
                "kyc_score": h.kyc_score,
                "kyc_grade": h.kyc_grade,
                "scan_route": h.scan_route,
                "remark": h.remark,
            }
            for h in self.alive_records[:100]
        ]
        return d


async def load_existing_healthy_pool(
    config: AppConfig,
    *,
    max_nodes: int = 500,
) -> tuple[list[HealthyProxyRecord], str]:
    """
    بارگذاری لیست پراکسی‌های سالم قبلی از آخرین اجرای SQLite (با Fallback به output/verified.txt):
    - تمام متادیتای قبلی (clean_score، is_clean_residential، kyc_score، kyc_grade، site_unlocks، nat_type) حفظ می‌شود.
    """
    records: list[HealthyProxyRecord] = []
    source = "empty"

    if config.db_path.is_file():
        db = SQLiteManager(config)
        await db.initialize()
        try:
            conn = db._require_conn()
            row = await (await conn.execute("SELECT MAX(run_id) FROM healthy_proxies")).fetchone()
            if row and row[0]:
                loaded = await db.load_healthy_records_for_run(int(row[0]))
                # حذف مواردی که قبلاً dpi_cut خورده‌اند
                records = [h for h in loaded if h.dpi_cut_passed is not False and h.dpi_status != "dpi_cut"]
                if records:
                    source = "sqlite"
        except Exception:
            records = []
        finally:
            await db.close()

    if not records:
        ver_path = config.verified_working_txt
        clean_set: set[str] = set()
        if config.clean_residential_txt.is_file():
            try:
                clean_set = {
                    ln.strip()
                    for ln in config.clean_residential_txt.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                }
            except OSError:
                clean_set = set()
        if ver_path.is_file():
            try:
                lines = [
                    ln.strip()
                    for ln in ver_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                ]
                for ln in dict.fromkeys(lines):
                    try:
                        rec_p, _ = parse_uri(ln, json_filename="recheck", enable_dual_core=config.enable_dual_core)
                    except Exception:
                        continue
                    is_cl = ln in clean_set
                    records.append(
                        HealthyProxyRecord(
                            canonical_hash=rec_p.canonical_hash,
                            raw_uri=ln,
                            working_uri=ln,
                            protocol=rec_p.protocol,
                            remark=rec_p.remark,
                            server_host=rec_p.server_host,
                            resolved_ip=rec_p.server_host,
                            server_port=rec_p.server_port,
                            transport=rec_p.transport,
                            security=rec_p.security,
                            allow_insecure=rec_p.allow_insecure,
                            core_engine=rec_p.core_engine.value,
                            json_filename="recheck",
                            outbound_tag=rec_p.outbound_tag,
                            exit_ipv4="",
                            country_code="",
                            colo="",
                            tcp_ms=None,
                            ping_ms=9999.0,
                            warm_ping_ms=None,
                            probe_source="verified_txt",
                            rescue_pass=0,
                            clean_score=80 if is_cl else None,
                            clean_grade="Clean" if is_cl else "",
                            is_clean_residential=True if is_cl else None,
                        )
                    )
                if records:
                    source = "verified_txt"
            except OSError:
                pass

    # اولویت‌بندی نودهای تمیز، KYC و سریع‌تر
    records.sort(
        key=lambda h: (
            0 if (h.kyc_score is not None and h.kyc_score >= 85) else 1,
            0 if h.is_clean_residential else 1,
            -(h.clean_score or 0),
            h.ping_ms,
        )
    )
    # حذف تکراری با canonical_hash
    deduped: list[HealthyProxyRecord] = []
    seen_h: set[str] = set()
    for r in records:
        if r.canonical_hash not in seen_h:
            seen_h.add(r.canonical_hash)
            deduped.append(r)
        if len(deduped) >= max(1, int(max_nodes)):
            break
    return deduped, source


async def run_keepalive_recheck(
    config: AppConfig,
    *,
    max_nodes: int = 500,
    timeout_sec: float = 5.0,
    batch_size: int = 12,
    max_instances: int = 6,
    upstream: UpstreamProxy | None = None,
    xray_runner: CoreRunnerBase | None = None,
    singbox_runner: CoreRunnerBase | None = None,
    progress_callback: Callable[[int, int, int], None] | None = None,
) -> RecheckReport:
    """
    موتور نگهبان فوق‌سریع فقط-سالم‌ها (--recheck-healthy):
    - به‌جای اسکن مجدد ده‌ها هزار لینک خراب، فقط استخر سالم قبلی را در چند ثانیه بازتست می‌کند.
    - نودهای مرده را حذف کرده و خروجی‌های `verified.txt`، `clean_residential.txt`، `kyc_bank_ready.txt`
      و کل پوشه `exports/` (Clash / sing-box / Base64 / کشور / پروتکل) را بلافاصله به‌روزرسانی می‌کند.
    """
    t0 = time.perf_counter()
    candidates, source = await load_existing_healthy_pool(config, max_nodes=max_nodes)
    report = RecheckReport(source=source, total_candidates=len(candidates))
    if not candidates:
        report.elapsed_sec = round(time.perf_counter() - t0, 2)
        return report

    xr = xray_runner or XrayRunner(config)
    sb = singbox_runner or SingBoxRunner(config)
    xr_ok = xr.is_available()
    sb_ok = sb.is_available()
    if not xr_ok and not sb_ok:
        raise RuntimeError(f"No core binary available for Keep-Alive recheck (missing {config.xray_bin})")

    # پارس به زوج (HealthyProxyRecord, ProxyRecord, Outbound) و تفکیک بر اساس هسته
    xr_entries: list[tuple[HealthyProxyRecord, ProxyRecord, dict[str, Any]]] = []
    sb_entries: list[tuple[HealthyProxyRecord, ProxyRecord, dict[str, Any]]] = []
    up_tag = UPSTREAM_OUTBOUND_TAG if upstream is not None else None

    for h in candidates:
        uri = h.working_uri or h.revived_uri or h.raw_uri
        if not uri:
            continue
        try:
            rec_p, base_ob = parse_uri(uri, json_filename="recheck", enable_dual_core=sb_ok)
            if rec_p.core_engine == CoreEngine.SINGBOX and not sb_ok:
                rec_p, base_ob = parse_uri(uri, json_filename="recheck", enable_dual_core=False, force_core=CoreEngine.XRAY)
            if rec_p.core_engine == CoreEngine.XRAY and not xr_ok:
                continue
            prep = prepare_outbound_for_runtime(rec_p, base_ob, upstream_tag=up_tag, inplace=True)
            if rec_p.core_engine == CoreEngine.SINGBOX:
                sb_entries.append((h, rec_p, prep))
            else:
                xr_entries.append((h, rec_p, prep))
        except Exception:
            continue

    total_to_probe = len(xr_entries) + len(sb_entries)
    report.total_candidates = total_to_probe
    if total_to_probe == 0:
        report.elapsed_sec = round(time.perf_counter() - t0, 2)
        return report

    port_pool = PortPool(config.core_port_range_start, config.core_port_range_end, cooldown_sec=2.0)
    prober = IpProber(config)
    alive_list: list[HealthyProxyRecord] = []
    done_cnt = 0
    sem = asyncio.Semaphore(max(1, min(16, int(max_instances))))

    async def _run_batch(
        runner: CoreRunnerBase,
        chunk: list[tuple[HealthyProxyRecord, ProxyRecord, dict[str, Any]]],
    ) -> None:
        nonlocal done_cnt
        items = [(rec_p, ob) for _, rec_p, ob in chunk]
        by_hash = {rec_p.canonical_hash: h for h, rec_p, _ in chunk}
        async with sem:
            try:
                lease_cm = port_pool.lease()
                port_lease = await lease_cm.__aenter__()
            except PortPoolExhausted:
                done_cnt += len(chunk)
                return

            handle = None
            pw = secrets.token_hex(6)
            has_udp = any(rp.transport_layer == TransportLayer.UDP for rp, _ in items)
            try:
                handle = await runner.start_batch(
                    items,
                    port_lease.port,
                    pw,
                    has_udp,
                    upstream=upstream,
                    doh_servers=config.doh_endpoints,
                )

                async def _probe_one(rec_p: ProxyRecord) -> None:
                    nonlocal done_cnt
                    auth_h = _make_basic_auth_header(rec_p.outbound_tag, handle.auth_password)
                    out = await prober.probe_proxy(
                        port=handle.port,
                        username=rec_p.outbound_tag,
                        password=handle.auth_password,
                        record=rec_p,
                        timeout_sec=timeout_sec,
                        is_chained=(upstream is not None),
                        auth_header=auth_h,
                    )
                    if out.triage == TriageClass.ALIVE:
                        h_orig = by_hash[rec_p.canonical_hash]
                        h_orig.ping_ms = out.ping_ms
                        if out.exit_ipv4 and out.exit_ipv4 != "204_ok_ip_blocked":
                            h_orig.exit_ipv4 = out.exit_ipv4
                        if out.country_code:
                            h_orig.country_code = out.country_code
                        alive_list.append(h_orig)
                    done_cnt += 1
                    if progress_callback is not None:
                        progress_callback(done_cnt, total_to_probe, len(alive_list))

                await asyncio.gather(*(_probe_one(rp) for rp, _ in items), return_exceptions=True)
            except Exception:
                done_cnt = min(total_to_probe, done_cnt + len(chunk))
                if progress_callback is not None:
                    progress_callback(done_cnt, total_to_probe, len(alive_list))
            finally:
                try:
                    if handle is not None:
                        try:
                            await runner.stop_instance(handle)
                        except Exception:
                            pass
                finally:
                    await lease_cm.__aexit__(None, None, None)

    bsize = max(1, min(30, int(batch_size)))
    tasks = [
        *(asyncio.create_task(_run_batch(xr, xr_entries[i : i + bsize])) for i in range(0, len(xr_entries), bsize)),
        *(asyncio.create_task(_run_batch(sb, sb_entries[i : i + bsize])) for i in range(0, len(sb_entries), bsize)),
    ]
    try:
        if tasks:
            await gather_or_cancel(tasks)
    finally:
        if singbox_runner is None and hasattr(sb, "cleanup"):
            try:
                sb.cleanup()
            except Exception:
                pass

    alive_list.sort(key=lambda h: (0 if h.is_clean_residential else 1, -(h.clean_score or 0), h.ping_ms))
    report.alive_records = alive_list
    report.alive_count = len(alive_list)
    report.dead_count = max(0, total_to_probe - len(alive_list))

    pings = [h.ping_ms for h in alive_list if h.ping_ms > 0 and h.ping_ms < 9000.0]
    if pings:
        report.avg_ping_ms = round(sum(pings) / len(pings), 1)
        report.fastest_ms = round(min(pings), 1)

    from utils.relay_and_reliability import annotate_relay_records
    annotate_relay_records(alive_list)
    if config.db_path.is_file() and candidates:
        db_rel = SQLiteManager(config)
        await db_rel.initialize()
        try:
            alive_hashes = {h.canonical_hash for h in alive_list}
            obs: list[tuple[HealthyProxyRecord, bool]] = [(h, True) for h in alive_list]
            for prev in candidates:
                if prev.canonical_hash not in alive_hashes:
                    obs.append((prev, False))
            await db_rel.record_node_reliability_bulk(obs)
        except Exception:
            pass
        finally:
            await db_rel.close()

    # به‌روزرسانی خروجی‌های اصلی و چندفرمتی (فقط اگر حداقل ۱ نود زنده پیدا شده باشد یا در حالت بازتست خالی)
    ver_uris = list(dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in alive_list if (h.working_uri or h.revived_uri or h.raw_uri)))
    clean_recs = [
        h
        for h in alive_list
        if h.clean_score is not None and h.clean_score >= config.ip_quality_min_clean_score and bool(h.is_clean_residential)
    ]
    clean_uris = list(dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in clean_recs if (h.working_uri or h.revived_uri or h.raw_uri)))
    kyc_recs = [h for h in alive_list if h.kyc_score is not None and h.kyc_score >= 85 and h.kyc_grade == "Bank-Ready"]
    kyc_uris = list(dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in kyc_recs if (h.working_uri or h.revived_uri or h.raw_uri)))

    report.clean_alive_count = len(clean_uris)
    report.kyc_alive_count = len(kyc_uris)

    config.output_dir.mkdir(parents=True, exist_ok=True)
    if ver_uris:
        atomic_write_lines(config.verified_working_txt, ver_uris, preserve_nonempty_if_empty=False)
        # وقتی اینترنت برقرار است (ver_uris غیرخالی) اما نودهای Clean یا Bank-Ready قبلی مرده‌اند، فایل‌های قدیمی پاک‌سازی می‌شوند
        if clean_uris:
            atomic_write_lines(config.clean_residential_txt, clean_uris, preserve_nonempty_if_empty=False)
        elif config.clean_residential_txt.exists():
            config.clean_residential_txt.unlink(missing_ok=True)
        if kyc_uris:
            atomic_write_lines(config.kyc_bank_ready_txt, kyc_uris, preserve_nonempty_if_empty=False)
        elif config.kyc_bank_ready_txt.exists():
            config.kyc_bank_ready_txt.unlink(missing_ok=True)

    if config.enable_multi_export and alive_list:
        exporter = MultiFormatExporter(config.output_dir)
        report.export_summary = exporter.export_all(
            alive_list,
            min_clean_score=config.ip_quality_min_clean_score,
            routing_mode=getattr(config, "export_routing_mode", "iran-smart"),
            block_ads=getattr(config, "export_block_ads", True),
        )

    report.elapsed_sec = round(time.perf_counter() - t0, 2)
    return report
