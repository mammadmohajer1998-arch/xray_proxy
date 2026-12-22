from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from config import AppConfig
from cores.cert_pinner import fetch_peer_cert_sha256_with_attempts
from cores.singbox_runner import SingBoxRunner
from models.schemas import (
    CoreEngine,
    FailureStage,
    HealthyProxyRecord,
    ProxyRecord,
    ScanFailureRecord,
    ScanRoute,
    TransportLayer,
    build_failure_record,
)
from parsers.registry import parse_uri
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner, SpeedCheckResult
from storage.sqlite_manager import SQLiteManager
from utils.async_helpers import gather_or_cancel
from utils.cdn_detector import is_cloudflare_clean_ip_eligible
from utils.cf_cleaner import CleanCfEndpoint, build_revived_uri
from utils.isp_tuner import DpiProfile
from utils.upstream import UpstreamProxy

_CF_REVIVABLE_PROTOCOLS = frozenset({"vless", "vmess", "trojan"})
_CF_REVIVABLE_TRANSPORTS = frozenset({"ws", "grpc", "xhttp", "httpupgrade"})


@dataclass(slots=True)
class RescueSummary:
    rescued_healthy: list[HealthyProxyRecord] = field(default_factory=list)
    rescued_sources: list[ProxyRecord] = field(default_factory=list)
    failed_sources: list[ProxyRecord] = field(default_factory=list)
    failed_records: list[ScanFailureRecord] = field(default_factory=list)
    rescued_from_timeout: int = 0
    rescued_from_cert: int = 0
    rescued_from_clean_cf: int = 0
    rescued_from_finalmask: int = 0
    finalmask_ready_by_hash: dict[str, dict] = field(default_factory=dict)
    post_check_result: SpeedCheckResult = field(default_factory=SpeedCheckResult)
    post_checked_hashes: set[str] = field(default_factory=set)
    db_write_errors: int = 0

    def merge_batch_output(self, out: object, *, include_failures: bool = True, include_finalmask: bool = False) -> int:
        """ادغام تمیز و یکپارچه خروجی BatchScanOutput در RescueSummary (حذف کد تکراری)."""
        healthy = getattr(out, "healthy_records", ())
        self.rescued_healthy.extend(healthy)
        self.rescued_sources.extend(getattr(out, "healthy_source_proxies", ()))
        if include_failures:
            self.failed_sources.extend(getattr(out, "failed_source_proxies", ()))
            self.failed_records.extend(getattr(out, "hard_failures", ()))
        if include_finalmask:
            self.finalmask_ready_by_hash.update(getattr(out, "finalmask_ready_by_hash", {}))
        self.post_check_result.merge(getattr(out, "post_check_result", SpeedCheckResult()))
        self.db_write_errors += int(getattr(out, "db_write_errors", 0))
        self.post_checked_hashes.update(getattr(out, "post_checked_hashes", ()))
        return len(healthy)




async def _pin_certs_deduplicated(
    records: list[ProxyRecord],
    *,
    concurrency: int = 80,
    timeout: float = 4.5,
    retries: int = 1,
) -> tuple[dict[str, str], dict[str, int]]:
    """
    پین گواهی TLS با یکتاسازی بر اساس کلید (target_ip, port, sni) (v81):
    اگر ۳۰ پراکسی روی یک IP:Port+SNI مشترک باشند، هندشیک TLS فقط ۱ بار انجام شده
    و SHA-256 به همه آن‌ها منتسب می‌شود (۵x تا ۲۰x سریع‌تر با خروجی ۱۰۰٪ یکسان).
    """
    groups: dict[tuple[str, int, str], list[ProxyRecord]] = {}
    for rec in records:
        target = (rec.resolved_ip or rec.server_host or "").strip()
        sni = (rec.sni or rec.server_host or "").strip()
        key = (target, int(rec.server_port), sni.lower())
        groups.setdefault(key, []).append(rec)

    pinned: dict[str, str] = {}
    attempts_map: dict[str, int] = {}
    if not groups:
        return pinned, attempts_map

    sem = asyncio.Semaphore(max(1, int(concurrency)))

    async def _pin_group(grp_recs: list[ProxyRecord]) -> None:
        rep = grp_recs[0]
        target = rep.resolved_ip or rep.server_host
        sni = rep.sni or rep.server_host
        async with sem:
            sha, tries_used = await fetch_peer_cert_sha256_with_attempts(
                target, rep.server_port, sni, timeout=timeout, retries=retries
            )
        for r in grp_recs:
            attempts_map[r.canonical_hash] = tries_used
            if sha:
                pinned[r.canonical_hash] = sha

    await gather_or_cancel([asyncio.create_task(_pin_group(g)) for g in groups.values()])
    return pinned, attempts_map


class RescueEngine:
    """
    موتور نجات ۵ لایه‌ای نسخه v7 (طراحی اختصاصی برای اینترنت فیلترشده ایران):
    - نجات گواهی (sing-box / SHA-256 cert pinning)
    - نجات تایم‌اوت (همزمانی آرام + اهداف HTTPS)
    - لایه ۲: احیای کانفیگ‌های کلودفلری با آی‌پی تمیز (Iran-CleanCF + تولید revived_uri آماده)
    - لایه ۳: نجات DPI با FinalMask (میکرو-فرگمنت TCP + چرخش uTLS -> Iran-Fragment | نویز UDP -> Iran-Noise)
    """

    def __init__(
        self,
        config: AppConfig,
        scanner: HealthScanner,
        singbox_runner: SingBoxRunner,
        db: SQLiteManager | None = None,
    ) -> None:
        self._config = config
        self._scanner = scanner
        self._singbox_runner = singbox_runner
        self._db = db

    async def run_rescue(
        self,
        timeout_queue: list[ProxyRecord],
        cert_queue: list[ProxyRecord],
        *,
        upstream: UpstreamProxy | None = None,
        scan_route: str | None = None,
        defer_failure_db_writes: bool = False,
        run_in_batch_post_check: bool = False,
        timeout_progress_cb: Callable[[int, int, int, int, int], None] | None = None,
        cert_progress_cb: Callable[[int, int, int, int, int], None] | None = None,
    ) -> RescueSummary:
        summary = RescueSummary()
        eff_route = (
            (ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value)
            if scan_route is None
            else scan_route
        )
        both_active = bool(cert_queue and timeout_queue)

        async def _run_cert_branch() -> None:
            if not cert_queue:
                return
            sb_available = self._singbox_runner.is_available()
            sb_reroute_recs: list[ProxyRecord] = []
            sb_overrides: dict[str, dict] = {}
            pin_candidates: list[ProxyRecord] = []

            for rec in cert_queue:
                can_use_sb = (
                    sb_available
                    and rec.protocol in {"vless", "vmess", "trojan", "hysteria2", "https"}
                    and rec.transport != "xhttp"
                    and not rec.has_finalmask
                )
                if can_use_sb:
                    try:
                        new_rec, new_ob = parse_uri(
                            rec.raw_uri,
                            json_filename=rec.json_filename,
                            enable_dual_core=True,
                            force_core=CoreEngine.SINGBOX,
                        )
                        new_rec.copy_runtime_state_from(rec, include_overrides=False)
                        new_rec.runtime_outbound = new_ob
                        sb_reroute_recs.append(new_rec)
                        sb_overrides[new_rec.canonical_hash] = new_ob
                        continue
                    except Exception:
                        pass
                pin_candidates.append(rec)

            pinned_certs: dict[str, str] = {}
            pin_attempts_map: dict[str, int] = {}
            if pin_candidates and self._config.fallback_cert_pin_if_no_singbox and upstream is None:
                pinned_certs, pin_attempts_map = await _pin_certs_deduplicated(
                    pin_candidates, concurrency=80, timeout=4.5, retries=1
                )

            cert_batch = sb_reroute_recs + [
                r for r in pin_candidates if r.canonical_hash in pinned_certs
            ]
            unpinned_leftover = [
                r for r in pin_candidates if r.canonical_hash not in pinned_certs
            ]
            if unpinned_leftover:
                leftover_fails: list[ScanFailureRecord] = []
                for rec in unpinned_leftover:
                    if eff_route == ScanRoute.IRAN.value:
                        rec.iran_failure_reason = "cert_error: unable_to_pin_peer_cert"
                    leftover_fails.append(
                        build_failure_record(
                            rec,
                            failure_stage=(
                                FailureStage.UPSTREAM_FAILED.value
                                if upstream is not None
                                else FailureStage.CERT_ERROR.value
                            ),
                            triage_reason="cert_pin_handshake_failed",
                            attempts=1 + pin_attempts_map.get(rec.canonical_hash, 0),
                            last_error="tls_error: peer certificate could not be fetched for pinning",
                            scan_route=eff_route,
                        )
                    )
                summary.failed_sources.extend(unpinned_leftover)
                summary.failed_records.extend(leftover_fails)
                if not defer_failure_db_writes and self._db is not None:
                    try:
                        await self._db.add_failures_bulk(leftover_fails)
                    except Exception:
                        summary.db_write_errors += 1

            if cert_batch:
                base_max = (
                    min(self._config.rescue_max_concurrency, self._config.upstream_concurrency)
                    if upstream is not None
                    else self._config.rescue_max_concurrency
                )
                # تقسیم منصفانه ظرفیت هنگام اجرای هم‌زمان نجات گواهی و تایم‌اوت (رفع O-5)
                max_c = max(15, base_max // 2) if both_active else base_max
                cert_limiter = AdaptiveConcurrencyLimiter(
                    initial_limit=min(self._config.rescue_initial_concurrency, max_c),
                    min_limit=min(self._config.rescue_min_concurrency, max_c),
                    max_limit=max_c,
                )
                x_inst = self._config.upstream_xray_instances if upstream else self._config.xray_instances
                s_inst = self._config.upstream_singbox_instances if upstream else self._config.singbox_instances
                if both_active:
                    x_inst = max(1, x_inst // 2)
                    s_inst = max(1, s_inst // 2)

                cert_out = await self._scanner.scan_records(
                    cert_batch,
                    timeout_sec=self._config.rescue_timeout_sec,
                    limiter=cert_limiter,
                    rescue_pass=2,
                    use_rescue_targets=True,
                    pre_built_outbounds=sb_overrides,
                    pinned_certs=pinned_certs,
                    upstream=upstream,
                    scan_route=eff_route,
                    batch_size_override=self._config.upstream_batch_size if upstream else None,
                    xray_instances_override=x_inst if (upstream or both_active) else None,
                    singbox_instances_override=s_inst if (upstream or both_active) else None,
                    defer_failure_db_writes=defer_failure_db_writes,
                    run_in_batch_post_check=run_in_batch_post_check,
                    progress_callback=cert_progress_cb,
                )
                for src_rec in cert_out.healthy_source_proxies:
                    if src_rec.canonical_hash in pinned_certs:
                        src_rec.runtime_pinned_cert = pinned_certs[src_rec.canonical_hash]
                summary.rescued_from_cert = summary.merge_batch_output(cert_out)

        async def _run_timeout_branch() -> None:
            if not timeout_queue:
                return
            base_max = (
                min(self._config.rescue_max_concurrency, self._config.upstream_concurrency)
                if upstream is not None
                else self._config.rescue_max_concurrency
            )
            max_c = max(20, base_max - max(15, base_max // 2)) if both_active else base_max
            rescue_limiter = AdaptiveConcurrencyLimiter(
                initial_limit=min(self._config.rescue_initial_concurrency, max_c),
                min_limit=min(self._config.rescue_min_concurrency, max_c),
                max_limit=max_c,
                additive_step=6,
                backoff_factor=0.65,
                window_size=40,
            )
            x_inst = self._config.upstream_xray_instances if upstream else self._config.xray_instances
            s_inst = self._config.upstream_singbox_instances if upstream else self._config.singbox_instances
            if both_active:
                x_inst = max(1, x_inst - max(1, x_inst // 2))
                s_inst = max(1, s_inst - max(1, s_inst // 2))

            # بهینه‌سازی #5: اولویت‌بندی صف Timeout با کمترین tcp_ms (موارد مرزی سریع‌تر بازیابی می‌شوند)
            ordered_timeout_q = sorted(
                timeout_queue,
                key=lambda r: (r.tcp_ms is None, r.tcp_ms if r.tcp_ms is not None else 99999.0),
            )
            timeout_out = await self._scanner.scan_records(
                ordered_timeout_q,
                timeout_sec=self._config.rescue_timeout_sec,
                limiter=rescue_limiter,
                rescue_pass=1,
                use_rescue_targets=True,
                upstream=upstream,
                scan_route=eff_route,
                batch_size_override=self._config.upstream_batch_size if upstream else None,
                xray_instances_override=x_inst if (upstream or both_active) else None,
                singbox_instances_override=s_inst if (upstream or both_active) else None,
                defer_failure_db_writes=defer_failure_db_writes,
                run_in_batch_post_check=run_in_batch_post_check,
                progress_callback=timeout_progress_cb,
            )
            summary.rescued_from_timeout = summary.merge_batch_output(timeout_out)

        # رفع O-5 و L-12: اجرای هم‌زمان نجات گواهی و نجات تایم‌اوت با Cancel/Drain تضمینی در خطا/لغو
        branch_tasks = [asyncio.create_task(_run_cert_branch()), asyncio.create_task(_run_timeout_branch())]
        await gather_or_cancel(branch_tasks)
        return summary

    async def run_clean_cf_revival(
        self,
        candidates: list[ProxyRecord],
        clean_cf_endpoints: list[CleanCfEndpoint],
        *,
        defer_failure_db_writes: bool = True,
        run_in_batch_post_check: bool = False,
        progress_cb: Callable[[int, int, int, int, int], None] | None = None,
        max_xray_instances: int | None = None,
        max_concurrency_override: int | None = None,
    ) -> RescueSummary:
        """
        لایه ۲ نجات (Iran-CleanCF):
        احیای پراکسی‌های کلودفلری ناموفق با جایگزینی آی‌پی تمیز کلودفلر روی اینترنت فعلی کاربر،
        حفظ کامل SNI/Host و ذخیره لینک جدید و آماده استفاده (revived_uri).
        """
        summary = RescueSummary()
        if not candidates or not clean_cf_endpoints:
            return summary

        eligible: list[ProxyRecord] = []
        address_overrides: dict[str, tuple[str, int | None]] = {}
        first_ep_index: dict[str, int] = {}
        n_clean = len(clean_cf_endpoints)

        for rec in candidates:
            if is_cloudflare_clean_ip_eligible(rec):
                ep_idx = len(eligible) % n_clean
                if rec.runtime_address_override is not None and n_clean >= 2:
                    prev_ip = rec.runtime_address_override[0]
                    if clean_cf_endpoints[ep_idx].ip == prev_ip:
                        ep_idx = (ep_idx + 1) % n_clean
                ep = clean_cf_endpoints[ep_idx]
                use_port = ep.port if rec.security == "tls" else None
                rec.revived_uri = build_revived_uri(rec.raw_uri, ep.ip, new_port=use_port)
                rec.dpi_profile = f"clean_cf:{ep.ip}:{use_port or rec.server_port}"
                address_overrides[rec.canonical_hash] = (ep.ip, use_port)
                first_ep_index[rec.canonical_hash] = ep_idx
                eligible.append(rec)

        if not eligible:
            return summary

        eff_max_c = (
            max(16, min(self._config.rescue_max_concurrency, int(max_concurrency_override)))
            if max_concurrency_override is not None
            else self._config.rescue_max_concurrency
        )
        limiter = AdaptiveConcurrencyLimiter(
            initial_limit=min(self._config.rescue_initial_concurrency, eff_max_c),
            min_limit=min(self._config.rescue_min_concurrency, eff_max_c),
            max_limit=eff_max_c,
        )
        cf_macro_bs: int | None = None
        if bool(getattr(self._config, "enable_macro_batching", True)) and len(eligible) >= 24:
            cf_macro_bs = (
                min(16, int(getattr(self._config, "macro_batch_size_android", 20)))
                if self._config.is_android
                else min(24, int(getattr(self._config, "macro_batch_size_desktop", 32)))
            )
            cf_macro_bs = max(cf_macro_bs, self._config.batch_size_per_core)
        out = await self._scanner.scan_records(
            eligible,
            timeout_sec=self._config.primary_probe_timeout_sec + 2.5,
            limiter=limiter,
            rescue_pass=4,
            use_rescue_targets=False,
            upstream=None,
            scan_route=ScanRoute.IRAN_CLEAN_CF.value,
            batch_size_override=cf_macro_bs,
            xray_instances_override=max_xray_instances,
            defer_failure_db_writes=defer_failure_db_writes,
            address_overrides=address_overrides,
            run_in_batch_post_check=run_in_batch_post_check,
            progress_callback=progress_cb,
        )
        alive_hashes = {r.canonical_hash for r in out.healthy_records}
        summary.rescued_healthy.extend(out.healthy_records)
        summary.rescued_sources.extend(out.healthy_source_proxies)
        summary.post_check_result.merge(out.post_check_result)
        summary.db_write_errors += out.db_write_errors
        summary.post_checked_hashes.update(out.post_checked_hashes)
        for rec in eligible:
            if rec.canonical_hash in alive_hashes:
                rec.runtime_address_override = address_overrides.get(rec.canonical_hash)

        # رفع O-5: بازتلاش کاندیداهای ناموفق CleanCF با دومین آی‌پی تمیز (اگر >=2 آی‌پی تمیز داریم)
        retry_eligible: list[ProxyRecord] = []
        retry_overrides: dict[str, tuple[str, int | None]] = {}
        if n_clean >= 2:
            for rec in eligible:
                if rec.canonical_hash in alive_hashes:
                    continue
                ep2_idx = (first_ep_index.get(rec.canonical_hash, 0) + 1) % n_clean
                ep2 = clean_cf_endpoints[ep2_idx]
                if rec.runtime_address_override is not None and ep2.ip == rec.runtime_address_override[0]:
                    if n_clean >= 3:
                        ep2_idx = (ep2_idx + 1) % n_clean
                        ep2 = clean_cf_endpoints[ep2_idx]
                    else:
                        continue
                use_port2 = ep2.port if rec.security == "tls" else None
                rec.revived_uri = build_revived_uri(rec.raw_uri, ep2.ip, new_port=use_port2)
                rec.dpi_profile = f"clean_cf:{ep2.ip}:{use_port2 or rec.server_port}"
                retry_overrides[rec.canonical_hash] = (ep2.ip, use_port2)
                retry_eligible.append(rec)

        if retry_eligible:
            out2 = await self._scanner.scan_records(
                retry_eligible,
                timeout_sec=self._config.primary_probe_timeout_sec + 2.5,
                limiter=limiter,
                rescue_pass=4,
                use_rescue_targets=False,
                upstream=None,
                scan_route=ScanRoute.IRAN_CLEAN_CF.value,
                xray_instances_override=max_xray_instances,
                defer_failure_db_writes=defer_failure_db_writes,
                address_overrides=retry_overrides,
                run_in_batch_post_check=run_in_batch_post_check,
                progress_callback=progress_cb,
            )
            for h_rec in out2.healthy_records:
                alive_hashes.add(h_rec.canonical_hash)
            summary.rescued_healthy.extend(out2.healthy_records)
            summary.rescued_sources.extend(out2.healthy_source_proxies)
            summary.post_check_result.merge(out2.post_check_result)
            summary.db_write_errors += out2.db_write_errors
            summary.post_checked_hashes.update(out2.post_checked_hashes)
            for rec in retry_eligible:
                if rec.canonical_hash in alive_hashes:
                    rec.runtime_address_override = retry_overrides.get(rec.canonical_hash)

        # پاک‌سازی ناموفق‌های نهایی
        for rec in eligible:
            if rec.canonical_hash not in alive_hashes:
                rec.revived_uri = ""
                rec.dpi_profile = ""
                summary.failed_sources.append(rec)

        summary.rescued_from_clean_cf = len(summary.rescued_healthy)
        return summary

    async def run_multi_cdn_revival(
        self,
        candidates: list[ProxyRecord],
        clean_cdn_map: dict[str, list[Any]],
        *,
        defer_failure_db_writes: bool = True,
        run_in_batch_post_check: bool = False,
        progress_cb: Callable[[int, int, int, int, int], None] | None = None,
    ) -> RescueSummary:
        """لایه ۲b (v86): احیای نودهای CDN غیرکلودفلر (Fastly/Gcore/CloudFront/ArvanCloud/BunnyCDN) با آی‌پی لبه تمیز."""
        from utils.multi_cdn_cleaner import is_multi_cdn_revivable
        summary = RescueSummary()
        if not candidates or not clean_cdn_map:
            return summary
        eligible: list[tuple[ProxyRecord, str]] = []
        for rec in candidates:
            ok_cdn, cdn_name = is_multi_cdn_revivable(rec)
            if ok_cdn and clean_cdn_map.get(cdn_name):
                eligible.append((rec, cdn_name))
        if not eligible:
            return summary

        addr_ov: dict[str, tuple[str, int | None]] = {}
        recs_to_scan: list[ProxyRecord] = []
        for idx, (rec, cdn_name) in enumerate(eligible):
            eps = clean_cdn_map[cdn_name]
            prev_ip = rec.runtime_address_override[0] if rec.runtime_address_override else ""
            ep = eps[idx % len(eps)]
            if prev_ip and ep.ip == prev_ip and len(eps) > 1:
                ep = eps[(idx + 1) % len(eps)]
            use_port = ep.port if rec.security == "tls" else None
            addr_ov[rec.canonical_hash] = (ep.ip, use_port)
            rec.revived_uri = build_revived_uri(rec.raw_uri, ep.ip, use_port)
            rec.dpi_profile = f"clean_cdn:{cdn_name}:{ep.ip}:{use_port or rec.server_port}"
            recs_to_scan.append(rec)

        lim = AdaptiveConcurrencyLimiter(
            initial_limit=min(self._config.rescue_initial_concurrency, max(20, len(recs_to_scan))),
            min_limit=min(self._config.rescue_min_concurrency, 20),
            max_limit=self._config.rescue_max_concurrency,
        )
        out = await self._scanner.scan_records(
            recs_to_scan,
            timeout_sec=min(self._config.rescue_timeout_sec, 9.0),
            limiter=lim,
            rescue_pass=4,
            use_rescue_targets=True,
            scan_route=ScanRoute.IRAN_CLEAN_CF.value,
            address_overrides=addr_ov,
            defer_failure_db_writes=defer_failure_db_writes,
            run_in_batch_post_check=run_in_batch_post_check,
            progress_callback=progress_cb,
        )
        summary.merge_batch_output(out, include_failures=False)
        alive_h = {h.canonical_hash for h in out.healthy_records}
        for rec in recs_to_scan:
            if rec.canonical_hash in alive_h:
                rec.runtime_address_override = addr_ov.get(rec.canonical_hash)
            else:
                rec.revived_uri = ""
                rec.dpi_profile = ""
                summary.failed_sources.append(rec)
        summary.rescued_from_clean_cf = len(summary.rescued_healthy)
        return summary

    async def run_finalmask_dpi_rescue(
        self,
        candidates: list[ProxyRecord],
        dpi_profile: DpiProfile,
        *,
        defer_failure_db_writes: bool = True,
        run_in_batch_post_check: bool = False,
        tcp_progress_cb: Callable[[int, int, int, int, int], None] | None = None,
        udp_progress_cb: Callable[[int, int, int, int, int], None] | None = None,
        max_xray_instances: int | None = None,
        max_concurrency_override: int | None = None,
    ) -> RescueSummary:
        """
        لایه ۳ نجات (Iran-Fragment / Iran-Noise):
        - برای کانفیگ‌های TCP دارای پورت باز که در لایه TLS/DPI قطع شده‌اند: تزریق FinalMask Fragment + uTLS fp.
        - برای کانفیگ‌های UDP (WireGuard / Hysteria2 روی Xray): تزریق FinalMask UDP Noise پیش از udphop/xicmp.
        """
        summary = RescueSummary()
        if not candidates:
            return summary

        tcp_frag_recs: list[ProxyRecord] = []
        udp_noise_recs: list[ProxyRecord] = []
        fm_xray_overrides: dict[str, dict] = {}
        fm_pinned_certs: dict[str, str] = {}
        fm_need_pin: list[ProxyRecord] = []

        def _as_xray_for_finalmask(orig: ProxyRecord) -> ProxyRecord | None:
            if orig.core_engine == CoreEngine.XRAY:
                return orig
            # رفع BUG-H1: بازپارس ایمن کانفیگ‌های SINGBOX (مانند Hysteria2 یا allowInsecure=1) به Xray برای لایه FinalMask
            if orig.protocol in {"vless", "vmess", "trojan"} and orig.transport in {"http", "quic"}:
                return None
            try:
                xr_rec, xr_ob = parse_uri(
                    orig.raw_uri,
                    json_filename=orig.json_filename,
                    enable_dual_core=False,
                    force_core=CoreEngine.XRAY,
                )
                xr_rec.copy_runtime_state_from(orig, include_overrides=False)
                xr_rec.runtime_outbound = xr_ob
                fm_xray_overrides[xr_rec.canonical_hash] = xr_ob
                return xr_rec
            except Exception:
                return None

        for rec in candidates:
            if rec.transport_layer == TransportLayer.UDP and rec.protocol in {"wireguard", "amneziawg", "hysteria2"}:
                xr_u = _as_xray_for_finalmask(rec)
                if xr_u is not None:
                    xr_u.dpi_profile = f"udp_noise:{dpi_profile.name}"
                    udp_noise_recs.append(xr_u)
            elif (
                rec.transport_layer == TransportLayer.TCP
                and rec.tcp_state != "dead"
                and rec.security in {"tls", "reality"}
                and rec.protocol in {"vless", "vmess", "trojan"}
            ):
                xr_t = _as_xray_for_finalmask(rec)
                if xr_t is not None:
                    xr_t.dpi_profile = f"tcp_frag:{dpi_profile.name}:{dpi_profile.utls_fp}"
                    if xr_t.security == "tls" and xr_t.allow_insecure:
                        if xr_t.runtime_pinned_cert:
                            fm_pinned_certs[xr_t.canonical_hash] = xr_t.runtime_pinned_cert
                        elif self._config.fallback_cert_pin_if_no_singbox:
                            fm_need_pin.append(xr_t)
                    tcp_frag_recs.append(xr_t)

        both_fm = bool(tcp_frag_recs and udp_noise_recs)
        base_xr = max(1, int(max_xray_instances)) if max_xray_instances is not None else self._config.xray_instances
        if both_fm:
            tcp_xr = max(1, (base_xr * 2) // 3)
            udp_xr = max(1, base_xr - tcp_xr)
        else:
            tcp_xr = base_xr if max_xray_instances is not None else None
            udp_xr = base_xr if max_xray_instances is not None else None
        eff_fm_max_c = (
            max(16, min(self._config.rescue_max_concurrency, int(max_concurrency_override)))
            if max_concurrency_override is not None
            else self._config.rescue_max_concurrency
        )

        async def _run_tcp_fm() -> None:
            if not tcp_frag_recs:
                return
            # پین گواهی TLS فقط درون شاخه TCP اجرا می‌شود تا شاخه UDP Noise بلافاصله بدون معطلی آغاز شود
            if fm_need_pin:
                dedup_fm_pins, _ = await _pin_certs_deduplicated(
                    fm_need_pin, concurrency=60, timeout=4.0, retries=1
                )
                for rec_p in fm_need_pin:
                    sha = dedup_fm_pins.get(rec_p.canonical_hash)
                    if sha:
                        fm_pinned_certs[rec_p.canonical_hash] = sha
                        rec_p.runtime_pinned_cert = sha
            max_c = min(140, eff_fm_max_c)
            if both_fm:
                max_c = max(20, (max_c * 2) // 3)
            limiter = AdaptiveConcurrencyLimiter(
                initial_limit=min(80, self._config.rescue_initial_concurrency, max_c),
                min_limit=min(30, max_c),
                max_limit=max_c,
            )
            out_tcp = await self._scanner.scan_records(
                tcp_frag_recs,
                timeout_sec=self._config.rescue_timeout_sec,
                limiter=limiter,
                rescue_pass=5,
                use_rescue_targets=True,
                upstream=None,
                scan_route=ScanRoute.IRAN_FRAGMENT.value,
                xray_instances_override=tcp_xr,
                defer_failure_db_writes=defer_failure_db_writes,
                pre_built_outbounds=fm_xray_overrides or None,
                pinned_certs=fm_pinned_certs or None,
                finalmask_tcp=dpi_profile.tcp_finalmask,
                utls_fp_override=dpi_profile.utls_fp,
                run_in_batch_post_check=run_in_batch_post_check,
                progress_callback=tcp_progress_cb,
            )
            alive_h = {r.canonical_hash for r in out_tcp.healthy_records}
            for rec in tcp_frag_recs:
                if rec.canonical_hash in alive_h:
                    rec.runtime_finalmask_tcp = dpi_profile.tcp_finalmask
                    rec.runtime_utls_fp = dpi_profile.utls_fp
                else:
                    rec.dpi_profile = ""
            summary.rescued_from_finalmask += summary.merge_batch_output(
                out_tcp, include_failures=False, include_finalmask=True
            )
            summary.failed_sources.extend(out_tcp.failed_source_proxies)

        async def _run_udp_fm() -> None:
            if not udp_noise_recs:
                return
            max_u = min(100, eff_fm_max_c)
            if both_fm:
                max_u = max(16, max_u // 3)
            limiter_u = AdaptiveConcurrencyLimiter(
                initial_limit=min(60, self._config.rescue_initial_concurrency, max_u),
                min_limit=min(20, max_u),
                max_limit=max_u,
            )
            out_udp = await self._scanner.scan_records(
                udp_noise_recs,
                timeout_sec=self._config.rescue_timeout_sec,
                limiter=limiter_u,
                rescue_pass=5,
                use_rescue_targets=True,
                upstream=None,
                scan_route=ScanRoute.IRAN_NOISE.value,
                xray_instances_override=udp_xr,
                defer_failure_db_writes=defer_failure_db_writes,
                pre_built_outbounds=fm_xray_overrides or None,
                finalmask_udp=dpi_profile.udp_finalmask,
                run_in_batch_post_check=run_in_batch_post_check,
                progress_callback=udp_progress_cb,
            )
            alive_u = {r.canonical_hash for r in out_udp.healthy_records}
            for rec in udp_noise_recs:
                if rec.canonical_hash in alive_u:
                    rec.runtime_finalmask_udp = dpi_profile.udp_finalmask
                else:
                    rec.dpi_profile = ""
            summary.rescued_from_finalmask += summary.merge_batch_output(
                out_udp, include_failures=False, include_finalmask=True
            )
            summary.failed_sources.extend(out_udp.failed_source_proxies)

        # اجرای موازی TCP Fragment و UDP Noise با تقسیم منصفانه ظرفیت (پروتکل‌های مستقل بدون تداخل دقت)
        fm_tasks = [asyncio.create_task(_run_tcp_fm()), asyncio.create_task(_run_udp_fm())]
        await gather_or_cancel(fm_tasks)

        return summary
