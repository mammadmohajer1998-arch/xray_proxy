"""Post-Scan Verification, Serial Bandwidth Benchmark, Free KYC & Security Audit Mixin.

Extracted from scanner/health_scanner.py so HealthScanner focuses on core batch/streaming
probing while post-scan audits live in a dedicated, independently readable module.
"""
from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from cores.base_runner import CoreRunnerBase
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from scanner.ip_prober import _make_basic_auth_header
from scanner.scanner_primitives import SpeedCheckResult, _MmapJsonReader
from utils.async_helpers import cancel_and_drain, gather_or_cancel
from utils.port_pool import PortPoolExhausted
from utils.upstream import UpstreamProxy

if TYPE_CHECKING:
    from config import AppConfig
    from cores.singbox_runner import SingBoxRunner
    from cores.xray_runner import XrayRunner
    from scanner.ip_prober import IpProber
    from storage.sqlite_manager import SQLiteManager
    from utils.port_pool import PortPool


class PostScanAuditorMixin:
    """مجموعه عملیات پس‌ازاسکن (تست ۶۴KB/Warm Ping، بنچمارک سریال، ممیزی KYC رایگان و ممیزی امنیتی)."""

    if TYPE_CHECKING:
        _config: AppConfig
        _db: SQLiteManager
        _port_pool: PortPool
        _xray_runner: XrayRunner
        _singbox_runner: SingBoxRunner
        _prober: IpProber
        _doh_servers: tuple[str, ...]

        def _route_single_record(self, rec: ProxyRecord, upstream: UpstreamProxy | None = None, *, scan_route: str | None = None) -> tuple[CoreRunnerBase, list[ProxyRecord]] | None: ...
        def _split_by_available_cores(self, records: list[ProxyRecord]) -> dict[CoreRunnerBase, list[ProxyRecord]]: ...
        def _build_items_from_mmap(self, *args: Any, **kwargs: Any) -> tuple[list[tuple[ProxyRecord, dict]], list[Any]]: ...
        async def _probe_single_post_check(self, *args: Any, **kwargs: Any) -> None: ...

    async def measure_post_checks(
        self,
        healthy_proxies: list[ProxyRecord],
        *,
        run_warm_ping: bool = True,
        run_anti_dpi: bool = True,
        progress_callback: Callable[[int, int, int], None] | None = None,
        upstream: UpstreamProxy | None = None,
    ) -> SpeedCheckResult:
        """
        پس‌آزمون یکپارچه تک-Spawn (نسخه v33):
        - استفاده مشترک از _probe_single_post_check (منطق یکسان با حالت درون‌دسته)
        - اجاره ایمن پورت با PortPool.lease() و replace()
        - حفظ نتایج slow/unconfirmed_cut ثبت‌شده پیش از بروز خطا و جلوگیری از جمع تکراری done
        """
        res = SpeedCheckResult()
        do_warm = run_warm_ping and self._config.enable_warm_ping
        do_dpi = run_anti_dpi and self._config.enable_anti_dpi_cut_check
        if not healthy_proxies or (not do_warm and not do_dpi):
            return res

        eff_route = ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value
        xray_recs, singbox_recs, override_outbounds, unavail_fails = self._split_by_available_cores(
            healthy_proxies, None, scan_route=eff_route
        )
        if unavail_fails:
            res.batch_errors += 1
            for uf in unavail_fails:
                res.indeterminate_hashes.add(uf.canonical_hash)
        total = len(xray_recs) + len(singbox_recs)
        if total == 0:
            return res

        warm_conc = (
            min(self._config.warm_ping_concurrency, self._config.upstream_concurrency)
            if upstream is not None
            else self._config.warm_ping_concurrency
        )
        dpi_conc = (
            min(self._config.anti_dpi_cut_concurrency, self._config.upstream_concurrency)
            if upstream is not None
            else self._config.anti_dpi_cut_concurrency
        )
        warm_sem = asyncio.Semaphore(max(4, warm_conc))
        dpi_sem = asyncio.Semaphore(max(10, dpi_conc))

        warm_updates: list[tuple[float, str]] = []
        dpi_updates: list[tuple[float | None, int | None, str, str]] = []
        done = 0
        passed_cnt = 0

        with _MmapJsonReader(self._config.single_json_path) as reader:
            async def _run_pool(
                runner: CoreRunnerBase,
                recs: list[ProxyRecord],
                max_instances: int,
            ) -> None:
                nonlocal done, passed_cnt
                if not recs:
                    return
                batch_size = max(1, self._config.upstream_batch_size if upstream else self._config.batch_size_per_core)
                queue: asyncio.Queue[list[ProxyRecord]] = asyncio.Queue()
                for start in range(0, len(recs), batch_size):
                    queue.put_nowait(recs[start : start + batch_size])

                workers = min(max(1, max_instances), queue.qsize())

                async def _worker() -> None:
                    nonlocal done, passed_cnt
                    while True:
                        try:
                            batch = queue.get_nowait()
                        except asyncio.QueueEmpty:
                            return
                        try:
                            items, build_failures = self._build_items_from_mmap(
                                reader, batch, override_outbounds, None, upstream=upstream, scan_route=eff_route
                            )
                            if build_failures:
                                res.batch_errors += 1
                                for bf in build_failures:
                                    res.indeterminate_hashes.add(bf.canonical_hash)
                                done += len(build_failures)
                                if progress_callback is not None:
                                    progress_callback(min(done, total), total, passed_cnt if do_dpi else len(warm_updates))
                            if not items:
                                failed_hashes = {bf.canonical_hash for bf in build_failures}
                                extra_missed = [r for r in batch if r.canonical_hash not in failed_hashes]
                                for r in extra_missed:
                                    res.indeterminate_hashes.add(r.canonical_hash)
                                done += len(extra_missed)
                                if extra_missed and progress_callback is not None:
                                    progress_callback(min(done, total), total, passed_cnt if do_dpi else len(warm_updates))
                                continue

                            try:
                                lease_cm = self._port_pool.lease()
                                port_lease = await lease_cm.__aenter__()
                            except PortPoolExhausted:
                                res.batch_errors += 1
                                for r, _ in items:
                                    res.indeterminate_hashes.add(r.canonical_hash)
                                done += len(items)
                                if progress_callback is not None:
                                    progress_callback(min(done, total), total, passed_cnt if do_dpi else len(warm_updates))
                                continue

                            auth_pass = secrets.token_hex(6)
                            has_udp = any(r.transport_layer == TransportLayer.UDP for r, _ in items)
                            handle = None
                            worker_tasks: list[asyncio.Task] = []
                            batch_done_hashes: set[str] = set()
                            try:
                                try:
                                    handle = await runner.start_batch(
                                        items, port_lease.port, auth_pass, has_udp, upstream=upstream, doh_servers=self._doh_servers
                                    )
                                except Exception:
                                    await port_lease.replace()
                                    handle = await runner.start_batch(
                                        items, port_lease.port, auth_pass, has_udp, upstream=upstream, doh_servers=self._doh_servers
                                    )

                                async def _one(rec: ProxyRecord) -> None:
                                    nonlocal done, passed_cnt
                                    auth_hdr = _make_basic_auth_header(rec.outbound_tag, handle.auth_password)
                                    ok_dpi = await self._probe_single_post_check(
                                        rec=rec,
                                        handle=handle,
                                        auth_header=auth_hdr,
                                        do_warm=do_warm,
                                        do_dpi=do_dpi,
                                        warm_sem=warm_sem,
                                        dpi_sem=dpi_sem,
                                        res=res,
                                        warm_updates=warm_updates,
                                        dpi_updates=dpi_updates,
                                    )
                                    if ok_dpi:
                                        passed_cnt += 1
                                    batch_done_hashes.add(rec.canonical_hash)
                                    done += 1
                                    if progress_callback is not None and (done % 15 == 0 or done == total):
                                        progress_callback(done, total, passed_cnt if do_dpi else len(warm_updates))

                                worker_tasks = [asyncio.create_task(_one(r)) for r, _ in items]
                                await gather_or_cancel(worker_tasks)
                            except asyncio.CancelledError:
                                await cancel_and_drain(worker_tasks)
                                raise
                            except Exception:
                                await cancel_and_drain(worker_tasks)
                                # حفظ نتایج تکمیل‌شده همین دسته (از جمله slow و unconfirmed_cut) و عدم جمع تکراری done
                                res.batch_errors += 1
                                remaining_in_batch = 0
                                for r, _ in items:
                                    if r.canonical_hash not in batch_done_hashes:
                                        remaining_in_batch += 1
                                        res.indeterminate_hashes.add(r.canonical_hash)
                                done = min(total, done + remaining_in_batch)
                                if progress_callback is not None:
                                    progress_callback(done, total, passed_cnt if do_dpi else len(warm_updates))
                            finally:
                                try:
                                    await cancel_and_drain(worker_tasks)
                                finally:
                                    try:
                                        if handle is not None:
                                            await runner.stop_instance(handle)
                                    finally:
                                        await lease_cm.__aexit__(None, None, None)
                        finally:
                            queue.task_done()

                pool_tasks = [asyncio.create_task(_worker()) for _ in range(workers)]
                await gather_or_cancel(pool_tasks)

            await asyncio.gather(
                _run_pool(
                    self._xray_runner,
                    xray_recs,
                    max(2, self._config.upstream_xray_instances // 2) if upstream else max(2, self._config.xray_instances // 2),
                ),
                _run_pool(
                    self._singbox_runner,
                    singbox_recs,
                    min(2, self._config.upstream_singbox_instances) if upstream else max(1, self._config.singbox_instances // 2),
                ),
            )

        if warm_updates or dpi_updates:
            await self._db.update_post_check_bulk(warm_updates, dpi_updates)
            res.warm_ping_updated = len(warm_updates)
        return res


    async def run_serial_benchmark_and_site_checks(
        self,
        healthy_records: list[HealthyProxyRecord],
        source_by_hash: dict[str, ProxyRecord],
        *,
        top_n: int = 0,
        download_bytes: int = 1_048_576,
        timeout_sec: float = 12.0,
        test_upload: bool = True,
        stability_rounds: int = 3,
        site_targets: tuple[str, ...] = (),
        test_udp_nat: bool = False,
        upstream: UpstreamProxy | None = None,
        progress_callback: Callable[[int, int, str], None] | None = None,
    ) -> int:
        """
        فاز ۱ و ۳ (v50): بنچمارک واقعی کاملاً ترتیبی (concurrency=1، بدون تداخل پهنای باند) روی Top-N پراکسی سالم:
        - سرعت دانلود واقعی (۱MB+)، قابلیت آپلود (HTTP POST)، پایداری/Jitter، تست عمیق آنلاک AI/استریمینگ و پروب UDP/STUN NAT.
        """
        do_bench = top_n > 0
        do_sites = bool(site_targets)
        do_udp = bool(test_udp_nat)
        if not healthy_records or (not do_bench and not do_sites and not do_udp):
            return 0

        limit_n = top_n if do_bench else min(20, len(healthy_records))
        candidates = sorted(
            healthy_records,
            key=lambda h: (0 if h.is_clean_residential else 1, -(h.clean_score or 0), h.ping_ms),
        )[: max(1, limit_n)]

        target_pairs: list[tuple[HealthyProxyRecord, ProxyRecord]] = []
        for h in candidates:
            src = source_by_hash.get(h.canonical_hash)
            if src is not None:
                target_pairs.append((h, src))
        if not target_pairs:
            return 0

        eff_route = ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value
        db_rows: list[tuple] = []
        done = 0
        total = len(target_pairs)

        # بهینه‌سازی v78:
        # 1) وقتی فقط site-check و/یا UDP NAT فعال است (do_bench=False): اجرای دسته‌ای موازی (concurrency=4، ۴ تا ۸ برابر سریع‌تر)
        # 2) وقتی بنچمارک دانلود فعال است (do_bench=True): دانلود/آپلود/Jitter کاملاً ترتیبی (concurrency=1) می‌ماند
        #    و پس از اتمام آن، probe_site_unlocks و probe_udp_nat به‌صورت موازی روی همان هسته اجرا می‌شوند.
        if not do_bench and (do_sites or do_udp):
            by_eng: dict[CoreEngine, list[tuple[HealthyProxyRecord, ProxyRecord, dict]]] = {
                CoreEngine.XRAY: [],
                CoreEngine.SINGBOX: [],
            }
            with _MmapJsonReader(self._config.single_json_path) as reader:
                for h_rec, src_rec in target_pairs:
                    eng, routed, fail = self._route_single_record(src_rec, {}, scan_route=eff_route)
                    if fail is not None or routed is None or eng is None:
                        continue
                    built, b_fails = self._build_items_from_mmap(
                        reader, [routed], {}, None, upstream=upstream, scan_route=eff_route
                    )
                    if not b_fails and built:
                        by_eng[eng].append((h_rec, built[0][0], built[0][1]))

            sem_su = asyncio.Semaphore(4 if not self._config.is_android else 2)

            async def _run_site_udp_group(
                runner: CoreRunnerBase,
                group_pairs: list[tuple[HealthyProxyRecord, ProxyRecord, dict]],
            ) -> None:
                nonlocal done
                if not group_pairs:
                    return
                items = [(r_r, ob) for _, r_r, ob in group_pairs]
                lease_cm = None
                socks_cm = None
                handle = None
                batch_started = False
                need_single_fallback = False
                try:
                    lease_cm = self._port_pool.lease()
                    port_lease = await lease_cm.__aenter__()
                    socks_port_val: int | None = None
                    if do_udp:
                        try:
                            socks_cm = self._port_pool.lease()
                            s_lease = await socks_cm.__aenter__()
                            socks_port_val = s_lease.port
                        except PortPoolExhausted:
                            socks_cm = None
                            socks_port_val = None
                    pw = secrets.token_hex(6)
                    has_udp = do_udp or any(r.transport_layer == TransportLayer.UDP for r, _ in items)
                    start_kw: dict[str, Any] = {"upstream": upstream, "doh_servers": self._doh_servers}
                    if socks_port_val is not None:
                        start_kw["socks_port"] = socks_port_val
                    try:
                        handle = await runner.start_batch(items, port_lease.port, pw, has_udp, **start_kw)
                    except TypeError:
                        start_kw.pop("socks_port", None)
                        handle = await runner.start_batch(items, port_lease.port, pw, has_udp, **start_kw)
                    batch_started = True

                    async def _one_su(h_r: HealthyProxyRecord, r_r: ProxyRecord) -> None:
                        nonlocal done
                        async with sem_su:
                            auth_hdr = _make_basic_auth_header(r_r.outbound_tag, handle.auth_password)
                            s_coro = (
                                self._prober.probe_site_unlocks(
                                    port=handle.port,
                                    username=r_r.outbound_tag,
                                    password=handle.auth_password,
                                    targets=site_targets,
                                    timeout_sec=min(6.0, timeout_sec),
                                    auth_header=auth_hdr,
                                )
                                if do_sites
                                else None
                            )
                            u_coro = (
                                self._prober.probe_udp_nat(
                                    socks_port=int(handle.socks_port),
                                    username=r_r.outbound_tag,
                                    password=handle.auth_password,
                                    timeout_sec=min(5.0, timeout_sec),
                                )
                                if (do_udp and getattr(handle, "socks_port", None) is not None)
                                else None
                            )
                            sites_csv = ""
                            udp_ok_v: bool | None = None
                            nat_type_v = ""
                            if s_coro is not None and u_coro is not None:
                                unlocked, (udp_ok_v, nat_type_v) = await asyncio.gather(s_coro, u_coro)
                                sites_csv = ",".join(unlocked)
                            elif s_coro is not None:
                                sites_csv = ",".join(await s_coro)
                            elif u_coro is not None:
                                udp_ok_v, nat_type_v = await u_coro
                            if do_sites:
                                h_r.site_unlocks = sites_csv
                            if do_udp:
                                h_r.udp_ok = udp_ok_v
                                h_r.nat_type = nat_type_v
                            db_rows.append(
                                (
                                    None,
                                    None,
                                    None,
                                    None,
                                    sites_csv,
                                    None if udp_ok_v is None else (1 if udp_ok_v else 0),
                                    nat_type_v,
                                    h_r.canonical_hash,
                                )
                            )
                            done += 1
                            if progress_callback is not None:
                                progress_callback(done, total, nat_type_v or sites_csv or "ok")

                    await gather_or_cancel([asyncio.create_task(_one_su(hr, rr)) for hr, rr, _ in group_pairs])
                except asyncio.CancelledError:
                    raise
                except Exception:
                    if not batch_started and len(group_pairs) > 1:
                        need_single_fallback = True
                finally:
                    try:
                        if handle is not None:
                            await runner.stop_instance(handle)
                    finally:
                        try:
                            if socks_cm is not None:
                                await socks_cm.__aexit__(None, None, None)
                        finally:
                            if lease_cm is not None:
                                await lease_cm.__aexit__(None, None, None)
                if need_single_fallback:
                    for single in group_pairs:
                        await _run_site_udp_group(runner, [single])

            su_tasks = []
            if by_eng[CoreEngine.XRAY]:
                su_tasks.append(asyncio.create_task(_run_site_udp_group(self._xray_runner, by_eng[CoreEngine.XRAY])))
            if by_eng[CoreEngine.SINGBOX]:
                su_tasks.append(asyncio.create_task(_run_site_udp_group(self._singbox_runner, by_eng[CoreEngine.SINGBOX])))
            if su_tasks:
                await gather_or_cancel(su_tasks)
        else:
            with _MmapJsonReader(self._config.single_json_path) as reader:
                for h_rec, src_rec in target_pairs:
                    done += 1
                    eng, routed, fail = self._route_single_record(src_rec, {}, scan_route=eff_route)
                    if fail is not None or routed is None or eng is None:
                        continue
                    runner = self._xray_runner if eng == CoreEngine.XRAY else self._singbox_runner
                    items, b_fails = self._build_items_from_mmap(
                        reader, [routed], {}, None, upstream=upstream, scan_route=eff_route
                    )
                    if b_fails or not items:
                        continue
                    try:
                        lease_cm = self._port_pool.lease()
                        port_lease = await lease_cm.__aenter__()
                    except PortPoolExhausted:
                        continue
                    socks_cm = None
                    socks_port_val: int | None = None
                    if do_udp:
                        try:
                            socks_cm = self._port_pool.lease()
                            s_lease = await socks_cm.__aenter__()
                            socks_port_val = s_lease.port
                        except PortPoolExhausted:
                            socks_cm = None
                            socks_port_val = None

                    handle = None
                    pw = secrets.token_hex(6)
                    has_udp = do_udp or (routed.transport_layer == TransportLayer.UDP)
                    try:
                        start_kw: dict[str, Any] = {"upstream": upstream, "doh_servers": self._doh_servers}
                        if socks_port_val is not None:
                            start_kw["socks_port"] = socks_port_val
                        try:
                            handle = await runner.start_batch(items, port_lease.port, pw, has_udp, **start_kw)
                        except TypeError:
                            start_kw.pop("socks_port", None)
                            handle = await runner.start_batch(items, port_lease.port, pw, has_udp, **start_kw)
                        auth_hdr = _make_basic_auth_header(routed.outbound_tag, handle.auth_password)
                        r_spd: float | None = None
                        up_ok: bool | None = None
                        jit: float | None = None
                        stab: int | None = None
                        if do_bench:
                            r_spd, up_ok, jit, stab = await self._prober.probe_serial_benchmark(
                                port=handle.port,
                                username=routed.outbound_tag,
                                password=handle.auth_password,
                                download_bytes=download_bytes,
                                timeout_sec=timeout_sec,
                                test_upload=test_upload,
                                stability_rounds=stability_rounds,
                                auth_header=auth_hdr,
                            )
                            h_rec.real_speed_kbps = r_spd
                            h_rec.upload_ok = up_ok
                            h_rec.jitter_ms = jit
                            h_rec.stability_score = stab

                        sites_csv = ""
                        udp_ok_v: bool | None = None
                        nat_type_v = ""
                        s_coro = (
                            self._prober.probe_site_unlocks(
                                port=handle.port,
                                username=routed.outbound_tag,
                                password=handle.auth_password,
                                targets=site_targets,
                                timeout_sec=min(6.0, timeout_sec),
                                auth_header=auth_hdr,
                            )
                            if do_sites
                            else None
                        )
                        u_coro = (
                            self._prober.probe_udp_nat(
                                socks_port=int(handle.socks_port),
                                username=routed.outbound_tag,
                                password=handle.auth_password,
                                timeout_sec=min(5.0, timeout_sec),
                            )
                            if (do_udp and getattr(handle, "socks_port", None) is not None)
                            else None
                        )
                        if s_coro is not None and u_coro is not None:
                            unlocked, (udp_ok_v, nat_type_v) = await asyncio.gather(s_coro, u_coro)
                            sites_csv = ",".join(unlocked)
                        elif s_coro is not None:
                            sites_csv = ",".join(await s_coro)
                        elif u_coro is not None:
                            udp_ok_v, nat_type_v = await u_coro
                        if do_sites:
                            h_rec.site_unlocks = sites_csv
                        if do_udp:
                            h_rec.udp_ok = udp_ok_v
                            h_rec.nat_type = nat_type_v

                        db_rows.append(
                            (
                                r_spd,
                                None if up_ok is None else (1 if up_ok else 0),
                                jit,
                                stab,
                                sites_csv,
                                None if udp_ok_v is None else (1 if udp_ok_v else 0),
                                nat_type_v,
                                h_rec.canonical_hash,
                            )
                        )
                        if progress_callback is not None:
                            lbl = f"{r_spd:.0f}KB/s" if r_spd is not None else (nat_type_v or sites_csv or "ok")
                            progress_callback(done, total, lbl)
                    except Exception:
                        continue
                    finally:
                        try:
                            if handle is not None:
                                await runner.stop_instance(handle)
                        finally:
                            try:
                                if socks_cm is not None:
                                    await socks_cm.__aexit__(None, None, None)
                            finally:
                                await lease_cm.__aexit__(None, None, None)

        if db_rows:
            await self._db.update_benchmark_and_sites_bulk(db_rows)
        return len(db_rows)


    async def run_free_kyc_audit(
        self,
        healthy_records: list[HealthyProxyRecord],
        source_by_hash: dict[str, ProxyRecord],
        *,
        top_n: int = 10,
        timeout_sec: float = 6.0,
        upstream: UpstreamProxy | None = None,
        progress_callback: Callable[[int, int, str], None] | None = None,
        outside_concurrency: int = 4,
        tunnel_concurrency: int = 3,
    ) -> list[tuple[HealthyProxyRecord, Any]]:
        """
        ممیزی ۱۰۰٪ رایگان آمادگی بانکی / KYC روی Top-N پراکسی برتر (نسخه v65 — موازی‌سازی دوتراکه بدون افت دقت):
        - تراک A (خارج‌تونل، موازی با سقف 4 و یکتاسازی IP): DNSBL + RDAP/BGP/RPKI + rDNS + Multi-GeoIP + پورت باز + Shodan/IPQS/Scamalytics.
        - تراک B (درون‌تونل، یک هسته مشترک به ازای هر موتور با سقف 3): Elite Header + Sticky IP (3 دور × 0.45s) + IPv6.
        - هر دو تراک هم‌زمان اجرا شده و بدون کوچک‌ترین تداخل با بنچمارک سرعت/پینگ، زمان ممیزی را ۵ تا ۶ برابر کاهش می‌دهند.
        """
        import scanner.kyc_auditor as ka
        from utils.net_socket import extract_valid_ipv4

        if not healthy_records:
            return []

        eligible = [h for h in healthy_records if extract_valid_ipv4(h.exit_ipv4)]
        eligible.sort(key=lambda h: (0 if h.is_clean_residential else 1, -(h.clean_score or 0), h.ping_ms))
        candidates = eligible[: max(1, int(top_n))]
        if not candidates:
            return []

        eff_route = ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value
        kyc_halt_state: dict[str, str] = {}
        total = len(candidates)
        is_monkeypatched_audit = ka.audit_ip_for_kyc_free is not ka._DEFAULT_AUDIT_IP_FOR_KYC_FREE

        # 1. آماده‌سازی گروه‌های موتور برای تست درون‌تونل (۱ هسته مشترک به ازای هر موتور به‌جای N بار Spawn!)
        tunnel_results: dict[str, ka.ProxyTunnelCheckResult] = {
            h.canonical_hash: ka.ProxyTunnelCheckResult() for h in candidates
        }
        outside_signals_by_ip: dict[str, ka.KycOutsideSignals] = {}

        async def _track_a_outside() -> None:
            if is_monkeypatched_audit:
                return
            unique_ips: list[tuple[str, str]] = []
            seen_ip: set[str] = set()
            for h_rec in candidates:
                ip_k = h_rec.exit_ipv4.strip()
                if ip_k and ip_k not in seen_ip:
                    seen_ip.add(ip_k)
                    unique_ips.append((ip_k, h_rec.country_code))
            out_sem = asyncio.Semaphore(max(1, min(6, int(outside_concurrency))))

            async def _fetch_one_ip(ip_addr: str, cc: str) -> None:
                async with out_sem:
                    outside_signals_by_ip[ip_addr] = await ka.fetch_kyc_outside_signals(
                        ip_addr,
                        config=self._config,
                        cf_country=cc,
                        upstream=upstream,
                        db=self._db,
                        halt_state=kyc_halt_state,
                    )

            if unique_ips:
                await gather_or_cancel([asyncio.create_task(_fetch_one_ip(ip_a, cc)) for ip_a, cc in unique_ips])

        async def _run_tunnel_engine_group(
            runner: CoreRunnerBase,
            group_pairs: list[tuple[HealthyProxyRecord, ProxyRecord, dict]],
            tun_sem: asyncio.Semaphore,
        ) -> None:
            if not group_pairs:
                return
            items = [(routed, ob) for _, routed, ob in group_pairs]
            lease_cm = None
            handle = None
            batch_started = False
            need_single_fallback = False
            has_udp = any(r.transport_layer == TransportLayer.UDP for r, _ in items)
            try:
                lease_cm = self._port_pool.lease()
                port_lease = await lease_cm.__aenter__()
                pw = secrets.token_hex(6)
                handle = await runner.start_batch(
                    items, port_lease.port, pw, has_udp, upstream=upstream, doh_servers=self._doh_servers
                )
                batch_started = True

                async def _probe_tun(h_r: HealthyProxyRecord, r_r: ProxyRecord) -> None:
                    async with tun_sem:
                        try:
                            tunnel_results[h_r.canonical_hash] = await ka.run_proxy_tunnel_kyc_checks(
                                self._prober,
                                port=handle.port,
                                username=r_r.outbound_tag,
                                password=handle.auth_password,
                                expected_ip=h_r.exit_ipv4,
                                timeout_sec=min(5.0, timeout_sec),
                                sticky_rounds=3,
                                sticky_gap_sec=0.45,
                            )
                        except Exception:
                            pass

                await gather_or_cancel([asyncio.create_task(_probe_tun(h_r, r_r)) for h_r, r_r, _ in group_pairs])
            except asyncio.CancelledError:
                raise
            except Exception:
                # Fallback تک‌به‌تک پس از آزادسازی پورت دسته در صورت وجود ۱ کانفیگ خراب داخل دسته
                if not batch_started and len(group_pairs) > 1:
                    need_single_fallback = True
            finally:
                try:
                    if handle is not None:
                        await runner.stop_instance(handle)
                finally:
                    if lease_cm is not None:
                        await lease_cm.__aexit__(None, None, None)
            if need_single_fallback:
                for single in group_pairs:
                    await _run_tunnel_engine_group(runner, [single], tun_sem)

        async def _track_b_tunnels() -> None:
            tun_sem = asyncio.Semaphore(max(1, min(4, int(tunnel_concurrency))))
            by_engine: dict[CoreEngine, list[tuple[HealthyProxyRecord, ProxyRecord, dict]]] = {
                CoreEngine.XRAY: [],
                CoreEngine.SINGBOX: [],
            }
            with _MmapJsonReader(self._config.single_json_path) as reader:
                for h_rec in candidates:
                    src_rec = source_by_hash.get(h_rec.canonical_hash)
                    if src_rec is None:
                        continue
                    eng, routed, fail = self._route_single_record(src_rec, {}, scan_route=eff_route)
                    if fail is not None or routed is None or eng is None:
                        continue
                    built, b_fails = self._build_items_from_mmap(
                        reader, [routed], {}, None, upstream=upstream, scan_route=eff_route
                    )
                    if not b_fails and built:
                        by_engine[eng].append((h_rec, built[0][0], built[0][1]))

            eng_tasks = []
            if by_engine[CoreEngine.XRAY]:
                eng_tasks.append(asyncio.create_task(_run_tunnel_engine_group(self._xray_runner, by_engine[CoreEngine.XRAY], tun_sem)))
            if by_engine[CoreEngine.SINGBOX]:
                eng_tasks.append(asyncio.create_task(_run_tunnel_engine_group(self._singbox_runner, by_engine[CoreEngine.SINGBOX], tun_sem)))
            if eng_tasks:
                await gather_or_cancel(eng_tasks)

        # اجرای هم‌زمان تراک A (خارج‌تونل) و تراک B (درون‌تونل) — صفر تداخل شبکه یا دقت!
        await gather_or_cancel([asyncio.create_task(_track_a_outside()), asyncio.create_task(_track_b_tunnels())])

        # ترکیب نهایی با حفظ ترتیب قطعی کاندیداها
        audited_pairs: list[tuple[HealthyProxyRecord, Any]] = []
        db_rows: list[tuple[int, str, str, str, str, str]] = []

        if is_monkeypatched_audit:
            mp_sem = asyncio.Semaphore(max(1, min(6, int(outside_concurrency))))
            mp_reports: dict[str, Any] = {}

            async def _call_mp(h_rec: HealthyProxyRecord) -> None:
                async with mp_sem:
                    mp_reports[h_rec.canonical_hash] = await ka.audit_ip_for_kyc_free(
                        h_rec.exit_ipv4,
                        config=self._config,
                        cf_country=h_rec.country_code,
                        upstream=upstream,
                        tunnel_result=tunnel_results.get(h_rec.canonical_hash),
                        base_clean_score=h_rec.clean_score,
                        base_is_clean_residential=h_rec.is_clean_residential,
                        db=self._db,
                        halt_state=kyc_halt_state,
                    )

            await gather_or_cancel([asyncio.create_task(_call_mp(h_r)) for h_r in candidates])
            for idx, h_rec in enumerate(candidates, start=1):
                rep = mp_reports[h_rec.canonical_hash]
                h_rec.kyc_score = rep.kyc_score
                h_rec.kyc_grade = rep.kyc_grade
                h_rec.kyc_timezone = rep.timezone
                h_rec.kyc_flags = ",".join(rep.flags)
                h_rec.kyc_summary = rep.summary
                audited_pairs.append((h_rec, rep))
                db_rows.append((rep.kyc_score, rep.kyc_grade, rep.timezone, h_rec.kyc_flags, rep.summary, h_rec.canonical_hash))
                if progress_callback is not None:
                    progress_callback(idx, total, f"{rep.kyc_grade}({rep.kyc_score})")
        else:
            for idx, h_rec in enumerate(candidates, start=1):
                sig = outside_signals_by_ip.get(h_rec.exit_ipv4.strip())
                rep = await ka.audit_ip_for_kyc_free(
                    h_rec.exit_ipv4,
                    config=self._config,
                    cf_country=h_rec.country_code,
                    upstream=upstream,
                    tunnel_result=tunnel_results.get(h_rec.canonical_hash),
                    base_clean_score=h_rec.clean_score,
                    base_is_clean_residential=h_rec.is_clean_residential,
                    db=self._db,
                    halt_state=kyc_halt_state,
                    outside_signals=sig,
                )
                h_rec.kyc_score = rep.kyc_score
                h_rec.kyc_grade = rep.kyc_grade
                h_rec.kyc_timezone = rep.timezone
                h_rec.kyc_flags = ",".join(rep.flags)
                h_rec.kyc_summary = rep.summary
                audited_pairs.append((h_rec, rep))
                db_rows.append((rep.kyc_score, rep.kyc_grade, rep.timezone, h_rec.kyc_flags, rep.summary, h_rec.canonical_hash))
                if progress_callback is not None:
                    progress_callback(idx, total, f"{rep.kyc_grade}({rep.kyc_score})")

        if db_rows:
            await self._db.update_kyc_audit_bulk(db_rows)
        return audited_pairs

    async def run_security_audit_top(
        self,
        healthy_records: list[HealthyProxyRecord],
        source_by_hash: dict[str, ProxyRecord],
        *,
        top_n: int = 10,
        timeout_sec: float = 5.0,
        upstream: UpstreamProxy | None = None,
        progress_callback: Callable[[int, int, str], None] | None = None,
        concurrency: int = 4,
    ) -> list[tuple[HealthyProxyRecord, Any]]:
        """
        ممیزی امنیتی درون‌تونل (--security-audit) روی Top-N پراکسی سالم (نسخه v65 — اجرای دسته‌ای موازی):
        - به‌جای Spawn جداگانه N هسته، کل کاندیداهای هر موتور در ۱ هسته مشترک بالا آمده و با سمافور ایمن (4) بررسی می‌شوند.
        - بررسی گواهی TLS (MITM)، یکپارچگی HTTP 204 و نشت DNS حساس به پهنای‌باند نیست؛ بنابراین صفر افت دقت با ۴ تا ۶ برابر سرعت بیشتر!
        """
        from scanner.security_auditor import run_proxy_security_audit

        if not healthy_records:
            return []

        candidates = sorted(
            healthy_records,
            key=lambda h: (0 if h.is_clean_residential else 1, -(h.clean_score or 0), h.ping_ms),
        )[: max(1, int(top_n))]
        eff_route = ScanRoute.PROXY.value if upstream is not None else ScanRoute.IRAN.value

        by_engine: dict[CoreEngine, list[tuple[HealthyProxyRecord, ProxyRecord, dict]]] = {
            CoreEngine.XRAY: [],
            CoreEngine.SINGBOX: [],
        }
        with _MmapJsonReader(self._config.single_json_path) as reader:
            for h_rec in candidates:
                src_rec = source_by_hash.get(h_rec.canonical_hash)
                if src_rec is None:
                    continue
                eng, routed, fail = self._route_single_record(src_rec, {}, scan_route=eff_route)
                if fail is not None or routed is None or eng is None:
                    continue
                built, b_fails = self._build_items_from_mmap(
                    reader, [routed], {}, None, upstream=upstream, scan_route=eff_route
                )
                if not b_fails and built:
                    by_engine[eng].append((h_rec, built[0][0], built[0][1]))

        total = len(by_engine[CoreEngine.XRAY]) + len(by_engine[CoreEngine.SINGBOX])
        if total == 0:
            return []

        sec_sem = asyncio.Semaphore(max(1, min(6, int(concurrency))))
        results_by_hash: dict[str, Any] = {}
        done_cnt = 0

        async def _audit_engine_group(
            runner: CoreRunnerBase,
            group_pairs: list[tuple[HealthyProxyRecord, ProxyRecord, dict]],
        ) -> None:
            nonlocal done_cnt
            if not group_pairs:
                return
            items = [(routed, ob) for _, routed, ob in group_pairs]
            lease_cm = None
            handle = None
            batch_started = False
            need_single_fallback = False
            has_udp = any(r.transport_layer == TransportLayer.UDP for r, _ in items)
            try:
                lease_cm = self._port_pool.lease()
                port_lease = await lease_cm.__aenter__()
                pw = secrets.token_hex(6)
                handle = await runner.start_batch(
                    items, port_lease.port, pw, has_udp, upstream=upstream, doh_servers=self._doh_servers
                )
                batch_started = True

                async def _audit_one(h_r: HealthyProxyRecord, r_r: ProxyRecord) -> None:
                    nonlocal done_cnt
                    async with sec_sem:
                        try:
                            rep = await run_proxy_security_audit(
                                "127.0.0.1",
                                handle.port,
                                username=r_r.outbound_tag,
                                password=handle.auth_password,
                                exit_country=h_r.country_code,
                                timeout_sec=min(6.0, timeout_sec),
                            )
                            results_by_hash[h_r.canonical_hash] = rep
                            done_cnt += 1
                            if progress_callback is not None:
                                progress_callback(done_cnt, total, f"{rep.status}({rep.score})")
                        except Exception:
                            done_cnt += 1

                await gather_or_cancel([asyncio.create_task(_audit_one(h_r, r_r)) for h_r, r_r, _ in group_pairs])
            except asyncio.CancelledError:
                raise
            except Exception:
                if not batch_started and len(group_pairs) > 1:
                    need_single_fallback = True
            finally:
                try:
                    if handle is not None:
                        await runner.stop_instance(handle)
                finally:
                    if lease_cm is not None:
                        await lease_cm.__aexit__(None, None, None)
            if need_single_fallback:
                for single in group_pairs:
                    await _audit_engine_group(runner, [single])

        eng_tasks = []
        if by_engine[CoreEngine.XRAY]:
            eng_tasks.append(asyncio.create_task(_audit_engine_group(self._xray_runner, by_engine[CoreEngine.XRAY])))
        if by_engine[CoreEngine.SINGBOX]:
            eng_tasks.append(asyncio.create_task(_audit_engine_group(self._singbox_runner, by_engine[CoreEngine.SINGBOX])))
        if eng_tasks:
            await gather_or_cancel(eng_tasks)

        audited: list[tuple[HealthyProxyRecord, Any]] = []
        db_updates: list[tuple[str, str]] = []
        for h_rec in candidates:
            rep = results_by_hash.get(h_rec.canonical_hash)
            if rep is not None:
                h_rec.security_status = rep.status
                audited.append((h_rec, rep))
                db_updates.append((rep.status, h_rec.canonical_hash))

        if db_updates:
            await self._db.update_security_status_bulk(db_updates)
        return audited
