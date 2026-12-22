from __future__ import annotations

import asyncio
import errno
import ssl
import statistics
import time

from config import AppConfig
from models.schemas import ProxyRecord, TriageClass
from scanner.error_triage import classify_probe_code
from scanner.prober_protocols import (
    _ORIGIN_SIGNATURE_HEADERS,
    ParsedTarget,
    ProbeOutcome,
    TargetHealthTracker,
    _BufferedTunnelProtocol,
    _IncrementalChunkedCounter,
    _SinglePacketHttpProtocol,
    _is_local_core_synthetic_error,
    _make_basic_auth_header,
    _parse_http_status_and_headers,
    _require_write_transport,
)
from scanner.saturation_oracle import AdaptiveDpiByteTracker
from utils.async_helpers import cancel_and_drain
from utils.cloudflare_ips import is_cloudflare_ip
from utils.h2_lite import TlsSessionCache, upgrade_transport_tls_resumable
from utils.net_socket import (
    SUPPORTS_START_TLS,
    count_chunked_payload_bytes,
    decode_chunked_body,
    extract_valid_ipv4,
    extract_valid_ipv6,
    fast_close_transport,
    get_shared_ssl_context,
    parse_cf_trace,
    set_tcp_nodelay,
)


class IpProber:
    """
    موتور پروب نسخه v11 (پایتون ۳.۱۱ تا ۳.۱۴ خالص — رفع کامل #2، #3، #4، #5، #9، #10 و P1):
    - بودجه Deadline واحد برای کل گام‌های probe_proxy (هم‌تراز با hard_cap)
    - تفکیک دقیق 502/503 ساختگی هسته از خطای واقعی سرور مقصد (حفظ سلامت TargetHealthTracker)
    - تایم‌اوت تطبیقی Gate برای مسیرهای زنجیره‌ای/CleanCF
    - تفکیک ssl.SSLError مقصد (tunnel_tls_broken) از خطای گواهی پراکسی
    - خروجی سه‌حالته Anti-DPI (True / False / None) + اندازه‌گیری پهنای باند خالص بدنه بدون TTFB
    """

    def __init__(self, config: AppConfig, host_ips: frozenset[str] = frozenset()) -> None:
        self._config = config
        self._fast_targets = [ParsedTarget(u) for u in config.fast_probe_urls]
        self._rescue_targets = [
            ParsedTarget(u)
            for u in config.rescue_probe_urls
            if (SUPPORTS_START_TLS or not u.startswith("https://"))
        ] or self._fast_targets
        self._targets_204 = [
            ParsedTarget(u, is_204=True)
            for u in config.connectivity_204_urls
            if (SUPPORTS_START_TLS or not u.startswith("https://"))
        ]
        self._trace_targets = [ParsedTarget(u) for u in config.trace_probe_urls]
        self._trace_health = (
            TargetHealthTracker(self._trace_targets) if self._trace_targets else None
        )
        self._fast_health = TargetHealthTracker(self._fast_targets)
        self._host_ips = host_ips
        self._reject_host_ip = config.reject_host_ip
        self._ssl_ctx = get_shared_ssl_context()
        # بهینه‌سازی #4: پیش‌پارس یک‌باره آینه‌های تست سرعت در __init__
        spd_urls: list[str] = []
        if config.custom_speed_url:
            spd_urls.append(config.custom_speed_url.strip())
        for u in config.speed_check_urls:
            if u and u not in spd_urls:
                spd_urls.append(u)
        self._speed_targets: tuple[ParsedTarget, ...] = tuple(ParsedTarget(u) for u in spd_urls)
        self._rescue_health = TargetHealthTracker(self._rescue_targets) if self._rescue_targets else None
        self._speed_health = TargetHealthTracker(self._speed_targets, cooldown_sec=45.0) if self._speed_targets else None
        self._dpi_byte_tracker = AdaptiveDpiByteTracker(base_bytes=config.anti_dpi_cut_bytes)
        self._tls_session_cache = TlsSessionCache(max_entries=64)
        self._dpi_total_probes: int = 0
        self._dpi_cut_probes: int = 0
        self._dpi_dual_race_triggers: int = 0

    async def _upgrade_tls(
        self,
        transport: asyncio.BaseTransport,
        proto: asyncio.Protocol,
        *,
        server_hostname: str,
        timeout: float,
    ) -> asyncio.BaseTransport:
        """ارتقای سوکت باز به TLS با ازسرگیری نشست (1-RTT Session Ticket Resumption — v82) و Fallback استاندارد."""
        if bool(getattr(self._config, "enable_tls_session_resumption", True)):
            return await upgrade_transport_tls_resumable(
                transport,
                proto,
                self._ssl_ctx,
                server_hostname=server_hostname,
                session_cache=self._tls_session_cache,
                timeout=timeout,
            )  # type: ignore[return-value]
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(
            loop.start_tls(transport, proto, self._ssl_ctx, server_hostname=server_hostname),
            timeout=timeout,
        )

    @property
    def observed_dpi_cut_rate(self) -> float:
        return (self._dpi_cut_probes / self._dpi_total_probes) if self._dpi_total_probes > 0 else 0.0

    def compute_probe_budget(
        self,
        timeout_sec: float,
        *,
        use_rescue_targets: bool = False,
        is_chained: bool = False,
    ) -> float:
        """محاسبه بودجه زمانی واحد کل probe_proxy جهت هم‌ترازی دقیق با hard_cap و Watchdog."""
        if use_rescue_targets:
            return round(timeout_sec * 1.85, 2)
        return round(timeout_sec + (1.5 if is_chained else 1.0), 2)

    async def _request_http_single_packet(
        self,
        *,
        port: int,
        auth_header: str,
        target: ParsedTarget,
        timeout_sec: float,
    ) -> tuple[int, bytes, float, str, int | None, bool]:
        loop = asyncio.get_running_loop()
        t0 = time.perf_counter()
        fut: asyncio.Future[tuple[int, bytes, str, bool]] = loop.create_future()
        req_bytes = target.build_single_packet_http_proxy_req(auth_header, cache_buster=bool(getattr(self._config, "enable_204_cache_buster", True)))
        transport: asyncio.BaseTransport | None = None

        try:
            transport, _ = await asyncio.wait_for(
                loop.create_connection(
                    lambda: _SinglePacketHttpProtocol(req_bytes, target.is_204, fut),
                    "127.0.0.1",
                    port,
                ),
                timeout=min(2.0, max(0.1, timeout_sec)),
            )
            rem = max(0.05, timeout_sec - (time.perf_counter() - t0))
            status, body, err, has_origin_sig = await asyncio.wait_for(fut, timeout=rem)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return status, body, elapsed, err, None, has_origin_sig
        except asyncio.TimeoutError:
            return 0, b"", 0.0, "timeout", None, False
        except OSError as exc:
            win_err = getattr(exc, "winerror", None)
            if win_err in {10048, 10055, 10024}:
                return 0, b"", 0.0, f"win_socket_congestion_{win_err}", win_err, False
            err_no = getattr(exc, "errno", None)
            if err_no in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL}:
                return 0, b"", 0.0, f"posix_socket_congestion_{err_no}", 10055, False
            return 0, b"", 0.0, "os_error", win_err, False
        finally:
            if transport is not None:
                fast_close_transport(transport, linger_zero=True)

    async def _request_https_connect(
        self,
        *,
        port: int,
        auth_header: str,
        target: ParsedTarget,
        timeout_sec: float,
    ) -> tuple[int, bytes, float, str, int | None, bool]:
        loop = asyncio.get_running_loop()
        t0 = time.perf_counter()
        deadline = t0 + max(0.1, timeout_sec)
        transport: asyncio.BaseTransport | None = None

        try:
            proto = _BufferedTunnelProtocol()
            transport, _ = await asyncio.wait_for(
                loop.create_connection(lambda: proto, "127.0.0.1", port),
                timeout=min(2.0, max(0.1, timeout_sec)),
            )
            transport = _require_write_transport(transport)

            transport.write(target.build_connect_req(auth_header))
            connect_hdr = await proto.read_headers(deadline)
            if connect_hdr is None:
                return 0, b"", 0.0, "eof", None, False

            connect_status, _, _, _ = _parse_http_status_and_headers(connect_hdr)
            if connect_status == 407:
                return 407, b"", 0.0, "proxy_auth_failed", None, False
            if connect_status != 200:
                return connect_status, b"", 0.0, f"proxy_connect_{connect_status}", None, False

            rem = deadline - time.perf_counter()
            if rem <= 0:
                return 0, b"", 0.0, "timeout", None, False
            tls_transport = await self._upgrade_tls(
                transport, proto, server_hostname=target.host, timeout=rem
            )
            transport = tls_transport

            tls_transport.write(target.origin_req_bytes)
            resp_hdr = await proto.read_headers(deadline)
            if resp_hdr is None:
                return 0, b"", 0.0, "eof", None, False

            status_code, content_len, is_chunked, has_origin_sig = _parse_http_status_and_headers(resp_hdr)
            if target.is_204 or status_code != 200:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                return status_code, b"", elapsed, "", None, has_origin_sig

            body = await proto.read_http_body(content_len, is_chunked, deadline)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return status_code, body, elapsed, "", None, has_origin_sig

        except asyncio.TimeoutError:
            return 0, b"", 0.0, "timeout", None, False
        except ssl.SSLError:
            # رفع #5: خطای TLS مقصد داخل تونل هرگز به عنوان CERT_FAIL خود پراکسی طبقه‌بندی نمی‌شود
            return 0, b"", 0.0, "tunnel_tls_broken", None, False
        except ConnectionResetError:
            return 0, b"", 0.0, "connection_reset", None, False
        except BrokenPipeError:
            return 0, b"", 0.0, "broken_pipe", None, False
        except OSError as exc:
            win_err = getattr(exc, "winerror", None)
            if win_err in {10048, 10055, 10024}:
                return 0, b"", 0.0, f"win_socket_congestion_{win_err}", win_err, False
            err_no = getattr(exc, "errno", None)
            if err_no in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL}:
                return 0, b"", 0.0, f"posix_socket_congestion_{err_no}", 10055, False
            return 0, b"", 0.0, "os_error", win_err, False
        finally:
            if transport is not None:
                fast_close_transport(transport, linger_zero=True)

    async def _dispatch_request(
        self,
        *,
        port: int,
        auth_header: str,
        target: ParsedTarget,
        timeout_sec: float,
    ) -> tuple[int, bytes, float, str, int | None, bool]:
        if target.is_https:
            return await self._request_https_connect(
                port=port, auth_header=auth_header, target=target, timeout_sec=timeout_sec
            )
        return await self._request_http_single_packet(
            port=port, auth_header=auth_header, target=target, timeout_sec=timeout_sec
        )

    @staticmethod
    def _is_suspicious_captive_portal_body(body_str: str, target: ParsedTarget) -> bool:
        """
        گارد ضد هانی‌پات و Captive Portal روی HTTP پورت ۸۰ (v79):
        - رد صفحات HTML/اسکریپت جعلی که با کد 200 OK از سوی ISP تزریق می‌شوند.
        - برای اندپوینت Trace کلودفلر، بررسی وجود ساختار واقعی trace و معتبر بودن کد ۳حرفی colo (در صورت وجود).
        """
        low = body_str[:1024].lower()
        if "<html" in low or "<!doctype" in low or "<script" in low or "<title" in low:
            return True
        if target.is_trace:
            if "ip=" not in body_str:
                return True
            if not any(k in body_str for k in ("loc=", "colo=", "ts=", "fl=")):
                return True
            for ln in body_str.splitlines():
                if ln.startswith("colo="):
                    colo_v = ln.split("=", 1)[1].strip()
                    if colo_v and (len(colo_v) != 3 or not colo_v.isalpha() or not colo_v.isupper()):
                        return True
                    break
        return False

    def _evaluate_200_body(
        self,
        *,
        body_b: bytes,
        elapsed_ms: float,
        target: ParsedTarget,
        record: ProxyRecord,
        t_idx: int,
        used_trace_tracker: bool,
        used_rescue_tracker: bool = False,
        force_http_ping_type: bool = False,
    ) -> ProbeOutcome | None:
        """
        تحلیل واحد پاسخ HTTP 200 (مشترک بین تلاش اصلی و Retry 250ms خطای ساختگی هسته):
        - استخراج IPv4، کشور و Colo + گارد ضدنشت IP میزبان
        - پشتیبانی امن از ipv6_only_exit (با رد کردن آدرس‌های غیرعمومی/مسموم)
        """
        body_str = body_b.decode("utf-8", errors="replace")
        if self._is_suspicious_captive_portal_body(body_str, target):
            return None
        country = ""
        colo = ""
        if target.is_trace and "ip=" in body_str:
            raw_ip_str, country, colo = parse_cf_trace(body_str)
            ip_v4 = extract_valid_ipv4(raw_ip_str)
        else:
            raw_ip_str = body_str
            ip_v4 = extract_valid_ipv4(body_str)

        if not force_http_ping_type and target.is_https:
            p_type = "rescue_https"
        elif target.is_trace:
            p_type = "trace_http"
        else:
            p_type = "ipv4_http"

        tracker = (
            self._rescue_health
            if (used_rescue_tracker and self._rescue_health)
            else (self._trace_health if (used_trace_tracker and self._trace_health) else self._fast_health)
        )

        if ip_v4:
            if self._reject_host_ip and ip_v4 in self._host_ips:
                return ProbeOutcome(triage=TriageClass.HARD_FAIL, error_message="host_ip_leak")
            if t_idx >= 0:
                tracker.report_ok(t_idx, elapsed_ms)
            return ProbeOutcome(
                triage=TriageClass.ALIVE,
                exit_ipv4=ip_v4,
                country_code=country,
                colo=colo,
                ping_ms=max(1.0, elapsed_ms),
                ping_type=p_type,
                probe_source=target.url,
                is_cloudflare=record.is_cloudflare or is_cloudflare_ip(ip_v4),
            )

        raw_ip_clean = raw_ip_str.strip().splitlines()[0].strip() if raw_ip_str.strip() else ""
        if self._reject_host_ip and raw_ip_clean and raw_ip_clean in self._host_ips:
            return ProbeOutcome(triage=TriageClass.HARD_FAIL, error_message="host_ip_leak")

        if target.is_trace and "ip=" in body_str:
            valid_v6 = extract_valid_ipv6(raw_ip_str)
            if valid_v6:
                if self._reject_host_ip and valid_v6 in self._host_ips:
                    return ProbeOutcome(triage=TriageClass.HARD_FAIL, error_message="host_ip_leak")
                if t_idx >= 0:
                    tracker.report_ok(t_idx, elapsed_ms)
                return ProbeOutcome(
                    triage=TriageClass.ALIVE,
                    exit_ipv4="ipv6_only_exit",
                    country_code=country,
                    colo=colo,
                    ping_ms=max(1.0, elapsed_ms),
                    ping_type=p_type,
                    probe_source=target.url,
                    is_cloudflare=record.is_cloudflare,
                )
            return ProbeOutcome(triage=TriageClass.HARD_FAIL, error_message="non_global_or_poisoned_exit_ip")
        return None

    async def _try_204_fallback(
        self,
        *,
        port: int,
        auth_header: str,
        record: ProxyRecord,
        timeout_sec: float,
        rem_budget: float,
    ) -> ProbeOutcome | None:
        """Fallback سبک 204 صرفاً هنگام بلاک واقعی سایت مقصد با تأیید امضای مبدأ (has_origin_sig)."""
        if not self._targets_204 or rem_budget < 0.4:
            return None
        target_204 = self._targets_204[0]
        status, _, elapsed_ms, err_code, _, has_204_origin = await self._dispatch_request(
            port=port,
            auth_header=auth_header,
            target=target_204,
            timeout_sec=min(timeout_sec, rem_budget),
        )
        if not err_code and status == 204 and has_204_origin and not self._config.require_verified_exit_ip:
            return ProbeOutcome(
                triage=TriageClass.ALIVE,
                exit_ipv4="204_ok_ip_blocked",
                country_code="",
                colo="",
                ping_ms=max(1.0, elapsed_ms),
                ping_type="fallback_204_unverified",
                probe_source=target_204.url,
                is_cloudflare=record.is_cloudflare,
            )
        return None

    @staticmethod
    def _is_cf_node_for_probe(record: ProxyRecord) -> bool:
        """تشخیص نودهای کلودفلر / Worker / Pages جهت پرهیز از تله Error 1000 (کلودفلر-به-کلودفلر — v83)."""
        if record.is_cloudflare:
            return True
        for val in (record.server_host, record.sni, record.host_header):
            low = (val or "").lower()
            if ".workers.dev" in low or ".pages.dev" in low:
                return True
        return False

    @staticmethod
    def _is_cf_target_url(url: str) -> bool:
        low = (url or "").lower()
        return any(tok in low for tok in ("cloudflare.com", "1.1.1.1", "one.one.one.one", "1.0.0.1"))

    def _pick_probe_target(
        self,
        *,
        attempt: int,
        use_rescue_targets: bool,
        targets: list[ParsedTarget],
        tried_indices: set[int],
        tried_urls: set[str],
        avoid_cf_targets: bool = False,
        pivot_to_https: bool = False,
    ) -> tuple[int, ParsedTarget, bool, bool]:
        if not use_rescue_targets:
            if pivot_to_https and self._rescue_targets:
                https_cands = [
                    rt_t for rt_t in self._rescue_targets
                    if rt_t.is_https and rt_t.url not in tried_urls and (not avoid_cf_targets or not self._is_cf_target_url(rt_t.url))
                ]
                plain_https = [rt_t for rt_t in https_cands if not rt_t.is_trace]
                if plain_https:
                    return -1, plain_https[0], False, False
                if https_cands:
                    return -1, https_cands[0], False, False
            if avoid_cf_targets and attempt == 0:
                non_cf_excl = set(tried_urls) | {t.url for t in self._fast_targets if self._is_cf_target_url(t.url)}
                if len(non_cf_excl) < len(tried_urls) + len(self._fast_targets):
                    t_idx, target = self._fast_health.pick_target(exclude_indices=tried_indices, exclude_urls=non_cf_excl)
                    if not self._is_cf_target_url(target.url):
                        tried_indices.add(t_idx)
                        return t_idx, target, False, False
            if attempt == 0 and self._trace_health is not None:
                t_idx, target = self._trace_health.pick_target(exclude_urls=tried_urls, prefer_primary=True)
                return t_idx, target, True, False
            t_idx, target = self._fast_health.pick_target(exclude_indices=tried_indices, exclude_urls=tried_urls)
            tried_indices.add(t_idx)
            return t_idx, target, False, False
        if self._rescue_health is not None:
            if avoid_cf_targets and attempt == 0:
                non_cf_r = set(tried_urls) | {t.url for t in self._rescue_targets if self._is_cf_target_url(t.url)}
                t_idx, target = self._rescue_health.pick_target(exclude_urls=non_cf_r)
                if not self._is_cf_target_url(target.url):
                    return t_idx, target, False, True
            t_idx, target = self._rescue_health.pick_target(exclude_urls=tried_urls)
            return t_idx, target, False, True
        return -1, targets[attempt % len(targets)], False, False

    @staticmethod
    def _compute_step_timeout(
        *,
        rem: float,
        timeout_sec: float,
        attempt: int,
        max_attempts: int,
        use_rescue_targets: bool,
        tcp_ms: float | None,
    ) -> float:
        tcp_ms_v = tcp_ms or 0.0
        if (max_attempts - attempt) <= 1:
            return min(timeout_sec, rem)
        if use_rescue_targets:
            return min(timeout_sec, max(2.0, round(rem * (0.72 if tcp_ms_v >= 700.0 else 0.65), 2)))
        return min(timeout_sec, max(1.0, round(rem * (0.78 if tcp_ms_v >= 700.0 else 0.70), 2)))

    def _active_tracker(self, used_trace: bool, used_rescue: bool) -> TargetHealthTracker:
        if used_rescue and self._rescue_health is not None:
            return self._rescue_health
        if used_trace and self._trace_health is not None:
            return self._trace_health
        return self._fast_health

    async def probe_proxy(
        self,
        *,
        port: int,
        username: str,
        password: str,
        record: ProxyRecord,
        timeout_sec: float,
        during_congestion: bool = False,
        use_rescue_targets: bool = False,
        is_chained: bool = False,
        total_budget_sec: float | None = None,
        auth_header: str | None = None,
    ) -> ProbeOutcome:
        auth_header = auth_header if auth_header is not None else _make_basic_auth_header(username, password)
        budget = (
            total_budget_sec
            if total_budget_sec is not None
            else self.compute_probe_budget(
                timeout_sec, use_rescue_targets=use_rescue_targets, is_chained=is_chained
            )
        )
        overall_deadline = time.perf_counter() + max(0.5, budget)

        targets = self._rescue_targets if use_rescue_targets else self._fast_targets
        if use_rescue_targets:
            max_attempts = min(3, len(targets))
        else:
            total_avail = len({t.url for t in (*self._trace_targets, *self._fast_targets)})
            max_attempts = min(2, max(1, total_avail))

        tried_indices: set[int] = set()
        tried_urls: set[str] = set()
        saw_origin_http_block = False
        last_err = "timeout"
        last_win: int | None = None
        pivot_to_https = False

        for attempt in range(max_attempts):
            rem = overall_deadline - time.perf_counter()
            if rem <= 0.25:
                break
            avoid_cf = bool(getattr(self._config, "enable_cf_worker_non_cf_probe", True)) and self._is_cf_node_for_probe(record)
            t_idx, target, used_trace_tracker, used_rescue_tracker = self._pick_probe_target(
                attempt=attempt, use_rescue_targets=use_rescue_targets,
                targets=targets, tried_indices=tried_indices, tried_urls=tried_urls,
                avoid_cf_targets=avoid_cf, pivot_to_https=pivot_to_https,
            )
            tried_urls.add(target.url)
            step_timeout = self._compute_step_timeout(
                rem=rem, timeout_sec=timeout_sec, attempt=attempt, max_attempts=max_attempts,
                use_rescue_targets=use_rescue_targets, tcp_ms=record.tcp_ms,
            )

            status, body_b, elapsed_ms, err_code, win_err, has_origin_sig = await self._dispatch_request(
                port=port, auth_header=auth_header, target=target, timeout_sec=step_timeout
            )

            if err_code:
                last_err, last_win = err_code, win_err
                triage, reason = classify_probe_code(
                    err_code, record, win_error=win_err, during_congestion=during_congestion
                )
                can_failover_target = (
                    (attempt + 1 < max_attempts)
                    and (overall_deadline - time.perf_counter() >= 0.6)
                    and (
                        use_rescue_targets
                        or err_code in {"eof", "connection_reset", "broken_pipe", "tunnel_tls_broken"}
                    )
                )
                if not can_failover_target or triage in {
                    TriageClass.HARD_FAIL,
                    TriageClass.CERT_FAIL,
                    TriageClass.LOCAL_CONGESTION,
                }:
                    return ProbeOutcome(triage=triage, error_message=reason)
                if (
                    bool(getattr(self._config, 'enable_http_to_https_pivot', True))
                    and not target.is_https
                    and err_code in {'eof', 'connection_reset', 'broken_pipe'}
                ):
                    pivot_to_https = True
                continue

            if status == 200:
                evaluated = self._evaluate_200_body(
                    body_b=body_b, elapsed_ms=elapsed_ms, target=target,
                    record=record, t_idx=t_idx, used_trace_tracker=used_trace_tracker,
                    used_rescue_tracker=used_rescue_tracker,
                )
                if evaluated is not None:
                    return evaluated
                if has_origin_sig:
                    saw_origin_http_block = True
                    if t_idx >= 0:
                        self._active_tracker(used_trace_tracker, used_rescue_tracker).report_server_error(t_idx)
                last_err = "invalid_ip_response"
                continue

            if _is_local_core_synthetic_error(status, has_origin_sig, len(body_b)):
                last_err = f"core_http_{status}"
                rem_r = overall_deadline - time.perf_counter()
                if not use_rescue_targets and attempt == 0 and rem_r >= 0.8:
                    await asyncio.sleep(0.25)
                    r_st, r_body, r_ms, r_err, r_win, r_osig = await self._dispatch_request(
                        port=port,
                        auth_header=auth_header,
                        target=target,
                        timeout_sec=min(step_timeout, max(0.3, overall_deadline - time.perf_counter())),
                    )
                    if not r_err and r_st == 200:
                        evaluated_r = self._evaluate_200_body(
                            body_b=r_body, elapsed_ms=r_ms, target=target,
                            record=record, t_idx=t_idx, used_trace_tracker=used_trace_tracker,
                            force_http_ping_type=True,
                        )
                        if evaluated_r is not None:
                            return evaluated_r
                    elapsed_ms = max(elapsed_ms, r_ms)
                    if r_err:
                        last_err, last_win = r_err, r_win
                    elif _is_local_core_synthetic_error(r_st, r_osig, len(r_body)):
                        last_err = f"core_http_{r_st}"
                    else:
                        last_err = f"http_{r_st}"

                hs_progressed = elapsed_ms >= max(400.0, (record.tcp_ms or 0.0) * 1.5)
                triage, reason = classify_probe_code(
                    last_err, record, win_error=last_win,
                    during_congestion=during_congestion, handshake_progressed=hs_progressed,
                )
                if not use_rescue_targets or triage in {TriageClass.HARD_FAIL, TriageClass.CERT_FAIL}:
                    return ProbeOutcome(triage=triage, error_message=reason)
                continue

            last_err = f"http_{status}"
            if status == 407:
                return ProbeOutcome(triage=TriageClass.HARD_FAIL, error_message="http_407")
            saw_origin_http_block = True
            if has_origin_sig and t_idx >= 0:
                self._active_tracker(used_trace_tracker, used_rescue_tracker).report_server_error(t_idx)

        if saw_origin_http_block:
            fb_204 = await self._try_204_fallback(
                port=port, auth_header=auth_header, record=record,
                timeout_sec=timeout_sec, rem_budget=overall_deadline - time.perf_counter(),
            )
            if fb_204 is not None:
                return fb_204

        triage, reason = classify_probe_code(
            last_err, record, win_error=last_win, during_congestion=during_congestion
        )
        return ProbeOutcome(triage=triage, error_message=reason)


    async def probe_trace_and_warm_ping_keepalive(
        self,
        *,
        port: int,
        username: str,
        password: str,
        record: ProxyRecord,
        timeout_sec: float = 4.5,
        warm_samples: int = 2,
        auth_header: str | None = None,
    ) -> ProbeOutcome | None:
        """
        پروب ترکیبی تک‌سوکتی Keep-Alive (v81):
        - یک اتصال به پراکسی محلی باز می‌کند، ابتدا `GET /cdn-cgi/trace` با `Connection: keep-alive` می‌فرستد
          و در صورت دریافت IP معتبر و پاک، بلافاصله روی **همان سوکت گرم‌شده** `warm_samples` درخواست سبک
          `HEAD /generate_204` ارسال کرده و میانه RTT را در `ProbeOutcome.warm_ping_ms` برمی‌گرداند.
        - حذف کامل ۱ دور TCP + Proxy Handshake برای هر پراکسی سالم!
        """
        http_trace = next((t for t in self._trace_targets if not t.is_https), None)
        if http_trace is None:
            return None
        auth_hdr = auth_header if auth_header is not None else _make_basic_auth_header(username, password)
        loop = asyncio.get_running_loop()
        t0 = time.perf_counter()
        deadline = t0 + max(1.0, timeout_sec)
        transport: asyncio.BaseTransport | None = None
        try:
            proto = _BufferedTunnelProtocol()
            transport, _ = await asyncio.wait_for(
                loop.create_connection(lambda: proto, "127.0.0.1", port),
                timeout=min(2.0, max(0.3, timeout_sec)),
            )
            transport = _require_write_transport(transport)
            req_trace = (
                http_trace.build_single_packet_http_proxy_req(auth_hdr)
                .replace(b"Proxy-Connection: close", b"Proxy-Connection: keep-alive")
                .replace(b"Connection: close", b"Connection: keep-alive")
            )
            transport.write(req_trace)
            hdr1 = await proto.read_headers(deadline)
            if hdr1 is None:
                return None
            st1, cl1, ch1, _osig1 = _parse_http_status_and_headers(hdr1)
            if st1 != 200:
                return None
            body1 = await proto.read_http_body(cl1, ch1, deadline)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            out = self._evaluate_200_body(
                body_b=body1,
                elapsed_ms=elapsed_ms,
                target=http_trace,
                record=record,
                t_idx=0,
                used_trace_tracker=True,
                force_http_ping_type=True,
            )
            if out is None or out.triage != TriageClass.ALIVE:
                return out

            # پاک‌سازی بافر باقی‌مانده پاسخ ۱ (اگر چیزی بعد از cl1 در همان پکت آمده باشد)
            if cl1 is not None and len(proto._buf) >= cl1:
                del proto._buf[:cl1]
            else:
                proto._buf.clear()

            # روی همان سوکت گرم‌شده، درخواست‌های سبک Warm Ping را می‌فرستیم
            http_204 = next((t for t in self._targets_204 if not t.is_https), None) or ParsedTarget(
                "http://cp.cloudflare.com/generate_204", is_204=True
            )
            use_cb = bool(getattr(self._config, "enable_204_cache_buster", True))
            rtts: list[float] = []
            n_samp = max(1, min(3, int(warm_samples)))
            for idx in range(n_samp):
                if proto._closed or (deadline - time.perf_counter()) <= 0.25:
                    break
                raw_204 = http_204.build_single_packet_http_proxy_req(auth_hdr, cache_buster=use_cb)
                if idx + 1 < n_samp:
                    raw_204 = raw_204.replace(b"Proxy-Connection: close", b"Proxy-Connection: keep-alive").replace(
                        b"Connection: close", b"Connection: keep-alive"
                    )
                tw0 = time.perf_counter()
                transport.write(raw_204)
                hw = await proto.read_headers(deadline)
                if hw is None:
                    break
                stw, _, _, _ = _parse_http_status_and_headers(hw)
                if stw in {200, 204}:
                    rtts.append(round((time.perf_counter() - tw0) * 1000.0, 2))
                else:
                    break
            if rtts:
                out.warm_ping_ms = round(float(statistics.median(rtts)), 2)
            return out
        except Exception:
            return None
        finally:
            if transport is not None:
                fast_close_transport(transport, linger_zero=True)

    async def probe_warm_ping(
        self,
        *,
        port: int,
        username: str,
        password: str,
        timeout_sec: float,
        samples: int = 3,
        auth_header: str | None = None,
    ) -> float | None:
        """محاسبه دقیق Warm Ping با میانه چند نمونه روی تونل Keep-Alive (رفع O-2)."""
        # رفع D-6 / O-2: اولویت با اولین اندپوینت HTTP بدون TLS برای حذف سربار و نویز هندشیک TLS در Warm Ping
        http_204_list = [t for t in self._targets_204 if not t.is_https]
        https_204_list = [t for t in self._targets_204 if t.is_https]
        candidates_204 = http_204_list + https_204_list
        if not candidates_204:
            candidates_204 = [ParsedTarget("http://cp.cloudflare.com/generate_204", is_204=True)]

        auth_header = auth_header if auth_header is not None else _make_basic_auth_header(username, password)
        loop = asyncio.get_running_loop()
        deadline = time.perf_counter() + timeout_sec
        sample_cnt = max(1, min(5, int(samples)))

        for target in candidates_204[:2]:
            if (deadline - time.perf_counter()) <= 0.45:
                break
            transport: asyncio.BaseTransport | None = None
            try:
                proto = _BufferedTunnelProtocol()
                transport, _ = await asyncio.wait_for(
                    loop.create_connection(lambda: proto, "127.0.0.1", port),
                    timeout=min(2.0, max(0.3, deadline - time.perf_counter())),
                )
                transport = _require_write_transport(transport)

                transport.write(target.build_connect_req(auth_header))
                connect_hdr = await proto.read_headers(deadline)
                if connect_hdr is None:
                    continue
                c_status, _, _, _ = _parse_http_status_and_headers(connect_hdr)
                if c_status != 200:
                    continue

                active_transport: asyncio.WriteTransport = transport
                if target.is_https and SUPPORTS_START_TLS:
                    rem = max(0.4, deadline - time.perf_counter())
                    tls_t = await asyncio.wait_for(
                        loop.start_tls(transport, proto, self._ssl_ctx, server_hostname=target.host),
                        timeout=rem,
                    )
                    transport = tls_t
                    tls_t = _require_write_transport(tls_t)
                    active_transport = tls_t

                keep_alive_req = target.origin_req_bytes.replace(b"Connection: close", b"Connection: keep-alive")

                # درخواست ۱: گرم کردن تونل و TLS
                active_transport.write(keep_alive_req)
                h1 = await proto.read_headers(deadline)
                if h1 is None:
                    continue
                s1, _, _, _ = _parse_http_status_and_headers(h1)
                if s1 not in {200, 204}:
                    continue

                # نمونه‌گیری روی همان تونل گرم و محاسبه میانه (O-2)
                rtts: list[float] = []
                for idx in range(sample_cnt):
                    if proto._closed or (deadline - time.perf_counter()) <= 0.15:
                        break
                    req_i = target.origin_req_bytes if idx + 1 == sample_cnt else keep_alive_req
                    t0 = time.perf_counter()
                    active_transport.write(req_i)
                    hi = await proto.read_headers(deadline)
                    if hi is None:
                        break
                    si, _, _, _ = _parse_http_status_and_headers(hi)
                    if si in {200, 204}:
                        rtts.append(round((time.perf_counter() - t0) * 1000.0, 2))
                    else:
                        break

                if rtts:
                    return round(float(statistics.median(rtts)), 2)
            except Exception:
                continue
            finally:
                if transport is not None:
                    fast_close_transport(transport, linger_zero=True)
        return None

    async def probe_anti_dpi_cut(
        self,
        *,
        port: int,
        username: str,
        password: str,
        target_bytes: int = 65536,
        timeout_sec: float = 8.0,
        auth_header: str | None = None,
    ) -> tuple[str, float | None]:
        """تست ضدقطع ۶۴KB (نسخه سازگار با رابط قبلی — ارجاع به probe_anti_dpi_cut_with_ttfb)."""
        st, spd, _ttfb = await self.probe_anti_dpi_cut_with_ttfb(
            port=port,
            username=username,
            password=password,
            target_bytes=target_bytes,
            timeout_sec=timeout_sec,
            auth_header=auth_header,
        )
        return st, spd

    async def probe_anti_dpi_cut_with_ttfb(
        self,
        *,
        port: int,
        username: str,
        password: str,
        target_bytes: int = 65536,
        timeout_sec: float = 8.0,
        auth_header: str | None = None,
        prefer_non_cf: bool = False,
    ) -> tuple[str, float | None, float | None]:
        """
        تست ضدقطع پس از هندشیک DPI ایران با Hedged Stall-Cut و ثبت TTFB (v79):
        - ("ok", speed_kib_s, ttfb_ms): دریافت کامل target_bytes تایید شد.
        - ("dpi_cut", partial_kib_s, ttfb_ms): قطع/Stall وسط بدنه روی حداقل ۲ آینه مستقل تایید شد.
        - ("unconfirmed_cut", partial_kib_s, ttfb_ms): فقط ۱ آینه قطع شد.
        - ("slow", slow_kib_s, ttfb_ms): دریافت پیوسته ولی کندتر از مهلت (قطع DPI نیست).
        - ("unknown", None, None): همه آینه‌ها امتناع کردند.
        - بهینه‌سازی v79 (Hedged Stall-Cut): اگر آینه اول وسط بدنه بیش از ~1.5s بدون بایت جدید گیر کند،
          آینه دوم فوراً به‌صورت موازی استارت می‌خورد تا تایید ۲آینه‌ای یا بازیابی با سرعت ۳x انجام شود.
        """
        speed_targets = self._speed_targets
        if not speed_targets:
            return "unknown", None, None

        auth_header = auth_header if auth_header is not None else _make_basic_auth_header(username, password)
        loop = asyncio.get_running_loop()
        use_adapt_dpi = bool(getattr(self._config, "enable_adaptive_dpi_bytes", True)) and int(target_bytes) == int(self._config.anti_dpi_cut_bytes)
        required_bytes = max(16384, self._dpi_byte_tracker.effective_target_bytes(enabled=use_adapt_dpi) if use_adapt_dpi else int(target_bytes))
        range_end = required_bytes - 1
        stall_limit = max(1.0, float(self._config.anti_dpi_stall_timeout_sec))
        hedge_stall_sec = min(1.5, max(0.6, stall_limit * 0.6))
        confirm_needed = max(1, min(len(speed_targets), int(self._config.anti_dpi_confirm_mirrors)))

        ordered_spd_idx = (
            self._speed_health.ordered_indices()
            if self._speed_health is not None
            else list(range(len(speed_targets)))
        )
        if prefer_non_cf and len(ordered_spd_idx) >= 2:
            non_cf_idx = [idx for idx in ordered_spd_idx if not self._is_cf_target_url(speed_targets[idx].url)]
            cf_idx = [idx for idx in ordered_spd_idx if self._is_cf_target_url(speed_targets[idx].url)]
            if non_cf_idx:
                ordered_spd_idx = non_cf_idx + cf_idx

        async def _probe_one_mirror(
            s_idx: int,
            *,
            on_mid_stall: asyncio.Event | None = None,
        ) -> tuple[str, float | None, float | None]:
            target = speed_targets[s_idx]
            if target.is_https and not SUPPORTS_START_TLS:
                return "skip", None, None
            deadline = time.perf_counter() + timeout_sec
            transport: asyncio.BaseTransport | None = None
            ttfb_ms: float | None = None
            try:
                proto = _BufferedTunnelProtocol()
                transport, _ = await asyncio.wait_for(
                    loop.create_connection(lambda: proto, "127.0.0.1", port),
                    timeout=min(2.5, timeout_sec),
                )
                transport = _require_write_transport(transport)

                transport.write(target.build_connect_req(auth_header))
                connect_hdr = await proto.read_headers(deadline)
                if connect_hdr is None:
                    return "skip", None, None
                c_status, _, _, _ = _parse_http_status_and_headers(connect_hdr)
                if c_status != 200:
                    return "skip", None, None

                active_t: asyncio.WriteTransport = transport
                if target.is_https:
                    rem = max(0.5, deadline - time.perf_counter())
                    tls_t = await self._upgrade_tls(
                        transport, proto, server_hostname=target.host, timeout=rem
                    )
                    transport = tls_t
                    active_t = tls_t  # type: ignore[assignment]

                req = target.build_range_get_req(range_end)
                t_req = time.perf_counter()
                active_t.write(req)
                hdr = await proto.read_headers(deadline)
                if hdr is None:
                    return "skip", None, None
                ttfb_ms = round(max(1.0, (time.perf_counter() - t_req) * 1000.0), 1)
                status, content_len, is_chunked_dpi, _ = _parse_http_status_and_headers(hdr)
                if status in {403, 429, 503}:
                    if self._speed_health is not None:
                        self._speed_health.report_server_error(s_idx)
                    return "skip", None, ttfb_ms
                if status not in {200, 206}:
                    return "skip", None, ttfb_ms

                if status == 206:
                    cr_val = ""
                    for hline in hdr.split(b"\r\n")[1:]:
                        k, sep, v = hline.partition(b":")
                        if sep and k.strip().lower() == b"content-range":
                            cr_val = v.decode("ascii", errors="ignore").strip().lower()
                            break
                    if cr_val and not cr_val.startswith("bytes 0-"):
                        return "skip", None, ttfb_ms

                if content_len is not None and content_len < required_bytes:
                    return "skip", None, ttfb_ms

                chunk_counter = _IncrementalChunkedCounter() if is_chunked_dpi else None

                def _effective_payload_len() -> int:
                    if chunk_counter is None:
                        return len(proto._buf)
                    return chunk_counter.feed(proto._buf)

                last_byte_ts = time.perf_counter()
                raw_seen = len(proto._buf)
                received = _effective_payload_len()
                tarpit_win_ts = last_byte_ts
                tarpit_win_bytes = received
                stalled_mid_body = False
                hedge_signaled = False

                while received < required_bytes:
                    seq = proto._seq
                    if proto._closed:
                        break
                    now_t = time.perf_counter()
                    rem = deadline - now_t
                    if rem <= 0:
                        break
                    wait_slice = min(rem, hedge_stall_sec if (on_mid_stall is not None and not hedge_signaled) else stall_limit)
                    try:
                        await proto._wait_more(wait_slice, seen_seq=seq)
                    except asyncio.TimeoutError:
                        idle_for = time.perf_counter() - last_byte_ts
                        if len(proto._buf) == raw_seen and idle_for >= (stall_limit - 0.05):
                            stalled_mid_body = True
                            break
                        if on_mid_stall is not None and not hedge_signaled and len(proto._buf) == raw_seen and idle_for >= (hedge_stall_sec - 0.05):
                            hedge_signaled = True
                            on_mid_stall.set()
                            continue
                        if len(proto._buf) == raw_seen:
                            stalled_mid_body = True
                            break
                    new_raw = len(proto._buf)
                    if new_raw > raw_seen:
                        raw_seen = new_raw
                        received = _effective_payload_len()
                        now_b = time.perf_counter()
                        last_byte_ts = now_b
                        # تشخیص تله Tarpit DPI ایران: پس از جهش اولیه >=12KB افت شدید به <3KB/s به مدت >=2s (v85)
                        if received >= 12288 and (now_b - tarpit_win_ts) >= 2.0:
                            win_kbps = ((received - tarpit_win_bytes) / 1024.0) / max(0.1, now_b - tarpit_win_ts)
                            if win_kbps < 3.0:
                                if on_mid_stall is not None and not hedge_signaled:
                                    hedge_signaled = True
                                    on_mid_stall.set()
                                stalled_mid_body = True
                                break
                            tarpit_win_ts = now_b
                            tarpit_win_bytes = received
                    elif (time.perf_counter() - last_byte_ts) >= stall_limit:
                        stalled_mid_body = True
                        break

                total_elapsed = max(0.01, time.perf_counter() - t_req)
                if received >= required_bytes:
                    if self._speed_health is not None:
                        self._speed_health.report_ok(s_idx, total_elapsed * 1000.0)
                    speed_kib_s = round((received / 1024.0) / total_elapsed, 1)
                    return "ok", speed_kib_s, ttfb_ms

                spd_val = round((received / 1024.0) / total_elapsed, 1) if received > 0 else 0.0
                if proto._closed or stalled_mid_body or received == 0:
                    if received > 0:
                        self._dpi_byte_tracker.record_cut_offset(received)
                    return "cut", spd_val, ttfb_ms
                return "slow", spd_val, ttfb_ms
            except asyncio.TimeoutError:
                if self._speed_health is not None:
                    self._speed_health.report_timeout(s_idx, timeout_sec * 1000.0)
                return "skip", None, ttfb_ms
            except Exception:
                return "skip", None, ttfb_ms
            finally:
                if transport is not None:
                    fast_close_transport(transport, linger_zero=True)

        cut_confirm_count = 0
        saw_steady_slow = False
        best_partial_speed: float | None = None
        best_slow_speed: float | None = None
        best_ttfb_ms: float | None = None

        def _record_dpi_stat(final_st: str) -> None:
            if final_st in {"ok", "dpi_cut", "unconfirmed_cut", "slow"}:
                self._dpi_total_probes += 1
                if final_st == "dpi_cut":
                    self._dpi_cut_probes += 1

        # v82 Adaptive Dual-Mirror Staggered Race: هنگام نرخ برش DPI >= 30%، آینه دوم با تاخیر 150ms هم‌زمان اجرا می‌شود
        high_cut_env = (
            bool(getattr(self._config, "enable_dpi_dual_mirror_race", True))
            and self._dpi_total_probes >= 6
            and self.observed_dpi_cut_rate >= 0.30
        )

        i = 0
        while i < len(ordered_spd_idx):
            s_idx = ordered_spd_idx[i]
            can_hedge = (i + 1) < len(ordered_spd_idx) and confirm_needed >= 2
            if can_hedge:
                stall_ev = asyncio.Event()
                t_primary = asyncio.create_task(_probe_one_mirror(s_idx, on_mid_stall=stall_ev))
                t_hedge: asyncio.Task[tuple[str, float | None, float | None]] | None = None
                if high_cut_env:
                    self._dpi_dual_race_triggers += 1
                    t_ev = asyncio.create_task(asyncio.sleep(0.15))
                else:
                    t_ev = asyncio.create_task(stall_ev.wait())
                try:
                    done_1, _ = await asyncio.wait({t_primary, t_ev}, return_when=asyncio.FIRST_COMPLETED)
                    await cancel_and_drain([t_ev])
                    if t_primary in done_1:
                        m_st, m_spd, m_ttfb = t_primary.result()
                        if m_ttfb is not None and best_ttfb_ms is None:
                            best_ttfb_ms = m_ttfb
                        if m_st == "ok":
                            _record_dpi_stat("ok")
                            return "ok", m_spd, m_ttfb
                        if m_st == "cut":
                            cut_confirm_count += 1
                            if m_spd is not None and (best_partial_speed is None or m_spd > best_partial_speed):
                                best_partial_speed = m_spd
                            if cut_confirm_count >= confirm_needed:
                                _record_dpi_stat("dpi_cut")
                                return "dpi_cut", best_partial_speed, best_ttfb_ms
                        elif m_st == "slow":
                            saw_steady_slow = True
                            if m_spd is not None and (best_slow_speed is None or m_spd > best_slow_speed):
                                best_slow_speed = m_spd
                        i += 1
                        continue

                    # آینه اول Stall شد یا محیط با نرخ برش بالا بود (150ms) -> مسابقه موازی آینه دوم
                    t_hedge = asyncio.create_task(_probe_one_mirror(ordered_spd_idx[i + 1]))
                    pending_h: set[asyncio.Task[tuple[str, float | None, float | None]]] = {t_primary, t_hedge}
                    while pending_h:
                        done_h, pending_h = await asyncio.wait(pending_h, return_when=asyncio.FIRST_COMPLETED)
                        for ft in done_h:
                            m_st, m_spd, m_ttfb = ft.result()
                            if m_ttfb is not None and best_ttfb_ms is None:
                                best_ttfb_ms = m_ttfb
                            if m_st == "ok":
                                _record_dpi_stat("ok")
                                return "ok", m_spd, m_ttfb
                            if m_st == "cut":
                                cut_confirm_count += 1
                                if m_spd is not None and (best_partial_speed is None or m_spd > best_partial_speed):
                                    best_partial_speed = m_spd
                                if cut_confirm_count >= confirm_needed:
                                    _record_dpi_stat("dpi_cut")
                                    return "dpi_cut", best_partial_speed, best_ttfb_ms
                            elif m_st == "slow":
                                saw_steady_slow = True
                                if m_spd is not None and (best_slow_speed is None or m_spd > best_slow_speed):
                                    best_slow_speed = m_spd
                    i += 2
                    continue
                finally:
                    await cancel_and_drain([t for t in (t_ev, t_primary, t_hedge) if t is not None])

            m_st, m_spd, m_ttfb = await _probe_one_mirror(s_idx)
            if m_ttfb is not None and best_ttfb_ms is None:
                best_ttfb_ms = m_ttfb
            if m_st == "ok":
                _record_dpi_stat("ok")
                return "ok", m_spd, m_ttfb
            if m_st == "cut":
                cut_confirm_count += 1
                if m_spd is not None and (best_partial_speed is None or m_spd > best_partial_speed):
                    best_partial_speed = m_spd
                if cut_confirm_count >= confirm_needed:
                    _record_dpi_stat("dpi_cut")
                    return "dpi_cut", best_partial_speed, best_ttfb_ms
            elif m_st == "slow":
                saw_steady_slow = True
                if m_spd is not None and (best_slow_speed is None or m_spd > best_slow_speed):
                    best_slow_speed = m_spd
            i += 1

        if cut_confirm_count >= confirm_needed:
            _record_dpi_stat("dpi_cut")
            return "dpi_cut", best_partial_speed, best_ttfb_ms
        if cut_confirm_count > 0:
            _record_dpi_stat("unconfirmed_cut")
            return "unconfirmed_cut", best_partial_speed, best_ttfb_ms
        if saw_steady_slow:
            _record_dpi_stat("slow")
            return "slow", best_slow_speed, best_ttfb_ms
        return "unknown", None, best_ttfb_ms

    async def probe_serial_benchmark(
        self,
        *,
        port: int,
        username: str,
        password: str,
        download_bytes: int = 1_048_576,
        timeout_sec: float = 12.0,
        test_upload: bool = True,
        stability_rounds: int = 3,
        auth_header: str | None = None,
    ) -> tuple[float | None, bool | None, float | None, int | None]:
        """
        بنچمارک دقیق و کاملاً ترتیبی (concurrency=1، الهام از v2rayV و V2RayDAR):
        1) سنجش سرعت دانلود واقعی بدون رقابت پهنای باند (download_bytes، پیش‌فرض ۱MB)
        2) سنجش قابلیت آپلود واقعی (HTTP POST 32KB به speed.cloudflare.com/__up یا fallback)
        3) سنجش پایداری چنددوره‌ای و Jitter (انحراف معیار پینگ و نرخ موفقیت ۰ تا ۱۰۰)
        خروجی: (real_speed_kbps, upload_ok, jitter_ms, stability_score)
        """
        auth_hdr = auth_header if auth_header is not None else _make_basic_auth_header(username, password)
        loop = asyncio.get_running_loop()

        # --- بخش ۱: سرعت دانلود واقعی (تکی) ---
        real_speed_kbps: float | None = None
        req_bytes = max(65536, int(download_bytes))
        dl_targets = self._speed_targets or (ParsedTarget(f"https://speed.cloudflare.com/__down?bytes={req_bytes}"),)
        for tgt in dl_targets:
            if tgt.is_https and not SUPPORTS_START_TLS:
                continue
            dl_path = tgt.path
            if "speed.cloudflare.com" in tgt.host and "__down" in dl_path:
                dl_path = f"/__down?bytes={req_bytes}"
            deadline = time.perf_counter() + max(3.0, timeout_sec)
            transport: asyncio.BaseTransport | None = None
            try:
                proto = _BufferedTunnelProtocol()
                transport, _ = await asyncio.wait_for(
                    loop.create_connection(lambda: proto, "127.0.0.1", port),
                    timeout=min(2.5, timeout_sec),
                )
                transport = _require_write_transport(transport)
                transport.write(tgt.build_connect_req(auth_hdr))
                c_hdr = await proto.read_headers(deadline)
                if c_hdr is None or _parse_http_status_and_headers(c_hdr)[0] != 200:
                    continue
                active_t: asyncio.WriteTransport = transport
                if tgt.is_https:
                    tls_t = await self._upgrade_tls(
                        transport, proto, server_hostname=tgt.host, timeout=max(0.5, deadline - time.perf_counter())
                    )
                    transport = tls_t
                    active_t = tls_t  # type: ignore[assignment]
                req = (
                    f"GET {dl_path} HTTP/1.1\r\n"
                    f"Host: {tgt.host_hdr}\r\n"
                    f"Range: bytes=0-{req_bytes - 1}\r\n"
                    f"User-Agent: Mozilla/5.0\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                active_t.write(req)
                r_hdr = await proto.read_headers(deadline)
                if r_hdr is None:
                    continue
                st_code, _, is_ch, _ = _parse_http_status_and_headers(r_hdr)
                if st_code not in {200, 206}:
                    continue
                t_body_start = time.perf_counter()
                got = count_chunked_payload_bytes(proto._buf) if is_ch else len(proto._buf)
                use_early_slope = bool(getattr(self._config, "enable_early_slope_benchmark", True))
                slope_samples: list[float] = []
                last_sample_ts = t_body_start
                last_sample_bytes = got
                while got < req_bytes and not proto._closed:
                    rem = deadline - time.perf_counter()
                    if rem <= 0:
                        break
                    seq = proto._seq
                    try:
                        await proto._wait_more(min(rem, 1.5 if use_early_slope else 3.0), seen_seq=seq)
                    except asyncio.TimeoutError:
                        break
                    got = count_chunked_payload_bytes(proto._buf) if is_ch else len(proto._buf)
                    if use_early_slope:
                        now_s = time.perf_counter()
                        win_dt = now_s - last_sample_ts
                        if win_dt >= 0.45:
                            win_kbps = ((got - last_sample_bytes) / 1024.0) / max(0.01, win_dt)
                            slope_samples.append(win_kbps)
                            last_sample_ts = now_s
                            last_sample_bytes = got
                            tot_dt = now_s - t_body_start
                            # توقف زودهنگام پس از >=2.5s یا >=256KB اگر سرعت تثبیت شده (CV<8%) یا آشکارا کند (<80KB/s) باشد
                            if (tot_dt >= 2.5 or got >= 262144) and len(slope_samples) >= 3:
                                recent3 = slope_samples[-3:]
                                mean_s = sum(recent3) / 3.0
                                if mean_s < 80.0 and got >= 32768:
                                    break
                                if mean_s > 0 and (statistics.pstdev(recent3) / mean_s) < 0.08:
                                    break
                if got >= 32768:
                    dt = max(0.01, time.perf_counter() - t_body_start)
                    real_speed_kbps = round((got / 1024.0) / dt, 1)
                    break
            except Exception:
                continue
            finally:
                if transport is not None:
                    fast_close_transport(transport, linger_zero=True)

        # --- بخش ۲: بررسی قابلیت آپلود واقعی (HTTP POST 32KB) ---
        upload_ok: bool | None = None
        if test_upload:
            up_target = ParsedTarget("https://speed.cloudflare.com/__up" if SUPPORTS_START_TLS else "http://httpbin.org/post")
            up_deadline = time.perf_counter() + min(6.0, timeout_sec)
            up_transport: asyncio.BaseTransport | None = None
            try:
                proto_u = _BufferedTunnelProtocol()
                up_transport, _ = await asyncio.wait_for(
                    loop.create_connection(lambda: proto_u, "127.0.0.1", port),
                    timeout=2.5,
                )
                up_transport = _require_write_transport(up_transport)
                up_transport.write(up_target.build_connect_req(auth_hdr))
                c_hdr = await proto_u.read_headers(up_deadline)
                if c_hdr is not None and _parse_http_status_and_headers(c_hdr)[0] == 200:
                    act_u: asyncio.WriteTransport = up_transport
                    if up_target.is_https:
                        tls_u = await asyncio.wait_for(
                            loop.start_tls(up_transport, proto_u, self._ssl_ctx, server_hostname=up_target.host),
                            timeout=max(0.5, up_deadline - time.perf_counter()),
                        )
                        up_transport = tls_u
                        tls_u = _require_write_transport(tls_u)
                        act_u = tls_u
                    up_body = b"0" * 32768
                    up_req = (
                        f"POST {up_target.path} HTTP/1.1\r\n"
                        f"Host: {up_target.host_hdr}\r\n"
                        f"Content-Type: application/octet-stream\r\n"
                        f"Content-Length: {len(up_body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + up_body
                    act_u.write(up_req)
                    u_hdr = await proto_u.read_headers(up_deadline)
                    if u_hdr is not None:
                        u_st = _parse_http_status_and_headers(u_hdr)[0]
                        upload_ok = 200 <= u_st < 400
                    else:
                        upload_ok = False
                else:
                    upload_ok = False
            except Exception:
                upload_ok = False
            finally:
                if up_transport is not None:
                    fast_close_transport(up_transport, linger_zero=True)

        # --- بخش ۳: سنجش پایداری چنددوره‌ای و Jitter ---
        rounds = max(2, min(6, int(stability_rounds)))
        http_204 = next((t for t in self._targets_204 if not t.is_https), None)
        ping_tgt = http_204 or ParsedTarget("http://cp.cloudflare.com/generate_204", is_204=True)
        ok_rtts: list[float] = []
        for _ in range(rounds):
            st_p, _, ms_p, err_p, _, _ = await self._dispatch_request(
                port=port, auth_header=auth_hdr, target=ping_tgt, timeout_sec=min(4.0, timeout_sec)
            )
            if not err_p and st_p in {200, 204}:
                ok_rtts.append(max(1.0, ms_p))
        jitter_ms: float | None = None
        stability_score: int | None = None
        if ok_rtts:
            success_ratio = len(ok_rtts) / rounds
            if len(ok_rtts) >= 2:
                jitter_ms = round(float(statistics.pstdev(ok_rtts)), 1)
            else:
                jitter_ms = 0.0
            jitter_penalty = min(35.0, (jitter_ms / 10.0) * 3.0)
            stability_score = max(0, min(100, int(round(success_ratio * 100.0 - jitter_penalty))))
        else:
            stability_score = 0

        return real_speed_kbps, upload_ok, jitter_ms, stability_score

    async def _fetch_unlock_response(
        self,
        *,
        port: int,
        auth_header: str,
        url: str,
        timeout_sec: float,
    ) -> object:
        """درخواست HTTP/HTTPS کامل (کد وضعیت + هدرهای کلیدی + بدنه) جهت تحلیل دقیق آنلاک سرویس‌ها."""
        from scanner.unlock_checker import UnlockProbeResponse

        tgt = ParsedTarget(url, is_204=("generate_204" in url))
        if tgt.is_https and not SUPPORTS_START_TLS:
            return UnlockProbeResponse(status=0, headers_lower={}, body_text="", error="no_start_tls")
        loop = asyncio.get_running_loop()
        deadline = time.perf_counter() + max(1.0, timeout_sec)
        transport: asyncio.BaseTransport | None = None
        try:
            proto = _BufferedTunnelProtocol()
            transport, _ = await asyncio.wait_for(
                loop.create_connection(lambda: proto, "127.0.0.1", port),
                timeout=min(2.5, timeout_sec),
            )
            transport = _require_write_transport(transport)
            if tgt.is_https:
                transport.write(tgt.build_connect_req(auth_header))
                c_hdr = await proto.read_headers(deadline)
                if c_hdr is None:
                    return UnlockProbeResponse(status=0, headers_lower={}, body_text="", error="connect_eof")
                c_st = _parse_http_status_and_headers(c_hdr)[0]
                if c_st != 200:
                    return UnlockProbeResponse(status=c_st, headers_lower={}, body_text="", error=f"connect_{c_st}")
                tls_t = await asyncio.wait_for(
                    loop.start_tls(transport, proto, self._ssl_ctx, server_hostname=tgt.host),
                    timeout=max(0.5, deadline - time.perf_counter()),
                )
                transport = tls_t
                tls_t = _require_write_transport(tls_t)
                transport.write(tgt.origin_req_bytes)
            else:
                transport.write(tgt.build_single_packet_http_proxy_req(auth_header))

            r_hdr = await proto.read_headers(deadline)
            if r_hdr is None:
                return UnlockProbeResponse(status=0, headers_lower={}, body_text="", error="eof")
            hdr_lines = r_hdr.split(b"\r\n")
            hdrs: dict[str, str] = {}
            for hl in hdr_lines[1:]:
                k, sep, v = hl.partition(b":")
                if sep:
                    hdrs[k.strip().lower().decode("ascii", errors="ignore")] = v.strip().decode("latin-1", errors="ignore")
            st_code, c_len, is_ch, _ = _parse_http_status_and_headers(r_hdr)
            body_b = b""
            if not tgt.is_204 and st_code not in {204, 304}:
                try:
                    body_b = await proto.read_http_body(c_len, is_ch, min(deadline, time.perf_counter() + 2.5))
                except Exception:
                    body_b = bytes(proto._buf[:8192])
            return UnlockProbeResponse(
                status=st_code,
                headers_lower=hdrs,
                body_text=body_b[:16384].decode("utf-8", errors="replace"),
                error="",
            )
        except Exception as exc:
            return UnlockProbeResponse(status=0, headers_lower={}, body_text="", error=type(exc).__name__)
        finally:
            if transport is not None:
                fast_close_transport(transport, linger_zero=True)

    async def probe_site_unlocks(
        self,
        *,
        port: int,
        username: str,
        password: str,
        targets: tuple[str, ...],
        timeout_sec: float = 5.0,
        auth_header: str | None = None,
    ) -> list[str]:
        """تست عمیق دسترسی AI (ChatGPT Web/API، Claude، Gemini) و استریمینگ (Netflix Full/Orig، YouTube Region، Disney+، TikTok)."""
        from scanner.unlock_checker import run_deep_unlock_checks

        auth_hdr = auth_header if auth_header is not None else _make_basic_auth_header(username, password)

        async def _fetch(url: str):
            return await self._fetch_unlock_response(
                port=port, auth_header=auth_hdr, url=url, timeout_sec=timeout_sec
            )

        return await run_deep_unlock_checks(targets, _fetch)

    async def probe_udp_nat(
        self,
        *,
        socks_port: int,
        username: str = "",
        password: str = "",
        timeout_sec: float = 4.0,
    ) -> tuple[bool, str]:
        """پروب واقعی UDP Relay و تشخیص نوع NAT (FullCone/Restricted/Symmetric/NoUDP) از طریق STUN RFC 5780."""
        from scanner.udp_nat_prober import probe_udp_nat_via_socks5

        res = await probe_udp_nat_via_socks5(
            socks_port=socks_port,
            username=username,
            password=password,
            timeout_sec=timeout_sec,
        )
        return res.udp_ok, res.nat_type
