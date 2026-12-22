from __future__ import annotations

import asyncio
import re
import secrets
import ssl
import statistics
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from utils import json_compat as orjson

from config import AppConfig
from utils.net_socket import get_shared_ssl_context, fast_close_writer
from utils.async_helpers import gather_or_cancel
from utils.port_pool import PortPool
from utils.upstream import UpstreamProxy, open_stream_via_upstream
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

# نسخه‌های پس‌گرفته‌شده Xray-core که باگ کلید Root CA داشتند
_RETRACTED_XRAY_VERSIONS = ("26.10.12", "26.10.13", "26.10.14")
_VER_RE = re.compile(r"Xray\s+(\d+\.\d+\.\d+)")


@dataclass(frozen=True, slots=True)
class DpiProfile:
    name: str
    tcp_finalmask: dict
    udp_finalmask: dict
    utls_fp: str


DEFAULT_DPI_PROFILES: tuple[DpiProfile, ...] = (
    DpiProfile(
        name="tlshello_micro",
        tcp_finalmask={
            "type": "fragment",
            "settings": {"packets": "tlshello", "length": "10-20", "interval": "10-20"},
        },
        udp_finalmask={
            "type": "noise",
            "settings": {"noise": [{"rand": "10-40", "delay": "5-15"}]},
        },
        utls_fp="chrome",
    ),
    DpiProfile(
        name="tcp_split_1_3",
        tcp_finalmask={
            "type": "fragment",
            "settings": {"packets": "1-3", "length": "10-30", "interval": "5-15"},
        },
        udp_finalmask={
            "type": "noise",
            "settings": {"noise": [{"rand": "10-50", "delay": "5-10"}]},
        },
        utls_fp="randomized",
    ),
    DpiProfile(
        name="tcp_split_1_1",
        tcp_finalmask={
            "type": "fragment",
            "settings": {"packets": "1-1", "length": "10-20", "interval": "10-20"},
        },
        udp_finalmask={
            "type": "noise",
            "settings": {"noise": [{"rand": "15-60", "delay": "8-15"}]},
        },
        utls_fp="firefox",
    ),
    DpiProfile(
        name="tlshello_fast",
        tcp_finalmask={
            "type": "fragment",
            "settings": {"packets": "tlshello", "length": "40-80", "interval": "1-5"},
        },
        udp_finalmask={
            "type": "noise",
            "settings": {"noise": [{"rand": "10-40", "delay": "3-10"}]},
        },
        utls_fp="chrome",
    ),
)

# اهداف کالیبراسیون FinalMask (شامل SNIهای پرتکرار و حساس به DPI روی رنج‌های غیرفیلتر IP)
_DPI_CALIBRATION_URLS: tuple[str, ...] = (
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://cp.cloudflare.com/generate_204",
    "https://www.gstatic.com/generate_204",
)


@dataclass(slots=True)
class IspPreflightReport:
    xray_version_warning: str
    working_doh_endpoints: tuple[str, ...]
    dead_doh_endpoints: tuple[str, ...]
    selected_dpi_profile: DpiProfile
    dpi_profile_ms: float | None = None


def check_xray_version_warning(xray_ver_str: str) -> str:
    """بررسی باینری xray.exe جهت هشدار درباره نسخه‌های معیوب/پس‌گرفته‌شده 26.10.x."""
    m = _VER_RE.search(xray_ver_str or "")
    if not m:
        return ""
    ver = m.group(1)
    if ver in _RETRACTED_XRAY_VERSIONS:
        return (
            f"Warning: Xray-core v{ver} was retracted due to internal Root CA key issues! "
            "Upgrade bin/xray.exe to v26.11.9+ (Chrome 155+ uTLS + MPTCP fix)."
        )
    return ""


async def _check_single_doh(
    url: str,
    upstream: UpstreamProxy | None,
    ssl_ctx: ssl.SSLContext,
    timeout: float,
) -> tuple[str, float | None]:
    """تست سلامت یک سرور DoH با خوانش کامل بدنه پاسخ تا EOF/16KB (رفع باگ read تک‌مرحله‌ای)."""
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    is_https = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/dns-query"
    host_hdr = host if port in (80, 443) else f"{host}:{port}"

    writer: asyncio.StreamWriter | None = None
    t0 = time.perf_counter()
    deadline = t0 + timeout
    try:
        if upstream is not None:
            reader, writer = await open_stream_via_upstream(
                upstream, host, port, use_tls=is_https, ssl_ctx=ssl_ctx, server_hostname=host, timeout=timeout
            )
        else:
            from precheck.dns_resolver import DOH_BOOTSTRAP_IPS

            connect_ip = DOH_BOOTSTRAP_IPS.get(host.lower(), host)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    connect_ip,
                    port,
                    ssl=ssl_ctx if is_https else None,
                    server_hostname=host if is_https else None,
                ),
                timeout=timeout,
            )
        req = (
            f"GET {path}?name=cloudflare.com&type=A HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Accept: application/dns-json\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await writer.drain()

        buf = bytearray()
        while len(buf) < 16384:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
            if not chunk:
                break
            buf.extend(chunk)
            if b'"Answer"' in buf and b"200" in buf[:64]:
                break

        raw = bytes(buf)
        first_line = raw.split(b"\r\n", 1)[0]
        if b" 200 " in first_line and b'"Answer"' in raw:
            return url, round((time.perf_counter() - t0) * 1000.0, 2)
    except Exception:
        return url, None
    finally:
        fast_close_writer(writer, linger_zero=True)
    return url, None


async def _test_dpi_profile_via_xray(
    profile: DpiProfile,
    config: AppConfig,
    port_pool: PortPool,
) -> tuple[int, float | None]:
    """
    کالیبراسیون واقعی پروفایل FinalMask Fragment روی اینترنت کاربر (رفع کامل B2):
    - باز کردن دقیق تاپل ۶تایی _request_https_connect
    - اجرای ۳ نمونه روی اهداف متعدد و برگرداندن (تعداد موفقیت، میانه تاخیر ms)
    """
    if not config.xray_bin.exists():
        return 0, None
    from cores.base_runner import build_go_runtime_env, terminate_process_cleanly, wait_local_port_ready
    from scanner.ip_prober import IpProber, ParsedTarget, _make_basic_auth_header

    port: int | None = None
    auth_pass = secrets.token_hex(4)
    proc = None
    try:
        async with port_pool.lease() as port_lease:
            port = port_lease.port
            try:
                cfg = {
                    "log": {"loglevel": "none"},
                    "inbounds": [
                        {
                            "tag": "http-in",
                            "listen": "127.0.0.1",
                            "port": port,
                            "protocol": "http",
                            "settings": {"accounts": [{"user": "preflight", "pass": auth_pass}]},
                        }
                    ],
                    "outbounds": [
                        {
                            "tag": "frag-direct",
                            "protocol": "freedom",
                            "settings": {},
                            "streamSettings": {
                                "network": "raw",
                                "finalmask": {"tcp": [profile.tcp_finalmask]},
                            },
                        }
                    ],
                }
                # رفع D-7: اعمال اولویت BELOW_NORMAL و Windows Job Guard روی پروسه کالیبراسیون Xray (هم‌راستا با XrayRunner)
                creationflags = build_subprocess_creationflags(config.below_normal_core_priority)
                proc = await asyncio.create_subprocess_exec(
                    str(config.xray_bin),
                    "run",
                    "-c",
                    "stdin:",
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    env=build_go_runtime_env(config),
                    creationflags=creationflags,
                )
                get_windows_job_guard().assign_pid(proc.pid)
                if proc.stdin is None:
                    raise RuntimeError("Xray calibration subprocess started without stdin pipe")
                proc.stdin.write(orjson.dumps(cfg))
                await proc.stdin.drain()
                proc.stdin.close()

                ready_to = min(config.core_startup_timeout_sec, 8.0 if config.is_android else 5.0)
                ready = await wait_local_port_ready(port, proc, timeout=ready_to, expect_http_407=True)
                if not ready:
                    return 0, None

                prober = IpProber(config)
                auth_hdr = _make_basic_auth_header("preflight", auth_pass)
                latencies: list[float] = []

                for url in _DPI_CALIBRATION_URLS:
                    target = ParsedTarget(url, is_204=("generate_204" in url))
                    status, body, elapsed_ms, err, _win_err, _origin_sig = await prober._request_https_connect(
                        port=port, auth_header=auth_hdr, target=target, timeout_sec=4.5
                    )
                    if not err and ((target.is_204 and status == 204) or (status == 200 and b"colo=" in body)):
                        latencies.append(elapsed_ms)

                if latencies:
                    return len(latencies), round(statistics.median(latencies), 2)
                return 0, None
            finally:
                if proc is not None:
                    try:
                        await terminate_process_cleanly(proc)
                    finally:
                        get_windows_job_guard().unassign_pid(proc.pid)
    except Exception:
        return 0, None


async def run_isp_preflight(
    config: AppConfig,
    xray_ver_str: str,
    port_pool: PortPool,
    upstream: UpstreamProxy | None = None,
) -> IspPreflightReport:
    """
    مرحله ۰ (ISP Auto-Tuner — نسخه v12):
    1) هشدار درباره نسخه‌های معیوب Xray-core (26.10.x)
    2) تست موازی همه سرورهای DoH با خوانش کامل بدنه
    3) کالیبراسیون ۳ نمونه‌ای و ترتیبی (کم‌نویز) پروفایل‌های FinalMask با اولویت نرخ موفقیت و سپس میانه Latency
    """
    ver_warning = check_xray_version_warning(xray_ver_str)

    doh_upstream = upstream if (upstream is not None and config.dns_use_upstream) else None
    ssl_ctx = get_shared_ssl_context()

    async def _bench_doh() -> tuple[tuple[str, ...], list[str]]:
        doh_tasks = [
            asyncio.create_task(_check_single_doh(u, doh_upstream, ssl_ctx, timeout=3.5))
            for u in config.doh_endpoints
        ]
        doh_results = await gather_or_cancel(doh_tasks)
        working_doh: list[tuple[float, str]] = []
        dead_doh_l: list[str] = []
        for url, ms in doh_results:
            if ms is not None:
                working_doh.append((ms, url))
            else:
                dead_doh_l.append(url)
        working_doh.sort(key=lambda x: x[0])
        return (tuple(u for _, u in working_doh) if working_doh else config.doh_endpoints), dead_doh_l

    async def _bench_dpi() -> tuple[DpiProfile, float | None]:
        best_p = DEFAULT_DPI_PROFILES[0]
        best_sc: tuple[int, float] = (0, float("inf"))
        best_m: float | None = None
        if config.enable_finalmask_rescue and config.xray_bin.exists():
            # اجرای ترتیبی پروفایل‌ها برای جلوگیری از نویز هم‌زمانی روی کالیبراسیون، اما هم‌زمان با تست DoH (v78)
            for prof in DEFAULT_DPI_PROFILES:
                ok_cnt, med_ms = await _test_dpi_profile_via_xray(prof, config, port_pool)
                if ok_cnt > 0 and med_ms is not None:
                    if (ok_cnt > best_sc[0]) or (ok_cnt == best_sc[0] and med_ms < best_sc[1]):
                        best_sc = (ok_cnt, med_ms)
                        best_p = prof
                        best_m = med_ms
        return best_p, best_m

    # بهینه‌سازی v78: هم‌پوشانی کامل تست DoH با کالیبراسیون FinalMask (صفر تداخل، ذخیره ۱ تا ۳ ثانیه در مرحله ۰)
    (live_doh_tuple, dead_doh), (best_profile, best_ms) = await gather_or_cancel(
        [asyncio.create_task(_bench_doh()), asyncio.create_task(_bench_dpi())]
    )

    return IspPreflightReport(
        xray_version_warning=ver_warning,
        working_doh_endpoints=live_doh_tuple,
        dead_doh_endpoints=tuple(dead_doh),
        selected_dpi_profile=best_profile,
        dpi_profile_ms=best_ms,
    )


# شبکه پارامترهای جست‌وجوی تطبیقی ۲مرحله‌ای Fragment (الهام از xray-knife dpi scan و GFW-knocker)
_GRID_PACKETS: tuple[str, ...] = ("tlshello", "1-1", "1-3")
_GRID_LENGTHS: tuple[str, ...] = ("10-20", "20-40", "40-80", "100-200")
_GRID_INTERVALS: tuple[str, ...] = ("1-3", "5-10", "10-20")


@dataclass(slots=True)
class FragmentGridEntry:
    profile: DpiProfile
    ok_count: int
    median_ms: float | None

    def to_dict(self) -> dict[str, object]:
        s = self.profile.tcp_finalmask.get("settings", {})
        return {
            "name": self.profile.name,
            "packets": s.get("packets", ""),
            "length": s.get("length", ""),
            "interval": s.get("interval", ""),
            "utls_fp": self.profile.utls_fp,
            "ok_count": self.ok_count,
            "median_ms": self.median_ms,
        }


@dataclass(slots=True)
class FragmentGridReport:
    best_profile: DpiProfile
    best_ms: float | None
    best_ok_count: int
    tested_count: int
    from_cache: bool = False
    isp_key: str = ""
    entries: list[FragmentGridEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        s = self.best_profile.tcp_finalmask.get("settings", {})
        return {
            "best_profile": self.best_profile.name,
            "packets": s.get("packets", ""),
            "length": s.get("length", ""),
            "interval": s.get("interval", ""),
            "utls_fp": self.best_profile.utls_fp,
            "best_ms": self.best_ms,
            "best_ok_count": self.best_ok_count,
            "tested_count": self.tested_count,
            "from_cache": self.from_cache,
            "isp_key": self.isp_key,
            "entries": [e.to_dict() for e in self.entries[:12]],
        }


def build_fragment_profile(packets: str, length: str, interval: str, *, utls_fp: str = "chrome") -> DpiProfile:
    """ساخت یک DpiProfile استاندارد از سه‌تایی (packets, length, interval)."""
    safe_nm = f"grid_{packets}_{length}_{interval}".replace("-", "_")
    return DpiProfile(
        name=safe_nm,
        tcp_finalmask={
            "type": "fragment",
            "settings": {"packets": packets, "length": length, "interval": interval},
        },
        udp_finalmask={
            "type": "noise",
            "settings": {"noise": [{"rand": "10-50", "delay": "5-15"}]},
        },
        utls_fp=utls_fp,
    )


async def run_fragment_grid_scan(
    config: AppConfig,
    port_pool: PortPool,
    *,
    db: object | None = None,
    isp_key: str = "default_isp",
    force_refresh: bool = False,
    tester_fn: object | None = None,
    concurrency: int | None = None,
    progress_callback: object | None = None,
) -> FragmentGridReport:
    """
    اسکنر گرید تطبیقی ۲مرحله‌ای Fragment اختصاصی هر ISP:
    - گام ۰: بررسی کش ۲۴ ساعته SQLite (isp_fragment_cache) برای ISP فعلی
    - مرحله ۱ (Coarse): آزمودن ۶ ترکیب نماینده روی packets × length با interval میانی (5-10)
    - مرحله ۲ (Refine): پالایش دقیق interval (1-3 / 5-10 / 10-20) و طول‌های مجاور حول ۲ برنده برتر مرحله ۱
    - ذخیره خودکار بهترین پروفایل در SQLite برای استفاده فوری در اسکن‌های بعدی.
    """
    if not force_refresh and db is not None and hasattr(db, "load_isp_fragment_cache"):
        cached = await db.load_isp_fragment_cache(isp_key, ttl_hours=24.0)  # type: ignore[attr-defined]
        if isinstance(cached, dict) and cached.get("packets") and cached.get("length"):
            prof = build_fragment_profile(
                str(cached["packets"]),
                str(cached["length"]),
                str(cached.get("interval") or "5-10"),
                utls_fp=str(cached.get("utls_fp") or "chrome"),
            )
            return FragmentGridReport(
                best_profile=prof,
                best_ms=cached.get("median_ms"),  # type: ignore[arg-type]
                best_ok_count=int(cached.get("ok_count") or 0),
                tested_count=0,
                from_cache=True,
                isp_key=isp_key,
                entries=[FragmentGridEntry(profile=prof, ok_count=int(cached.get("ok_count") or 0), median_ms=cached.get("median_ms"))],  # type: ignore[arg-type]
            )

    probe_fn = tester_fn if callable(tester_fn) else _test_dpi_profile_via_xray
    tested: dict[tuple[str, str, str], FragmentGridEntry] = {}

    async def _eval_one(pk: str, ln: str, iv: str, fp: str = "chrome") -> FragmentGridEntry:
        key = (pk, ln, iv)
        if key in tested:
            return tested[key]
        prof = build_fragment_profile(pk, ln, iv, utls_fp=fp)
        ok_cnt, med_ms = await probe_fn(prof, config, port_pool)
        ent = FragmentGridEntry(profile=prof, ok_count=int(ok_cnt), median_ms=med_ms)
        tested[key] = ent
        return ent

    if not config.xray_bin.exists() and tester_fn is None:
        return FragmentGridReport(
            best_profile=DEFAULT_DPI_PROFILES[0],
            best_ms=None,
            best_ok_count=0,
            tested_count=0,
            from_cache=False,
            isp_key=isp_key,
        )

    grid_conc = max(1, min(4, int(concurrency if concurrency is not None else (1 if config.is_android else 2))))
    grid_sem = asyncio.Semaphore(grid_conc)
    grid_done = 0

    async def _eval_bounded(pk: str, ln: str, iv: str, fp: str, phase_total: int) -> FragmentGridEntry:
        nonlocal grid_done
        async with grid_sem:
            ent = await _eval_one(pk, ln, iv, fp)
            grid_done += 1
            if callable(progress_callback):
                try:
                    progress_callback(grid_done, max(grid_done, phase_total), ent.profile.name)
                except Exception:
                    pass
            return ent

    # مرحله ۱: جست‌وجوی موازی کنترل‌شده (Coarse Grid)
    coarse_specs = [
        ("tlshello", "10-20", "5-10", "chrome"),
        ("tlshello", "40-80", "5-10", "chrome"),
        ("1-1", "10-20", "5-10", "firefox"),
        ("1-1", "20-40", "5-10", "firefox"),
        ("1-3", "20-40", "5-10", "randomized"),
        ("1-3", "100-200", "5-10", "randomized"),
    ]
    coarse_results: list[FragmentGridEntry] = list(
        await gather_or_cancel(
            [asyncio.create_task(_eval_bounded(pk, ln, iv, fp, len(coarse_specs))) for pk, ln, iv, fp in coarse_specs]
        )
    )
    coarse_results.sort(key=lambda e: (-e.ok_count, e.median_ms if e.median_ms is not None else 99999.0))

    # مرحله ۲: پالایش موازی کنترل‌شده (Fine Refine) روی interval و طول مجاور حول ۲ کاندید برتر
    fine_specs: list[tuple[str, str, str, str]] = []
    seen_fine: set[tuple[str, str, str]] = set(tested.keys())
    for top_e in coarse_results[:2]:
        if top_e.ok_count <= 0:
            continue
        s = top_e.profile.tcp_finalmask.get("settings", {})
        pk = str(s.get("packets", "tlshello"))
        ln = str(s.get("length", "10-20"))
        fp = top_e.profile.utls_fp
        for iv in _GRID_INTERVALS:
            if (pk, ln, iv) not in seen_fine:
                seen_fine.add((pk, ln, iv))
                fine_specs.append((pk, ln, iv, fp))
        if ln in _GRID_LENGTHS:
            idx_l = _GRID_LENGTHS.index(ln)
            for nb in (idx_l - 1, idx_l + 1):
                if 0 <= nb < len(_GRID_LENGTHS) and (pk, _GRID_LENGTHS[nb], "5-10") not in seen_fine:
                    seen_fine.add((pk, _GRID_LENGTHS[nb], "5-10"))
                    fine_specs.append((pk, _GRID_LENGTHS[nb], "5-10", fp))
    if fine_specs:
        est_total = grid_done + len(fine_specs)
        await gather_or_cancel(
            [asyncio.create_task(_eval_bounded(pk, ln, iv, fp, est_total)) for pk, ln, iv, fp in fine_specs]
        )

    all_entries = sorted(
        tested.values(),
        key=lambda e: (-e.ok_count, e.median_ms if e.median_ms is not None else 99999.0),
    )
    winner = all_entries[0] if (all_entries and all_entries[0].ok_count > 0) else None
    best_prof = winner.profile if winner is not None else DEFAULT_DPI_PROFILES[0]
    best_ms = winner.median_ms if winner is not None else None
    best_ok = winner.ok_count if winner is not None else 0

    if winner is not None and db is not None and hasattr(db, "save_isp_fragment_cache"):
        ws = best_prof.tcp_finalmask.get("settings", {})
        try:
            await db.save_isp_fragment_cache(  # type: ignore[attr-defined]
                isp_key,
                profile_name=best_prof.name,
                packets=str(ws.get("packets", "tlshello")),
                length=str(ws.get("length", "10-20")),
                interval=str(ws.get("interval", "5-10")),
                utls_fp=best_prof.utls_fp,
                median_ms=best_ms,
                ok_count=best_ok,
            )
        except Exception:
            pass

    return FragmentGridReport(
        best_profile=best_prof,
        best_ms=best_ms,
        best_ok_count=best_ok,
        tested_count=len(all_entries),
        from_cache=False,
        isp_key=isp_key,
        entries=all_entries,
    )
