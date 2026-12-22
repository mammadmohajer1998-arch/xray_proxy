"""Multi-Instance Aether Pool & Reverse Proxy->Aether Cleaner (v97).

Provides two modular, zero-dependency asyncio engines on top of `utils.aether_core`:
1) `AetherMultiInstancePool`:
   - Runs 2..4 lightweight `AetherProcessManager` instances (`--perf low`), each pinned to a
     distinct `/24` & port clean Aether endpoint (`select_diverse_aether_endpoints`).
   - Exposes a single local TCP load-balancer port (default `127.0.0.1:1830`) that transparently
     multiplexes SOCKS5 / HTTP connections across all healthy pool instances using
     least-active-connections + automatic failover, removing Layer-5 single-pipe HoL blocking.
2) `ReverseProxyAetherCleaner`:
   - Cleans fast datacenter / flagged scanned proxies in reverse (`Scanned Proxy -> Aether`):
     spawns a local underlay Xray/sing-box SOCKS5 listener for the scanned proxy and feeds it
     into Aether's `--upstream` (MASQUE-H2 / Gool / MIM + BoringSSL Chrome TLS + `--exit-loc`).
"""
from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from config import AppConfig
from cores.base_runner import build_go_runtime_env
from models.schemas import CoreEngine
from parsers.registry import parse_uri
from utils import json_compat as orjson
from utils.aether_core import (
    AetherConfig,
    AetherProcessManager,
    detect_aether_binary,
    normalize_aether_exit_loc,
    normalize_aether_scan_mode,
    resolve_aether_clean_endpoint,
    select_diverse_aether_endpoints,
)
from utils.async_helpers import cancel_and_drain
from utils.io_helpers import atomic_write_bytes, atomic_write_lines, get_logger, utc_now_iso
from utils.net_socket import fast_close_writer
from utils.platform_env import detect_platform, prepare_executable_binary, resolve_core_binary
from utils.upstream import parse_upstream_url, probe_upstream_proxy
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

_LOG = get_logger("utils.aether_pool")


def _pick_free_port(preferred: int = 0) -> int:
    if preferred and 1024 <= preferred <= 65535:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", preferred))
                return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@dataclass(slots=True)
class AetherPoolConfig:
    """تنظیمات استخر چندنمونه‌ای Aether جهت حذف گلوگاه تک‌لوله در لایه ۵ و دانلود ساب."""

    instance_count: int = 3
    base_socks_port: int = 1821
    balancer_port: int = 1830
    protocol: str = "masque"
    masque_carrier: str = "h2"
    exit_loc: str = ""
    perf: str = "low"
    endpoints: tuple[str, ...] = ()

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None, payload: dict[str, Any] | None = None) -> AetherPoolConfig:
        s = dict(settings or {})
        p = dict(payload or {})

        def _i(k: str, alt: str, default: int, lo: int, hi: int) -> int:
            raw = p.get(k, p.get(alt, s.get(alt, default)))
            try:
                return max(lo, min(hi, int(raw)))
            except (TypeError, ValueError):
                return default

        proto = str(p.get("protocol") or s.get("aether_protocol") or "masque").strip().lower()
        if proto not in {"masque", "wg", "gool", "gool-classic", "mim"}:
            proto = "masque"
        carrier = str(p.get("masque_carrier") or s.get("aether_masque_carrier") or "h2").strip().lower()
        if carrier not in {"h2", "h3"}:
            carrier = "h2"
        ex_loc = normalize_aether_exit_loc(str(p.get("exit_loc") if "exit_loc" in p else s.get("aether_exit_loc") or ""))
        raw_eps = p.get("endpoints")
        eps_t: tuple[str, ...] = ()
        if isinstance(raw_eps, list):
            eps_t = tuple(str(x).strip() for x in raw_eps if str(x).strip())
        elif isinstance(raw_eps, str) and raw_eps.strip():
            eps_t = tuple(x.strip() for x in raw_eps.split(",") if x.strip())

        return cls(
            instance_count=_i("instance_count", "aether_pool_count", 3, 2, 4),
            base_socks_port=_i("base_socks_port", "aether_pool_base_port", 1821, 1024, 65000),
            balancer_port=_i("balancer_port", "aether_pool_balancer_port", 1830, 1024, 65500),
            protocol=proto,
            masque_carrier=carrier,
            exit_loc=ex_loc,
            perf="low",
            endpoints=eps_t,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class _PoolBackendSlot:
    slot_id: int
    host: str
    port: int
    peer: str
    manager: AetherProcessManager | None = None
    active_conns: int = 0
    total_conns: int = 0
    errors: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    cooldown_until: float = 0.0

    @property
    def alive(self) -> bool:
        if self.manager is not None:
            return self.manager.running
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "bind_socks": f"{self.host}:{self.port}",
            "peer": self.peer,
            "running": self.alive,
            "active_conns": self.active_conns,
            "total_conns": self.total_conns,
            "errors": self.errors,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "cooldown_active": time.monotonic() < self.cooldown_until,
        }


async def _relay_tcp_stream(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    on_bytes: Callable[[int], None],
) -> None:
    try:
        while True:
            chunk = await src.read(32768)
            if not chunk:
                break
            dst.write(chunk)
            await dst.drain()
            on_bytes(len(chunk))
    except (asyncio.CancelledError, ConnectionError, OSError):
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except Exception:
            pass


class LocalTcpPoolBalancer:
    """لودبالانسر سبک و صفر-وابستگی TCP برای توزیع شفاف SOCKS5/HTTP بین چند نمونه مستقل Aether."""

    def __init__(self, slots: list[_PoolBackendSlot], *, listen_host: str = "127.0.0.1", listen_port: int = 1830) -> None:
        self._slots = list(slots)
        self._host = listen_host
        self._requested_port = int(listen_port)
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = 0
        self._rr_cursor: int = 0
        self._total_forwarded: int = 0
        self._total_failovers: int = 0
        self._active_tasks: set[asyncio.Task[Any]] = set()

    @property
    def running(self) -> bool:
        return self._server is not None and self._server.is_serving()

    @property
    def bound_port(self) -> int:
        return self._bound_port

    @property
    def slots(self) -> list[_PoolBackendSlot]:
        return self._slots

    def _pick_ordered_slots(self) -> list[_PoolBackendSlot]:
        now = time.monotonic()
        alive = [s for s in self._slots if s.alive]
        if not alive:
            return []
        healthy = [s for s in alive if now >= s.cooldown_until]
        pool = healthy if healthy else alive
        n = len(pool)
        self._rr_cursor = (self._rr_cursor + 1) % n
        rotated = pool[self._rr_cursor :] + pool[: self._rr_cursor]
        # اولویت با کمترین اتصال فعال (Least-Connections) + چرخش متوازن Round-Robin
        rotated.sort(key=lambda s: s.active_conns)
        return rotated

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ordered = self._pick_ordered_slots()
        if not ordered:
            fast_close_writer(writer, linger_zero=True)
            return

        chosen: _PoolBackendSlot | None = None
        be_reader: asyncio.StreamReader | None = None
        be_writer: asyncio.StreamWriter | None = None

        for idx, slot in enumerate(ordered):
            try:
                be_reader, be_writer = await asyncio.wait_for(
                    asyncio.open_connection(slot.host, slot.port),
                    timeout=2.5,
                )
                chosen = slot
                if idx > 0:
                    self._total_failovers += 1
                break
            except Exception:
                slot.errors += 1
                slot.cooldown_until = time.monotonic() + 8.0
                continue

        if chosen is None or be_reader is None or be_writer is None:
            fast_close_writer(writer, linger_zero=True)
            return

        chosen.active_conns += 1
        chosen.total_conns += 1
        self._total_forwarded += 1
        t1: asyncio.Task[Any] | None = None
        t2: asyncio.Task[Any] | None = None
        try:
            t1 = asyncio.create_task(_relay_tcp_stream(reader, be_writer, lambda n: setattr(chosen, "tx_bytes", chosen.tx_bytes + n)))
            t2 = asyncio.create_task(_relay_tcp_stream(be_reader, writer, lambda n: setattr(chosen, "rx_bytes", chosen.rx_bytes + n)))
            await asyncio.gather(t1, t2, return_exceptions=True)
        finally:
            try:
                rel_tasks = [t for t in (t1, t2) if t is not None]
                if rel_tasks:
                    await cancel_and_drain(rel_tasks)
            finally:
                chosen.active_conns = max(0, chosen.active_conns - 1)
                fast_close_writer(be_writer, linger_zero=True)
                fast_close_writer(writer, linger_zero=True)

    def _on_accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        t = asyncio.create_task(self._handle_client(reader, writer))
        self._active_tasks.add(t)
        t.add_done_callback(self._active_tasks.discard)

    async def start(self) -> int:
        srv = await asyncio.start_server(self._on_accept, self._host, self._requested_port)
        self._server = srv
        self._bound_port = int(srv.sockets[0].getsockname()[1])
        return self._bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        for t in list(self._active_tasks):
            if not t.done():
                t.cancel()
        if self._active_tasks:
            await asyncio.gather(*list(self._active_tasks), return_exceptions=True)
            self._active_tasks.clear()

    def stats_dict(self) -> dict[str, Any]:
        return {
            "listen": f"{self._host}:{self._bound_port}" if self._bound_port else f"{self._host}:{self._requested_port}",
            "bound_port": self._bound_port,
            "running": self.running,
            "total_forwarded": self._total_forwarded,
            "total_failovers": self._total_failovers,
            "total_rx_bytes": sum(s.rx_bytes for s in self._slots),
            "total_tx_bytes": sum(s.tx_bytes for s in self._slots),
            "slots": [s.to_dict() for s in self._slots],
        }


class AetherMultiInstancePool:
    """
    استخر چندنمونه‌ای هسته Aether (۲ تا ۴ نمونه سبک هم‌زمان):
    - هر نمونه به یک `IP:Port` تمیز از ساب‌نت `/24` مجزا پین می‌شود تا گلوگاه تک‌لوله (HoL Blocking)
      در اسکن لایه ۵ (`--upstream`) و دانلود هم‌زمان ساب‌ها حذف گردد.
    - همه نمونه‌ها پشت یک آدرس واحد `socks5://127.0.0.1:<balancer_port>` تجمیع می‌شوند.
    """

    def __init__(
        self,
        *,
        project_root: Path,
        on_log: Callable[[str, str], None] | None = None,
    ) -> None:
        self._root = project_root.resolve()
        self._on_log = on_log
        self._lock = asyncio.Lock()
        self._cfg: AetherPoolConfig = AetherPoolConfig()
        self._slots: list[_PoolBackendSlot] = []
        self._balancer: LocalTcpPoolBalancer | None = None
        self._started_at: float = 0.0
        self._endpoint_source: str = ""

    @property
    def running(self) -> bool:
        return bool(self._balancer and self._balancer.running and any(s.alive for s in self._slots))

    @property
    def upstream_url(self) -> str:
        port = self._balancer.bound_port if (self._balancer and self._balancer.bound_port) else self._cfg.balancer_port
        return f"socks5://127.0.0.1:{port}"

    def recommended_upstream_dpi_concurrency(self, base: int = 10) -> int:
        active_cnt = sum(1 for s in self._slots if s.alive)
        if active_cnt <= 1:
            return base
        return min(40, max(base, base * active_cnt))

    async def start(
        self,
        pool_cfg: AetherPoolConfig,
        *,
        base_aether_cfg: AetherConfig | None = None,
        output_dir: Path,
        explicit_bin: Path | None = None,
        probe_fn: Callable[[str, int], Any] | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            b_info = await asyncio.to_thread(detect_aether_binary, self._root, explicit_bin)
            if not b_info.get("found"):
                raise FileNotFoundError("باینری هسته Aether یافت نشد؛ ابتدا آن را دانلود یا ایمپورت کنید.")

            if self._balancer is not None or self._slots:
                await self._stop_unlocked()

            base_ae = base_aether_cfg or AetherConfig()
            k = max(2, min(4, int(pool_cfg.instance_count or 3)))
            ae_mode = normalize_aether_scan_mode(
                "wg" if pool_cfg.protocol in {"wg", "gool-classic"} else ("masque_h3" if pool_cfg.masque_carrier == "h3" else "masque_h2")
            )

            # کشف K آی‌پی و پورت تمیز مستقل از ساب‌نت‌های /24 متفاوت
            eps: list[str] = []
            ep_src = "manual"
            if pool_cfg.endpoints:
                eps = select_diverse_aether_endpoints(pool_cfg.endpoints, max_count=k)
            if len(eps) < k:
                res = await resolve_aether_clean_endpoint(
                    output_dir,
                    mode=ae_mode,
                    sni=base_ae.masque_sni,
                    auto_scan=True,
                    max_failover=k,
                    use_binary=False,
                    project_root=self._root,
                    aether_cfg=base_ae,
                    probe_fn=probe_fn,
                )
                fo = res.get("failover_endpoints") or ([res["endpoint"]] if res.get("endpoint") else [])
                eps = select_diverse_aether_endpoints([*eps, *fo], max_count=k)
                ep_src = str(res.get("source") or "aether_scanner")

            self._cfg = pool_cfg
            self._endpoint_source = ep_src
            used_ports: set[int] = set()
            bal_port = _pick_free_port(pool_cfg.balancer_port)
            used_ports.add(bal_port)

            slots: list[_PoolBackendSlot] = []
            try:
                for idx in range(k):
                    pref = pool_cfg.base_socks_port + idx
                    p_socks = _pick_free_port(pref)
                    while p_socks in used_ports:
                        pref += 1
                        p_socks = _pick_free_port(pref)
                    used_ports.add(p_socks)
                    peer_ep = eps[idx] if idx < len(eps) else (eps[idx % len(eps)] if eps else "")
                    mgr = AetherProcessManager(
                        project_root=self._root,
                        on_log=(lambda lvl, msg, sid=idx + 1: self._on_log(lvl, f"[AetherPool#{sid}] {msg}")) if self._on_log else None,
                    )
                    inst_cfg = AetherConfig(
                        protocol=pool_cfg.protocol,
                        masque_carrier=pool_cfg.masque_carrier,
                        masque_sni=base_ae.masque_sni,
                        quic_v2=base_ae.quic_v2,
                        fragment=base_ae.fragment,
                        fragment_size=base_ae.fragment_size,
                        fragment_delay=base_ae.fragment_delay,
                        noize=base_ae.noize,
                        scan_mode="turbo" if not peer_ep else base_ae.scan_mode,
                        ip_family=base_ae.ip_family,
                        bind_socks=f"127.0.0.1:{p_socks}",
                        http_proxy="",
                        peer=peer_ep,
                        perf="low",
                        quick_reconnect=True,
                        config_path=base_ae.config_path,
                        exit_loc=(pool_cfg.exit_loc or base_ae.exit_loc),
                        enable_stats=True,
                    )
                    try:
                        await mgr.start(inst_cfg, explicit_bin=explicit_bin, wait_ready_sec=3.0)
                        slots.append(_PoolBackendSlot(slot_id=idx + 1, host="127.0.0.1", port=p_socks, peer=peer_ep, manager=mgr))
                    except asyncio.CancelledError:
                        try:
                            await mgr.stop()
                        except Exception:
                            pass
                        raise
                    except Exception as exc:
                        _LOG.warning("AetherPool instance #%d failed to start: %s", idx + 1, exc)
                        try:
                            await mgr.stop()
                        except Exception:
                            pass

                if not slots:
                    raise RuntimeError("هیچ‌یک از نمونه‌های استخر Aether نتوانستند راه‌اندازی شوند.")

                self._slots = slots
                self._balancer = LocalTcpPoolBalancer(slots, listen_host="127.0.0.1", listen_port=bal_port)
                await self._balancer.start()
            except BaseException:
                self._slots = slots
                try:
                    await self._stop_unlocked()
                except Exception:
                    pass
                raise
            self._started_at = time.time()
            return self.status()

    async def _stop_unlocked(self) -> dict[str, Any]:
        if self._balancer is not None:
            await self._balancer.stop()
            self._balancer = None
        if self._slots:
            await asyncio.gather(*(s.manager.stop() for s in self._slots if s.manager is not None), return_exceptions=True)
            self._slots.clear()
        self._started_at = 0.0
        return self.status()

    async def stop(self) -> dict[str, Any]:
        async with self._lock:
            return await self._stop_unlocked()

    def status(self) -> dict[str, Any]:
        is_run = self.running
        bal_stats = self._balancer.stats_dict() if self._balancer is not None else {
            "listen": f"127.0.0.1:{self._cfg.balancer_port}",
            "bound_port": 0,
            "running": False,
            "total_forwarded": 0,
            "total_failovers": 0,
            "total_rx_bytes": 0,
            "total_tx_bytes": 0,
            "slots": [],
        }
        active_n = sum(1 for s in self._slots if s.alive)
        return {
            "running": is_run,
            "active_instances": active_n,
            "target_instances": self._cfg.instance_count,
            "protocol": self._cfg.protocol,
            "masque_carrier": self._cfg.masque_carrier,
            "exit_loc": self._cfg.exit_loc,
            "endpoint_source": self._endpoint_source,
            "upstream_url": self.upstream_url,
            "recommended_upstream_dpi_concurrency": self.recommended_upstream_dpi_concurrency(),
            "uptime_sec": round(time.time() - self._started_at, 1) if (is_run and self._started_at > 0) else 0.0,
            **bal_stats,
        }


# =============================================================================
# 2) تمیزسازی پراکسی‌های دیتاسنتر سریع در جهت معکوس (Scanned Proxy -> Aether)
# =============================================================================
def build_reverse_underlay_xray_config(outbound: dict[str, Any], socks_port: int) -> dict[str, Any]:
    """کانفیگ سبک Xray زیرلایه صرفاً برای تبدیل یک پراکسی اسکن‌شده به SOCKS5 محلی ورودی Aether."""
    ob = orjson.loads(orjson.dumps(outbound))
    ob["tag"] = "underlay-proxy"
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "reverse-socks-in",
                "listen": "127.0.0.1",
                "port": int(socks_port),
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"},
            }
        ],
        "outbounds": [
            ob,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
        ],
    }


def build_reverse_aether_config(
    underlay_socks_port: int,
    *,
    base_cfg: AetherConfig | None = None,
    protocol: str = "masque",
    exit_loc: str = "",
    out_socks_port: int = 1842,
    out_http_port: int = 1843,
    peer: str = "",
) -> AetherConfig:
    """ساخت `AetherConfig` برای تمیزسازی معکوس (`Scanned Proxy -> Aether MASQUE-H2 / Gool / MIM`)."""
    base = base_cfg or AetherConfig()
    eff_proto = (protocol or "masque").strip().lower()
    if eff_proto not in {"masque", "gool", "mim"}:
        eff_proto = "masque"
    return AetherConfig(
        protocol=eff_proto,
        masque_carrier="h2",  # عبور از SOCKS5/HTTP پراکسی زیرلایه نیازمند TCP (HTTP/2) است
        masque_sni=base.masque_sni,
        fragment=False,
        noize="off",
        scan_mode="turbo" if not peer else "balanced",
        ip_family="v4",
        bind_socks=f"127.0.0.1:{int(out_socks_port)}",
        http_proxy=f"127.0.0.1:{int(out_http_port)}",
        peer=peer,
        perf="auto",
        quick_reconnect=True,
        aether_upstream=f"socks5://127.0.0.1:{int(underlay_socks_port)}",
        config_path=base.config_path,
        exit_loc=normalize_aether_exit_loc(exit_loc or base.exit_loc),
        enable_stats=True,
    )


class ReverseProxyAetherCleaner:
    """
    تمیزسازی پراکسی‌های دیتاسنتر سریع در جهت معکوس (`Scanned Proxy -> Aether`):
    1) پراکسی اسکن‌شده (VLESS/VMess/Trojan/SS/...) روی یک Xray زیرلایه محلی اجرا می‌شود.
    2) هسته Aether با `--upstream socks5://127.0.0.1:<underlay>` و `--h2` (MASQUE-H2 / Gool / MIM)
       + `--exit-loc` به آن وصل شده و خروجی تمیز (SOCKS5 + HTTP) ارائه می‌دهد.
    """

    def __init__(
        self,
        *,
        project_root: Path,
        on_log: Callable[[str, str], None] | None = None,
    ) -> None:
        self._root = project_root.resolve()
        self._on_log = on_log
        self._lock = asyncio.Lock()
        self._underlay_proc: asyncio.subprocess.Process | None = None
        self._aether_mgr = AetherProcessManager(
            project_root=self._root,
            on_log=(lambda lvl, msg: self._on_log(lvl, f"[ReverseAether] {msg}")) if self._on_log else None,
        )
        self._active_uri: str = ""
        self._active_remark: str = ""
        self._underlay_port: int = 0
        self._out_socks_port: int = 1842
        self._out_http_port: int = 1843
        self._protocol: str = "masque"
        self._exit_loc: str = ""
        self._started_at: float = 0.0
        self._last_test: dict[str, Any] | None = None

    @property
    def running(self) -> bool:
        return (
            self._underlay_proc is not None
            and self._underlay_proc.returncode is None
            and self._aether_mgr.running
        )

    async def start(
        self,
        uri: str,
        *,
        output_dir: Path,
        base_aether_cfg: AetherConfig | None = None,
        protocol: str = "masque",
        exit_loc: str = "",
        out_socks_port: int = 1842,
        out_http_port: int = 1843,
        xray_path: Path | None = None,
        explicit_aether_bin: Path | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            clean_uri = (uri or "").strip()
            if not clean_uri:
                raise ValueError("لینک پراکسی برای تمیزسازی معکوس (Proxy -> Aether) وارد نشده است.")

            info = detect_platform("auto")
            xr_bin = await asyncio.to_thread(
                lambda: prepare_executable_binary(
                    resolve_core_binary("xray", xray_path, platform_info=info, project_root=self._root),
                    platform_info=info,
                )
            )
            if not xr_bin.is_file():
                raise FileNotFoundError(f"باینری Xray-core برای زیرلایه یافت نشد: {xr_bin}")
            ae_info = await asyncio.to_thread(detect_aether_binary, self._root, explicit_aether_bin)
            if not ae_info.get("found"):
                raise FileNotFoundError("باینری هسته Aether یافت نشد؛ ابتدا آن را دانلود یا ایمپورت کنید.")

            rec, ob = parse_uri(clean_uri, json_filename="reverse_aether", enable_dual_core=False, force_core=CoreEngine.XRAY)
            if self._underlay_proc is not None or self._aether_mgr.running:
                await self._stop_unlocked()

            used_rev: set[int] = set()
            u_port = _pick_free_port(1840)
            used_rev.add(u_port)
            s_pref = out_socks_port
            s_port = _pick_free_port(s_pref)
            while s_port in used_rev:
                s_pref += 1
                s_port = _pick_free_port(s_pref)
            used_rev.add(s_port)
            h_pref = out_http_port if out_http_port not in used_rev else s_port + 1
            h_port = _pick_free_port(h_pref)
            while h_port in used_rev:
                h_pref += 1
                h_port = _pick_free_port(h_pref)

            rev_dir = output_dir / "aether"
            rev_dir.mkdir(parents=True, exist_ok=True)
            xr_cfg_path = rev_dir / "reverse_underlay_xray.json"
            xr_doc = build_reverse_underlay_xray_config(ob, u_port)
            await asyncio.to_thread(atomic_write_bytes, xr_cfg_path, orjson.dumps(xr_doc, option=orjson.OPT_INDENT_2), fsync=True)

            app_cfg = AppConfig()
            app_cfg.is_android = info.is_android
            proc = await asyncio.create_subprocess_exec(
                str(xr_bin),
                "run",
                "-c",
                str(xr_cfg_path),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                cwd=str(self._root),
                env=build_go_runtime_env(app_cfg),
                creationflags=build_subprocess_creationflags(True),
            )
            self._underlay_proc = proc
            get_windows_job_guard().assign_pid(proc.pid)

            try:
                # انتظار تا آماده شدن SOCKS5 زیرلایه Xray
                deadline = time.monotonic() + 4.0
                ready = False
                while time.monotonic() < deadline:
                    if proc.returncode is not None:
                        raise RuntimeError(f"هسته Xray زیرلایه بلافاصله متوقف شد (code={proc.returncode})")
                    try:
                        _, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", u_port), timeout=0.25)
                        fast_close_writer(w, linger_zero=True)
                        ready = True
                        break
                    except Exception:
                        await asyncio.sleep(0.12)
                if not ready:
                    raise RuntimeError(f"پورت زیرلایه Xray (127.0.0.1:{u_port}) آماده نشد.")

                ae_cfg = build_reverse_aether_config(
                    u_port,
                    base_cfg=base_aether_cfg,
                    protocol=protocol,
                    exit_loc=exit_loc,
                    out_socks_port=s_port,
                    out_http_port=h_port,
                )
                await self._aether_mgr.start(ae_cfg, explicit_bin=explicit_aether_bin, wait_ready_sec=3.5)
            except BaseException:
                await self._stop_unlocked()
                raise

            self._active_uri = clean_uri
            self._active_remark = rec.remark or f"{rec.protocol}@{rec.server_host}"
            self._underlay_port = u_port
            self._out_socks_port = s_port
            self._out_http_port = h_port
            self._protocol = ae_cfg.protocol
            self._exit_loc = ae_cfg.exit_loc
            self._started_at = time.time()
            self._last_test = None
            return self.status()

    async def _stop_unlocked(self) -> dict[str, Any]:
        try:
            await self._aether_mgr.stop()
        except Exception:
            pass
        proc = self._underlay_proc
        self._underlay_proc = None
        if proc is not None:
            try:
                if proc.returncode is None:
                    try:
                        proc.terminate()
                        await asyncio.wait_for(proc.wait(), timeout=2.5)
                    except asyncio.CancelledError:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        raise
                    except Exception:
                        try:
                            proc.kill()
                            await proc.wait()
                        except Exception:
                            pass
            finally:
                get_windows_job_guard().unassign_pid(proc.pid)
        self._started_at = 0.0
        return self.status()

    async def stop(self) -> dict[str, Any]:
        async with self._lock:
            return await self._stop_unlocked()

    async def test_cleaned_tunnel(self, *, timeout: float = 10.0) -> dict[str, Any]:
        if not self.running:
            return {"ok": False, "error": "تونل تمیزسازی معکوس (Proxy -> Aether) فعال نیست."}
        socks_u = f"socks5://127.0.0.1:{self._out_socks_port}"
        up_obj = parse_upstream_url(socks_u)
        if up_obj is None:
            return {"ok": False, "error": "آدرس خروجی نامعتبر است."}
        res = (await probe_upstream_proxy(up_obj, timeout=timeout)).to_dict()
        res["socks5_url"] = socks_u
        res["http_url"] = f"http://127.0.0.1:{self._out_http_port}"
        self._last_test = res
        return res

    def status(self) -> dict[str, Any]:
        is_run = self.running
        return {
            "running": is_run,
            "remark": self._active_remark if is_run else "",
            "protocol": self._protocol,
            "exit_loc": self._exit_loc,
            "underlay_socks": f"socks5://127.0.0.1:{self._underlay_port}" if (is_run and self._underlay_port) else "",
            "socks5_url": f"socks5://127.0.0.1:{self._out_socks_port}",
            "http_url": f"http://127.0.0.1:{self._out_http_port}",
            "uptime_sec": round(time.time() - self._started_at, 1) if (is_run and self._started_at > 0) else 0.0,
            "aether_stats": self._aether_mgr.status().get("live_stats") if is_run else {},
            "last_test": self._last_test,
        }
