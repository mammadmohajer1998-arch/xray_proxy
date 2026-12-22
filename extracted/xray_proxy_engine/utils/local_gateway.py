from __future__ import annotations

import asyncio
import ipaddress
import secrets
import socket
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from config import AppConfig
from cores.base_runner import CoreInstanceHandle
from cores.singbox_runner import SingBoxRunner
from cores.xray_runner import XrayRunner
from models.schemas import CoreEngine, HealthyProxyRecord, ProxyRecord
from parsers.registry import parse_uri
from scanner.ip_prober import _make_basic_auth_header
from storage.multi_exporter import (
    AI_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    KYC_BANK_DOMAIN_SUFFIXES,
)
from utils.async_helpers import cancel_and_drain
from utils.net_socket import fast_close_writer
from utils.port_pool import PortPool

VALID_GATEWAY_STRATEGIES = frozenset({"lowest-ping", "cleanest-ip", "round-robin", "sticky-per-host"})
VALID_RULE_ACTIONS = frozenset({"DIRECT", "AI", "KYC", "PROXY"})


@dataclass(slots=True)
class GatewayRoutingConfig:
    """پیکربندی مسیریابی هوشمند دامنه‌محور و نگهبان پس‌زمینه (Watchdog) درگاه محلی."""

    enable_split_routing: bool = True
    bypass_iran_direct: bool = True
    ai_domains: tuple[str, ...] = AI_DOMAIN_SUFFIXES
    kyc_domains: tuple[str, ...] = KYC_BANK_DOMAIN_SUFFIXES
    custom_rules: list[dict[str, str]] = field(default_factory=list)
    watchdog_interval_sec: float = 60.0

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> GatewayRoutingConfig:
        if not isinstance(d, dict):
            return cls()
        raw_rules = d.get("custom_rules")
        parsed_rules: list[dict[str, str]] = []
        if isinstance(raw_rules, str):
            for ln in raw_rules.splitlines():
                line = ln.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    dom, act = line.split("=", 1)
                elif "," in line:
                    dom, act = line.split(",", 1)
                else:
                    continue
                dom_c = dom.strip().lower().lstrip("*.")
                act_c = act.strip()
                if dom_c and act_c:
                    parsed_rules.append({"domain": dom_c, "action": act_c})
        elif isinstance(raw_rules, list):
            for item in raw_rules:
                if isinstance(item, dict):
                    dom_c = str(item.get("domain") or "").strip().lower().lstrip("*.")
                    act_c = str(item.get("action") or "").strip()
                    if dom_c and act_c:
                        parsed_rules.append({"domain": dom_c, "action": act_c})

        def _parse_dom_tuple(val: Any, default: tuple[str, ...]) -> tuple[str, ...]:
            if isinstance(val, (list, tuple)):
                cleaned = tuple(str(x).strip().lower().lstrip("*.") for x in val if str(x).strip())
                return cleaned or default
            if isinstance(val, str) and val.strip():
                cleaned = tuple(x.strip().lower().lstrip("*.") for x in val.replace("\n", ",").split(",") if x.strip())
                return cleaned or default
            return default

        raw_wd = d.get("watchdog_interval_sec")
        wd_val = 60.0
        if raw_wd is not None and raw_wd != "":
            try:
                wd_val = max(0.0, min(3600.0, float(raw_wd)))
            except (TypeError, ValueError):
                wd_val = 60.0

        return cls(
            enable_split_routing=bool(d.get("enable_split_routing", True)),
            bypass_iran_direct=bool(d.get("bypass_iran_direct", True)),
            ai_domains=_parse_dom_tuple(d.get("ai_domains"), AI_DOMAIN_SUFFIXES),
            kyc_domains=_parse_dom_tuple(d.get("kyc_domains"), KYC_BANK_DOMAIN_SUFFIXES),
            custom_rules=parsed_rules[:200],
            watchdog_interval_sec=wd_val,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "enable_split_routing": self.enable_split_routing,
            "bypass_iran_direct": self.bypass_iran_direct,
            "ai_domains": list(self.ai_domains),
            "kyc_domains": list(self.kyc_domains),
            "custom_rules": list(self.custom_rules),
            "watchdog_interval_sec": self.watchdog_interval_sec,
        }


def _host_matches_suffix(host: str, suffix: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    s = (suffix or "").strip().lower().lstrip("*.").rstrip(".")
    if not h or not s:
        return False
    return h == s or h.endswith("." + s)


def generate_pac_script(
    host: str = "127.0.0.1",
    port: int = 10888,
    routing: GatewayRoutingConfig | None = None,
) -> str:
    """تولید اسکریپت استاندارد Proxy Auto-Config (`/proxy.pac`) برای ویندوز ۱۱، macOS و مرورگرها."""
    rc = routing or GatewayRoutingConfig()
    direct_suffixes: list[str] = []
    if rc.bypass_iran_direct:
        direct_suffixes.extend(IRAN_DIRECT_DOMAIN_SUFFIXES)
    for r in rc.custom_rules:
        if str(r.get("action") or "").upper() == "DIRECT" and r.get("domain"):
            if r["domain"] not in direct_suffixes:
                direct_suffixes.append(r["domain"])

    dom_checks = "\n".join(
        f'  if (dnsDomainIs(h, ".{d}") || h === "{d}") return "DIRECT";'
        for d in direct_suffixes[:120]
    )
    proxy_chain = f"SOCKS5 {host}:{port}; PROXY {host}:{port}; DIRECT"
    return (
        "// Auto-generated by Xray Proxy Engine v68 Smart Local Gateway\n"
        "function FindProxyForURL(url, host) {\n"
        '  var h = (host || "").toLowerCase();\n'
        '  if (isPlainHostName(h) || h === "localhost" || h === "127.0.0.1" || h === "::1") return "DIRECT";\n'
        '  if (shExpMatch(h, "10.*") || shExpMatch(h, "192.168.*") || shExpMatch(h, "172.16.*") || shExpMatch(h, "*.local")) return "DIRECT";\n'
        f"{dom_checks}\n"
        f'  return "{proxy_chain}";\n'
        "}\n"
    )


@dataclass(slots=True)
class GatewayNode:
    tag: str
    uri: str
    country: str
    ping_ms: float
    clean_score: int | None
    core_port: int
    auth_password: str
    socks_port: int | None = None
    site_unlocks: str = ""
    kyc_score: int | None = None
    kyc_grade: str = ""
    is_clean_residential: bool = False
    failures: int = 0
    successes: int = 0
    cooldown_until: float = 0.0
    alive: bool = True
    live_ping_ms: float | None = None
    last_check_ts: float = 0.0


class _UdpForwardProtocol(asyncio.DatagramProtocol):
    """رله سبک UDP برای دستور RFC 1928 SOCKS5 UDP ASSOCIATE روی درگاه محلی."""

    def __init__(self, target_addr: tuple[str, int]) -> None:
        self._target_addr = target_addr
        self._client_addr: tuple[str, int] | None = None
        self.transport: asyncio.DatagramTransport | None = None
        self.peer_transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        if not isinstance(transport, asyncio.DatagramTransport):
            raise TypeError(f"Expected asyncio.DatagramTransport, got {type(transport).__name__}")
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if addr == self._target_addr:
            if self._client_addr is not None and self.transport is not None:
                self.transport.sendto(data, self._client_addr)
        else:
            self._client_addr = addr
            if self.transport is not None:
                self.transport.sendto(data, self._target_addr)


class LocalRotatingGateway:
    """
    درگاه پراکسی محلی هوشمند (v68 — Mixed SOCKS5 + HTTP + UDP + Split-Routing + Active Watchdog + PAC):
    - تشخیص خودکار اولین بایت روی یک پورت واحد (`127.0.0.1:10888`):
      * `0x05` -> سرور RFC 1928 SOCKS5 (CONNECT + UDP ASSOCIATE)
      * سایر بایت‌ها -> سرور HTTP Proxy و HTTPS CONNECT
    - مسیریابی هوشمند دامنه‌محور: دامنه‌های `.ir` و بانکی ایران مستقیم (`DIRECT`)،
      دامنه‌های AI (`openai.com`/`claude.ai`) روی نودهای AI-Unlocked،
      و دامنه‌های مالی/KYC (`paypal.com`/`stripe.com`) قفل‌شده روی بهترین نود `Bank-Ready` بدون چرخش IP.
    - نگهبان فعال پس‌زمینه (Watchdog) برای حذف پیشگیرانه نودهای قطع‌شده و بازگردانی نودهای سالم‌شده.
    """

    def __init__(
        self,
        config: AppConfig,
        *,
        host: str = "127.0.0.1",
        port: int = 10888,
        strategy: str | None = None,
        routing: GatewayRoutingConfig | None = None,
        watchdog_probe_fn: Callable[[GatewayNode], Awaitable[tuple[bool, float | None]]] | None = None,
    ) -> None:
        self._config = config
        self._host = host
        self._port = int(port)
        self._bound_port = self._port
        eff_strat = (strategy if strategy is not None else getattr(config, "gateway_strategy", "lowest-ping")) or "lowest-ping"
        self._strategy = eff_strat if eff_strat in VALID_GATEWAY_STRATEGIES else "lowest-ping"
        self._routing = routing or GatewayRoutingConfig()
        self._watchdog_probe_fn = watchdog_probe_fn
        self._watchdog_task: asyncio.Task[None] | None = None
        self._watchdog_runs = 0
        self._last_watchdog_ts = 0.0

        self._server: asyncio.AbstractServer | None = None
        self._client_tasks: set[asyncio.Task[Any]] = set()
        self._port_pool = PortPool(31000, 31999)
        self._xray_runner = XrayRunner(config)
        self._sb_runner = SingBoxRunner(config)
        self._core_handles: list[tuple[CoreEngine, CoreInstanceHandle]] = []
        self._nodes: list[GatewayNode] = []
        self._sticky_map: dict[str, int] = {}
        self._cursor = 0
        self._active_idx = 0
        self._pinned_idx: int | None = None
        self._kyc_pinned_tag: str = ""

        self._total_requests = 0
        self._total_socks5_requests = 0
        self._total_http_requests = 0
        self._total_direct_requests = 0
        self._total_ai_routed = 0
        self._total_kyc_routed = 0
        self._total_failovers = 0
        self._running = False

    @property
    def running(self) -> bool:
        return self._running

    @property
    def bound_port(self) -> int:
        return self._bound_port

    @property
    def strategy(self) -> str:
        return self._strategy

    @property
    def routing(self) -> GatewayRoutingConfig:
        return self._routing

    def set_routing(self, routing: GatewayRoutingConfig) -> dict[str, Any]:
        self._routing = routing
        self._kyc_pinned_tag = ""
        if self._running:
            self._restart_watchdog_task()
        return self.status()

    def set_strategy(self, strategy: str) -> dict[str, Any]:
        s = (strategy or "").strip().lower()
        if s not in VALID_GATEWAY_STRATEGIES:
            raise ValueError(f"Unsupported strategy {strategy!r}; choose from {sorted(VALID_GATEWAY_STRATEGIES)}")
        self._strategy = s
        if s != "sticky-per-host":
            self._sticky_map.clear()
        return self.status()

    def classify_destination(self, dest_host: str) -> str:
        """
        تصمیم‌گیری مسیریابی هوشمند برای مقصد:
        خروجی یکی از: `DIRECT` | `AI` | `KYC` | `PROXY` | `NODE:<tag>`
        """
        if not self._routing.enable_split_routing:
            return "PROXY"
        h = (dest_host or "").strip().lower().strip("[]").rstrip(".")
        if not h:
            return "PROXY"
        if h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
            return "DIRECT"
        try:
            ip_obj = ipaddress.ip_address(h)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                return "DIRECT"
        except ValueError:
            pass

        # ۱. قوانین سفارشی کاربر بالاترین اولویت را دارند
        for rule in self._routing.custom_rules:
            dom = str(rule.get("domain") or "").strip().lower()
            act = str(rule.get("action") or "").strip()
            if dom and act and _host_matches_suffix(h, dom):
                up_act = act.upper()
                if up_act in VALID_RULE_ACTIONS:
                    return up_act
                return f"NODE:{act}"

        # ۲. عبور مستقیم برای سایت‌ها و بانک‌های ایران
        if self._routing.bypass_iran_direct:
            for ir_dom in IRAN_DIRECT_DOMAIN_SUFFIXES:
                if _host_matches_suffix(h, ir_dom):
                    return "DIRECT"

        # ۳. مسیر ثابت بانکی/KYC (بدون چرخش IP)
        for kyc_dom in self._routing.kyc_domains:
            if _host_matches_suffix(h, kyc_dom):
                return "KYC"

        # ۴. مسیر اختصاصی AI (نودهای دارای آنلاک GPT/Claude/Gemini)
        for ai_dom in self._routing.ai_domains:
            if _host_matches_suffix(h, ai_dom):
                return "AI"

        return "PROXY"

    def status(self) -> dict[str, Any]:
        cur_node = self._nodes[self._active_idx] if (self._nodes and 0 <= self._active_idx < len(self._nodes)) else None
        now = time.monotonic()
        alive_cnt = sum(1 for nd in self._nodes if nd.alive and now >= nd.cooldown_until)
        return {
            "running": self._running,
            "listen": f"mixed://{self._host}:{self._bound_port}",
            "http_url": f"http://{self._host}:{self._bound_port}",
            "socks5_url": f"socks5://{self._host}:{self._bound_port}",
            "port": self._bound_port,
            "strategy": self._strategy,
            "node_count": len(self._nodes),
            "alive_node_count": alive_cnt,
            "active_node": (
                {
                    "tag": cur_node.tag,
                    "country": cur_node.country,
                    "ping_ms": cur_node.live_ping_ms if cur_node.live_ping_ms is not None else cur_node.ping_ms,
                    "clean_score": cur_node.clean_score,
                    "successes": cur_node.successes,
                    "failures": cur_node.failures,
                }
                if cur_node is not None
                else None
            ),
            "total_requests": self._total_requests,
            "total_socks5_requests": self._total_socks5_requests,
            "total_http_requests": self._total_http_requests,
            "total_direct_requests": self._total_direct_requests,
            "total_ai_routed": self._total_ai_routed,
            "total_kyc_routed": self._total_kyc_routed,
            "watchdog_runs": self._watchdog_runs,
            "watchdog_interval_sec": self._routing.watchdog_interval_sec,
            "kyc_pinned_tag": self._kyc_pinned_tag,
            "routing": self._routing.to_dict(),
            "pinned_node": (
                {
                    "tag": self._nodes[self._pinned_idx].tag,
                    "uri": self._nodes[self._pinned_idx].uri,
                    "country": self._nodes[self._pinned_idx].country,
                    "ping_ms": self._nodes[self._pinned_idx].ping_ms,
                    "clean_score": self._nodes[self._pinned_idx].clean_score,
                }
                if (self._pinned_idx is not None and 0 <= self._pinned_idx < len(self._nodes))
                else None
            ),
            "nodes": [
                {
                    "tag": nd.tag,
                    "uri": nd.uri,
                    "country": nd.country,
                    "ping_ms": nd.ping_ms,
                    "live_ping_ms": nd.live_ping_ms,
                    "clean_score": nd.clean_score,
                    "kyc_score": nd.kyc_score,
                    "kyc_grade": nd.kyc_grade,
                    "site_unlocks": nd.site_unlocks,
                    "alive": nd.alive and (now >= nd.cooldown_until),
                    "successes": nd.successes,
                    "failures": nd.failures,
                    "pinned": (idx == self._pinned_idx),
                }
                for idx, nd in enumerate(self._nodes)
            ],
            "total_failovers": self._total_failovers,
        }

    def rotate_now(self) -> dict[str, Any]:
        self._pinned_idx = None
        if self._nodes:
            self._active_idx = (self._active_idx + 1) % len(self._nodes)
            self._cursor = self._active_idx
        return self.status()

    def pin_node(self, *, uri: str = "", tag: str = "") -> tuple[bool, dict[str, Any]]:
        """قفل‌کردن درگاه محلی روی یک نود خاص (بسیار مهم برای نشست‌های ثابت PayPal/KYC)."""
        u_clean = (uri or "").strip()
        t_clean = (tag or "").strip()
        for idx, nd in enumerate(self._nodes):
            if (t_clean and nd.tag == t_clean) or (u_clean and nd.uri == u_clean):
                self._pinned_idx = idx
                self._active_idx = idx
                self._cursor = idx
                nd.cooldown_until = 0.0
                nd.alive = True
                return True, self.status()
        return False, self.status()

    def unpin_node(self) -> dict[str, Any]:
        """آزادسازی قفل دستی نود و بازگشت به استراتژی چرخشی/خودکار."""
        self._pinned_idx = None
        return self.status()

    def _pick_candidate_nodes(self, dest_host: str = "", *, route_class: str | None = None) -> list[GatewayNode]:
        if not self._nodes:
            return []
        now = time.monotonic()
        healthy_nodes = [nd for nd in self._nodes if nd.alive and now >= nd.cooldown_until]
        pool = healthy_nodes if healthy_nodes else sorted(self._nodes, key=lambda x: x.failures)

        # پین دستی کاربر همیشه بالاترین اولویت را دارد
        if self._pinned_idx is not None and 0 <= self._pinned_idx < len(self._nodes):
            p_node = self._nodes[self._pinned_idx]
            return [p_node, *[x for x in pool if x is not p_node]]

        r_cls = route_class if route_class is not None else self.classify_destination(dest_host)

        # قانون سفارشی اشاره به یک تگ خاص (`NODE:<tag>`)
        if r_cls.startswith("NODE:"):
            target_tag = r_cls[5:].strip()
            for nd in self._nodes:
                if nd.tag == target_tag:
                    return [nd, *[x for x in pool if x is not nd]]

        # مسیر بانکی/KYC: قفل پایدار روی بهترین نود Bank-Ready / تمیزترین آی‌پی
        if r_cls == "KYC":
            self._total_kyc_routed += 1
            if self._kyc_pinned_tag:
                pinned_k = next((n for n in pool if n.tag == self._kyc_pinned_tag), None)
                if pinned_k is not None:
                    return [pinned_k, *[x for x in pool if x is not pinned_k]]
            ranked_kyc = sorted(
                pool,
                key=lambda nd: (
                    0 if nd.kyc_grade == "Bank-Ready" else 1,
                    -(nd.kyc_score or 0),
                    0 if nd.is_clean_residential else 1,
                    -(nd.clean_score or 0),
                    nd.live_ping_ms if nd.live_ping_ms is not None else nd.ping_ms,
                ),
            )
            if ranked_kyc:
                self._kyc_pinned_tag = ranked_kyc[0].tag
            return ranked_kyc

        # مسیر AI: اولویت با نودهای دارای آنلاک GPT/Claude/Gemini
        if r_cls == "AI":
            self._total_ai_routed += 1
            ai_pool = [
                nd
                for nd in pool
                if any(tok in (nd.site_unlocks or "").upper() for tok in ("GPT", "CLAUDE", "GEMINI", "OPENAI"))
            ]
            if ai_pool:
                ai_sorted = sorted(
                    ai_pool,
                    key=lambda nd: (nd.live_ping_ms if nd.live_ping_ms is not None else nd.ping_ms, -(nd.clean_score or 0)),
                )
                return [*ai_sorted, *[x for x in pool if x not in ai_sorted]]

        if self._strategy == "cleanest-ip":
            return sorted(pool, key=lambda nd: (-(nd.clean_score or 0), nd.live_ping_ms if nd.live_ping_ms is not None else nd.ping_ms))
        if self._strategy == "lowest-ping":
            base = sorted(pool, key=lambda nd: (nd.live_ping_ms if nd.live_ping_ms is not None else nd.ping_ms, -(nd.clean_score or 0)))
            if self._cursor and self._nodes[self._cursor % len(self._nodes)] in base:
                pinned = self._nodes[self._cursor % len(self._nodes)]
                return [pinned, *[x for x in base if x is not pinned]]
            return base
        if self._strategy == "sticky-per-host" and dest_host:
            host_k = dest_host.lower().strip()
            idx_pinned = self._sticky_map.get(host_k)
            if idx_pinned is not None and 0 <= idx_pinned < len(self._nodes) and self._nodes[idx_pinned] in pool:
                p_nd = self._nodes[idx_pinned]
                return [p_nd, *[x for x in pool if x is not p_nd]]
            chosen_idx = self._cursor % len(self._nodes)
            self._cursor = (self._cursor + 1) % len(self._nodes)
            self._sticky_map[host_k] = chosen_idx
            if len(self._sticky_map) > 4096:
                self._sticky_map.pop(next(iter(self._sticky_map)))
            p_nd = self._nodes[chosen_idx]
            return ([p_nd] if p_nd in pool else []) + [x for x in pool if x is not p_nd]

        # round-robin
        n = len(pool)
        start = self._cursor % n
        self._cursor = (self._cursor + 1) % max(1, len(self._nodes))
        return [pool[(start + off) % n] for off in range(n)]

    async def _default_watchdog_probe(self, nd: GatewayNode) -> tuple[bool, float | None]:
        """پروب سبک HTTP 204 از طریق core_port برای تشخیص پیشگیرانه نودهای قطع‌شده."""
        t0 = time.perf_counter()
        w: asyncio.StreamWriter | None = None
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", nd.core_port), timeout=2.5)
            auth_hdr = _make_basic_auth_header(nd.tag, nd.auth_password)
            auth_line = f"Proxy-Authorization: {auth_hdr}\r\n" if auth_hdr else ""
            req = (
                "GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\n"
                "Host: cp.cloudflare.com\r\n"
                f"{auth_line}"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            w.write(req)
            await w.drain()
            first = await asyncio.wait_for(r.readline(), timeout=4.5)
            st_parts = first.split(b" ", 2)
            if len(st_parts) >= 2 and st_parts[1] in {b"200", b"204", b"301", b"302"}:
                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                return True, ms
            return False, None
        except Exception:
            return False, None
        finally:
            fast_close_writer(w, linger_zero=True)

    async def run_watchdog_probe_once(self) -> dict[str, Any]:
        """اجرای یک دور نگهبان سلامت روی همه نودهای درگاه (حذف پیشگیرانه خراب‌ها و بازیابی سالم‌شده‌ها)."""
        if not self._nodes:
            return {"checked": 0, "alive": 0, "dead": 0}
        probe_fn = self._watchdog_probe_fn or self._default_watchdog_probe
        sem = asyncio.Semaphore(8)

        async def _check_one(nd: GatewayNode) -> bool:
            async with sem:
                ok, ms = await probe_fn(nd)
            now = time.monotonic()
            nd.last_check_ts = now
            if ok:
                nd.alive = True
                nd.cooldown_until = 0.0
                if ms is not None:
                    nd.live_ping_ms = ms
                return True
            nd.alive = False
            nd.failures += 1
            nd.cooldown_until = now + max(30.0, self._routing.watchdog_interval_sec)
            if self._kyc_pinned_tag == nd.tag:
                self._kyc_pinned_tag = ""
            return False

        results = await asyncio.gather(*(_check_one(n) for n in list(self._nodes)), return_exceptions=True)
        alive_cnt = sum(1 for r in results if r is True)
        self._watchdog_runs += 1
        self._last_watchdog_ts = time.monotonic()
        return {"checked": len(results), "alive": alive_cnt, "dead": len(results) - alive_cnt}

    def _restart_watchdog_task(self) -> None:
        if self._watchdog_task is not None and not self._watchdog_task.done():
            self._watchdog_task.cancel()
        self._watchdog_task = None
        if self._running and self._routing.watchdog_interval_sec > 0:
            self._watchdog_task = asyncio.create_task(self._watchdog_loop(), name="gateway-watchdog")

    async def _watchdog_loop(self) -> None:
        try:
            while self._running and self._routing.watchdog_interval_sec > 0:
                await asyncio.sleep(max(5.0, float(self._routing.watchdog_interval_sec)))
                if not self._running:
                    return
                await self.run_watchdog_probe_once()
        except asyncio.CancelledError:
            return

    async def start_with_nodes(self, nodes: list[GatewayNode]) -> dict[str, Any]:
        """راه‌اندازی درگاه با لیست آماده GatewayNode + شروع نگهبان پس‌زمینه."""
        if self._running:
            await self.stop()
        if not nodes:
            raise ValueError("No nodes available to start LocalRotatingGateway")
        self._nodes = list(nodes)
        self._sticky_map.clear()
        self._cursor = 0
        self._active_idx = 0
        self._pinned_idx = None
        self._kyc_pinned_tag = ""
        self._server = await asyncio.start_server(self._on_client_accept, self._host, self._port)
        if self._server.sockets:
            self._bound_port = int(self._server.sockets[0].getsockname()[1])
        self._running = True
        self._restart_watchdog_task()
        return self.status()

    async def start_from_healthy_records(
        self,
        records: list[HealthyProxyRecord],
        *,
        max_nodes: int = 20,
        strategy: str | None = None,
    ) -> dict[str, Any]:
        """ساخت هسته زنده Xray/sing-box (با هر دو پورت HTTP و SOCKS5+UDP) و بالا آوردن درگاه هوشمند."""
        if self._running:
            await self.stop()
        if strategy and strategy in VALID_GATEWAY_STRATEGIES:
            self._strategy = strategy
        picked = sorted(
            records,
            key=lambda h: (
                0 if h.kyc_grade == "Bank-Ready" else 1,
                0 if h.is_clean_residential else 1,
                -(h.clean_score or 0),
                h.ping_ms,
            ),
        )[: max(1, min(40, max_nodes))]
        if not picked:
            raise ValueError("No healthy proxies available for Local Gateway")

        xr_items: list[tuple[ProxyRecord, dict]] = []
        sb_items: list[tuple[ProxyRecord, dict]] = []
        meta_by_tag: dict[str, HealthyProxyRecord] = {}
        for h in picked:
            u = h.working_uri or h.revived_uri or h.raw_uri
            try:
                rec, ob = parse_uri(u, json_filename="gw", enable_dual_core=self._sb_runner.is_available())
                meta_by_tag[rec.outbound_tag] = h
                if rec.core_engine == CoreEngine.SINGBOX and self._sb_runner.is_available():
                    sb_items.append((rec, ob))
                elif self._xray_runner.is_available():
                    xr_items.append((rec, ob))
            except Exception:
                continue

        built_nodes: list[GatewayNode] = []
        try:
            async def _start_backend(eng: CoreEngine, runner: Any, items: list[tuple[Any, dict]]) -> list[GatewayNode]:
                http_port = await self._port_pool.acquire()
                socks_port = await self._port_pool.acquire()
                pw = secrets.token_hex(6)
                handle = await runner.start_batch(items, http_port, pw, True, socks_port=socks_port)
                self._core_handles.append((eng, handle))
                nodes_eng: list[GatewayNode] = []
                for r, _ in items:
                    hm = meta_by_tag[r.outbound_tag]
                    nodes_eng.append(
                        GatewayNode(
                            tag=r.outbound_tag,
                            uri=hm.working_uri or hm.raw_uri,
                            country=hm.country_code,
                            ping_ms=hm.ping_ms,
                            clean_score=hm.clean_score,
                            core_port=handle.port,
                            auth_password=pw,
                            socks_port=handle.socks_port,
                            site_unlocks=hm.site_unlocks,
                            kyc_score=hm.kyc_score,
                            kyc_grade=hm.kyc_grade,
                            is_clean_residential=bool(hm.is_clean_residential),
                        )
                    )
                return nodes_eng

            backend_specs = [
                (eng, runner, items)
                for eng, runner, items in (
                    (CoreEngine.XRAY, self._xray_runner, xr_items),
                    (CoreEngine.SINGBOX, self._sb_runner, sb_items),
                )
                if items
            ]
            if backend_specs:
                started_lists = await asyncio.gather(*(_start_backend(e, r, it) for e, r, it in backend_specs))
                for nl in started_lists:
                    built_nodes.extend(nl)
            if not built_nodes:
                raise RuntimeError("Could not start any core backend for Local Gateway (check xray/sing-box binaries)")
            return await self.start_with_nodes(built_nodes)
        except Exception:
            await self.stop()
            raise

    async def _pipe(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(32768)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except Exception:
                pass

    def _on_client_accept(self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        t = asyncio.create_task(self._handle_client(c_reader, c_writer))
        self._client_tasks.add(t)
        t.add_done_callback(self._client_tasks.discard)

    async def _run_bidirectional_pipe(
        self,
        a_reader: asyncio.StreamReader,
        a_writer: asyncio.StreamWriter,
        b_reader: asyncio.StreamReader,
        b_writer: asyncio.StreamWriter,
    ) -> None:
        t1 = asyncio.create_task(self._pipe(a_reader, b_writer))
        t2 = asyncio.create_task(self._pipe(b_reader, a_writer))
        try:
            await asyncio.gather(t1, t2, return_exceptions=True)
        finally:
            await cancel_and_drain([t1, t2])

    async def _handle_client(self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        self._total_requests += 1
        try:
            first_byte = await asyncio.wait_for(c_reader.readexactly(1), timeout=10.0)
        except Exception:
            fast_close_writer(c_writer, linger_zero=True)
            return

        if first_byte == b"\x05":
            self._total_socks5_requests += 1
            await self._handle_socks5(c_reader, c_writer)
        else:
            self._total_http_requests += 1
            await self._handle_http(first_byte, c_reader, c_writer)

    async def _handle_socks5(self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        """هندلر کامل RFC 1928 SOCKS5 (CONNECT + Split-Routing DIRECT + UDP ASSOCIATE با Failover)."""
        up_writer: asyncio.StreamWriter | None = None
        udp_transport: asyncio.DatagramTransport | None = None
        try:
            nmethods = (await asyncio.wait_for(c_reader.readexactly(1), timeout=5.0))[0]
            if nmethods > 0:
                await asyncio.wait_for(c_reader.readexactly(nmethods), timeout=5.0)
            c_writer.write(b"\x05\x00")
            await c_writer.drain()

            req_hdr = await asyncio.wait_for(c_reader.readexactly(4), timeout=5.0)
            if req_hdr[0] != 5:
                return
            cmd, atyp = req_hdr[1], req_hdr[3]
            if atyp == 1:
                dest_host = str(ipaddress.IPv4Address(await asyncio.wait_for(c_reader.readexactly(4), timeout=5.0)))
            elif atyp == 3:
                dlen = (await asyncio.wait_for(c_reader.readexactly(1), timeout=5.0))[0]
                dest_host = (await asyncio.wait_for(c_reader.readexactly(dlen), timeout=5.0)).decode("utf-8", errors="ignore")
            elif atyp == 4:
                dest_host = str(ipaddress.IPv6Address(await asyncio.wait_for(c_reader.readexactly(16), timeout=5.0)))
            else:
                c_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return
            dest_port = struct.unpack("!H", await asyncio.wait_for(c_reader.readexactly(2), timeout=5.0))[0]

            # عبور مستقیم بدون پراکسی در حالت Split-Routing DIRECT (مانند دامنه‌های .ir)
            route_cls = self.classify_destination(dest_host)
            if cmd == 0x01 and route_cls == "DIRECT":
                self._total_direct_requests += 1
                try:
                    d_r, d_w = await asyncio.wait_for(asyncio.open_connection(dest_host, dest_port), timeout=5.0)
                except Exception:
                    c_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                    await c_writer.drain()
                    return
                up_writer = d_w
                c_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                await self._run_bidirectional_pipe(c_reader, c_writer, d_r, d_w)
                return

            cands = self._pick_candidate_nodes(dest_host, route_class=route_cls)
            if not cands:
                c_writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            if cmd == 0x03:
                nd_udp = next((n for n in cands if n.socks_port), None)
                if nd_udp is None or nd_udp.socks_port is None:
                    c_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                    await c_writer.drain()
                    return
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", nd_udp.socks_port), timeout=3.0)
                up_writer = up_w
                ub, pb = nd_udp.tag.encode("utf-8")[:255], nd_udp.auth_password.encode("utf-8")[:255]
                up_w.write(b"\x05\x01\x02")
                await up_w.drain()
                if await asyncio.wait_for(up_r.readexactly(2), timeout=2.0) != b"\x05\x02":
                    raise ConnectionError("backend socks5 auth rejected")
                up_w.write(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                await up_w.drain()
                if (await asyncio.wait_for(up_r.readexactly(2), timeout=2.0))[1] != 0:
                    raise ConnectionError("backend socks5 auth failed")
                up_w.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                await up_w.drain()
                b_rep = await asyncio.wait_for(up_r.readexactly(4), timeout=2.0)
                if b_rep[1] != 0:
                    raise ConnectionError("backend udp associate failed")
                b_atyp = b_rep[3]
                if b_atyp == 1:
                    b_raw = await asyncio.wait_for(up_r.readexactly(6), timeout=2.0)
                    b_host = str(ipaddress.IPv4Address(b_raw[:4]))
                    b_port = struct.unpack("!H", b_raw[4:6])[0]
                elif b_atyp == 4:
                    b_raw = await asyncio.wait_for(up_r.readexactly(18), timeout=2.0)
                    b_host = str(ipaddress.IPv6Address(b_raw[:16]))
                    b_port = struct.unpack("!H", b_raw[16:18])[0]
                elif b_atyp == 3:
                    b_dlen = (await asyncio.wait_for(up_r.readexactly(1), timeout=2.0))[0]
                    b_raw = await asyncio.wait_for(up_r.readexactly(b_dlen + 2), timeout=2.0)
                    b_host = b_raw[:b_dlen].decode("ascii", errors="ignore")
                    b_port = struct.unpack("!H", b_raw[b_dlen : b_dlen + 2])[0]
                else:
                    raise ConnectionError("backend udp associate invalid atyp")
                if b_host in {"0.0.0.0", "::", ""}:
                    b_host = "127.0.0.1"
                if b_port <= 0:
                    raise ConnectionError("backend udp associate zero port")
                is_v6_b = ":" in b_host
                loop = asyncio.get_running_loop()
                udp_proto = _UdpForwardProtocol((b_host, b_port))
                udp_transport, _ = await loop.create_datagram_endpoint(
                    lambda: udp_proto,
                    local_addr=("::1", 0) if is_v6_b else ("127.0.0.1", 0),
                    family=(socket.AF_INET6 if is_v6_b else socket.AF_INET),
                )
                local_udp_port = udp_transport.get_extra_info("sockname")[1]
                c_writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", local_udp_port))
                await c_writer.drain()
                nd_udp.successes += 1
                while True:
                    if not await c_reader.read(64):
                        break
                return

            if cmd != 0x01:
                c_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            host_fmt = f"[{dest_host}]" if ":" in dest_host else dest_host
            authority = f"{host_fmt}:{dest_port}"
            connected_r: asyncio.StreamReader | None = None
            connected_w: asyncio.StreamWriter | None = None
            used_node: GatewayNode | None = None

            for idx_try, nd in enumerate(cands[: min(4, len(cands))]):
                auth_hdr = _make_basic_auth_header(nd.tag, nd.auth_password)
                auth_line = f"Proxy-Authorization: {auth_hdr}\r\n" if auth_hdr else ""
                connect_req = (
                    f"CONNECT {authority} HTTP/1.1\r\n"
                    f"Host: {authority}\r\n"
                    f"{auth_line}"
                    f"Proxy-Connection: keep-alive\r\n\r\n"
                ).encode("ascii")
                w_try: asyncio.StreamWriter | None = None
                try:
                    r_try, w_try = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", nd.core_port), timeout=3.0)
                    w_try.write(connect_req)
                    await w_try.drain()
                    resp_hdr = await asyncio.wait_for(r_try.readuntil(b"\r\n\r\n"), timeout=6.0)
                    st_p = resp_hdr.split(b"\r\n", 1)[0].split(b" ", 2)
                    if len(st_p) < 2 or st_p[1] != b"200":
                        raise ConnectionError("backend CONNECT rejected")
                    connected_r, connected_w, used_node = r_try, w_try, nd
                    break
                except Exception:
                    nd.failures += 1
                    nd.cooldown_until = time.monotonic() + 20.0
                    fast_close_writer(w_try, linger_zero=True)
                    if idx_try + 1 < len(cands):
                        self._total_failovers += 1
                    continue

            if connected_r is None or connected_w is None or used_node is None:
                c_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return

            up_writer = connected_w
            used_node.successes += 1
            if used_node in self._nodes:
                self._active_idx = self._nodes.index(used_node)
            c_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await c_writer.drain()

            await self._run_bidirectional_pipe(c_reader, c_writer, connected_r, connected_w)
        except Exception:
            pass
        finally:
            if udp_transport is not None:
                try:
                    udp_transport.close()
                except Exception:
                    pass
            fast_close_writer(up_writer, linger_zero=True)
            fast_close_writer(c_writer, linger_zero=True)

    async def _handle_http(self, first_byte: bytes, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        up_writer: asyncio.StreamWriter | None = None
        try:
            rest_hdr = await asyncio.wait_for(c_reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            hdr_raw = first_byte + rest_hdr
            lines = hdr_raw[:-4].split(b"\r\n")
            if not lines:
                return
            first_line = lines[0].decode("ascii", errors="ignore")
            is_connect = first_line.upper().startswith("CONNECT ")
            dest_host = ""
            dest_port = 443 if is_connect else 80
            parts = first_line.split(" ")
            req_path = "/"
            if len(parts) >= 2:
                tgt = parts[1]
                if is_connect:
                    if (tgt.startswith("[") and "]:" in tgt) or tgt.count(":") == 1:
                        h_part, p_part = tgt.rsplit(":", 1)
                        dest_host = h_part.strip("[]")
                        if p_part.isdigit() and 1 <= int(p_part) <= 65535:
                            dest_port = int(p_part)
                    else:
                        dest_host = tgt.strip("[]")
                else:
                    u_p = urlsplit(tgt)
                    dest_host = (u_p.hostname or "").strip()
                    dest_port = u_p.port or (443 if u_p.scheme.lower() == "https" else 80)
                    req_path = (u_p.path or "/") + (f"?{u_p.query}" if u_p.query else "")

            route_cls = self.classify_destination(dest_host)
            if route_cls == "DIRECT" and dest_host:
                self._total_direct_requests += 1
                try:
                    d_r, d_w = await asyncio.wait_for(asyncio.open_connection(dest_host, dest_port), timeout=5.0)
                except Exception:
                    c_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await c_writer.drain()
                    return
                up_writer = d_w
                if is_connect:
                    c_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await c_writer.drain()
                else:
                    ver = parts[2] if len(parts) >= 3 else "HTTP/1.1"
                    direct_lines = [f"{parts[0]} {req_path} {ver}".encode("ascii")]
                    for hl in lines[1:]:
                        low_h = hl.lower()
                        if not low_h.startswith((b"proxy-authorization:", b"proxy-connection:")):
                            direct_lines.append(hl)
                    d_w.write(b"\r\n".join(direct_lines) + b"\r\n\r\n")
                    await d_w.drain()
                await self._run_bidirectional_pipe(c_reader, c_writer, d_r, d_w)
                return

            cands = self._pick_candidate_nodes(dest_host, route_class=route_cls)
            if not cands:
                c_writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await c_writer.drain()
                return

            connected_reader: asyncio.StreamReader | None = None
            connected_writer: asyncio.StreamWriter | None = None
            first_response = b""
            used_node: GatewayNode | None = None

            for idx_try, nd in enumerate(cands[: min(4, len(cands))]):
                auth_hdr = _make_basic_auth_header(nd.tag, nd.auth_password)
                fwd_lines = [lines[0]]
                for hl in lines[1:]:
                    if not hl.lower().startswith(b"proxy-authorization:"):
                        fwd_lines.append(hl)
                if auth_hdr:
                    fwd_lines.append(f"Proxy-Authorization: {auth_hdr}".encode("ascii"))
                fwd_req = b"\r\n".join(fwd_lines) + b"\r\n\r\n"

                w_try: asyncio.StreamWriter | None = None
                try:
                    r_try, w_try = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", nd.core_port),
                        timeout=3.0,
                    )
                    w_try.write(fwd_req)
                    await w_try.drain()
                    if is_connect:
                        resp_hdr = await asyncio.wait_for(r_try.readuntil(b"\r\n\r\n"), timeout=6.0)
                        st_p2 = resp_hdr.split(b"\r\n", 1)[0].split(b" ", 2)
                        if len(st_p2) < 2 or st_p2[1] != b"200":
                            raise ConnectionError("CONNECT upstream rejected")
                        first_response = resp_hdr
                    connected_reader, connected_writer, used_node = r_try, w_try, nd
                    break
                except Exception:
                    nd.failures += 1
                    nd.cooldown_until = time.monotonic() + 20.0
                    fast_close_writer(w_try, linger_zero=True)
                    if idx_try + 1 < len(cands):
                        self._total_failovers += 1
                    continue

            if connected_reader is None or connected_writer is None or used_node is None:
                c_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await c_writer.drain()
                return

            up_writer = connected_writer
            used_node.successes += 1
            if used_node in self._nodes:
                self._active_idx = self._nodes.index(used_node)
            if first_response:
                c_writer.write(first_response)
                await c_writer.drain()

            await self._run_bidirectional_pipe(c_reader, c_writer, connected_reader, connected_writer)
        except Exception:
            pass
        finally:
            fast_close_writer(up_writer, linger_zero=True)
            fast_close_writer(c_writer, linger_zero=True)

    async def stop(self) -> None:
        self._running = False
        if self._watchdog_task is not None and not self._watchdog_task.done():
            self._watchdog_task.cancel()
            await asyncio.gather(self._watchdog_task, return_exceptions=True)
            self._watchdog_task = None
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        if self._client_tasks:
            await cancel_and_drain(list(self._client_tasks))
            self._client_tasks.clear()
        for eng, h in list(self._core_handles):
            try:
                runner = self._xray_runner if eng == CoreEngine.XRAY else self._sb_runner
                await runner.stop_instance(h)
            except Exception:
                pass
            finally:
                for p_rel in (h.port, h.socks_port):
                    if p_rel is not None:
                        try:
                            await self._port_pool.release(p_rel)
                        except Exception:
                            pass
        self._core_handles.clear()
        self._nodes.clear()
        self._sticky_map.clear()
        self._pinned_idx = None
        self._kyc_pinned_tag = ""
