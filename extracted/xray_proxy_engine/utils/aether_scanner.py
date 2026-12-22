"""Aether Clean-IP Scanner, Endpoint Diversity Selector, Binary Discovery & Ironclad Data-Plane Verifier.

Extracted from utils/aether_core.py; all symbols and constants are re-exported in utils/aether_core.py.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import random
import re
import socket
import ssl
import struct
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines, utc_now_iso
from utils.net_socket import fast_close_writer
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

if TYPE_CHECKING:
    from utils.aether_core import AetherConfig

# رنج‌های رسمی گیت‌وی‌های Cloudflare WARP MASQUE (Consumer 198 · WARP+ 199 · ZeroTrust 197 · 196 · FedRAMP 239)
AETHER_MASQUE_IPV4_CIDRS: tuple[str, ...] = (
    "162.159.198.0/24",
    "162.159.199.0/24",
    "162.159.197.0/24",
    "162.159.196.0/24",
    "162.159.239.0/24",
)
AETHER_MASQUE_IPV6_CIDRS: tuple[str, ...] = (
    "2606:4700:103::/48",
    "2606:4700:104::/48",
    "2606:4700:102::/48",
    "2606:4700:105::/48",
)
AETHER_WG_IPV6_CIDRS: tuple[str, ...] = (
    "2606:4700:100::/48",
    "2606:4700:d0::/48",
    "2606:4700:d1::/48",
)
AETHER_MASQUE_PORTS: tuple[int, ...] = (443, 500, 1701, 4500, 4443, 8443, 8095)

# رنج‌ها و پورت‌های مستند Cloudflare WARP WireGuard
AETHER_WG_IPV4_CIDRS: tuple[str, ...] = (
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
)
AETHER_WG_PORTS: tuple[int, ...] = (
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 908, 928, 934,
    942, 955, 987, 1002, 1018, 1070, 1180, 1387, 1843, 2371, 2506, 3138,
    3476, 3581, 3854, 4177, 4443, 5279, 7103, 7559, 8319, 8742, 8854, 8886,
)

# آدرس‌های مستند WARP API (Cloudflare One 2026.6.0+ در مستندات Aether)
AETHER_DEFAULT_MASQUE_SNI = "www.cloudflare.com"
AETHER_LEGACY_MASQUE_SNI = "consumer-masque.cloudflareclient.com"
AETHER_DEFAULT_API_HOST = "api.devices.cloudflare.com"
AETHER_DEFAULT_API_IPS: tuple[str, ...] = ("162.159.137.105", "162.159.138.105")

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_EXIT_LOC_RE = re.compile(r"^!?[A-Za-z]{2}(?:,[A-Za-z]{2})*$")


def normalize_aether_exit_loc(raw: str | None) -> str:
    """نرمال‌سازی استاندارد `--exit-loc` هسته Aether (مثلاً `DE,SE` یا `!IR,AZ,RU`)."""
    s = re.sub(r"\s+", "", str(raw or "")).upper()
    if not s:
        return ""
    neg = s.startswith("!")
    body = s[1:] if neg else s
    parts = [p for p in body.split(",") if p]
    if not parts:
        return ""
    dedup = list(dict.fromkeys(parts))
    return ("!" if neg else "") + ",".join(dedup)


def is_valid_aether_exit_loc(raw: str | None) -> bool:
    """اعتبارسنجی فرمت `--exit-loc` (کدهای ۲حرفی ISO-3166 با ویرگول و پیشوند اختیاری `!`)."""
    norm = normalize_aether_exit_loc(raw)
    if not norm:
        return True
    return bool(_EXIT_LOC_RE.match(norm))


def is_valid_domain_name(name: str) -> bool:
    """بررسی نام دامنه معتبر (مطابق قانون Aether v2.4.0: مقدار غیر-دامنه برای --masque-sni هسته را متوقف می‌کند)."""
    s = (name or "").strip().rstrip(".")
    if not s:
        return False
    try:
        ipaddress.ip_address(s.strip("[]"))
        return False
    except ValueError:
        pass
    return bool(_DOMAIN_RE.match(s))


def parse_host_port(raw: str) -> tuple[str, int] | None:
    """پارس ایمن فرمت ip:port یا [ipv6]:port با اعتبارسنجی پورت 1..65535."""
    s = (raw or "").strip()
    if not s:
        return None
    host = ""
    port_s = ""
    if s.startswith("["):
        end_b = s.find("]")
        if end_b == -1 or end_b + 2 > len(s) or s[end_b + 1] != ":":
            return None
        host = s[1:end_b].strip()
        port_s = s[end_b + 2 :].strip()
    else:
        if ":" not in s:
            return None
        host, port_s = s.rsplit(":", 1)
        host = host.strip()
        port_s = port_s.strip()
    if not host or not port_s.isdigit():
        return None
    port = int(port_s)
    if not (1 <= port <= 65535):
        return None
    return host, port


@dataclass(slots=True)
class AetherCleanIpResult:
    endpoint: str
    ip: str
    port: int
    mode: str                     # masque_h2 | masque_h3 | wg
    reachable: bool
    latency_ms: float
    loss_pct: float
    alpn: str = ""
    tls_ok: bool = False
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sample_aether_candidates(
    mode: str = "masque_h2",
    *,
    sample_size: int = 80,
    ports: list[int] | tuple[int, ...] | None = None,
    custom_cidrs: list[str] | tuple[str, ...] | None = None,
    seed: int | None = None,
) -> list[tuple[str, int]]:
    """
    نمونه‌برداری لایه‌ای (Stratified) از رنج‌های مستند Cloudflare MASQUE (162.159.196-199/24)
    یا WireGuard (162.159.192-195/24 + 188.114.96-99/24) و پورت‌های استاندارد Aether.
    """
    m = (mode or "masque_h2").strip().lower()
    is_wg = m in {"wg", "wireguard", "gool-classic"}
    cidrs = tuple(custom_cidrs) if custom_cidrs else (AETHER_WG_IPV4_CIDRS if is_wg else AETHER_MASQUE_IPV4_CIDRS)
    eff_ports = tuple(int(p) for p in ports if 1 <= int(p) <= 65535) if ports else (
        AETHER_WG_PORTS[:10] if is_wg else AETHER_MASQUE_PORTS
    )

    rng = random.Random(seed) if seed is not None else random.Random()
    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    target = max(1, min(600, int(sample_size)))

    # اولویت با آدرس‌های شناخته‌شده کلودفلر (.1 و .2) در هر /24 و سپس نمونه‌های تصادفی متوازن
    nets: list[ipaddress.IPv4Network] = []
    for c_str in cidrs:
        try:
            net = ipaddress.ip_network(c_str.strip(), strict=False)
            if isinstance(net, ipaddress.IPv4Network) and net.num_addresses >= 4:
                nets.append(net)
        except ValueError:
            continue
    if not nets:
        return []

    seen_ips: set[str] = set()
    first_port = eff_ports[0]
    for net in nets:
        for host_off in (1, 2):
            ip_s = str(net.network_address + host_off)
            pair = (ip_s, first_port)
            if pair not in seen and len(out) < target:
                seen.add(pair)
                seen_ips.add(ip_s)
                out.append(pair)

    per_net = max(2, (target + len(nets) - 1) // len(nets))
    for net in nets:
        max_host = min(254, net.num_addresses - 2)
        for _ in range(per_net * 3):
            if len(out) >= target:
                break
            ip_s = str(net.network_address + rng.randint(1, max(1, max_host)))
            if ip_s in seen_ips:
                continue
            port_v = rng.choice(eff_ports)
            pair = (ip_s, port_v)
            if pair not in seen:
                seen.add(pair)
                seen_ips.add(ip_s)
                out.append(pair)

    return out[:target]


def _build_quic_initial_packet(*, version: int = 0x00000001) -> bytes:
    """
    ساخت بسته معتبر QUIC Long-Header Initial (RFC 9000 / RFC 9369) با طول 1200 بایت:
    - version=0x6b3343cf: بسته QUIC v2 Opener (طبق روش Aether برای عبور از DPIهای مسدودکننده QUIC v1)
    - version=0x00000001: بسته QUIC v1 Initial برای تحریک پاسخ Version Negotiation / Initial / Retry از کلودفلر
    """
    first_byte = 0xC3 if version == 0x00000001 else 0xD3
    dcid = os.urandom(8)
    scid = os.urandom(8)
    hdr = bytearray()
    hdr.append(first_byte)
    hdr.extend(struct.pack("!I", version))
    hdr.append(len(dcid))
    hdr.extend(dcid)
    hdr.append(len(scid))
    hdr.extend(scid)
    hdr.append(0)  # token length = 0
    # payload length varint (2-byte encoding for 1160 bytes) + padding to 1200B min QUIC UDP datagram
    payload_len = 1160
    hdr.extend(struct.pack("!H", 0x4000 | payload_len))
    hdr.extend(os.urandom(max(0, 1200 - len(hdr))))
    return bytes(hdr[:1200])


def _build_stun_binding_request() -> bytes:
    """بسته استاندارد ۲۰ بایتی STUN Binding Request (RFC 5389) — منطبق با --opener stun در Aether v2.5.0."""
    # Message Type: 0x0001 (Binding Request), Length: 0x0000, Magic Cookie: 0x2112A442, 12-byte TxID
    return struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + os.urandom(12)


def _build_wg_handshake_probe() -> bytes:
    """بسته سبک ۱۴۸ بایتی Type-1 WireGuard برای سنجش پاسخ‌دهی UDP Endpointهای WARP."""
    pkt = bytearray(148)
    pkt[0] = 1
    pkt[4:8] = os.urandom(4)
    pkt[8:40] = os.urandom(32)
    return bytes(pkt)


class _UdpEchoProbeProto(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.received_event = asyncio.Event()
        self.recv_count = 0
        self.last_bytes = b""

    def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
        self.recv_count += 1
        self.last_bytes = data[:32]
        self.received_event.set()


_UNVERIFIED_H2_SSL_CTX: ssl.SSLContext | None = None


def _get_unverified_h2_ssl_ctx() -> ssl.SSLContext:
    """کش یک‌باره SSLContext بدون بارگذاری مکرر Root CA برای پروب‌های سریع MASQUE/H2."""
    global _UNVERIFIED_H2_SSL_CTX
    if _UNVERIFIED_H2_SSL_CTX is None:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        try:
            c.set_alpn_protocols(["h2", "http/1.1"])
        except (NotImplementedError, AttributeError):
            pass
        _UNVERIFIED_H2_SSL_CTX = c
    return _UNVERIFIED_H2_SSL_CTX


async def _probe_masque_h2_endpoint(
    ip: str,
    port: int,
    *,
    sni: str = AETHER_DEFAULT_MASQUE_SNI,
    timeout_sec: float = 2.5,
    rounds: int = 2,
    ssl_ctx: ssl.SSLContext | None = None,
) -> AetherCleanIpResult:
    """
    پروب واقعی MASQUE over HTTP/2 (TCP + TLS ALPN 'h2'):
    - اتصال TCP + هندشیک TLS با SNI تنظیم‌شده (پیش‌فرض www.cloudflare.com) و ALPN=['h2', 'http/1.1']
    - تایید مذاکره واقعی HTTP/2 (ALPN == 'h2') و اندازه‌گیری دقیق تاخیر رفت‌وبرگشت.
    """
    if ssl_ctx is None:
        ssl_ctx = _get_unverified_h2_ssl_ctx()

    latencies: list[float] = []
    alpn_seen = ""
    tls_ok = False
    n_rounds = max(1, min(4, int(rounds)))
    for _ in range(n_rounds):
        writer: asyncio.StreamWriter | None = None
        t0 = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname=sni or AETHER_DEFAULT_MASQUE_SNI),
                timeout=timeout_sec,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is not None:
                alpn_seen = ssl_obj.selected_alpn_protocol() or ""
                tls_ok = True
            latencies.append(dt_ms)
        except Exception:
            pass
        finally:
            fast_close_writer(writer, linger_zero=True)

    if not latencies:
        return AetherCleanIpResult(
            endpoint=f"{ip}:{port}", ip=ip, port=port, mode="masque_h2",
            reachable=False, latency_ms=9999.0, loss_pct=100.0, detail="timeout_or_reset",
        )
    avg_ms = round(sum(latencies) / len(latencies), 1)
    loss = round(((n_rounds - len(latencies)) / n_rounds) * 100.0, 1)
    return AetherCleanIpResult(
        endpoint=f"{ip}:{port}", ip=ip, port=port, mode="masque_h2",
        reachable=True, latency_ms=avg_ms, loss_pct=loss,
        alpn=alpn_seen or "tls", tls_ok=tls_ok,
        detail=f"TLS OK (ALPN={alpn_seen or 'none'}, SNI={sni})",
    )


async def _probe_udp_aether_endpoint(
    ip: str,
    port: int,
    *,
    mode: str = "masque_h3",
    quic_v2_opener: bool = True,
    stun_opener: bool = True,
    timeout_sec: float = 1.6,
    rounds: int = 2,
) -> AetherCleanIpResult:
    """
    پروب واقعی UDP برای MASQUE HTTP/3 (QUIC + بسته QUIC v2 Opener) یا WireGuard:
    - در حالت masque_h3 با quic_v2_opener=True ابتدا یک بسته QUIC v2 (0x6b3343cf) ارسال کرده و بلافاصله
      بسته QUIC Initial می‌فرستد تا رفتار دقیق هسته Aether شبیه‌سازی و تایید شود.
    """
    loop = asyncio.get_running_loop()
    n_rounds = max(1, min(4, int(rounds)))
    latencies: list[float] = []
    detail = ""
    is_h3 = mode == "masque_h3"

    for _ in range(n_rounds):
        proto = _UdpEchoProbeProto()
        transport: asyncio.DatagramTransport | None = None
        try:
            is_v6 = False
            try:
                is_v6 = isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)
            except ValueError:
                is_v6 = ":" in ip
            transport, _ = await loop.create_datagram_endpoint(
                lambda: proto, remote_addr=(ip, port), family=(socket.AF_INET6 if is_v6 else socket.AF_INET)
            )
            t0 = time.perf_counter()
            if is_h3:
                if stun_opener:
                    transport.sendto(_build_stun_binding_request())
                    await asyncio.sleep(0.012)
                if quic_v2_opener:
                    transport.sendto(_build_quic_initial_packet(version=0x6B3343CF))
                    await asyncio.sleep(0.015)
                transport.sendto(_build_quic_initial_packet(version=0x00000001))
            else:
                transport.sendto(_build_wg_handshake_probe())

            await asyncio.wait_for(proto.received_event.wait(), timeout=timeout_sec)
            latencies.append((time.perf_counter() - t0) * 1000.0)
            if is_h3 and len(proto.last_bytes) >= 5:
                ver_reply = struct.unpack("!I", proto.last_bytes[1:5])[0]
                detail = "QUIC Version-Neg" if ver_reply == 0 else f"QUIC Reply (0x{ver_reply:08x})"
            else:
                detail = "UDP Reply OK"
        except Exception:
            pass
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    if not latencies:
        return AetherCleanIpResult(
            endpoint=f"{ip}:{port}", ip=ip, port=port, mode=mode,
            reachable=False, latency_ms=9999.0, loss_pct=100.0, detail="no_udp_reply",
        )
    avg_ms = round(sum(latencies) / len(latencies), 1)
    loss = round(((n_rounds - len(latencies)) / n_rounds) * 100.0, 1)
    return AetherCleanIpResult(
        endpoint=f"{ip}:{port}", ip=ip, port=port, mode=mode,
        reachable=True, latency_ms=avg_ms, loss_pct=loss,
        alpn="h3" if is_h3 else "wg", tls_ok=is_h3, detail=detail or "OK",
    )


async def scan_aether_clean_endpoints(
    *,
    mode: str = "masque_h2",
    sample_size: int = 80,
    top_n: int = 20,
    sni: str = AETHER_DEFAULT_MASQUE_SNI,
    quic_v2_opener: bool = True,
    ports: list[int] | tuple[int, ...] | None = None,
    custom_cidrs: list[str] | tuple[str, ...] | None = None,
    concurrency: int = 32,
    timeout_sec: float = 2.0,
    rounds: int = 2,
    output_dir: Path | None = None,
    progress_callback: Callable[[int, int, int], None] | None = None,
    probe_fn: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """
    اسکنر اختصاصی آی‌پی تمیز کلودفلر برای هسته Aether (پشتیبانی از MASQUE HTTP/2، MASQUE HTTP/3 و WireGuard):
    - تست موازی با سقف سمافور ایمن (عدم اشباع NAT)
    - رتبه‌بندی بر اساس کمترین Packet Loss، تایید واقعی ALPN 'h2'/'h3' و کمترین پینگ
    - ذخیره خودکار در `output/aether_clean_ips.txt` و `output/aether_clean_ips.json`.
    """
    t0 = time.perf_counter()
    eff_mode = (mode or "masque_h2").strip().lower()
    if eff_mode not in {"masque_h2", "masque_h3", "wg"}:
        eff_mode = "masque_h2"

    candidates = sample_aether_candidates(
        eff_mode, sample_size=sample_size, ports=ports, custom_cidrs=custom_cidrs
    )
    total = len(candidates)
    sem = asyncio.Semaphore(max(4, min(64, int(concurrency))))
    done_cnt = 0
    alive_cnt = 0

    h2_ctx: ssl.SSLContext | None = None
    if eff_mode == "masque_h2":
        h2_ctx = ssl.create_default_context()
        h2_ctx.check_hostname = False
        h2_ctx.verify_mode = ssl.CERT_NONE
        try:
            h2_ctx.set_alpn_protocols(["h2", "http/1.1"])
        except (NotImplementedError, AttributeError):
            pass

    async def _run_one(ip_s: str, port_v: int) -> AetherCleanIpResult:
        nonlocal done_cnt, alive_cnt
        async with sem:
            if probe_fn is not None:
                res = await probe_fn(ip_s, port_v)
            elif eff_mode == "masque_h2":
                res = await _probe_masque_h2_endpoint(
                    ip_s, port_v, sni=sni, timeout_sec=timeout_sec, rounds=rounds, ssl_ctx=h2_ctx
                )
            else:
                res = await _probe_udp_aether_endpoint(
                    ip_s, port_v, mode=eff_mode, quic_v2_opener=quic_v2_opener, timeout_sec=timeout_sec, rounds=rounds
                )
        done_cnt += 1
        if res.reachable:
            alive_cnt += 1
        if progress_callback is not None:
            progress_callback(done_cnt, total, alive_cnt)
        return res

    all_res = list(await asyncio.gather(*(_run_one(ip_s, p) for ip_s, p in candidates)))
    reachable = [r for r in all_res if r.reachable]
    reachable.sort(key=lambda r: (r.loss_pct, 0 if r.alpn == "h2" else 1, r.latency_ms))
    top_items = reachable[: max(1, int(top_n))]

    elapsed = round(time.perf_counter() - t0, 2)
    summary = {
        "mode": eff_mode,
        "sni": sni,
        "tested": total,
        "reachable": len(reachable),
        "elapsed_sec": elapsed,
        "best_endpoint": top_items[0].endpoint if top_items else "",
        "best_latency_ms": top_items[0].latency_ms if top_items else None,
        "scanned_at": utc_now_iso(),
        "endpoints": [r.to_dict() for r in top_items],
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        if top_items:
            atomic_write_lines(output_dir / "aether_clean_ips.txt", [r.endpoint for r in top_items], fsync=False)
        raw_sum = orjson.dumps(summary, option=orjson.OPT_INDENT_2)
        atomic_write_bytes(output_dir / "aether_clean_ips.json", raw_sum, fsync=False)
        atomic_write_bytes(output_dir / f"aether_clean_ips_{eff_mode}.json", raw_sum, fsync=False)
    return summary


def normalize_aether_scan_mode(mode: str) -> str:
    """نرمال‌سازی نام حالت اسکن Aether به یکی از سه مقدار استاندارد: `masque_h2` | `masque_h3` | `wg`."""
    m = (mode or "masque_h2").strip().lower()
    if m in {"wg", "wireguard", "gool-classic"}:
        return "wg"
    if m in {"masque_h3", "masque-h3", "h3", "quic"}:
        return "masque_h3"
    return "masque_h2"


def select_diverse_aether_endpoints(
    endpoints_raw: list[Any] | tuple[Any, ...] | None,
    *,
    max_count: int = 4,
    primary_endpoint: str = "",
) -> list[str]:
    """
    انتخاب ضدخرابی هم‌زمان (Anti-Correlated Failover) برای ۲ تا ۸ IP:Port تمیز Aether:
    - پاس ۱: اولویت با ساب‌نت‌های `/24` مستقل (اگر یک `/24` کلودفلر دچار افت یا فیلتر شود، بقیه سالم می‌مانند).
    - پاس ۲: تکمیل با پورت‌های مستقل (مثلاً 443، 8443، 4443، 8095، 4500، 500، 1701) روی IPهای متفاوت.
    - پاس ۳: تکمیل ظرفیت باقی‌مانده از برترین Endpointهای تمیز موجود بدون تکرار.
    """
    cap = max(1, min(8, int(max_count or 4)))
    ordered: list[tuple[str, str, int, str]] = []
    seen_ep: set[str] = set()

    def _add_raw(item: Any) -> None:
        ep_s = ""
        if isinstance(item, str):
            ep_s = item.strip()
        elif isinstance(item, dict):
            if item.get("reachable") is False:
                return
            ep_s = str(item.get("endpoint") or "").strip()
        elif hasattr(item, "endpoint"):
            if getattr(item, "reachable", True) is False:
                return
            ep_s = str(getattr(item, "endpoint") or "").strip()
        if not ep_s or ep_s in seen_ep:
            return
        hp = parse_host_port(ep_s)
        if hp is None:
            return
        ip_s, port_v = hp
        parts = ip_s.split(".")
        s24 = ".".join(parts[:3]) if len(parts) == 4 else ip_s
        seen_ep.add(ep_s)
        ordered.append((ep_s, ip_s, port_v, s24))

    if primary_endpoint:
        _add_raw(primary_endpoint)
    for it in (endpoints_raw or ()):
        _add_raw(it)
    if not ordered:
        return []

    chosen: list[str] = []
    used_ep: set[str] = set()
    used_s24: set[str] = set()
    used_ips: set[str] = set()
    used_ports: set[int] = set()

    # همیشه primary_endpoint (یا سریع‌ترین Endpoint) به‌عنوان اولویت اول حفظ می‌شود
    ep0, ip0, pt0, s24_0 = ordered[0]
    chosen.append(ep0)
    used_ep.add(ep0)
    used_s24.add(s24_0)
    used_ips.add(ip0)
    used_ports.add(pt0)

    # پاس ۱: ساب‌نت /24 مستقل (ترجیحاً با پورت متفاوت نیز)
    for pass_lvl in (1, 2, 3, 4):
        for ep_s, ip_s, pt_v, s24 in ordered[1:]:
            if len(chosen) >= cap:
                break
            if ep_s in used_ep:
                continue
            if pass_lvl == 1 and (s24 in used_s24 or pt_v in used_ports):
                continue
            if pass_lvl == 2 and s24 in used_s24:
                continue
            if pass_lvl == 3 and (ip_s in used_ips and pt_v in used_ports):
                continue
            chosen.append(ep_s)
            used_ep.add(ep_s)
            used_s24.add(s24)
            used_ips.add(ip_s)
            used_ports.add(pt_v)
        if len(chosen) >= cap:
            break
    return chosen


def load_cached_aether_clean_endpoint(
    output_dir: Path,
    *,
    mode: str = "masque_h2",
    max_age_sec: float = 1800.0,
    max_failover: int = 4,
) -> dict[str, Any] | None:
    """
    خواندن سریع آخرین IP و پورت تمیز کشف‌شده توسط پروژه Aether برای حالت مشخص (`masque_h2` | `masque_h3` | `wg`):
    - ابتدا فایل کش اختصاصی `aether_clean_ips_{mode}.json` را بررسی می‌کند تا اسکن WG و MASQUE روی هم نیفتند.
    - سپس در صورت تطابق `mode`، فایل عمومی `aether_clean_ips.json` را می‌خواند.
    """
    eff_mode = normalize_aether_scan_mode(mode)
    now_ts = time.time()
    for cand in (output_dir / f"aether_clean_ips_{eff_mode}.json", output_dir / "aether_clean_ips.json"):
        if not cand.is_file():
            continue
        try:
            age_s = max(0.0, now_ts - cand.stat().st_mtime)
            if max_age_sec > 0 and age_s > max_age_sec:
                continue
            data = orjson.loads(cand.read_bytes())
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        file_mode = normalize_aether_scan_mode(str(data.get("mode") or eff_mode))
        if file_mode != eff_mode:
            continue
        best_ep = str(data.get("best_endpoint") or "").strip()
        if not best_ep:
            eps = data.get("endpoints")
            if isinstance(eps, list) and eps and isinstance(eps[0], dict):
                best_ep = str(eps[0].get("endpoint") or "").strip()
        if best_ep and parse_host_port(best_ep) is not None:
            raw_eps = data.get("endpoints") if isinstance(data.get("endpoints"), list) else []
            fo_eps = select_diverse_aether_endpoints(raw_eps, max_count=max_failover, primary_endpoint=best_ep)
            return {
                "ok": True,
                "endpoint": best_ep,
                "failover_endpoints": fo_eps,
                "mode": eff_mode,
                "source": "aether_cache",
                "latency_ms": data.get("best_latency_ms"),
                "age_sec": round(age_s, 1),
                "endpoints": raw_eps,
                "scan": data,
            }
    return None


def _pick_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def discover_aether_endpoint_via_binary(
    project_root: Path,
    *,
    mode: str = "masque_h2",
    cfg: AetherConfig | None = None,
    explicit_bin: Path | None = None,
    timeout_sec: float = 10.0,
) -> dict[str, Any] | None:
    """
    کشف مستقیم IP و پورت تمیز WARP با اجرای کوتاه‌مدت خود باینری پروژه Aether (`bin/aether --scan turbo`):
    - بدون `--peer` اجرا می‌شود تا اسکنر داخلی CluvexStudio/Aether تمیزترین گیت‌وی را بیابد.
    - به محض ثبت IP:Port برگزیده در خروجی، پروسه را بلافاصله و امن می‌بندد.
    """
    from utils.aether_core import AetherConfig, _build_aether_subprocess_env, detect_aether_binary
    eff_mode = normalize_aether_scan_mode(mode)
    b_info = await asyncio.to_thread(detect_aether_binary, project_root, explicit_bin)
    if not b_info.get("found"):
        return None

    base = cfg or AetherConfig()
    probe_port = _pick_free_local_port()
    probe_cfg = AetherConfig(
        protocol=("wg" if eff_mode == "wg" else "masque"),
        masque_carrier=("h3" if eff_mode == "masque_h3" else "h2"),
        masque_sni=(base.masque_sni or AETHER_DEFAULT_MASQUE_SNI),
        quic_v2=base.quic_v2,
        fragment=base.fragment,
        noize=base.noize,
        scan_mode="turbo",
        ip_family="v4",
        bind_socks=f"127.0.0.1:{probe_port}",
        http_proxy="",
        peer="",
        perf="low",
        quick_reconnect=False,
        config_path=base.config_path,
    )
    cfg_p = probe_cfg.resolve_config_path(project_root)
    cfg_p.parent.mkdir(parents=True, exist_ok=True)
    argv = probe_cfg.build_cli_args(b_info["path"], project_root=project_root)

    proc: asyncio.subprocess.Process | None = None
    jg = get_windows_job_guard()
    t0 = time.perf_counter()
    found_ep = ""
    found_line = ""
    ep_pat = re.compile(
        r"(?:selected|best|connected|endpoint|gateway|peer|dialing)[^0-9]{0,28}([0-9]{1,3}(?:\.[0-9]{1,3}){3}:[0-9]{2,5})",
        re.IGNORECASE,
    )
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(project_root),
            env=_build_aether_subprocess_env(project_root),
            creationflags=build_subprocess_creationflags(True),
        )
        jg.assign_pid(proc.pid)
        deadline = time.monotonic() + max(2.0, float(timeout_sec))
        while time.monotonic() < deadline:
            if proc.stdout is None:
                break
            rem = max(0.1, deadline - time.monotonic())
            try:
                raw_ln = await asyncio.wait_for(proc.stdout.readline(), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not raw_ln:
                break
            txt = raw_ln.decode("utf-8", errors="replace").strip()
            if not txt:
                continue
            m = ep_pat.search(txt)
            if m:
                cand_ep = m.group(1)
                hp = parse_host_port(cand_ep)
                if hp is not None and not hp[0].startswith(("127.", "0.", "172.16.")):
                    found_ep = cand_ep
                    found_line = txt
                    break
    except Exception:
        return None
    finally:
        if proc is not None:
            try:
                if proc.returncode is None:
                    try:
                        proc.terminate()
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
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
                jg.unassign_pid(proc.pid)
                tr = getattr(proc, "_transport", None)
                if tr is not None:
                    try:
                        tr.close()
                    except Exception:
                        pass

    if not found_ep:
        return None
    hp_ok = parse_host_port(found_ep)
    if hp_ok is None:
        return None
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {
        "ok": True,
        "endpoint": found_ep,
        "ip": hp_ok[0],
        "port": hp_ok[1],
        "mode": eff_mode,
        "source": "aether_binary",
        "latency_ms": elapsed_ms,
        "detail": found_line[:160],
    }


async def resolve_aether_clean_endpoint(
    output_dir: Path,
    *,
    mode: str = "masque_h2",
    sni: str = "",
    ports: list[int] | tuple[int, ...] | None = None,
    max_age_sec: float = 1800.0,
    auto_scan: bool = True,
    force_scan: bool = False,
    sample_size: int = 60,
    top_n: int = 12,
    max_failover: int = 4,
    use_binary: bool = True,
    binary_timeout_sec: float = 10.0,
    project_root: Path | None = None,
    aether_manager: Any = None,
    aether_cfg: AetherConfig | None = None,
    explicit_bin: Path | None = None,
    probe_fn: Callable[[str, int], Any] | None = None,
) -> dict[str, Any]:
    """
    منبع واحد (Single Source of Truth) برای پیدا کردن IP و پورت تمیز WARP با استفاده از پروژه Aether:
    ۱) اگر هسته Aether هم‌اکنون روی همان خانواده پروتکل فعال باشد و `connected_peer` معتبر داشته باشد -> بازگشت فوری (`aether_live_peer`).
    ۲) اگر کش تازه اسکن Aether برای همان حالت (`masque_h2` / `masque_h3` / `wg`) وجود داشته باشد -> بازگشت فوری (`aether_cache`).
    ۳) در صورت نیاز به اسکن (`auto_scan` یا `force_scan`):
       - اگر `use_binary=True` و باینری `bin/aether` نصب باشد، ابتدا کشف مستقیم با خود باینری Aether اجرا و کش می‌شود (`aether_binary`).
       - سپس/یا در نبود باینری، اسکنر چندپورتی بومی Aether (`scan_aether_clean_endpoints`) روی رنج‌ها و پورت‌های رسمی Aether اجرا می‌شود (`aether_scanner`).
    """
    eff_mode = normalize_aether_scan_mode(mode)
    eff_sni = (sni or (aether_cfg.masque_sni if aether_cfg else "") or AETHER_DEFAULT_MASQUE_SNI).strip()

    # 1) هسته Aether در حال اجرا با گیت‌وی تاییدشده هم‌خانواده
    if not force_scan and aether_manager is not None and getattr(aether_manager, "running", False):
        try:
            st_ae = aether_manager.status()
            live_peer = str(st_ae.get("connected_peer") or "").strip()
            live_proto = str(st_ae.get("protocol") or "masque").strip().lower()
            live_carrier = str(st_ae.get("masque_carrier") or "h3").strip().lower()
            live_mode = "wg" if live_proto in {"wg", "gool-classic"} else ("masque_h2" if live_carrier == "h2" else "masque_h3")
            if live_peer and live_mode == eff_mode and parse_host_port(live_peer) is not None:
                cached_bk = load_cached_aether_clean_endpoint(
                    output_dir, mode=eff_mode, max_age_sec=max(max_age_sec, 86400.0), max_failover=max_failover
                )
                bk_eps = cached_bk.get("endpoints") if isinstance(cached_bk, dict) else []
                fo_live = select_diverse_aether_endpoints(bk_eps, max_count=max_failover, primary_endpoint=live_peer)
                return {
                    "ok": True,
                    "endpoint": live_peer,
                    "failover_endpoints": fo_live,
                    "mode": eff_mode,
                    "source": "aether_live_peer",
                    "latency_ms": None,
                    "endpoints": [{"endpoint": live_peer, "mode": eff_mode, "reachable": True}, *(bk_eps or [])],
                }
        except Exception:
            pass

    # 2) کش تازه Aether روی دیسک برای همین حالت
    if not force_scan:
        cached = load_cached_aether_clean_endpoint(
            output_dir, mode=eff_mode, max_age_sec=max_age_sec, max_failover=max_failover
        )
        if cached is not None:
            return cached

    if not auto_scan and not force_scan:
        return {"ok": False, "endpoint": "", "failover_endpoints": [], "mode": eff_mode, "source": "none", "endpoints": []}

    # 3a) کشف مستقیم از طریق باینری Aether (در صورت نصب بودن و فعال بودن گزینه)
    if use_binary and probe_fn is None and project_root is not None:
        bin_res = await discover_aether_endpoint_via_binary(
            project_root,
            mode=eff_mode,
            cfg=aether_cfg,
            explicit_bin=explicit_bin,
            timeout_sec=binary_timeout_sec,
        )
        if bin_res and bin_res.get("endpoint"):
            ep_str = str(bin_res["endpoint"])
            hp = parse_host_port(ep_str)
            ep_rec = {
                "endpoint": ep_str,
                "ip": hp[0] if hp else "",
                "port": hp[1] if hp else 443,
                "mode": eff_mode,
                "reachable": True,
                "latency_ms": float(bin_res.get("latency_ms") or 0.0),
                "loss_pct": 0.0,
                "alpn": "h2" if eff_mode == "masque_h2" else ("h3" if eff_mode == "masque_h3" else "wg"),
                "tls_ok": eff_mode != "wg",
                "detail": str(bin_res.get("detail") or "Aether binary discovery"),
            }
            summary = {
                "mode": eff_mode,
                "sni": eff_sni,
                "tested": 1,
                "reachable": 1,
                "elapsed_sec": round(float(bin_res.get("latency_ms") or 0.0) / 1000.0, 2),
                "best_endpoint": ep_str,
                "best_latency_ms": ep_rec["latency_ms"],
                "scanned_at": utc_now_iso(),
                "source": "aether_binary",
                "endpoints": [ep_rec],
            }
            output_dir.mkdir(parents=True, exist_ok=True)
            raw_b = orjson.dumps(summary, option=orjson.OPT_INDENT_2)
            atomic_write_lines(output_dir / "aether_clean_ips.txt", [ep_str], fsync=False)
            atomic_write_bytes(output_dir / "aether_clean_ips.json", raw_b, fsync=False)
            atomic_write_bytes(output_dir / f"aether_clean_ips_{eff_mode}.json", raw_b, fsync=False)
            prev_c = load_cached_aether_clean_endpoint(
                output_dir, mode=eff_mode, max_age_sec=86400.0, max_failover=max_failover
            )
            prev_eps = prev_c.get("endpoints") if isinstance(prev_c, dict) else []
            fo_bin = select_diverse_aether_endpoints(prev_eps, max_count=max_failover, primary_endpoint=ep_str)
            return {
                "ok": True,
                "endpoint": ep_str,
                "failover_endpoints": fo_bin,
                "mode": eff_mode,
                "source": "aether_binary",
                "latency_ms": ep_rec["latency_ms"],
                "endpoints": [ep_rec, *(prev_eps or [])],
                "scan": summary,
            }

    # 3b) اسکنر چندپورتی بومی پروژه Aether (MASQUE H2/H3 + WireGuard)
    sc = await scan_aether_clean_endpoints(
        mode=eff_mode,
        sample_size=sample_size,
        top_n=top_n,
        sni=eff_sni,
        ports=ports,
        output_dir=output_dir,
        probe_fn=probe_fn,
    )
    best_ep = str(sc.get("best_endpoint") or "").strip()
    sc_eps = sc.get("endpoints") or []
    fo_sc = select_diverse_aether_endpoints(sc_eps, max_count=max_failover, primary_endpoint=best_ep) if best_ep else []
    return {
        "ok": bool(best_ep),
        "endpoint": best_ep,
        "failover_endpoints": fo_sc,
        "mode": eff_mode,
        "source": "aether_scanner" if best_ep else "none",
        "latency_ms": sc.get("best_latency_ms"),
        "endpoints": sc_eps,
        "scan": sc,
    }


async def _probe_masque_h2_data_plane(
    ip: str,
    port: int,
    *,
    sni: str = AETHER_DEFAULT_MASQUE_SNI,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """
    تایید عمیق Data-Plane روی HTTP/2 (بدون نیاز به باینری خارجی):
    به‌جای اکتفا به TLS ClientHello/ServerHello، یک نشست کامل HTTP/2 (`H2ClientConnection`)
    باز کرده و درخواست واقعی `GET /cdn-cgi/trace` می‌فرستد تا IPهای نیمه‌تمیز که پس از هندشیک قطع می‌شوند رد شوند.
    """
    from utils.h2_lite import H2ClientConnection
    from utils.net_socket import parse_cf_trace

    ssl_ctx = _get_unverified_h2_ssl_ctx()

    eff_sni = (sni or AETHER_DEFAULT_MASQUE_SNI).strip()
    writer: asyncio.StreamWriter | None = None
    h2_conn: H2ClientConnection | None = None
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname=eff_sni),
            timeout=min(3.5, timeout_sec),
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        alpn = (ssl_obj.selected_alpn_protocol() or "") if ssl_obj is not None else ""
        if alpn == "h2":
            h2_conn = H2ClientConnection(reader, writer, max_concurrent_streams=4)
            await h2_conn.start()
            st_code, _, body_b = await h2_conn.request(
                method="GET",
                path="/cdn-cgi/trace",
                authority=eff_sni,
                scheme="https",
                headers=[("user-agent", "curl/8.7.1")],
                timeout=max(1.5, timeout_sec - (time.perf_counter() - t0)),
            )
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if st_code > 0:
                txt = body_b.decode("utf-8", errors="ignore")
                ex_ip, ex_cc, ex_colo = parse_cf_trace(txt)
                return {
                    "ok": True,
                    "method": "python_h2_dataplane",
                    "data_plane_rtt_ms": dt_ms,
                    "http_status": st_code,
                    "exit_ip": ex_ip,
                    "country_code": ex_cc,
                    "colo": ex_colo,
                    "detail": f"H2 Data-Plane OK (HTTP {st_code}, {dt_ms}ms{', colo=' + ex_colo if ex_colo else ''})",
                }
            return {"ok": False, "method": "python_h2_dataplane", "error": "h2_empty_status"}
        req = f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {eff_sni}\r\nConnection: close\r\n\r\n".encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=max(1.0, timeout_sec - (time.perf_counter() - t0)))
        raw = await asyncio.wait_for(reader.read(4096), timeout=max(1.5, timeout_sec - (time.perf_counter() - t0)))
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if raw.startswith(b"HTTP/"):
            return {
                "ok": True,
                "method": "python_tls_dataplane",
                "data_plane_rtt_ms": dt_ms,
                "exit_ip": "",
                "country_code": "",
                "colo": "",
                "detail": f"TLS HTTP Data-Plane OK ({dt_ms}ms, ALPN={alpn or 'h1'})",
            }
        return {"ok": False, "method": "python_tls_dataplane", "error": "half_clean_no_http_reply"}
    except Exception as exc:
        return {"ok": False, "method": "python_h2_dataplane", "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if h2_conn is not None:
            try:
                await h2_conn.close()
            except Exception:
                pass
        else:
            fast_close_writer(writer, linger_zero=True)


async def _verify_single_endpoint_via_aether_binary(
    project_root: Path,
    endpoint: str,
    *,
    mode: str = "masque_h2",
    base_cfg: AetherConfig | None = None,
    explicit_bin: Path | None = None,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """
    تایید عمیق واقعی به روش Ironclad با خود باینری Aether:
    تونل واقعی روی `endpoint` باز کرده و یک درخواست واقعی HTTP از داخل SOCKS5 محلی عبور می‌دهد.
    """
    from utils.aether_core import AetherConfig, AetherProcessManager
    eff_mode = normalize_aether_scan_mode(mode)
    base = base_cfg or AetherConfig()
    local_port = _pick_free_local_port()
    inst_cfg = AetherConfig(
        protocol=("wg" if eff_mode == "wg" else "masque"),
        masque_carrier=("h3" if eff_mode == "masque_h3" else "h2"),
        masque_sni=base.masque_sni or AETHER_DEFAULT_MASQUE_SNI,
        quic_v2=base.quic_v2,
        fragment=base.fragment,
        noize=base.noize,
        scan_mode="ironclad",
        ip_family="v4",
        bind_socks=f"127.0.0.1:{local_port}",
        http_proxy="",
        peer=endpoint,
        perf="low",
        quick_reconnect=False,
        no_data_check=False,
        no_profile_retry=True,
        config_path=base.config_path,
        enable_stats=False,
    )
    mgr = AetherProcessManager(project_root=project_root)
    t0 = time.perf_counter()
    try:
        await mgr.start(inst_cfg, explicit_bin=explicit_bin, wait_ready_sec=min(5.0, timeout_sec * 0.45))
        rem = max(3.0, timeout_sec - (time.perf_counter() - t0))
        probe_res = await mgr.test_tunnel(inst_cfg, timeout=rem)
        if probe_res.get("ok"):
            rtt = round(float(probe_res.get("ping_ms") or ((time.perf_counter() - t0) * 1000.0)), 1)
            return {
                "ok": True,
                "method": "aether_ironclad_tunnel",
                "data_plane_rtt_ms": rtt,
                "exit_ip": str(probe_res.get("exit_ip") or ""),
                "country_code": str(probe_res.get("country_code") or ""),
                "colo": str(probe_res.get("colo") or ""),
                "detail": f"Ironclad Tunnel OK ({rtt}ms | {probe_res.get('country_code','--')} | IP={probe_res.get('exit_ip','-')})",
            }
        return {
            "ok": False,
            "method": "aether_ironclad_tunnel",
            "error": str(probe_res.get("error") or "ironclad_http_failed"),
        }
    except Exception as exc:
        return {"ok": False, "method": "aether_ironclad_tunnel", "error": str(exc)}
    finally:
        try:
            await mgr.stop()
        except Exception:
            pass


async def verify_aether_endpoints_ironclad(
    output_dir: Path,
    *,
    mode: str = "masque_h2",
    candidates: list[str] | tuple[str, ...] | None = None,
    max_candidates: int = 6,
    concurrency: int = 2,
    timeout_sec: float = 12.0,
    sni: str = "",
    use_binary: bool = True,
    project_root: Path | None = None,
    aether_cfg: AetherConfig | None = None,
    explicit_bin: Path | None = None,
    verify_fn: Callable[[str, str], Any] | None = None,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    """
    تایید عمیق Data-Plane (`--scan ironclad`) برای حذف IPهای نیمه‌تمیز پیش از ورود به استخر Failover و Multi-Instance:
    - روی کوتاه‌لیست کاندیداها (حداکثر `max_candidates`) تست واقعی عبور داده انجام می‌دهد.
    - IPهای نیمه‌تمیز (که هندشیک می‌زنند ولی داده HTTP رد نمی‌کنند) را در `rejected_endpoints` جدا و از کش پاک می‌کند.
    - فقط Endpointهای تاییدشده را در `aether_clean_ips_{mode}.json`، `aether_clean_ips.json` و `aether_clean_ips.txt` ذخیره می‌کند.
    """
    t0 = time.perf_counter()
    eff_mode = normalize_aether_scan_mode(mode)
    eff_sni = (sni or (aether_cfg.masque_sni if aether_cfg else "") or AETHER_DEFAULT_MASQUE_SNI).strip()
    cap = max(1, min(12, int(max_candidates or 6)))

    cand_eps: list[str] = []
    if candidates:
        cand_eps = select_diverse_aether_endpoints(list(candidates), max_count=cap)
    else:
        cached = load_cached_aether_clean_endpoint(output_dir, mode=eff_mode, max_age_sec=86400.0, max_failover=cap)
        if cached and cached.get("endpoints"):
            cand_eps = select_diverse_aether_endpoints(cached["endpoints"], max_count=cap)
        elif cached and cached.get("endpoint"):
            cand_eps = [str(cached["endpoint"])]
    if not cand_eps:
        pre_sc = await scan_aether_clean_endpoints(
            mode=eff_mode, sample_size=40, top_n=cap, sni=eff_sni, output_dir=output_dir
        )
        cand_eps = select_diverse_aether_endpoints(pre_sc.get("endpoints") or [], max_count=cap)

    if not cand_eps:
        return {
            "ok": False,
            "mode": eff_mode,
            "method": "none",
            "tested": 0,
            "verified_count": 0,
            "rejected_count": 0,
            "best_endpoint": "",
            "best_latency_ms": None,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "verified_endpoints": [],
            "rejected_endpoints": [],
            "error": "هیچ کاندیدای اولیه‌ای برای تایید عمیق Ironclad یافت نشد.",
        }

    bin_ready = False
    if verify_fn is None and use_binary and project_root is not None:
        from utils.aether_core import detect_aether_binary
        b_info = await asyncio.to_thread(detect_aether_binary, project_root, explicit_bin)
        bin_ready = bool(b_info.get("found"))

    sem = asyncio.Semaphore(max(1, min(4, int(concurrency))))
    done_n = 0
    ok_n = 0
    rej_n = 0
    total_n = len(cand_eps)

    async def _check_one(ep_str: str) -> dict[str, Any]:
        nonlocal done_n, ok_n, rej_n
        hp = parse_host_port(ep_str)
        ip_s, port_v = hp if hp is not None else (ep_str, 443)
        async with sem:
            if verify_fn is not None:
                vr = await verify_fn(ep_str, eff_mode)
            elif bin_ready and project_root is not None:
                vr = await _verify_single_endpoint_via_aether_binary(
                    project_root,
                    ep_str,
                    mode=eff_mode,
                    base_cfg=aether_cfg,
                    explicit_bin=explicit_bin,
                    timeout_sec=timeout_sec,
                )
            elif eff_mode == "masque_h2":
                vr = await _probe_masque_h2_data_plane(ip_s, port_v, sni=eff_sni, timeout_sec=min(6.0, timeout_sec))
            else:
                udp_r = await _probe_udp_aether_endpoint(ip_s, port_v, mode=eff_mode, rounds=3, timeout_sec=min(2.5, timeout_sec))
                vr = {
                    "ok": bool(udp_r.reachable and udp_r.loss_pct == 0.0),
                    "method": "python_udp_strict3x",
                    "data_plane_rtt_ms": udp_r.latency_ms,
                    "detail": f"UDP 3x Zero-Loss ({udp_r.latency_ms}ms)" if udp_r.reachable else "udp_loss_or_timeout",
                    "error": "" if (udp_r.reachable and udp_r.loss_pct == 0.0) else f"loss={udp_r.loss_pct}%",
                }

        is_ok = bool(vr.get("ok"))
        done_n += 1
        if is_ok:
            ok_n += 1
        else:
            rej_n += 1
        if progress_callback is not None:
            progress_callback(done_n, total_n, ok_n, rej_n)
        rtt_ms = float(vr.get("data_plane_rtt_ms") or vr.get("latency_ms") or 9999.0)
        return {
            "endpoint": ep_str,
            "ip": ip_s,
            "port": port_v,
            "mode": eff_mode,
            "reachable": is_ok,
            "ironclad_verified": is_ok,
            "latency_ms": round(rtt_ms, 1) if is_ok else 9999.0,
            "data_plane_rtt_ms": round(rtt_ms, 1) if is_ok else None,
            "loss_pct": 0.0 if is_ok else 100.0,
            "alpn": "h2" if eff_mode == "masque_h2" else ("h3" if eff_mode == "masque_h3" else "wg"),
            "tls_ok": is_ok and eff_mode != "wg",
            "exit_ip": str(vr.get("exit_ip") or ""),
            "country_code": str(vr.get("country_code") or ""),
            "colo": str(vr.get("colo") or ""),
            "method": str(vr.get("method") or "ironclad"),
            "detail": str(vr.get("detail") or (vr.get("error") or "rejected")),
            "error": "" if is_ok else str(vr.get("error") or "data_plane_failed"),
        }

    results = list(await asyncio.gather(*(_check_one(ep) for ep in cand_eps)))
    verified = [r for r in results if r["ironclad_verified"]]
    rejected = [r for r in results if not r["ironclad_verified"]]
    verified.sort(key=lambda r: float(r["latency_ms"]))

    elapsed = round(time.perf_counter() - t0, 2)
    used_method = verified[0]["method"] if verified else (rejected[0]["method"] if rejected else "ironclad")
    summary: dict[str, Any] = {
        "ok": len(verified) > 0,
        "mode": eff_mode,
        "sni": eff_sni,
        "ironclad": True,
        "method": used_method,
        "tested": total_n,
        "reachable": len(verified),
        "verified_count": len(verified),
        "rejected_count": len(rejected),
        "elapsed_sec": elapsed,
        "best_endpoint": verified[0]["endpoint"] if verified else "",
        "best_latency_ms": verified[0]["latency_ms"] if verified else None,
        "scanned_at": utc_now_iso(),
        "endpoints": verified,
        "verified_endpoints": verified,
        "rejected_endpoints": rejected,
    }

    if verified and output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        raw_b = orjson.dumps(summary, option=orjson.OPT_INDENT_2)
        atomic_write_lines(output_dir / "aether_clean_ips.txt", [r["endpoint"] for r in verified], fsync=False)
        atomic_write_bytes(output_dir / "aether_clean_ips.json", raw_b, fsync=False)
        atomic_write_bytes(output_dir / f"aether_clean_ips_{eff_mode}.json", raw_b, fsync=False)

    return summary
