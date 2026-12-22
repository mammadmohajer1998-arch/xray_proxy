from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import struct
from dataclasses import dataclass

from utils.net_socket import fast_close_writer

_STUN_MAGIC_COOKIE = 0x2112A442
_STUN_BINDING_REQUEST = 0x0001
_STUN_BINDING_SUCCESS = 0x0101
_ATTR_MAPPED_ADDRESS = 0x0001
_ATTR_XOR_MAPPED_ADDRESS = 0x0020

DEFAULT_STUN_SERVERS: tuple[tuple[str, int], ...] = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
)


@dataclass(slots=True)
class UdpNatResult:
    udp_ok: bool
    nat_type: str               # FullCone | Restricted | Symmetric | NoUDP
    mapped_endpoints: tuple[tuple[str, int], ...] = ()
    error: str = ""


def build_stun_binding_request(tx_id: bytes | None = None) -> tuple[bytes, bytes]:
    """ساخت بسته استاندارد RFC 5389 STUN Binding Request (20 بایت)."""
    tid = tx_id if (tx_id is not None and len(tx_id) == 12) else os.urandom(12)
    pkt = struct.pack("!HHI12s", _STUN_BINDING_REQUEST, 0, _STUN_MAGIC_COOKIE, tid)
    return pkt, tid


def parse_stun_binding_response(data: bytes, expected_tx_id: bytes) -> tuple[str, int] | None:
    """استخراج دقیق (external_ip, external_port) از XOR-MAPPED-ADDRESS یا MAPPED-ADDRESS."""
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tid = struct.unpack("!HHI12s", data[:20])
    if msg_type != _STUN_BINDING_SUCCESS or cookie != _STUN_MAGIC_COOKIE or tid != expected_tx_id:
        return None
    end = min(len(data), 20 + msg_len)
    pos = 20
    mapped_fallback: tuple[str, int] | None = None

    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[pos : pos + 4])
        val_start = pos + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        val = data[val_start:val_end]
        if attr_type == _ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            xport = struct.unpack("!H", val[2:4])[0] ^ (_STUN_MAGIC_COOKIE >> 16)
            if family == 0x01 and len(val) >= 8:
                xip = struct.unpack("!I", val[4:8])[0] ^ _STUN_MAGIC_COOKIE
                return str(ipaddress.IPv4Address(xip)), xport
            if family == 0x02 and len(val) >= 20:
                mask = struct.pack("!I12s", _STUN_MAGIC_COOKIE, tid)
                raw_ip = bytes(a ^ b for a, b in zip(val[4:20], mask))
                return str(ipaddress.IPv6Address(raw_ip)), xport
        elif attr_type == _ATTR_MAPPED_ADDRESS and len(val) >= 8 and mapped_fallback is None:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if family == 0x01:
                mapped_fallback = (str(ipaddress.IPv4Address(val[4:8])), port)
            elif family == 0x02 and len(val) >= 20:
                mapped_fallback = (str(ipaddress.IPv6Address(val[4:20])), port)
        # Attribute padding to 4-byte boundary (RFC 5389)
        pos = val_start + ((attr_len + 3) & ~3)

    return mapped_fallback


def encode_socks5_udp_datagram(dest_host: str, dest_port: int, payload: bytes) -> bytes:
    """بسته‌بندی یک دیتاگرام UDP درون هدر RFC 1928 SOCKS5 UDP Request."""
    try:
        ip_obj = ipaddress.ip_address(dest_host)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            addr = b"\x01" + ip_obj.packed
        else:
            addr = b"\x04" + ip_obj.packed
    except ValueError:
        hb = dest_host.encode("idna")[:255]
        addr = b"\x03" + bytes([len(hb)]) + hb
    return b"\x00\x00\x00" + addr + struct.pack("!H", dest_port) + payload


def decode_socks5_udp_datagram(packet: bytes) -> tuple[str, int, bytes] | None:
    """باز کردن هدر RFC 1928 SOCKS5 UDP و استخراج (src_host, src_port, payload)."""
    if len(packet) < 10 or packet[2] != 0:
        return None
    atyp = packet[3]
    if atyp == 1:
        if len(packet) < 10:
            return None
        host = str(ipaddress.IPv4Address(packet[4:8]))
        port = struct.unpack("!H", packet[8:10])[0]
        return host, port, packet[10:]
    if atyp == 3:
        ln = packet[4]
        if len(packet) < 7 + ln:
            return None
        host = packet[5 : 5 + ln].decode("ascii", errors="ignore")
        port = struct.unpack("!H", packet[5 + ln : 7 + ln])[0]
        return host, port, packet[7 + ln :]
    if atyp == 4:
        if len(packet) < 22:
            return None
        host = str(ipaddress.IPv6Address(packet[4:20]))
        port = struct.unpack("!H", packet[20:22])[0]
        return host, port, packet[22:]
    return None


class _StunUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
        try:
            self.queue.put_nowait(data)
        except asyncio.QueueFull:
            pass


async def probe_udp_nat_via_socks5(
    *,
    socks_port: int,
    username: str = "",
    password: str = "",
    stun_servers: tuple[tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    timeout_sec: float = 4.0,
) -> UdpNatResult:
    """
    پروب واقعی UDP Relay و تشخیص نوع NAT از طریق SOCKS5 UDP ASSOCIATE + STUN (RFC 5780):
    - هر دو سرور STUN با یک سوکت محلی مشترک پرس‌وجو می‌شوند:
      * عدم دریافت پاسخ -> NoUDP
      * دریافت (IP, Port) یکسان از ۲ سرور متفاوت -> FullCone (مناسب تماس/گیم/QUIC)
      * دریافت پورت خروجی متفاوت -> Symmetric
      * دریافت پاسخ تنها از ۱ سرور -> Restricted
    """
    loop = asyncio.get_running_loop()
    overall_deadline = loop.time() + max(0.5, float(timeout_sec))

    def _rem(cap: float = 2.0) -> float:
        r = overall_deadline - loop.time()
        if r <= 0:
            raise asyncio.TimeoutError()
        return min(r, cap)

    tcp_writer: asyncio.StreamWriter | None = None
    udp_transport: asyncio.DatagramTransport | None = None

    try:
        tcp_reader, tcp_writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", socks_port),
            timeout=_rem(2.5),
        )
        # 1. SOCKS5 Handshake (username/password یا بدون احراز هویت)
        if username:
            tcp_writer.write(b"\x05\x01\x02")
            await asyncio.wait_for(tcp_writer.drain(), timeout=_rem())
            greet = await asyncio.wait_for(tcp_reader.readexactly(2), timeout=_rem())
            if greet != b"\x05\x02":
                return UdpNatResult(udp_ok=False, nat_type="NoUDP", error="socks5_auth_rejected")
            ub = username.encode("utf-8")[:255]
            pb = password.encode("utf-8")[:255]
            tcp_writer.write(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
            await asyncio.wait_for(tcp_writer.drain(), timeout=_rem())
            auth_rep = await asyncio.wait_for(tcp_reader.readexactly(2), timeout=_rem())
            if len(auth_rep) != 2 or auth_rep[1] != 0:
                return UdpNatResult(udp_ok=False, nat_type="NoUDP", error="socks5_auth_failed")
        else:
            tcp_writer.write(b"\x05\x01\x00")
            await asyncio.wait_for(tcp_writer.drain(), timeout=_rem())
            greet = await asyncio.wait_for(tcp_reader.readexactly(2), timeout=_rem())
            if greet != b"\x05\x00":
                return UdpNatResult(udp_ok=False, nat_type="NoUDP", error="socks5_handshake_failed")

        # 2. SOCKS5 UDP ASSOCIATE (0x03)
        tcp_writer.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        await asyncio.wait_for(tcp_writer.drain(), timeout=_rem())
        rep_hdr = await asyncio.wait_for(tcp_reader.readexactly(4), timeout=_rem())
        if rep_hdr[0] != 5 or rep_hdr[1] != 0:
            return UdpNatResult(udp_ok=False, nat_type="NoUDP", error=f"udp_associate_rep_{rep_hdr[1]}")
        atyp = rep_hdr[3]
        if atyp == 1:
            raw_addr = await asyncio.wait_for(tcp_reader.readexactly(6), timeout=_rem())
            relay_host = str(ipaddress.IPv4Address(raw_addr[:4]))
            relay_port = struct.unpack("!H", raw_addr[4:6])[0]
        elif atyp == 4:
            raw_addr = await asyncio.wait_for(tcp_reader.readexactly(18), timeout=_rem())
            relay_host = str(ipaddress.IPv6Address(raw_addr[:16]))
            relay_port = struct.unpack("!H", raw_addr[16:18])[0]
        elif atyp == 3:
            ln = (await asyncio.wait_for(tcp_reader.readexactly(1), timeout=_rem()))[0]
            raw_addr = await asyncio.wait_for(tcp_reader.readexactly(ln + 2), timeout=_rem())
            relay_host = raw_addr[:ln].decode("ascii", errors="ignore")
            relay_port = struct.unpack("!H", raw_addr[ln : ln + 2])[0]
        else:
            return UdpNatResult(udp_ok=False, nat_type="NoUDP", error="udp_associate_bad_atyp")

        if relay_host in {"0.0.0.0", "::", ""}:
            relay_host = "127.0.0.1"
        if relay_port <= 0:
            return UdpNatResult(udp_ok=False, nat_type="NoUDP", error="udp_associate_zero_port")

        # 3. ارسال ۲ درخواست STUN Binding از یک سوکت UDP مشترک (پشتیبانی از Relay IPv4 و IPv6)
        is_v6_relay = False
        try:
            is_v6_relay = isinstance(ipaddress.ip_address(relay_host), ipaddress.IPv6Address)
        except ValueError:
            is_v6_relay = ":" in relay_host
        proto = _StunUdpProtocol()
        udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: proto,
            local_addr=("::1", 0) if is_v6_relay else ("127.0.0.1", 0),
            family=socket.AF_INET6 if is_v6_relay else socket.AF_INET,
        )

        mapped: list[tuple[str, int]] = []
        active_servers = stun_servers[:2]
        rem_total = max(0.3, overall_deadline - loop.time())
        per_srv_timeout = max(0.3, rem_total / max(1, len(active_servers)))
        for s_host, s_port in active_servers:
            req_pkt, tx_id = build_stun_binding_request()
            dgram = encode_socks5_udp_datagram(s_host, s_port, req_pkt)
            udp_transport.sendto(dgram, (relay_host, relay_port))
            deadline = loop.time() + per_srv_timeout
            while True:
                rem = deadline - loop.time()
                if rem <= 0:
                    break
                try:
                    raw_resp = await asyncio.wait_for(proto.queue.get(), timeout=rem)
                except asyncio.TimeoutError:
                    break
                dec = decode_socks5_udp_datagram(raw_resp)
                if dec is None:
                    continue
                parsed_ep = parse_stun_binding_response(dec[2], tx_id)
                if parsed_ep is not None:
                    mapped.append(parsed_ep)
                    break

        if not mapped:
            return UdpNatResult(udp_ok=False, nat_type="NoUDP", error="stun_no_response")
        if len(mapped) == 1:
            return UdpNatResult(udp_ok=True, nat_type="Restricted", mapped_endpoints=tuple(mapped))
        if mapped[0] == mapped[1]:
            return UdpNatResult(udp_ok=True, nat_type="FullCone", mapped_endpoints=tuple(mapped))
        return UdpNatResult(udp_ok=True, nat_type="Symmetric", mapped_endpoints=tuple(mapped))
    except Exception as exc:
        return UdpNatResult(udp_ok=False, nat_type="NoUDP", error=type(exc).__name__)
    finally:
        if udp_transport is not None:
            try:
                udp_transport.close()
            except Exception:
                pass
        fast_close_writer(tcp_writer, linger_zero=True)
