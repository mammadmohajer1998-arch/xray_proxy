from __future__ import annotations

import asyncio
import ssl
import struct
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from utils.async_helpers import gather_or_cancel
from utils.net_socket import fast_close_writer, set_tcp_nodelay

H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FRAME_DATA = 0x0
FRAME_HEADERS = 0x1
FRAME_PRIORITY = 0x2
FRAME_RST_STREAM = 0x3
FRAME_SETTINGS = 0x4
FRAME_PING = 0x6
FRAME_GOAWAY = 0x7
FRAME_WINDOW_UPDATE = 0x8
FRAME_CONTINUATION = 0x9

FLAG_END_STREAM = 0x1
FLAG_ACK = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

# RFC 7541 Appendix A Static Table (subset of indices needed for HTTP/2 + gRPC + DoH)
_HPACK_STATIC_TABLE: dict[int, tuple[str, str]] = {
    1: (":authority", ""),
    2: (":method", "GET"),
    3: (":method", "POST"),
    4: (":path", "/"),
    5: (":path", "/index.html"),
    6: (":scheme", "http"),
    7: (":scheme", "https"),
    8: (":status", "200"),
    9: (":status", "204"),
    10: (":status", "206"),
    11: (":status", "304"),
    12: (":status", "400"),
    13: (":status", "404"),
    14: (":status", "500"),
    19: ("accept", ""),
    28: ("content-length", ""),
    31: ("content-type", ""),
    33: ("date", ""),
    54: ("server", ""),
    58: ("user-agent", ""),
}

# RFC 7541 Appendix B Huffman codes for ASCII subset (0..127 + EOS)
_HUFFMAN_CODES: tuple[tuple[int, int], ...] = (
    (0x1FF8, 13), (0x7FFFDB, 23), (0xFFFFFE2, 28), (0xFFFFFE3, 28),
    (0xFFFFFE4, 28), (0xFFFFFE5, 28), (0xFFFFFE6, 28), (0xFFFFFE7, 28),
    (0xFFFFFE8, 28), (0xFFFFEA, 24), (0x3FFFFFFC, 30), (0xFFFFFE9, 28),
    (0xFFFFFEA, 28), (0x3FFFFFFD, 30), (0xFFFFFEB, 28), (0xFFFFFEC, 28),
    (0xFFFFFED, 28), (0xFFFFFEE, 28), (0xFFFFFEF, 28), (0xFFFFFF0, 28),
    (0xFFFFFF1, 28), (0xFFFFFF2, 28), (0x3FFFFFFE, 30), (0xFFFFFF3, 28),
    (0xFFFFFF4, 28), (0xFFFFFF5, 28), (0xFFFFFF6, 28), (0xFFFFFF7, 28),
    (0xFFFFFF8, 28), (0xFFFFFF9, 28), (0xFFFFFFA, 28), (0xFFFFFFB, 28),
    (0x14, 6), (0x3F8, 10), (0x3F9, 10), (0xFFA, 12),
    (0x1FF9, 13), (0x15, 6), (0xF8, 8), (0x7FA, 11),
    (0x3FA, 10), (0x3FB, 10), (0xF9, 8), (0x7FB, 11),
    (0xFA, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1A, 6), (0x1B, 6), (0x1C, 6), (0x1D, 6),
    (0x1E, 6), (0x1F, 6), (0x5C, 7), (0xFB, 8),
    (0x7FFC, 15), (0x20, 6), (0xFFB, 12), (0x3FC, 10),
    (0x1FFA, 13), (0x21, 6), (0x5D, 7), (0x5E, 7),
    (0x5F, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6A, 7),
    (0x6B, 7), (0x6C, 7), (0x6D, 7), (0x6E, 7),
    (0x6F, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xFC, 8), (0x73, 7), (0xFD, 8), (0x1FFB, 13),
    (0x7FFF0, 19), (0x1FFC, 13), (0x3FFC, 14), (0x22, 6),
    (0x7FFD, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2A, 6), (0x7, 5),
    (0x2B, 6), (0x76, 7), (0x2C, 6), (0x8, 5),
    (0x9, 5), (0x2D, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7A, 7), (0x7B, 7), (0x7FFE, 15),
    (0x7FC, 11), (0x3FFD, 14), (0x1FFD, 13), (0xFFFFFFC, 28),
)


def _build_huffman_tree() -> dict[int, Any]:
    root: dict[int, Any] = {}
    for sym, (code, bit_len) in enumerate(_HUFFMAN_CODES):
        node = root
        for shift in range(bit_len - 1, -1, -1):
            bit = (code >> shift) & 1
            nxt = node.get(bit)
            if nxt is None:
                nxt = {}
                node[bit] = nxt
            node = nxt
        node[-1] = sym
    return root


_HUFFMAN_ROOT = _build_huffman_tree()


def hpack_huffman_decode(data: bytes) -> bytes:
    out = bytearray()
    node = _HUFFMAN_ROOT
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            nxt = node.get(bit)
            if nxt is None:
                return bytes(out)
            node = nxt
            sym = node.get(-1)
            if sym is not None:
                out.append(sym)
                node = _HUFFMAN_ROOT
    return bytes(out)


def _hpack_encode_int(value: int, prefix_bits: int, prefix_mask: int) -> bytes:
    max_pref = (1 << prefix_bits) - 1
    if value < max_pref:
        return bytes([prefix_mask | value])
    out = bytearray([prefix_mask | max_pref])
    value -= max_pref
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _hpack_decode_int(buf: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    max_pref = (1 << prefix_bits) - 1
    val = buf[pos] & max_pref
    pos += 1
    if val < max_pref:
        return val, pos
    m = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) << m
        if not (b & 0x80):
            break
        m += 7
    return val, pos


def _hpack_encode_str(s: str | bytes) -> bytes:
    raw = s.encode("ascii") if isinstance(s, str) else s
    return _hpack_encode_int(len(raw), 7, 0x00) + raw


def _hpack_decode_str(buf: bytes, pos: int) -> tuple[str, int]:
    if pos >= len(buf):
        return "", pos
    is_huff = bool(buf[pos] & 0x80)
    length, pos = _hpack_decode_int(buf, pos, 7)
    raw = buf[pos : pos + length]
    pos += length
    if is_huff:
        raw = hpack_huffman_decode(raw)
    return raw.decode("latin-1", errors="replace"), pos


def encode_h2_request_headers(
    *,
    method: str,
    path: str,
    authority: str,
    scheme: str = "https",
    extra_headers: list[tuple[str, str]] | None = None,
) -> bytes:
    """کدگذاری سبک و استاندارد RFC 7541 بدون جدول پویا (صفر خطای همگام‌سازی جدول در Multiplexing)."""
    out = bytearray()
    if method == "GET":
        out.append(0x82)
    elif method == "POST":
        out.append(0x83)
    else:
        out.extend(_hpack_encode_int(2, 4, 0x00))
        out.extend(_hpack_encode_str(method))

    if scheme == "http":
        out.append(0x86)
    elif scheme == "https":
        out.append(0x87)
    else:
        out.extend(_hpack_encode_int(6, 4, 0x00))
        out.extend(_hpack_encode_str(scheme))

    if path == "/":
        out.append(0x84)
    else:
        out.extend(_hpack_encode_int(4, 4, 0x00))
        out.extend(_hpack_encode_str(path))

    out.extend(_hpack_encode_int(1, 4, 0x00))
    out.extend(_hpack_encode_str(authority))

    for k, v in extra_headers or ():
        kl = k.lower()
        out.append(0x00)
        out.extend(_hpack_encode_str(kl))
        out.extend(_hpack_encode_str(v))
    return bytes(out)


def _evict_hpack_dyn_table(dyn: list[tuple[str, str]], max_bytes: int) -> None:
    """تخلیه استاندارد RFC 7541 §4.1 بر اساس اندازه بایتی (len(name) + len(value) + 32)."""
    cur_sz = sum(len(k) + len(v) + 32 for k, v in dyn)
    while dyn and cur_sz > max_bytes:
        ek, ev = dyn.pop()
        cur_sz -= len(ek) + len(ev) + 32


def decode_h2_response_headers(
    block: bytes,
    dyn_table: list[tuple[str, str]] | None = None,
    *,
    max_dyn_bytes: int = 4096,
) -> dict[str, str]:
    """دیکدر سبک HPACK با پشتیبانی از Static Table، Dynamic Table (تخلیه بایتی RFC 7541) و Huffman."""
    headers: dict[str, str] = {}
    dyn = dyn_table if dyn_table is not None else []
    cur_max_bytes = max(0, int(max_dyn_bytes))
    pos = 0
    n = len(block)

    def _lookup(idx: int) -> tuple[str, str]:
        if idx in _HPACK_STATIC_TABLE:
            return _HPACK_STATIC_TABLE[idx]
        if idx > 61:
            di = idx - 62
            if 0 <= di < len(dyn):
                return dyn[di]
        return "", ""

    while pos < n:
        b = block[pos]
        if b & 0x80:  # Indexed Header Field
            idx, pos = _hpack_decode_int(block, pos, 7)
            k, v = _lookup(idx)
            if k:
                headers[k] = v
        elif b & 0x40:  # Literal with Incremental Indexing
            idx, pos = _hpack_decode_int(block, pos, 6)
            if idx == 0:
                k, pos = _hpack_decode_str(block, pos)
            else:
                k, _ = _lookup(idx)
            v, pos = _hpack_decode_str(block, pos)
            if k:
                kl = k.lower()
                headers[kl] = v
                entry_sz = len(kl) + len(v) + 32
                if entry_sz <= cur_max_bytes:
                    dyn.insert(0, (kl, v))
                    _evict_hpack_dyn_table(dyn, cur_max_bytes)
                else:
                    dyn.clear()
        elif b & 0x20:  # Dynamic Table Size Update
            new_sz, pos = _hpack_decode_int(block, pos, 5)
            cur_max_bytes = max(0, int(new_sz))
            _evict_hpack_dyn_table(dyn, cur_max_bytes)
        else:  # Literal without Indexing / Never Indexed
            idx, pos = _hpack_decode_int(block, pos, 4)
            if idx == 0:
                k, pos = _hpack_decode_str(block, pos)
            else:
                k, _ = _lookup(idx)
            v, pos = _hpack_decode_str(block, pos)
            if k:
                headers[k.lower()] = v
    return headers


def pack_h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    ln = len(payload)
    hdr = bytes([
        (ln >> 16) & 0xFF,
        (ln >> 8) & 0xFF,
        ln & 0xFF,
        frame_type & 0xFF,
        flags & 0xFF,
    ]) + struct.pack("!I", stream_id & 0x7FFFFFFF)
    return hdr + payload


@dataclass(slots=True)
class _H2StreamState:
    future: asyncio.Future[tuple[int, dict[str, str], bytes]]
    headers: dict[str, str] = field(default_factory=dict)
    body: bytearray = field(default_factory=bytearray)
    header_buf: bytearray = field(default_factory=bytearray)
    end_stream_pending: bool = False


class H2ClientConnection:
    """
    مالتی‌پلکسر خالص پایتون HTTP/2 (RFC 7540/9113) بدون هیچ وابستگی خارجی (v82):
    - قابل استفاده برای هر دو مسیر:
      1) DoH مالتی‌پلکس روی TLS ALPN `h2` (تا ۶۴ کوئری DNS هم‌زمان روی ۱ سوکت TLS)
      2) gRPC بومی روی `h2c` (Xray HandlerService Add/Remove Outbound در کمتر از ۲ میلی‌ثانیه بدون Spawn پروسه)
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        max_concurrent_streams: int = 64,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._max_streams = max(1, int(max_concurrent_streams))
        self._sem = asyncio.Semaphore(self._max_streams)
        self._write_lock = asyncio.Lock()
        self._next_stream_id = 1
        self._streams: dict[int, _H2StreamState] = {}
        self._dyn_table: list[tuple[str, str]] = []
        self._closed = False
        self._reader_task: asyncio.Task[None] | None = None
        self.requests_served: int = 0

    @property
    def closed(self) -> bool:
        return self._closed or self._writer.is_closing()

    async def start(self) -> None:
        # ارسال Preface + SETTINGS (HEADER_TABLE_SIZE=0, ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=262144) + WINDOW_UPDATE اتصال
        settings_payload = struct.pack("!HIHIHI", 0x1, 0, 0x2, 0, 0x4, 262144)
        init_bytes = (
            H2_CLIENT_PREFACE
            + pack_h2_frame(FRAME_SETTINGS, 0, 0, settings_payload)
            + pack_h2_frame(FRAME_WINDOW_UPDATE, 0, 0, struct.pack("!I", 262144))
        )
        self._writer.write(init_bytes)
        await self._writer.drain()
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _send_raw(self, data: bytes) -> None:
        async with self._write_lock:
            if self._closed or self._writer.is_closing():
                raise ConnectionResetError("h2_connection_closed")
            self._writer.write(data)
            await self._writer.drain()

    async def _read_loop(self) -> None:
        try:
            while not self._closed:
                hdr = await self._reader.readexactly(9)
                ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype = hdr[3]
                flags = hdr[4]
                sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                payload = await self._reader.readexactly(ln) if ln > 0 else b""

                if ftype == FRAME_SETTINGS:
                    if not (flags & FLAG_ACK):
                        await self._send_raw(pack_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                elif ftype == FRAME_PING:
                    if not (flags & FLAG_ACK) and len(payload) == 8:
                        await self._send_raw(pack_h2_frame(FRAME_PING, FLAG_ACK, 0, payload))
                elif ftype == FRAME_GOAWAY:
                    self._fail_all(ConnectionResetError("h2_goaway"))
                    return
                elif ftype == FRAME_RST_STREAM:
                    st = self._streams.pop(sid, None)
                    if st is not None and not st.future.done():
                        st.future.set_exception(ConnectionResetError(f"h2_rst_stream_{sid}"))
                elif ftype == FRAME_HEADERS:
                    st = self._streams.get(sid)
                    if st is None:
                        continue
                    off = 0
                    pad_len = 0
                    if flags & FLAG_PADDED:
                        if not payload:
                            continue
                        pad_len = payload[0]
                        off += 1
                    if flags & FLAG_PRIORITY:
                        off += 5
                    end_pos = len(payload) - pad_len
                    if off > end_pos or end_pos < 0:
                        continue
                    frag = payload[off:end_pos]
                    st.header_buf.extend(frag)
                    if flags & FLAG_END_STREAM:
                        st.end_stream_pending = True
                    if flags & FLAG_END_HEADERS:
                        decoded = decode_h2_response_headers(bytes(st.header_buf), self._dyn_table)
                        st.header_buf.clear()
                        st.headers.update(decoded)
                        if st.end_stream_pending:
                            self._complete_stream(sid, st)
                elif ftype == FRAME_CONTINUATION:
                    st = self._streams.get(sid)
                    if st is None:
                        continue
                    st.header_buf.extend(payload)
                    if flags & FLAG_END_HEADERS:
                        decoded = decode_h2_response_headers(bytes(st.header_buf), self._dyn_table)
                        st.header_buf.clear()
                        st.headers.update(decoded)
                        if st.end_stream_pending:
                            self._complete_stream(sid, st)
                elif ftype == FRAME_DATA:
                    st = self._streams.get(sid)
                    data_len = len(payload)
                    if data_len > 0:
                        win_inc = struct.pack("!I", data_len)
                        wu = pack_h2_frame(FRAME_WINDOW_UPDATE, 0, 0, win_inc)
                        if st is not None and not (flags & FLAG_END_STREAM):
                            wu += pack_h2_frame(FRAME_WINDOW_UPDATE, 0, sid, win_inc)
                        await self._send_raw(wu)
                    if st is None:
                        continue
                    off = 0
                    pad_len = 0
                    if flags & FLAG_PADDED:
                        if not payload:
                            continue
                        pad_len = payload[0]
                        off += 1
                    end_pos = len(payload) - pad_len
                    if off > end_pos or end_pos < 0:
                        continue
                    chunk = payload[off:end_pos]
                    if len(st.body) < 262144:
                        st.body.extend(chunk)
                    if flags & FLAG_END_STREAM:
                        self._complete_stream(sid, st)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail_all(exc)
        finally:
            self._closed = True
            fast_close_writer(self._writer, linger_zero=True)

    def _complete_stream(self, sid: int, st: _H2StreamState) -> None:
        self._streams.pop(sid, None)
        if not st.future.done():
            raw_status = st.headers.get(":status", "0")
            status_code = int(raw_status) if raw_status.isdigit() else 0
            st.future.set_result((status_code, dict(st.headers), bytes(st.body)))

    def _fail_all(self, exc: BaseException) -> None:
        self._closed = True
        for st in list(self._streams.values()):
            if not st.future.done():
                st.future.set_exception(exc)
        self._streams.clear()

    async def request(
        self,
        *,
        method: str,
        path: str,
        authority: str,
        scheme: str = "https",
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        timeout: float = 4.5,
    ) -> tuple[int, dict[str, str], bytes]:
        if self.closed:
            raise ConnectionResetError("h2_connection_closed")
        async with self._sem:
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[tuple[int, dict[str, str], bytes]] = loop.create_future()
            hdr_block = encode_h2_request_headers(
                method=method, path=path, authority=authority, scheme=scheme, extra_headers=headers
            )
            async with self._write_lock:
                if self.closed:
                    raise ConnectionResetError("h2_connection_closed")
                sid = self._next_stream_id
                self._next_stream_id += 2
                self._streams[sid] = _H2StreamState(future=fut)
                h_flags = FLAG_END_HEADERS | (FLAG_END_STREAM if not body else 0)
                wire = pack_h2_frame(FRAME_HEADERS, h_flags, sid, hdr_block)
                if body:
                    for off in range(0, len(body), 16384):
                        part = body[off : off + 16384]
                        d_flags = FLAG_END_STREAM if (off + len(part) >= len(body)) else 0
                        wire += pack_h2_frame(FRAME_DATA, d_flags, sid, part)
                self._writer.write(wire)
                await self._writer.drain()
            try:
                res = await asyncio.wait_for(fut, timeout=timeout)
                self.requests_served += 1
                return res
            except BaseException:
                self._streams.pop(sid, None)
                if not self.closed:
                    try:
                        # ارسال فریم RST_STREAM (کد خطای CANCEL=0x8) جهت آزادسازی فوری اسلات سرور
                        self._writer.write(pack_h2_frame(FRAME_RST_STREAM, 0, sid, struct.pack("!I", 0x8)))
                    except Exception:
                        pass
                raise

    async def close(self) -> None:
        self._closed = True
        self._fail_all(ConnectionResetError("h2_closed"))
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except BaseException:
                pass
        fast_close_writer(self._writer, linger_zero=True)


# --- Protobuf & gRPC-over-HTTP/2 Framing (for Xray-core HandlerService) ---


def pb_encode_varint(val: int) -> bytes:
    out = bytearray()
    v = int(val) & 0xFFFFFFFFFFFFFFFF
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_encode_bytes(field_no: int, data: bytes) -> bytes:
    if not data:
        return b""
    tag = (field_no << 3) | 2
    return pb_encode_varint(tag) + pb_encode_varint(len(data)) + data


def pb_encode_string(field_no: int, text: str) -> bytes:
    return pb_encode_bytes(field_no, text.encode("utf-8"))


def pb_encode_typed_message(type_name: str, value: bytes) -> bytes:
    return pb_encode_string(1, type_name) + pb_encode_bytes(2, value)


def grpc_frame_encode(proto_payload: bytes) -> bytes:
    return struct.pack("!BI", 0, len(proto_payload)) + proto_payload


def grpc_frame_decode(data: bytes) -> bytes:
    if len(data) < 5:
        return b""
    _comp, length = struct.unpack("!BI", data[:5])
    return data[5 : 5 + length]


def encode_xray_remove_outbound_request(tag: str) -> bytes:
    """Protobuf payload برای `/xray.app.proxyman.command.HandlerService/RemoveOutbound`."""
    return pb_encode_string(1, tag)


class XrayGrpcH2Client:
    """
    کلاینت ماندگار بومی gRPC-over-HTTP/2 (h2c) برای API هسته مقیم Xray (v82):
    - حذف کامل CreateProcess برای `xray api rmo` (حذف دسته‌ای هم‌زمان در < 1ms روی ۱ اتصال TCP).
    - آماده اجرای هر RPC دلخواه gRPC (`unary_call`) بدون وابستگی خارجی.
    """

    def __init__(self, host: str, api_port: int) -> None:
        self._host = host
        self._port = int(api_port)
        self._conn: H2ClientConnection | None = None
        self._conn_lock = asyncio.Lock()

    async def _ensure_connected(self, timeout: float = 2.0) -> H2ClientConnection:
        async with self._conn_lock:
            if self._conn is not None and not self._conn.closed:
                return self._conn
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self._host, self._port),
                timeout=timeout,
            )
            set_tcp_nodelay(writer.transport)
            conn = H2ClientConnection(reader, writer, max_concurrent_streams=64)
            await conn.start()
            self._conn = conn
            return conn

    async def unary_call(
        self,
        service_path: str,
        proto_payload: bytes,
        *,
        timeout: float = 3.0,
    ) -> tuple[bool, bytes, str]:
        """ارسال فراخوانی gRPC Unary روی HTTP/2 h2c -> (ok, response_proto_bytes, grpc_status)."""
        for attempt in range(2):
            try:
                conn = await self._ensure_connected(timeout=min(2.0, timeout))
                status, hdrs, body = await conn.request(
                    method="POST",
                    path=service_path,
                    authority=f"{self._host}:{self._port}",
                    scheme="http",
                    headers=[
                        ("content-type", "application/grpc"),
                        ("te", "trailers"),
                        ("user-agent", "xray-proxy-engine-h2/82"),
                    ],
                    body=grpc_frame_encode(proto_payload),
                    timeout=timeout,
                )
                grpc_status = hdrs.get("grpc-status", "0" if status == 200 else str(status))
                ok = status == 200 and grpc_status == "0"
                return ok, grpc_frame_decode(body), grpc_status
            except Exception as exc:
                await self.close()
                if attempt == 1:
                    return False, b"", f"grpc_err:{type(exc).__name__}"
        return False, b"", "grpc_err"

    async def remove_outbounds(self, tags: list[str] | tuple[str, ...], *, timeout: float = 3.0) -> bool:
        """حذف هم‌زمان (Multiplexed) چندین Outbound روی یک اتصال gRPC بدون Spawn هیچ پروسه‌ای."""
        if not tags:
            return True
        tasks = [
            asyncio.create_task(
                self.unary_call(
                    "/xray.app.proxyman.command.HandlerService/RemoveOutbound",
                    encode_xray_remove_outbound_request(t),
                    timeout=timeout,
                )
            )
            for t in tags
        ]
        results = await gather_or_cancel(tasks)
        return all(isinstance(r, tuple) and r[0] for r in results)

    async def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            await conn.close()


# --- Pure-Python MemoryBIO TLS Session Ticket Resumption (Python 3.10-3.14) ---


class TlsSessionCache:
    """کش محدود LRU برای `ssl.SSLSession` جهت تبدیل هندشیک ۲-RTT به ۱-RTT Resumed TLS در آینه‌های HTTPS (v82)."""

    def __init__(self, max_entries: int = 64) -> None:
        self._max = max(8, int(max_entries))
        self._sessions: OrderedDict[str, ssl.SSLSession] = OrderedDict()
        self.resumed_hits: int = 0
        self.full_handshakes: int = 0

    def get(self, host: str) -> ssl.SSLSession | None:
        key = host.lower().strip()
        sess = self._sessions.get(key)
        if sess is not None:
            self._sessions.move_to_end(key)
        return sess

    def put(self, host: str, session: ssl.SSLSession | None, *, was_reused: bool = False) -> None:
        if was_reused:
            self.resumed_hits += 1
        else:
            self.full_handshakes += 1
        if session is None:
            return
        self.update_ticket(host, session)

    def update_ticket(self, host: str, session: ssl.SSLSession | None) -> None:
        """ذخیره یا به‌روزرسانی تیکت جلسه TLS 1.3 پس از هندشیک بدون افزایش مجدد شمارنده full_handshakes."""
        if session is None:
            return
        key = host.lower().strip()
        self._sessions[key] = session
        self._sessions.move_to_end(key)
        while len(self._sessions) > self._max:
            self._sessions.popitem(last=False)


class _ResumableTlsProtocol(asyncio.Protocol):
    """پل MemoryBIO TLS برای پشتیبانی واقعی از `session=` روی transportهای موجود (پس از HTTP CONNECT)."""

    __slots__ = (
        "_raw_transport",
        "_app_proto",
        "_ssl_obj",
        "_in_bio",
        "_out_bio",
        "_hs_done",
        "_hs_fut",
        "_host",
        "_cache",
        "_closed",
        "_ticket_saved",
    )

    def __init__(
        self,
        raw_transport: asyncio.WriteTransport,
        app_proto: asyncio.Protocol,
        ssl_ctx: ssl.SSLContext,
        server_hostname: str,
        session_cache: TlsSessionCache,
    ) -> None:
        self._raw_transport = raw_transport
        self._app_proto = app_proto
        self._host = server_hostname
        self._cache = session_cache
        self._in_bio = ssl.MemoryBIO()
        self._out_bio = ssl.MemoryBIO()
        cached_sess = session_cache.get(server_hostname)
        self._ssl_obj = ssl_ctx.wrap_bio(
            self._in_bio,
            self._out_bio,
            server_side=False,
            server_hostname=server_hostname,
            session=cached_sess,
        )
        self._hs_done = False
        self._closed = False
        self._ticket_saved = False
        self._hs_fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    def _flush_out_bio(self) -> None:
        data = self._out_bio.read()
        if data and not self._closed:
            self._raw_transport.write(data)

    def start_handshake(self) -> asyncio.Future[None]:
        self._step_handshake()
        return self._hs_fut

    def _step_handshake(self) -> None:
        if self._hs_done or self._closed:
            return
        try:
            self._ssl_obj.do_handshake()
            self._flush_out_bio()
            self._hs_done = True
            self._cache.put(
                self._host,
                self._ssl_obj.session,
                was_reused=bool(self._ssl_obj.session_reused),
            )
            if not self._hs_fut.done():
                self._hs_fut.set_result(None)
            self._drain_app_data()
        except ssl.SSLWantReadError:
            self._flush_out_bio()
        except ssl.SSLWantWriteError:
            self._flush_out_bio()
        except Exception as exc:
            self._flush_out_bio()
            if not self._hs_fut.done():
                self._hs_fut.set_exception(exc)

    def _drain_app_data(self) -> None:
        while not self._closed:
            try:
                plain = self._ssl_obj.read(16384)
            except ssl.SSLWantReadError:
                self._flush_out_bio()
                return
            except ssl.SSLWantWriteError:
                self._flush_out_bio()
                return
            except Exception as exc:
                self._app_proto.connection_lost(exc)
                return
            if not plain:
                self._app_proto.eof_received()
                return
            # در TLS 1.3 تیکت جلسه پس از هندشیک در پیام NewSessionTicket می‌رسد -> به‌روزرسانی کش بدون شمارش مضاعف
            if not self._ticket_saved and self._ssl_obj.session is not None:
                self._cache.update_ticket(self._host, self._ssl_obj.session)
                self._ticket_saved = True
            self._app_proto.data_received(plain)

    def data_received(self, data: bytes) -> None:
        self._in_bio.write(data)
        if not self._hs_done:
            self._step_handshake()
        else:
            self._drain_app_data()

    def eof_received(self) -> bool:
        self._in_bio.write_eof()
        if not self._hs_done and not self._hs_fut.done():
            self._hs_fut.set_exception(ConnectionResetError("tls_eof_during_handshake"))
        else:
            self._app_proto.eof_received()
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        self._closed = True
        if not self._hs_done and not self._hs_fut.done():
            self._hs_fut.set_exception(exc or ConnectionResetError("tls_connection_lost"))
        self._app_proto.connection_lost(exc)

    def write(self, data: bytes) -> None:
        if self._closed or not data:
            return
        mv = memoryview(data)
        sent = 0
        while sent < len(mv):
            n = self._ssl_obj.write(mv[sent:])
            sent += n
            self._flush_out_bio()

    def is_closing(self) -> bool:
        return self._closed or self._raw_transport.is_closing()

    def close(self) -> None:
        self._closed = True
        self._raw_transport.close()

    def abort(self) -> None:
        self._closed = True
        self._raw_transport.abort()

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "ssl_object":
            return self._ssl_obj
        return self._raw_transport.get_extra_info(name, default)


async def upgrade_transport_tls_resumable(
    transport: asyncio.BaseTransport,
    app_proto: asyncio.Protocol,
    ssl_ctx: ssl.SSLContext,
    *,
    server_hostname: str,
    session_cache: TlsSessionCache,
    timeout: float = 4.0,
) -> _ResumableTlsProtocol:
    """ارتقای سوکت باز به TLS با پشتیبانی واقعی از Session Ticket Resumption روی Python 3.10–3.14."""
    if not isinstance(transport, asyncio.WriteTransport):
        raise TypeError(f"Expected asyncio.WriteTransport, got {type(transport).__name__}")
    bridge = _ResumableTlsProtocol(transport, app_proto, ssl_ctx, server_hostname, session_cache)
    transport.set_protocol(bridge)
    # در صورت وجود بایت‌های از قبل خوانده‌شده داخل بافر app_proto، منتقل نمی‌شوند (CONNECT قبلاً پاک شده)
    await asyncio.wait_for(bridge.start_handshake(), timeout=timeout)
    return bridge
