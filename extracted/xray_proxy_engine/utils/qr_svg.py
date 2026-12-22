from __future__ import annotations

_VER_SPEC: tuple[tuple[int, int, int, int, int, int, tuple[int, ...]], ...] = (
    (1, 26, 7, 1, 19, 0, ()),
    (2, 44, 10, 1, 34, 0, (6, 18)),
    (3, 70, 15, 1, 55, 0, (6, 22)),
    (4, 100, 20, 1, 80, 0, (6, 26)),
    (5, 134, 26, 1, 108, 0, (6, 30)),
    (6, 172, 18, 2, 68, 0, (6, 34)),
    (7, 196, 20, 2, 78, 0, (6, 22, 38)),
    (8, 242, 24, 2, 97, 0, (6, 24, 42)),
    (9, 292, 30, 2, 116, 0, (6, 26, 46)),
    (10, 346, 18, 2, 68, 2, (6, 28, 50)),
)

_GF_EXP: list[int] = [0] * 512
_GF_LOG: list[int] = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(deg: int) -> list[int]:
    poly = [1]
    for i in range(deg):
        nxt = [0] * (len(poly) + 1)
        fac = _GF_EXP[i]
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, fac)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_gen_poly(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data) :]


def _format_bits(mask: int) -> int:
    data = (0b01 << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ (0x537 if (rem >> 9) & 1 else 0)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(ver: int) -> int:
    rem = ver
    for _ in range(12):
        rem = (rem << 1) ^ (0x1F25 if (rem >> 11) & 1 else 0)
    return (ver << 12) | rem


def build_qr_matrix(text: str) -> list[list[bool]]:
    """ساخت ماتریس استاندارد QR Code (Byte Mode، سطح تصحیح L، نسخه‌های ۱ تا ۱۰) بدون هیچ وابستگی خارجی."""
    payload = text.encode("utf-8")
    chosen = None
    for spec in _VER_SPEC:
        ver, _tot, _ec, g1b, g1d, g2b, _al = spec
        g2d = g1d + 1 if g2b else 0
        cap_cw = g1b * g1d + g2b * g2d
        hdr_bits = 4 + (8 if ver <= 9 else 16)
        if hdr_bits + len(payload) * 8 <= cap_cw * 8:
            chosen = spec
            break
    if chosen is None:
        raise ValueError("QR text exceeds max supported length (271 bytes)")

    ver, _tot, ec_len, g1b, g1d, g2b, aligns = chosen
    g2d = g1d + 1 if g2b else 0
    cap_cw = g1b * g1d + g2b * g2d

    bits: list[int] = []

    def _add_bits(val: int, width: int) -> None:
        for sh in range(width - 1, -1, -1):
            bits.append((val >> sh) & 1)

    _add_bits(0b0100, 4)
    _add_bits(len(payload), 8 if ver <= 9 else 16)
    for b in payload:
        _add_bits(b, 8)
    _add_bits(0, min(4, cap_cw * 8 - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)
    data_cw = [0] * (len(bits) // 8)
    for i in range(len(data_cw)):
        v = 0
        for b in bits[i * 8 : (i + 1) * 8]:
            v = (v << 1) | b
        data_cw[i] = v
    pad_idx = 0
    while len(data_cw) < cap_cw:
        data_cw.append(0xEC if pad_idx % 2 == 0 else 0x11)
        pad_idx += 1

    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for _ in range(g1b):
        blk = data_cw[pos : pos + g1d]
        pos += g1d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    for _ in range(g2b):
        blk = data_cw[pos : pos + g2d]
        pos += g2d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))

    final_cw: list[int] = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                final_cw.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            final_cw.append(blk[i])

    size = ver * 4 + 17
    mat: list[list[bool]] = [[False] * size for _ in range(size)]
    is_func: list[list[bool]] = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = val
            is_func[r][c] = True

    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set_func(r, c, in_outer and (on_border or in_center))

    for i in range(8, size - 8):
        _set_func(6, i, i % 2 == 0)
        _set_func(i, 6, i % 2 == 0)

    for ar in aligns:
        for ac in aligns:
            if is_func[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    _set_func(ar + dr, ac + dc, max(abs(dr), abs(dc)) != 1)

    for i in range(9):
        if i != 6:
            _set_func(8, i, False)
            _set_func(i, 8, False)
    for i in range(8):
        _set_func(8, size - 1 - i, False)
        _set_func(size - 1 - i, 8, False)
    _set_func(size - 8, 8, True)

    if ver >= 7:
        vbits = _version_bits(ver)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            _set_func(r, c, bit)
            _set_func(c, r, bit)

    all_bits = [(cw >> sh) & 1 for cw in final_cw for sh in range(7, -1, -1)]
    b_idx = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows_iter = range(size - 1, -1, -1) if up else range(size)
        for row in rows_iter:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    mat[row][c] = bool(all_bits[b_idx]) if b_idx < len(all_bits) else False
                    b_idx += 1
        col -= 2
        up = not up

    mask = 0
    for r in range(size):
        for c in range(size):
            if not is_func[r][c] and ((r + c) % 2 == 0):
                mat[r][c] = not mat[r][c]

    fb = _format_bits(mask)
    for i in range(6):
        mat[8][i] = bool((fb >> (14 - i)) & 1)
    mat[8][7] = bool((fb >> 8) & 1)
    mat[8][8] = bool((fb >> 7) & 1)
    mat[7][8] = bool((fb >> 6) & 1)
    for i in range(9, 15):
        mat[14 - i][8] = bool((fb >> (14 - i)) & 1)
    for i in range(8):
        mat[size - 1 - i][8] = bool((fb >> (14 - i)) & 1)
    for i in range(8):
        mat[8][size - 8 + i] = bool((fb >> (7 - i)) & 1)
    return mat


def generate_qr_svg(text: str, *, scale: int = 5, border: int = 4) -> str:
    """تولید تصویر برداری SVG استاندارد و قابل اسکن توسط دوربین گوشی (v2rayNG / Hiddify / Karing)."""
    mat = build_qr_matrix(text)
    n = len(mat)
    dim = (n + 2 * border) * scale
    rects: list[str] = []
    for r, row in enumerate(mat):
        for c, cell in enumerate(row):
            if cell:
                rects.append(f"M{(c + border) * scale},{(r + border) * scale}h{scale}v{scale}h-{scale}z")
    path_d = "".join(rects)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path d="{path_d}" fill="#000000"/>'
        f"</svg>"
    )
