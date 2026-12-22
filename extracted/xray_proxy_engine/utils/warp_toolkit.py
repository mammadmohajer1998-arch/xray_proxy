from __future__ import annotations

import asyncio
import base64
import ipaddress
import random
import secrets
import socket
import ssl
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines
from utils.net_socket import fast_close_writer
from utils.notifier import _http_send_raw
from utils.upstream import UpstreamProxy

from utils.warp_chainer import DEFAULT_WARP_PEER_PUBKEY
DEFAULT_WARP_API_URL = "https://api.cloudflareclient.com/v0a2158/reg"

# رنج‌های رسمی IPv4 اندپوینت Cloudflare WARP
WARP_ENDPOINT_CIDRS: tuple[str, ...] = (
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
)

WARP_UDP_PORTS: tuple[int, ...] = (
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908,
    928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014,
    1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854,
    4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742,
    8854, 8886,
)

# =============================================================================
# 1) Pure-Python RFC 7748 X25519 (صفر وابستگی خارجی — سازگار با Windows 11 و Android 16)
# =============================================================================
_P = (1 << 255) - 19
_A24 = 121665


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    dummy = swap * (x_2 ^ x_3)
    return x_2 ^ dummy, x_3 ^ dummy


def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """ضرب اسکالر دقیق RFC 7748 Curve25519 (Montgomery ladder) به زبان پایتون خالص."""
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 inputs must be exactly 32 bytes")
    k_list = bytearray(scalar_bytes)
    k_list[0] &= 248
    k_list[31] &= 127
    k_list[31] |= 64
    k = int.from_bytes(k_list, "little")

    u_list = bytearray(u_bytes)
    u_list[31] &= 127
    u = int.from_bytes(u_list, "little") % _P

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        A = (x_2 + z_2) % _P
        AA = (A * A) % _P
        B = (x_2 - z_2) % _P
        BB = (B * B) % _P
        E = (AA - BB) % _P
        C = (x_3 + z_3) % _P
        D = (x_3 - z_3) % _P
        DA = (D * A) % _P
        CB = (C * B) % _P
        x_3 = pow(DA + CB, 2, _P)
        z_3 = (x_1 * pow(DA - CB, 2, _P)) % _P
        x_2 = (AA * BB) % _P
        z_2 = (E * (AA + _A24 * E)) % _P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    res = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def x25519_public_from_private(private_bytes: bytes) -> bytes:
    """محاسبه کلید عمومی X25519 از روی کلید خصوصی ۳۲ بایتی (نقطه پایه u = 9)."""
    basepoint = (9).to_bytes(32, "little")
    return x25519_scalarmult(private_bytes, basepoint)


def generate_x25519_keypair() -> tuple[str, str]:
    """تولید جفت‌کلید استاندارد WireGuard/WARP در قالب Base64 (۴۴ کاراکتر)."""
    priv = bytearray(secrets.token_bytes(32))
    priv[0] &= 248
    priv[31] &= 127
    priv[31] |= 64
    priv_b = bytes(priv)
    pub_b = x25519_public_from_private(priv_b)
    return base64.b64encode(priv_b).decode("ascii"), base64.b64encode(pub_b).decode("ascii")


def decode_client_id_reserved(client_id_b64: str) -> list[int]:
    """استخراج ۳ بایت `reserved` کلودفلر از رشته Base64 `client_id`."""
    raw_s = (client_id_b64 or "").strip()
    if not raw_s:
        return []
    pad = "=" * ((4 - len(raw_s) % 4) % 4)
    try:
        dec = base64.b64decode(raw_s + pad)
        return list(dec[:3]) if len(dec) >= 3 else []
    except Exception:
        return []


# =============================================================================
# 2) Cloudflare WARP Auto-Account Registration & Storage
# =============================================================================
@dataclass(slots=True)
class WarpAccount:
    """حساب ثبت‌شده Cloudflare WARP (کلید خصوصی، کلید عمومی، IPv4/IPv6، ۳ بایت reserved و لایسنس)."""

    device_id: str = ""
    token: str = ""
    private_key: str = ""
    public_key: str = ""
    peer_public_key: str = DEFAULT_WARP_PEER_PUBKEY
    endpoint: str = "162.159.192.1:2408"
    local_v4: str = "172.16.0.2/32"
    local_v6: str = ""
    client_id: str = ""
    reserved: list[int] = field(default_factory=list)
    license_key: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> WarpAccount:
        res_raw = d.get("reserved") or []
        res_ints = [int(x) for x in res_raw[:3]] if isinstance(res_raw, list) else []
        return cls(
            device_id=str(d.get("device_id") or ""),
            token=str(d.get("token") or ""),
            private_key=str(d.get("private_key") or ""),
            public_key=str(d.get("public_key") or ""),
            peer_public_key=str(d.get("peer_public_key") or DEFAULT_WARP_PEER_PUBKEY),
            endpoint=str(d.get("endpoint") or "162.159.192.1:2408"),
            local_v4=str(d.get("local_v4") or "172.16.0.2/32"),
            local_v6=str(d.get("local_v6") or ""),
            client_id=str(d.get("client_id") or ""),
            reserved=res_ints,
            license_key=str(d.get("license_key") or ""),
            created_at=str(d.get("created_at") or ""),
        )


def save_warp_account(account: WarpAccount, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(path, orjson.dumps(account.to_dict(), option=orjson.OPT_INDENT_2), fsync=True)


def load_warp_account(path: Path) -> WarpAccount | None:
    if not path.is_file():
        return None
    try:
        raw = orjson.loads(path.read_bytes())
        if isinstance(raw, dict) and raw.get("private_key"):
            return WarpAccount.from_dict(raw)
    except Exception:
        return None
    return None


async def register_warp_account(
    *,
    upstream: UpstreamProxy | None = None,
    timeout: float = 15.0,
    api_url: str = DEFAULT_WARP_API_URL,
    save_path: Path | None = None,
) -> WarpAccount:
    """
    ثبت خودکار حساب جدید و رایگان Cloudflare WARP بدون نیاز به هیچ ابزار یا کتابخانه خارجی:
    - جفت‌کلید X25519 را به‌صورت بومی تولید می‌کند و از طریق API کلودفلر (یا `--upstream 10808`) ثبت‌نام می‌گیرد.
    - مقادیر `private_key`، `local_v4`، `local_v6`، `reserved` و `peer_public_key` را استخراج و ذخیره می‌کند.
    """
    priv_b64, pub_b64 = generate_x25519_keypair()
    tos_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    payload = orjson.dumps(
        {
            "key": pub_b64,
            "install_id": "",
            "fcm_token": "",
            "tos": tos_ts,
            "model": "PC",
            "serial_number": secrets.token_hex(8),
            "locale": "en_US",
        }
    )
    hdrs = {
        "CF-Client-Version": "a-6.11-2223",
        "User-Agent": "okhttp/3.12.1",
    }
    st, data, err = await _http_send_raw(
        "POST",
        api_url,
        body=payload,
        headers=hdrs,
        timeout=timeout,
        upstream=upstream,
    )
    if st not in {200, 201} or not isinstance(data, dict):
        raise RuntimeError(f"WARP registration failed (HTTP {st}): {err or data}")

    cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    iface = cfg.get("interface") if isinstance(cfg.get("interface"), dict) else {}
    addrs = iface.get("addresses") if isinstance(iface.get("addresses"), dict) else {}
    v4 = str(addrs.get("v4") or "172.16.0.2").strip()
    if "/" not in v4:
        v4 = f"{v4}/32"
    v6 = str(addrs.get("v6") or "").strip()
    if v6 and "/" not in v6:
        v6 = f"{v6}/128"

    peers = cfg.get("peers") if isinstance(cfg.get("peers"), list) else []
    p0 = peers[0] if (peers and isinstance(peers[0], dict)) else {}
    peer_pub = str(p0.get("public_key") or DEFAULT_WARP_PEER_PUBKEY).strip()
    ep_obj = p0.get("endpoint") if isinstance(p0.get("endpoint"), dict) else {}
    ep_host = str(ep_obj.get("v4") or ep_obj.get("host") or "162.159.192.1:2408").strip()
    if ep_host.endswith(":0"):
        ep_host = ep_host[:-2] + ":2408"
    elif ":" not in ep_host:
        ep_host = f"{ep_host}:2408"

    client_id = str(cfg.get("client_id") or "").strip()
    reserved = decode_client_id_reserved(client_id)
    acct_obj = data.get("account") if isinstance(data.get("account"), dict) else {}

    acct = WarpAccount(
        device_id=str(data.get("id") or ""),
        token=str(data.get("token") or ""),
        private_key=priv_b64,
        public_key=pub_b64,
        peer_public_key=peer_pub,
        endpoint=ep_host,
        local_v4=v4,
        local_v6=v6,
        client_id=client_id,
        reserved=reserved,
        license_key=str(acct_obj.get("license") or ""),
    )
    if save_path is not None:
        save_warp_account(acct, save_path)
    return acct


# =============================================================================
# 2b) Pure-Python NIST P-256 (secp256r1) & Two-Step Free WARP MASQUE Auto-Registration
# =============================================================================
DEFAULT_WARP_MASQUE_API_URL = "https://api.cloudflareclient.com/v0a4471/reg"
DEFAULT_WARP_MASQUE_ENDPOINT = "162.159.198.2:443"
DEFAULT_WARP_MASQUE_SNI = "consumer-masque.cloudflareclient.com"

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, _P256_P - 2, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P256_P, _P256_P - 2, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            res = _p256_add(res, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return res


def generate_p256_ecdsa_keypair() -> tuple[str, str]:
    """تولید جفت‌کلید استاندارد NIST P-256 (secp256r1) به زبان پایتون خالص (SEC1 Private + SPKI Public Base64)."""
    d = secrets.randbelow(_P256_N - 1) + 1
    pt = _p256_mul(d, (_P256_GX, _P256_GY))
    if pt is None:
        raise RuntimeError("P-256 key generation failed")
    d_bytes = d.to_bytes(32, "big")
    pub_uncompressed = b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    sec1_der = (
        b"\x30\x77\x02\x01\x01\x04\x20"
        + d_bytes
        + b"\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"
        + b"\xa1\x44\x03\x42\x00"
        + pub_uncompressed
    )
    spki_der = (
        b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
        b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00"
        + pub_uncompressed
    )
    return base64.b64encode(sec1_der).decode("ascii"), base64.b64encode(spki_der).decode("ascii")


def _strip_pem_key(raw: str) -> str:
    lines = [
        ln.strip()
        for ln in (raw or "").replace("\r", "").splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    return "".join(lines)


@dataclass(slots=True)
class WarpMasqueAccount:
    """حساب ثبت‌شده رایگان Cloudflare WARP در حالت MASQUE (ECDSA P-256 برای H2/TCP و H3/QUIC)."""

    device_id: str = ""
    token: str = ""
    private_key: str = ""          # SEC1 DER Base64 (MHcCAQEE...)
    public_key: str = ""           # SPKI DER Base64 (MFkwEwYH...)
    peer_public_key: str = ""      # کلید عمومی سرور لبه MASQUE (SPKI Base64 بدون هدر PEM)
    endpoint: str = DEFAULT_WARP_MASQUE_ENDPOINT
    local_v4: str = "172.16.0.2/32"
    local_v6: str = ""
    sni: str = DEFAULT_WARP_MASQUE_SNI
    license_key: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> WarpMasqueAccount:
        return cls(
            device_id=str(d.get("device_id") or ""),
            token=str(d.get("token") or ""),
            private_key=str(d.get("private_key") or ""),
            public_key=str(d.get("public_key") or ""),
            peer_public_key=_strip_pem_key(str(d.get("peer_public_key") or "")),
            endpoint=str(d.get("endpoint") or DEFAULT_WARP_MASQUE_ENDPOINT),
            local_v4=str(d.get("local_v4") or "172.16.0.2/32"),
            local_v6=str(d.get("local_v6") or ""),
            sni=str(d.get("sni") or DEFAULT_WARP_MASQUE_SNI),
            license_key=str(d.get("license_key") or ""),
            created_at=str(d.get("created_at") or ""),
        )


def save_warp_masque_account(account: WarpMasqueAccount, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(path, orjson.dumps(account.to_dict(), option=orjson.OPT_INDENT_2), fsync=True)


def load_warp_masque_account(path: Path) -> WarpMasqueAccount | None:
    if not path.is_file():
        return None
    try:
        raw = orjson.loads(path.read_bytes())
        if isinstance(raw, dict) and raw.get("private_key"):
            return WarpMasqueAccount.from_dict(raw)
    except Exception:
        return None
    return None


async def register_warp_masque_account(
    *,
    upstream: UpstreamProxy | None = None,
    timeout: float = 15.0,
    api_url: str = DEFAULT_WARP_MASQUE_API_URL,
    save_path: Path | None = None,
) -> WarpMasqueAccount:
    """
    ثبت خودکار دومرحله‌ای حساب رایگان Cloudflare WARP MASQUE (روش رسمی usque / Xray-core v26.10+):
    1) POST /v0a4471/reg با کلید موقت curve25519 جهت ساخت دستگاه
    2) PATCH /v0a4471/reg/<id> با کلید ECDSA P-256 (key_type="secp256r1", tunnel_type="masque")
    """
    _, temp_wg_pub = generate_x25519_keypair()
    tos_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    step1_payload = orjson.dumps(
        {
            "key": temp_wg_pub,
            "install_id": "",
            "fcm_token": "",
            "tos": tos_ts,
            "model": "PC",
            "serial_number": secrets.token_hex(8),
            "locale": "en_US",
        }
    )
    hdrs = {
        "CF-Client-Version": "a-6.35-4471",
        "User-Agent": "WARP for Android",
        "Content-Type": "application/json; charset=UTF-8",
    }
    st1, d1, err1 = await _http_send_raw(
        "POST",
        api_url,
        body=step1_payload,
        headers=hdrs,
        timeout=timeout,
        upstream=upstream,
    )
    if st1 not in {200, 201} or not isinstance(d1, dict):
        raise RuntimeError(f"WARP MASQUE step-1 registration failed (HTTP {st1}): {err1 or d1}")

    res1 = d1.get("result") if isinstance(d1.get("result"), dict) else d1
    dev_id = str(res1.get("id") or "").strip()
    token = str(res1.get("token") or "").strip()
    if not dev_id or not token:
        raise RuntimeError("WARP MASQUE step-1 response missing device id or token")

    ec_priv_b64, ec_pub_b64 = generate_p256_ecdsa_keypair()
    step2_payload = orjson.dumps(
        {
            "key": ec_pub_b64,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
        }
    )
    hdrs2 = {
        **hdrs,
        "Authorization": f"Bearer {token}",
    }
    patch_url = f"{api_url.rstrip('/')}/{dev_id}"
    st2, d2, err2 = await _http_send_raw(
        "PATCH",
        patch_url,
        body=step2_payload,
        headers=hdrs2,
        timeout=timeout,
        upstream=upstream,
    )
    if st2 not in {200, 201} or not isinstance(d2, dict):
        raise RuntimeError(f"WARP MASQUE step-2 enroll failed (HTTP {st2}): {err2 or d2}")

    res2 = d2.get("result") if isinstance(d2.get("result"), dict) else d2
    cfg = res2.get("config") if isinstance(res2.get("config"), dict) else {}
    iface = cfg.get("interface") if isinstance(cfg.get("interface"), dict) else {}
    addrs = iface.get("addresses") if isinstance(iface.get("addresses"), dict) else {}
    v4 = str(addrs.get("v4") or "172.16.0.2").strip()
    if "/" not in v4:
        v4 = f"{v4}/32"
    v6 = str(addrs.get("v6") or "").strip()
    if v6 and "/" not in v6:
        v6 = f"{v6}/128"

    peers = cfg.get("peers") if isinstance(cfg.get("peers"), list) else []
    p0 = peers[0] if (peers and isinstance(peers[0], dict)) else {}
    peer_pub = _strip_pem_key(str(p0.get("public_key") or ""))
    ep_obj = p0.get("endpoint") if isinstance(p0.get("endpoint"), dict) else {}
    ep_raw = str(ep_obj.get("v4") or ep_obj.get("host") or DEFAULT_WARP_MASQUE_ENDPOINT).strip()
    if ep_raw.endswith(":0"):
        ep_raw = ep_raw[:-2] + ":443"
    elif ":" not in ep_raw:
        ep_raw = f"{ep_raw}:443"
    # Cloudflare گاهی رنج 162.159.192.x برمی‌گرداند؛ برای MASQUE H2 استاندارد 162.159.198.2:443 تضمین‌شده است
    if not ep_raw or ep_raw.startswith("engage."):
        ep_raw = DEFAULT_WARP_MASQUE_ENDPOINT

    acct_obj = res2.get("account") if isinstance(res2.get("account"), dict) else (
        res1.get("account") if isinstance(res1.get("account"), dict) else {}
    )
    m_acct = WarpMasqueAccount(
        device_id=dev_id,
        token=token,
        private_key=ec_priv_b64,
        public_key=ec_pub_b64,
        peer_public_key=peer_pub,
        endpoint=ep_raw,
        local_v4=v4,
        local_v6=v6,
        sni=DEFAULT_WARP_MASQUE_SNI,
        license_key=str(acct_obj.get("license") or ""),
    )
    if save_path is not None:
        save_warp_masque_account(m_acct, save_path)
    return m_acct


def parse_warp_reserved(raw: Any) -> tuple[int, ...]:
    """پارس ایمن بایت‌های reserved کلودفلر WARP (مثلاً '12,34,56' یا [12, 34, 56]) به تاپل حداکثر ۳ عددی 0..255."""
    if not raw:
        return ()
    if isinstance(raw, (list, tuple)):
        vals = [int(x) for x in raw if str(x).strip().isdigit() and 0 <= int(x) <= 255]
        return tuple(vals[:3])
    parts = [x.strip() for x in str(raw).replace(" ", ",").split(",") if x.strip()]
    vals = [int(x) for x in parts if x.isdigit() and 0 <= int(x) <= 255]
    return tuple(vals[:3])


def _load_saved_web_settings_fallback(output_dir: Path) -> dict[str, Any]:
    ws_path = output_dir / "web_settings.json"
    if not ws_path.is_file():
        return {}
    try:
        data = orjson.loads(ws_path.read_bytes())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _mask_id(raw: str) -> str:
    s = (raw or "").strip()
    if len(s) <= 8:
        return s
    return f"{s[:4]}…{s[-4:]}"


def get_warp_credentials_status(
    output_dir: Path,
    *,
    settings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """گزارش لحظه‌ای و بدون درخواست شبکه از وضعیت کلیدها و تنظیمات فعلی WARP (WireGuard + MASQUE)."""
    from utils.warp_chainer import DEFAULT_WARP_ENDPOINT

    s = settings if settings is not None else _load_saved_web_settings_fallback(output_dir)
    wg_acct = load_warp_account(output_dir / "warp_account.json")
    msq_acct = load_warp_masque_account(output_dir / "warp_masque_account.json")

    manual_pk = str(s.get("warp_private_key") or "").strip()
    has_manual_wg = bool(manual_pk and manual_pk != "<YOUR_WARP_PRIVATE_KEY>")
    wg_ready = (wg_acct is not None) or has_manual_wg
    msq_ready = msq_acct is not None

    ep_wg = str(s.get("warp_endpoint") or (wg_acct.endpoint if wg_acct else DEFAULT_WARP_ENDPOINT)).strip() or DEFAULT_WARP_ENDPOINT
    ep_msq = str(s.get("warp_masque_endpoint") or (msq_acct.endpoint if msq_acct else DEFAULT_WARP_MASQUE_ENDPOINT)).strip() or DEFAULT_WARP_MASQUE_ENDPOINT
    res_ov = parse_warp_reserved(s.get("warp_reserved"))
    res_eff = res_ov or (tuple(wg_acct.reserved[:3]) if (wg_acct and wg_acct.reserved) else ())

    from utils.aether_core import load_cached_aether_clean_endpoint

    msq_net = str(s.get("warp_masque_network") or "h2").strip().lower() or "h2"
    try:
        fo_cnt = max(2, min(8, int(s.get("warp_before_failover_count") or 4)))
    except (TypeError, ValueError):
        fo_cnt = 4
    ae_msq_cache = load_cached_aether_clean_endpoint(output_dir, mode=("masque_h3" if msq_net == "h3" else "masque_h2"), max_age_sec=86400.0, max_failover=fo_cnt)
    ae_wg_cache = load_cached_aether_clean_endpoint(output_dir, mode="wg", max_age_sec=86400.0, max_failover=fo_cnt)

    return {
        "wireguard": {
            "ready": wg_ready,
            "source": "file" if wg_acct is not None else ("manual_setting" if has_manual_wg else "missing"),
            "device_id": _mask_id(wg_acct.device_id) if wg_acct else "",
            "local_v4": wg_acct.local_v4 if wg_acct else "172.16.0.2/32",
            "local_v6": wg_acct.local_v6 if wg_acct else "",
            "endpoint": ep_wg,
            "reserved": list(res_eff),
            "created_at": wg_acct.created_at if wg_acct else "",
            "aether_clean_endpoint": ae_wg_cache["endpoint"] if ae_wg_cache else "",
            "aether_clean_latency_ms": ae_wg_cache.get("latency_ms") if ae_wg_cache else None,
            "aether_failover_endpoints": list(ae_wg_cache.get("failover_endpoints") or []) if ae_wg_cache else [],
        },
        "masque": {
            "ready": msq_ready,
            "source": "file" if msq_acct is not None else "missing",
            "device_id": _mask_id(msq_acct.device_id) if msq_acct else "",
            "local_v4": msq_acct.local_v4 if msq_acct else "172.16.0.2/32",
            "local_v6": msq_acct.local_v6 if msq_acct else "",
            "endpoint": ep_msq,
            "sni": str(s.get("warp_masque_sni") or (msq_acct.sni if msq_acct else DEFAULT_WARP_MASQUE_SNI)).strip() or DEFAULT_WARP_MASQUE_SNI,
            "network": msq_net,
            "created_at": msq_acct.created_at if msq_acct else "",
            "aether_clean_endpoint": ae_msq_cache["endpoint"] if ae_msq_cache else "",
            "aether_clean_latency_ms": ae_msq_cache.get("latency_ms") if ae_msq_cache else None,
            "aether_failover_endpoints": list(ae_msq_cache.get("failover_endpoints") or []) if ae_msq_cache else [],
        },
        "both_ready": bool(wg_ready and msq_ready),
        "auto_register": bool(s.get("warp_auto_register", True)),
        "use_aether_clean_ip": bool(s.get("warp_use_aether_clean_ip", True)),
        "aether_use_binary": bool(s.get("warp_aether_use_binary", True)),
        "before_failover_enabled": bool(s.get("warp_before_failover_enabled", True)),
        "before_failover_count": fo_cnt,
        "before_failover_strategy": str(s.get("warp_before_failover_strategy") or "leastPing").strip() or "leastPing",
        "before_failover_probe_interval": str(s.get("warp_before_failover_probe_interval") or "30s").strip() or "30s",
        "noise_enabled": bool(s.get("warp_noise_enabled", True)),
        "before_fragment": bool(s.get("warp_before_fragment", False)),
        "mtu": max(1200, min(1500, int(s.get("warp_mtu") or 1280))),
        "default_country": str(s.get("warp_default_country") or "").strip().upper()[:2],
        "sub_max_nodes": max(5, min(200, int(s.get("warp_sub_max_nodes") or 80))),
    }


def clear_warp_credentials(
    output_dir: Path,
    *,
    clear_wg: bool = True,
    clear_masque: bool = True,
) -> dict[str, bool]:
    """حذف ایمن فایل‌های کلید WARP از دیسک برای تولید مجدد یا ریست کامل."""
    removed = {"wireguard": False, "masque": False}
    if clear_wg:
        p = output_dir / "warp_account.json"
        if p.is_file():
            p.unlink(missing_ok=True)
            removed["wireguard"] = True
    if clear_masque:
        p = output_dir / "warp_masque_account.json"
        if p.is_file():
            p.unlink(missing_ok=True)
            removed["masque"] = True
    return removed


async def ensure_warp_credentials(
    output_dir: Path,
    *,
    settings: dict[str, Any] | None = None,
    upstream: UpstreamProxy | None = None,
    need_wireguard: bool = True,
    need_masque: bool = True,
    force_refresh: bool = False,
    timeout: float = 15.0,
    use_aether_clean_ip: bool | None = None,
    aether_auto_scan: bool = False,
    aether_force_scan: bool = False,
    aether_use_binary: bool | None = None,
    project_root: Path | None = None,
    aether_manager: Any = None,
    explicit_aether_bin: Path | None = None,
    aether_probe_fn: Callable[[str, int], Any] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """
    اطمینان خودکار از آماده بودن هر دو کلید رایگان WARP (WireGuard + MASQUE) همراه با اعمال کامل تنظیمات پنل وب:
    - ابتدا کلیدهای ذخیره‌شده (`warp_account.json` و `warp_masque_account.json`) یا کلید دستی تنظیمات را می‌خواند.
    - در صورت فعال بودن `warp_auto_register` (یا `force_refresh=True`)، کلیدهای مفقود را به‌صورت موازی از کلودفلر ثبت می‌کند.
    - تمام تنظیمات سفارشی کاربر (Endpoint WG/MASQUE، SNI، شبکه h2/h3، MTU، Reserved، Noise و Fragment) را در `WarpConfig` اعمال می‌کند.
    """
    from utils.warp_chainer import DEFAULT_WARP_ENDPOINT, WarpConfig

    s = dict(_load_saved_web_settings_fallback(output_dir))
    if settings:
        s.update({k: v for k, v in settings.items() if v is not None})

    wg_path = output_dir / "warp_account.json"
    msq_path = output_dir / "warp_masque_account.json"

    wg_acct = None if force_refresh else load_warp_account(wg_path)
    msq_acct = None if force_refresh else load_warp_masque_account(msq_path)

    if wg_acct is None and not force_refresh:
        manual_pk = str(s.get("warp_private_key") or "").strip()
        if manual_pk and manual_pk != "<YOUR_WARP_PRIVATE_KEY>":
            wg_acct = WarpAccount(
                private_key=manual_pk,
                endpoint=str(s.get("warp_endpoint") or DEFAULT_WARP_ENDPOINT).strip(),
                reserved=list(parse_warp_reserved(s.get("warp_reserved"))),
            )

    meta: dict[str, Any] = {
        "wireguard_ready": wg_acct is not None,
        "wireguard_auto_registered": False,
        "wireguard_register_source": "cached" if wg_acct is not None else "none",
        "wireguard_error": "",
        "masque_ready": msq_acct is not None,
        "masque_auto_registered": False,
        "masque_register_source": "cached" if msq_acct is not None else "none",
        "masque_error": "",
        "aether_register_fallback_used": False,
    }

    allow_auto = bool(s.get("warp_auto_register", True)) or force_refresh
    tasks: dict[str, asyncio.Task[Any]] = {}
    if allow_auto and need_wireguard and wg_acct is None:
        tasks["wg"] = asyncio.create_task(
            register_warp_account(upstream=upstream, timeout=timeout, save_path=wg_path)
        )
    if allow_auto and need_masque and msq_acct is None:
        tasks["masque"] = asyncio.create_task(
            register_warp_masque_account(upstream=upstream, timeout=timeout, save_path=msq_path)
        )

    if tasks:
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for kind, res in zip(tasks.keys(), results):
            if isinstance(res, Exception):
                err_key = "wireguard_error" if kind == "wg" else "masque_error"
                meta[err_key] = str(res)
            elif kind == "wg":
                wg_acct = res
                meta["wireguard_ready"] = True
                meta["wireguard_auto_registered"] = True
                meta["wireguard_register_source"] = "direct"
            elif kind == "masque":
                msq_acct = res
                meta["masque_ready"] = True
                meta["masque_auto_registered"] = True
                meta["masque_register_source"] = "direct"

    # ثبت خودکار کلیدهای WARP/MASQUE از طریق Aether (--register --fragment) در زمان فیلتر بودن API کلودفلر (v98)
    fb_wg = bool(allow_auto and need_wireguard and wg_acct is None and meta.get("wireguard_error"))
    fb_msq = bool(allow_auto and need_masque and msq_acct is None and meta.get("masque_error"))
    if (fb_wg or fb_msq) and bool(s.get("warp_aether_register_fallback", True)):
        from utils.aether_core import AetherConfig, register_warp_via_aether_fallback

        eff_root = project_root or Path.cwd()
        fb_res = await register_warp_via_aether_fallback(
            output_dir,
            project_root=eff_root,
            need_wireguard=fb_wg,
            need_masque=fb_msq,
            aether_cfg=AetherConfig.from_settings(s),
            explicit_bin=explicit_aether_bin,
            force_refresh=force_refresh,
            timeout_sec=max(20.0, float(timeout) * 2.0),
        )
        if fb_wg and fb_res.get("wireguard") is not None:
            wg_acct = fb_res["wireguard"]
            meta["wireguard_ready"] = True
            meta["wireguard_auto_registered"] = True
            meta["wireguard_register_source"] = str(fb_res.get("source") or "aether_fallback")
            meta["wireguard_error"] = ""
            meta["aether_register_fallback_used"] = True
        if fb_msq and fb_res.get("masque") is not None:
            msq_acct = fb_res["masque"]
            meta["masque_ready"] = True
            meta["masque_auto_registered"] = True
            meta["masque_register_source"] = str(fb_res.get("source") or "aether_fallback")
            meta["masque_error"] = ""
            meta["aether_register_fallback_used"] = True

    ep_wg_ov = str(s.get("warp_endpoint") or "").strip()
    ep_msq_ov = str(s.get("warp_masque_endpoint") or "").strip()
    sni_msq_ov = str(s.get("warp_masque_sni") or "").strip()
    net_msq_ov = str(s.get("warp_masque_network") or "h2").strip().lower()
    if net_msq_ov not in {"h2", "h3"}:
        net_msq_ov = "h2"
    res_ov = parse_warp_reserved(s.get("warp_reserved"))
    eff_reserved = res_ov or (tuple(wg_acct.reserved[:3]) if (wg_acct and wg_acct.reserved) else ())
    try:
        eff_mtu = max(1200, min(1500, int(s.get("warp_mtu") or 1280)))
    except (TypeError, ValueError):
        eff_mtu = 1280

    eff_wg_ep = ep_wg_ov or (wg_acct.endpoint if wg_acct else DEFAULT_WARP_ENDPOINT)
    eff_msq_ep = ep_msq_ov or (msq_acct.endpoint if msq_acct else DEFAULT_WARP_MASQUE_ENDPOINT)
    wg_ep_source = "setting" if ep_wg_ov else ("account" if wg_acct else "default")
    msq_ep_source = "setting" if ep_msq_ov else ("account" if msq_acct else "default")
    wg_fo_eps: list[str] = []
    msq_fo_eps: list[str] = []

    fo_enabled = bool(s.get("warp_before_failover_enabled", True))
    try:
        fo_count = max(1, min(8, int(s.get("warp_before_failover_count") or 4)))
    except (TypeError, ValueError):
        fo_count = 4
    fo_strategy = str(s.get("warp_before_failover_strategy") or "leastPing").strip() or "leastPing"
    fo_interval = str(s.get("warp_before_failover_probe_interval") or "30s").strip() or "30s"

    eff_use_aether = bool(s.get("warp_use_aether_clean_ip", True)) if use_aether_clean_ip is None else bool(use_aether_clean_ip)
    eff_ae_bin = bool(s.get("warp_aether_use_binary", True)) if aether_use_binary is None else bool(aether_use_binary)
    if eff_use_aether:
        from utils.aether_core import (
            AetherConfig,
            resolve_aether_clean_endpoint,
            select_diverse_aether_endpoints,
        )

        ae_cfg_obj = AetherConfig.from_settings(s)
        ae_tasks: dict[str, asyncio.Task[Any]] = {}
        eff_msq_sni = sni_msq_ov or (msq_acct.sni if msq_acct else DEFAULT_WARP_MASQUE_SNI)
        if need_wireguard:
            ae_tasks["wg"] = asyncio.create_task(
                resolve_aether_clean_endpoint(
                    output_dir,
                    mode="wg",
                    auto_scan=aether_auto_scan,
                    force_scan=aether_force_scan,
                    sample_size=60,
                    top_n=12,
                    max_failover=fo_count,
                    use_binary=eff_ae_bin,
                    project_root=project_root,
                    aether_manager=aether_manager,
                    aether_cfg=ae_cfg_obj,
                    explicit_bin=explicit_aether_bin,
                    probe_fn=aether_probe_fn,
                )
            )
        if need_masque:
            ae_tasks["masque"] = asyncio.create_task(
                resolve_aether_clean_endpoint(
                    output_dir,
                    mode=("masque_h3" if net_msq_ov == "h3" else "masque_h2"),
                    sni=eff_msq_sni,
                    auto_scan=aether_auto_scan,
                    force_scan=aether_force_scan,
                    sample_size=60,
                    top_n=12,
                    max_failover=fo_count,
                    use_binary=eff_ae_bin,
                    project_root=project_root,
                    aether_manager=aether_manager,
                    aether_cfg=ae_cfg_obj,
                    explicit_bin=explicit_aether_bin,
                    probe_fn=aether_probe_fn,
                )
            )
        if ae_tasks:
            ae_results = await asyncio.gather(*ae_tasks.values(), return_exceptions=True)
            for kind, res in zip(ae_tasks.keys(), ae_results):
                if isinstance(res, dict) and res.get("ok") and res.get("endpoint"):
                    fo_list = [str(e).strip() for e in (res.get("failover_endpoints") or [res["endpoint"]]) if str(e).strip()]
                    if kind == "wg":
                        if aether_force_scan or aether_auto_scan or not ep_wg_ov or ep_wg_ov == DEFAULT_WARP_ENDPOINT or ep_wg_ov in fo_list:
                            eff_wg_ep = str(res["endpoint"])
                            wg_ep_source = str(res.get("source") or "aether_scanner")
                            wg_fo_eps = fo_list
                        else:
                            wg_fo_eps = select_diverse_aether_endpoints(
                                res.get("endpoints") or fo_list, max_count=fo_count, primary_endpoint=ep_wg_ov
                            )
                    else:
                        if aether_force_scan or aether_auto_scan or not ep_msq_ov or ep_msq_ov == DEFAULT_WARP_MASQUE_ENDPOINT or ep_msq_ov in fo_list:
                            eff_msq_ep = str(res["endpoint"])
                            msq_ep_source = str(res.get("source") or "aether_scanner")
                            msq_fo_eps = fo_list
                        else:
                            msq_fo_eps = select_diverse_aether_endpoints(
                                res.get("endpoints") or fo_list, max_count=fo_count, primary_endpoint=ep_msq_ov
                            )

    w_cfg = WarpConfig(
        private_key=(wg_acct.private_key if wg_acct else ""),
        local_address_v4=(wg_acct.local_v4 if wg_acct else "172.16.0.2/32"),
        local_address_v6=(wg_acct.local_v6 if wg_acct else ""),
        peer_public_key=(wg_acct.peer_public_key if wg_acct else DEFAULT_WARP_PEER_PUBKEY),
        endpoint=eff_wg_ep,
        reserved=eff_reserved,
        mtu=eff_mtu,
        masque_private_key=(msq_acct.private_key if msq_acct else ""),
        masque_peer_public_key=(msq_acct.peer_public_key if msq_acct else ""),
        masque_endpoint=eff_msq_ep,
        masque_local_v4=(msq_acct.local_v4 if msq_acct else "172.16.0.2/32"),
        masque_local_v6=(msq_acct.local_v6 if msq_acct else ""),
        masque_sni=(sni_msq_ov or (msq_acct.sni if msq_acct else DEFAULT_WARP_MASQUE_SNI)),
        masque_network=net_msq_ov,
        noise_enabled=bool(s.get("warp_noise_enabled", True)),
        noise_rand=str(s.get("warp_noise_rand") or "10-50").strip() or "10-50",
        noise_delay=str(s.get("warp_noise_delay") or "5-15").strip() or "5-15",
        before_fragment=bool(s.get("warp_before_fragment", False)),
        endpoint_source=wg_ep_source,
        masque_endpoint_source=msq_ep_source,
        failover_endpoints=tuple(wg_fo_eps),
        masque_failover_endpoints=tuple(msq_fo_eps),
        before_failover_enabled=fo_enabled,
        before_failover_count=fo_count,
        before_failover_strategy=fo_strategy,
        before_failover_probe_interval=fo_interval,
    )
    meta["wireguard_endpoint"] = w_cfg.endpoint
    meta["wireguard_endpoint_source"] = wg_ep_source
    meta["wireguard_failover_endpoints"] = w_cfg.get_effective_before_endpoints("wireguard")
    meta["masque_endpoint"] = w_cfg.masque_endpoint
    meta["masque_endpoint_source"] = msq_ep_source
    meta["masque_failover_endpoints"] = w_cfg.get_effective_before_endpoints("masque")
    meta["masque_sni"] = w_cfg.masque_sni
    meta["masque_network"] = w_cfg.masque_network
    return w_cfg, meta


# =============================================================================
# 3) AmneziaWG (AWG) Obfuscation Generator & WARP-in-WARP (WoW) Exporter
# =============================================================================
@dataclass(slots=True)
class AmneziaWGParams:
    """پارامترهای ضد‌فیلترینگ AmneziaWG برای عبور WireGuard/WARP از DPI ایران."""

    jc: int = 4          # تعداد پکت‌های Junk پیش از هندشیک (3..10)
    jmin: int = 40       # حداقل اندازه پکت Junk
    jmax: int = 120      # حداکثر اندازه پکت Junk
    s1: int = 0          # برای Cloudflare WARP معمولاً 0 تا سرور کلودفلر پکت را رد نکند (در سرور اختصاصی AWG > 0)
    s2: int = 0
    h1: int = 1          # هدرهای استاندارد WireGuard برای WARP (1..4) یا تصادفی برای سرور AWG اختصاصی
    h2: int = 2
    h3: int = 3
    h4: int = 4

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


def generate_amneziawg_params(*, for_cloudflare_warp: bool = True, seed: int | None = None) -> AmneziaWGParams:
    """
    تولید پارامترهای استاندارد AmneziaWG:
    - برای Cloudflare WARP: فقط Junk Packets (`Jc`, `Jmin`, `Jmax`) تنظیم می‌شوند و `S1=S2=0, H1..H4=1..4`
      ثابت می‌مانند تا سرور اصلی کلودفلر هندشیک را بپذیرد و هم‌زمان DPI ایران فریب بخورد.
    - برای سرور شخصی AmneziaWG: مقادیر `S1/S2` (با شرط `S1+56 != S2`) و هدرهای ۳۲بیتی یکتای `H1..H4` تولید می‌شوند.
    """
    rng = random.Random(seed)
    jc = rng.randint(4, 8)
    jmin = rng.randint(40, 80)
    jmax = rng.randint(jmin + 30, min(1000, jmin + 140))
    if for_cloudflare_warp:
        return AmneziaWGParams(jc=jc, jmin=jmin, jmax=jmax, s1=0, s2=0, h1=1, h2=2, h3=3, h4=4)

    s1 = rng.randint(15, 120)
    s2 = rng.randint(15, 120)
    while s1 + 56 == s2:
        s2 = rng.randint(15, 120)
    headers: set[int] = set()
    while len(headers) < 4:
        headers.add(rng.randint(100_000, 2_147_483_000))
    h1, h2, h3, h4 = sorted(headers)
    return AmneziaWGParams(jc=jc, jmin=jmin, jmax=jmax, s1=s1, s2=s2, h1=h1, h2=h2, h3=h3, h4=h4)


def render_amneziawg_conf(
    account: WarpAccount,
    awg: AmneziaWGParams | None = None,
    *,
    endpoint_override: str = "",
    mtu: int = 1280,
) -> str:
    """تولید فایل کامل `.conf` آماده Import در اپلیکیشن AmneziaWG / AmneziaVPN / Nekobox."""
    p = awg or generate_amneziawg_params(for_cloudflare_warp=True)
    ep = (endpoint_override or account.endpoint or "162.159.192.1:2408").strip()
    addrs = [account.local_v4 or "172.16.0.2/32"]
    if account.local_v6:
        addrs.append(account.local_v6)
    lines = [
        "[Interface]",
        f"PrivateKey = {account.private_key or 'YOUR_WARP_PRIVATE_KEY'}",
        f"Address = {', '.join(addrs)}",
        "DNS = 1.1.1.1, 1.0.0.1",
        f"MTU = {mtu}",
        f"Jc = {p.jc}",
        f"Jmin = {p.jmin}",
        f"Jmax = {p.jmax}",
        f"S1 = {p.s1}",
        f"S2 = {p.s2}",
        f"H1 = {p.h1}",
        f"H2 = {p.h2}",
        f"H3 = {p.h3}",
        f"H4 = {p.h4}",
        "",
        "[Peer]",
        f"PublicKey = {account.peer_public_key or DEFAULT_WARP_PEER_PUBKEY}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        f"Endpoint = {ep}",
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def build_amneziawg_uri(
    account: WarpAccount,
    awg: AmneziaWGParams | None = None,
    *,
    endpoint_override: str = "",
    remark: str = "WARP-AmneziaWG",
) -> str:
    """تولید لینک `amneziawg://` استاندارد سازگار با پارسر `parsers/extra_protocols.py`."""
    from urllib.parse import quote

    p = awg or generate_amneziawg_params(for_cloudflare_warp=True)
    ep = (endpoint_override or account.endpoint or "162.159.192.1:2408").strip()
    addrs = account.local_v4 or "172.16.0.2/32"
    if account.local_v6:
        addrs += f",{account.local_v6}"
    q_parts = [
        f"publickey={quote(account.peer_public_key or DEFAULT_WARP_PEER_PUBKEY, safe='')}",
        f"address={quote(addrs, safe='/,')}",
        "mtu=1280",
        f"jc={p.jc}",
        f"jmin={p.jmin}",
        f"jmax={p.jmax}",
        f"s1={p.s1}",
        f"s2={p.s2}",
        f"h1={p.h1}",
        f"h2={p.h2}",
        f"h3={p.h3}",
        f"h4={p.h4}",
    ]
    if account.reserved:
        q_parts.append(f"reserved={','.join(str(x) for x in account.reserved[:3])}")
    priv_enc = quote(account.private_key or "YOUR_WARP_PRIVATE_KEY", safe="")
    return f"amneziawg://{priv_enc}@{ep}?{'&'.join(q_parts)}#{quote(remark, safe='')}"


def build_warp_in_warp_singbox(
    entry_acct: WarpAccount,
    exit_acct: WarpAccount | None = None,
    *,
    entry_endpoint: str = "",
    exit_endpoint: str = "162.159.193.1:2408",
) -> dict[str, Any]:
    """تولید کانفیگ زنجیره‌ای WARP-in-WARP (WoW) آماده اجرا در sing-box 1.14+ (تغییر IP تمیز روی تانل WARP)."""
    ex = exit_acct or entry_acct

    def _split_ep(ep_s: str, def_h: str = "162.159.192.1", def_p: int = 2408) -> tuple[str, int]:
        s = (ep_s or "").strip()
        if ":" in s and not s.endswith("]"):
            h, p_s = s.rsplit(":", 1)
            if p_s.isdigit():
                return h.strip("[]"), int(p_s)
        return (s or def_h), def_p

    h1, p1 = _split_ep(entry_endpoint or entry_acct.endpoint)
    h2, p2 = _split_ep(exit_endpoint or ex.endpoint, "162.159.193.1", 2408)

    def _wg_ob(tag: str, acc: WarpAccount, host: str, port: int, detour: str = "") -> dict[str, Any]:
        ob: dict[str, Any] = {
            "type": "wireguard",
            "tag": tag,
            "server": host,
            "server_port": port,
            "local_address": [acc.local_v4 or "172.16.0.2/32", *([acc.local_v6] if acc.local_v6 else [])],
            "private_key": acc.private_key or "YOUR_WARP_PRIVATE_KEY",
            "peer_public_key": acc.peer_public_key or DEFAULT_WARP_PEER_PUBKEY,
            "mtu": 1280,
        }
        if acc.reserved:
            ob["reserved"] = list(acc.reserved[:3])
        if detour:
            ob["detour"] = detour
        return ob

    return {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [
            _wg_ob("warp-exit", ex, h2, p2, detour="warp-entry"),
            _wg_ob("warp-entry", entry_acct, h1, p1),
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [{"ip_is_private": True, "outbound": "direct"}],
            "final": "warp-exit",
        },
    }


# =============================================================================
# 4) Cloudflare WARP UDP Endpoint Scanner (به سبک warp-scanner / Oblivion)
# =============================================================================
@dataclass(slots=True)
class WarpEndpointResult:
    ip: str
    port: int
    latency_ms: float
    loss_pct: float = 0.0
    reachable: bool = True

    @property
    def endpoint(self) -> str:
        return f"{self.ip}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["endpoint"] = self.endpoint
        return d


def sample_warp_candidate_endpoints(sample_size: int = 80, *, seed: int | None = None) -> list[tuple[str, int]]:
    """نمونه‌برداری لایه‌بندی‌شده از رنج‌های رسمی IPv4 و پورت‌های UDP کلودفلر WARP."""
    rng = random.Random(seed)
    n = max(1, min(400, int(sample_size)))
    per_cidr = max(1, (n + len(WARP_ENDPOINT_CIDRS) - 1) // len(WARP_ENDPOINT_CIDRS))
    cands: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for cidr in WARP_ENDPOINT_CIDRS:
        net = ipaddress.IPv4Network(cidr, strict=False)
        hosts = list(net.hosts())
        picks = rng.sample(hosts, min(per_cidr, len(hosts)))
        for ip_obj in picks:
            port = rng.choice(WARP_UDP_PORTS[:16])
            pair = (str(ip_obj), int(port))
            if pair not in seen:
                seen.add(pair)
                cands.append(pair)
    return cands[:n]


def _build_wg_probe_packet(reserved: list[int] | None = None) -> bytes:
    """ساخت پکت سبک تست UDP با هدر شبیه Initiation WireGuard (۱۴۸ بایت) جهت سنجش پاسخ/RTT اندپوینت."""
    res_b = bytes((reserved or [0, 0, 0])[:3])
    if len(res_b) < 3:
        res_b = res_b + b"\x00" * (3 - len(res_b))
    return b"\x01" + res_b + struct.pack("<I", secrets.randbits(32)) + secrets.token_bytes(140)


class _UdpPingProtocol(asyncio.DatagramProtocol):
    def __init__(self, fut: asyncio.Future[float], t0: float) -> None:
        self._fut = fut
        self._t0 = t0

    def datagram_received(self, _data: bytes, _addr: tuple[str, int]) -> None:
        if not self._fut.done():
            self._fut.set_result((time.perf_counter() - self._t0) * 1000.0)

    def error_received(self, exc: Exception) -> None:
        if not self._fut.done():
            self._fut.set_exception(exc)


async def _probe_single_warp_endpoint(
    ip: str,
    port: int,
    *,
    timeout_sec: float = 1.6,
    rounds: int = 2,
    reserved: list[int] | None = None,
) -> WarpEndpointResult | None:
    """پروب هم‌زمان UDP/TCP برای تشخیص سریع‌ترین Endpoint سالم WARP روی اینترنت فعلی."""
    loop = asyncio.get_running_loop()
    rtts: list[float] = []
    pkt = _build_wg_probe_packet(reserved)

    for _ in range(max(1, rounds)):
        fut: asyncio.Future[float] = loop.create_future()
        t0 = time.perf_counter()
        transport: asyncio.DatagramTransport | None = None
        try:
            is_v6 = False
            try:
                is_v6 = isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)
            except ValueError:
                is_v6 = ":" in ip
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _UdpPingProtocol(fut, t0),
                remote_addr=(ip, port),
                family=(socket.AF_INET6 if is_v6 else socket.AF_INET),
            )
            transport.sendto(pkt)
            ms = await asyncio.wait_for(fut, timeout=timeout_sec)
            rtts.append(ms)
        except Exception:
            pass
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    # Fallback سبک TCP روی 443 اگر UDP روی ISP بدون پاسخ initiation باشد اما خود IP کلودفلر تمیز و کم‌پینگ باشد
    if not rtts:
        t0 = time.perf_counter()
        w: asyncio.StreamWriter | None = None
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, 443), timeout=timeout_sec)
            rtts.append((time.perf_counter() - t0) * 1000.0)
        except Exception:
            return None
        finally:
            fast_close_writer(w, linger_zero=True)

    avg_ms = round(sum(rtts) / len(rtts), 1)
    loss_pct = round(((max(1, rounds) - len(rtts)) / max(1, rounds)) * 100.0, 1) if len(rtts) <= rounds else 0.0
    return WarpEndpointResult(ip=ip, port=port, latency_ms=avg_ms, loss_pct=max(0.0, loss_pct), reachable=True)



WARP_MASQUE_ENDPOINT_CIDRS: tuple[str, ...] = (
    "162.159.198.0/24",
    "162.159.199.0/24",
    "188.114.96.0/22",
)


def sample_warp_masque_endpoints(sample_size: int = 60, *, seed: int | None = None) -> list[tuple[str, int]]:
    """نمونه‌برداری از رنج‌های رسمی Cloudflare MASQUE روی پورت ۴۴۳ (TCP/TLS ALPN h2)."""
    rng = random.Random(seed)
    n = max(1, min(300, int(sample_size)))
    per_cidr = max(1, (n + len(WARP_MASQUE_ENDPOINT_CIDRS) - 1) // len(WARP_MASQUE_ENDPOINT_CIDRS))
    cands: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for cidr in WARP_MASQUE_ENDPOINT_CIDRS:
        net = ipaddress.IPv4Network(cidr, strict=False)
        hosts = list(net.hosts())
        picks = rng.sample(hosts, min(per_cidr, len(hosts)))
        for ip_obj in picks:
            pair = (str(ip_obj), 443)
            if pair not in seen:
                seen.add(pair)
                cands.append(pair)
    return cands[:n]


_WARP_MASQUE_TLS_CTX: ssl.SSLContext | None = None


def _get_warp_masque_tls_ctx() -> ssl.SSLContext:
    global _WARP_MASQUE_TLS_CTX
    if _WARP_MASQUE_TLS_CTX is None:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        try:
            c.set_alpn_protocols(["h2", "http/1.1"])
        except (NotImplementedError, AttributeError):
            pass
        _WARP_MASQUE_TLS_CTX = c
    return _WARP_MASQUE_TLS_CTX


async def _probe_single_masque_endpoint(
    ip: str,
    port: int = 443,
    *,
    sni: str = DEFAULT_WARP_MASQUE_SNI,
    timeout_sec: float = 2.0,
) -> WarpEndpointResult | None:
    """تست واقعی TCP + TLS Handshake با ALPN h2 برای Endpointهای MASQUE کلودفلر."""
    ctx = _get_warp_masque_tls_ctx()
    t0 = time.perf_counter()
    w: asyncio.StreamWriter | None = None
    try:
        _, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=(sni or DEFAULT_WARP_MASQUE_SNI)),
            timeout=timeout_sec,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return WarpEndpointResult(ip=ip, port=port, latency_ms=ms, loss_pct=0.0, reachable=True)
    except Exception:
        return None
    finally:
        fast_close_writer(w, linger_zero=True)


async def scan_warp_endpoints(
    *,
    protocol: str = "wg",
    sni: str = DEFAULT_WARP_MASQUE_SNI,
    ports: list[int] | tuple[int, ...] | None = None,
    sample_size: int = 60,
    top_n: int = 12,
    concurrency: int = 32,
    timeout_sec: float = 1.8,
    reserved: list[int] | None = None,
    output_dir: Path | None = None,
    use_binary: bool = False,
    project_root: Path | None = None,
    aether_cfg: Any = None,
    explicit_aether_bin: Path | None = None,
    probe_fn: Callable[[str, int], Awaitable[WarpEndpointResult | None]] | None = None,
) -> dict[str, Any]:
    """
    اسکن موازی IP و پورت تمیز Cloudflare WARP با استفاده مستقیم از موتور اسکنر پروژه Aether:
    - پشتیبانی از همه پورت‌ها و رنج‌های رسمی Aether برای `masque_h2` (`162.159.196–199/24` روی پورت‌های 443/500/1701/4500/4443/8443/8095)،
      `masque_h3` (QUIC + QUIC v2 Opener) و `wg` (`162.159.192,193,195/24` و `188.114.96–99/24`).
    - در صورت `use_binary=True` و نصب بودن باینری Aether، ابتدا کشف مستقیم توسط `bin/aether` انجام می‌شود.
    - خروجی‌ها هم در کش Aether (`aether_clean_ips_{mode}.json`) و هم در `warp_masque_endpoints.txt` / `warp_endpoints.txt` ذخیره می‌شوند.
    """
    from utils.aether_core import (
        AetherCleanIpResult,
        normalize_aether_scan_mode,
        resolve_aether_clean_endpoint,
        scan_aether_clean_endpoints,
    )

    proto = (protocol or "wg").strip().lower()
    ae_mode = normalize_aether_scan_mode("wg" if proto in {"wg", "wireguard"} else ("masque_h3" if proto in {"masque_h3", "masque-h3", "h3", "quic"} else "masque_h2"))
    is_masque = ae_mode != "wg"
    out_name = "warp_masque_endpoints.txt" if is_masque else "warp_endpoints.txt"

    if use_binary and probe_fn is None and project_root is not None and output_dir is not None:
        bin_res = await resolve_aether_clean_endpoint(
            output_dir,
            mode=ae_mode,
            sni=sni,
            ports=ports,
            force_scan=True,
            sample_size=sample_size,
            top_n=top_n,
            use_binary=True,
            project_root=project_root,
            aether_cfg=aether_cfg,
            explicit_bin=explicit_aether_bin,
        )
        sc_b = bin_res.get("scan") if isinstance(bin_res.get("scan"), dict) else {}
        eps_b = bin_res.get("endpoints") or []
        if output_dir is not None and eps_b:
            atomic_write_lines(
                output_dir / out_name,
                [f"{e.get('endpoint','')} # {float(e.get('latency_ms') or 0):.0f}ms loss={float(e.get('loss_pct') or 0):.0f}%" for e in eps_b if e.get("endpoint")],
                preserve_nonempty_if_empty=False,
            )
        return {
            "protocol": "masque" if is_masque else "wg",
            "aether_mode": ae_mode,
            "source": str(bin_res.get("source") or "aether_scanner"),
            "tested": int(sc_b.get("tested") or len(eps_b)),
            "reachable": int(sc_b.get("reachable") or len(eps_b)),
            "elapsed_sec": float(sc_b.get("elapsed_sec") or 0.0),
            "best_endpoint": str(bin_res.get("endpoint") or ""),
            "endpoints": eps_b,
        }

    adapted_probe: Callable[[str, int], Awaitable[AetherCleanIpResult]] | None = None
    if probe_fn is not None:
        async def _adapt(ip_s: str, port_v: int) -> AetherCleanIpResult:
            r = await probe_fn(ip_s, port_v)
            if r is None or not getattr(r, "reachable", False):
                return AetherCleanIpResult(
                    endpoint=f"{ip_s}:{port_v}", ip=ip_s, port=port_v, mode=ae_mode,
                    reachable=False, latency_ms=9999.0, loss_pct=100.0,
                )
            return AetherCleanIpResult(
                endpoint=f"{ip_s}:{port_v}", ip=ip_s, port=port_v, mode=ae_mode,
                reachable=True,
                latency_ms=float(getattr(r, "latency_ms", 0.0)),
                loss_pct=float(getattr(r, "loss_pct", 0.0)),
                alpn=("h2" if ae_mode == "masque_h2" else ("h3" if ae_mode == "masque_h3" else "wg")),
                tls_ok=is_masque,
            )
        adapted_probe = _adapt

    sc = await scan_aether_clean_endpoints(
        mode=ae_mode,
        sample_size=sample_size,
        top_n=top_n,
        sni=sni,
        ports=ports,
        concurrency=concurrency,
        timeout_sec=timeout_sec,
        output_dir=output_dir,
        probe_fn=adapted_probe,
    )
    eps = sc.get("endpoints") or []
    if output_dir is not None and eps:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_lines(
            output_dir / out_name,
            [f"{e.get('endpoint','')} # {float(e.get('latency_ms') or 0):.0f}ms loss={float(e.get('loss_pct') or 0):.0f}%" for e in eps if e.get("endpoint")],
            preserve_nonempty_if_empty=False,
        )
    return {
        "protocol": "masque" if is_masque else "wg",
        "aether_mode": ae_mode,
        "source": "aether_scanner",
        "tested": int(sc.get("tested") or 0),
        "reachable": int(sc.get("reachable") or 0),
        "elapsed_sec": float(sc.get("elapsed_sec") or 0.0),
        "best_endpoint": str(sc.get("best_endpoint") or ""),
        "endpoints": eps,
    }
