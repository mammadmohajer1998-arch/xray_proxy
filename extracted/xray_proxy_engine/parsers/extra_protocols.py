from __future__ import annotations

import base64
from urllib.parse import unquote, urlsplit

from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from parsers.normalizer import (
    build_canonical_hash,
    clean_remark,
    make_outbound_tag,
    parse_bool_flag,
    parse_query_params,
    safe_b64decode_text,
)
from parsers.validators import ValidationError, select_core_engine, validate_host_and_port


def is_record_strict_secure(rec: ProxyRecord) -> tuple[bool, str]:
    """
    فیلتر امنیتی سخت‌گیرانه (--strict-security):
    - حذف کانفیگ‌های بدون رمزنگاری لایه انتقال (VLESS/VMess/Trojan/HTTP با security=none)
    - حذف کانفیگ‌های TLS با allowInsecure=True (آسیب‌پذیر در برابر MITM)
    - WireGuard، Shadowsocks (به جز method=none/plain)، SSH و REALITY ذاتاً رمزنگاری‌شده و ایمن محسوب می‌شوند.
    """
    p = rec.protocol.lower()
    if p in {"wireguard", "amneziawg", "ssh"}:
        return True, ""
    if p in {"http", "socks"}:
        return False, f"plaintext_proxy_protocol:{p}"
    if p in {"vless", "vmess", "trojan"}:
        if rec.security not in {"tls", "reality"}:
            return False, f"unencrypted_security:{rec.security}"
        if rec.security == "tls" and rec.allow_insecure:
            return False, "tls_allow_insecure_enabled"
    if p in {"hysteria2", "tuic", "anytls", "naive", "https", "juicity", "shadowtls"} and rec.allow_insecure:
        return False, "tls_allow_insecure_enabled"
    return True, ""


def parse_shadowtls(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    """پارس لینک ShadowTLS v3 (`shadowtls://password@host:port?sni=...&version=3#remark`)."""
    parsed = urlsplit(raw_uri)
    password = unquote(parsed.username or "").strip()
    if not password and parsed.netloc and "@" in parsed.netloc:
        b64_part = parsed.netloc.rsplit("@", 1)[0]
        try:
            password = safe_b64decode_text(b64_part).strip()
        except Exception:
            password = ""
    if not password:
        raise ValidationError("missing_shadowtls_password", "ShadowTLS password is empty")

    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    version_raw = params.get("version") or params.get("v") or "3"
    try:
        version = int(version_raw)
    except ValueError as exc:
        raise ValidationError("invalid_shadowtls_version", f"Invalid ShadowTLS version: {version_raw!r}") from exc
    if version not in {1, 2, 3}:
        raise ValidationError("invalid_shadowtls_version", f"ShadowTLS version must be 1, 2, or 3, got {version}")

    sni = params.get("sni") or params.get("host") or host
    fp = params.get("fp") or "chrome"
    allow_insecure = parse_bool_flag(params.get("insecure") or params.get("allowinsecure"))

    core = select_core_engine(
        protocol="shadowtls",
        security="tls",
        allow_insecure=allow_insecure,
        transport="tcp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )
    canonical_hash = build_canonical_hash(
        {"p": "shadowtls", "h": host, "pt": port, "pw": password, "v": version, "sni": sni, "fp": fp}
    )
    tag = make_outbound_tag(canonical_hash)
    outbound: dict = {
        "type": "shadowtls",
        "tag": tag,
        "server": host,
        "server_port": port,
        "version": version,
        "password": password,
        "tls": {
            "enabled": True,
            "server_name": sni,
            "insecure": allow_insecure,
            "utls": {"enabled": True, "fingerprint": fp},
        },
    }
    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="shadowtls",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="tcp",
        security="tls",
        transport_layer=TransportLayer.TCP,
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=sni,
    )
    return record, outbound


def parse_juicity(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    """پارس لینک Juicity (`juicity://uuid:password@host:port?congestion_control=bbr&sni=...`)."""
    parsed = urlsplit(raw_uri)
    uid = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    if not uid or not password:
        raise ValidationError("missing_juicity_auth", "Juicity requires uuid:password")

    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    sni = params.get("sni") or host
    cc = (params.get("congestion_control") or "bbr").lower()
    allow_insecure = parse_bool_flag(params.get("allow_insecure") or params.get("insecure"))

    core = select_core_engine(
        protocol="juicity",
        security="tls",
        allow_insecure=allow_insecure,
        transport="quic",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )
    canonical_hash = build_canonical_hash(
        {"p": "juicity", "h": host, "pt": port, "u": uid, "pw": password, "sni": sni, "cc": cc, "ai": allow_insecure}
    )
    tag = make_outbound_tag(canonical_hash)
    outbound: dict = {
        "type": "juicity",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uid,
        "password": password,
        "congestion_control": cc,
        "tls": {
            "enabled": True,
            "server_name": sni,
            "insecure": allow_insecure,
        },
    }
    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="juicity",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="quic",
        security="tls",
        transport_layer=TransportLayer.UDP,
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=sni,
    )
    return record, outbound


def parse_mieru(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    """پارس لینک Mieru (`mieru://user:pass@host:port?protocol=TCP&multiplexing=MULTIPLEXING_LOW#remark`)."""
    parsed = urlsplit(raw_uri)
    username = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    if not username or not password:
        raise ValidationError("missing_mieru_auth", "Mieru requires username:password")

    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    proto_tr = (params.get("protocol") or params.get("transport") or "TCP").strip().upper()
    if proto_tr not in {"TCP", "UDP"}:
        raise ValidationError("invalid_mieru_transport", f"Mieru transport must be TCP or UDP, got {proto_tr!r}")
    mux = (params.get("multiplexing") or "MULTIPLEXING_LOW").strip().upper()

    core = select_core_engine(
        protocol="mieru",
        security="tls",
        allow_insecure=False,
        transport=proto_tr.lower(),
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )
    canonical_hash = build_canonical_hash(
        {"p": "mieru", "h": host, "pt": port, "u": username, "pw": password, "tr": proto_tr, "mux": mux}
    )
    tag = make_outbound_tag(canonical_hash)
    outbound: dict = {
        "type": "mieru",
        "tag": tag,
        "server": host,
        "server_port": port,
        "transport": proto_tr,
        "username": username,
        "password": password,
        "multiplexing": mux,
    }
    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="mieru",
        remark=remark,
        server_host=host,
        server_port=port,
        transport=proto_tr.lower(),
        security="tls",
        transport_layer=TransportLayer.UDP if proto_tr == "UDP" else TransportLayer.TCP,
        allow_insecure=False,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
    )
    return record, outbound


def parse_ssh_proxy(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    """پارس لینک SSH Tunnel (`ssh://user:pass@host:22?pk=...#remark`) سازگار با sing-box outbound."""
    parsed = urlsplit(raw_uri)
    username = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    params = parse_query_params(parsed.query)
    private_key = params.get("pk") or params.get("private_key") or params.get("key") or ""
    if private_key and "BEGIN " not in private_key:
        try:
            dec = safe_b64decode_text(private_key)
            if "BEGIN " in dec:
                private_key = dec
        except Exception:
            pass
    if not username or (not password and not private_key):
        raise ValidationError("missing_ssh_auth", "SSH URI requires username and password or private_key")

    raw_port = parsed.port if parsed.port is not None else 22
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    remark = clean_remark(parsed.fragment)

    core = select_core_engine(
        protocol="ssh",
        security="tls",
        allow_insecure=False,
        transport="tcp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )
    canonical_hash = build_canonical_hash(
        {
            "p": "ssh",
            "h": host,
            "pt": port,
            "u": username,
            "pw": password,
            "pk": base64.b64encode(private_key.encode("utf-8")).decode("ascii")[:32] if private_key else "",
        }
    )
    tag = make_outbound_tag(canonical_hash)
    outbound: dict = {
        "type": "ssh",
        "tag": tag,
        "server": host,
        "server_port": port,
        "user": username,
    }
    if password:
        outbound["password"] = password
    if private_key:
        outbound["private_key"] = private_key
    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="ssh",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="tcp",
        security="tls",
        transport_layer=TransportLayer.TCP,
        allow_insecure=False,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
    )
    return record, outbound


def parse_amneziawg(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    """
    پارس لینک AmneziaWG (`amneziawg://privKey@host:port?publickey=...&jc=4&jmin=40&jmax=120&s1=0&s2=0&h1=1&h2=2&h3=3&h4=4#remark`):
    - با اعتبارسنجی دقیق کلید ۳۲ بایتی X25519، آدرس CIDR و پارامترهای ضد-DPI AmneziaWG.
    - تزریق خودکار FinalMask UDP noise در Xray-core v26+ برای شبیه‌سازی Junk Packets (`jc`/`jmin`/`jmax`).
    """
    import ipaddress
    from parsers.normalizer import format_endpoint, safe_b64decode

    parsed = urlsplit(raw_uri)
    priv_key = unquote(parsed.username or "").strip()
    if not priv_key:
        raise ValidationError("missing_wg_key", "AmneziaWG private key is empty")
    try:
        if len(safe_b64decode(priv_key)) != 32:
            raise ValidationError("invalid_wg_key", "AmneziaWG privateKey must decode to 32 bytes")
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("invalid_wg_key", f"Malformed Base64 AmneziaWG privateKey: {exc}") from exc

    host, port = validate_host_and_port(parsed.hostname, parsed.port or 2408)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    pub_key = unquote(params.get("publickey") or params.get("peerpublickey") or params.get("pbk") or "").strip()
    if not pub_key:
        raise ValidationError("missing_wg_pubkey", "AmneziaWG peer publicKey is empty")
    try:
        if len(safe_b64decode(pub_key)) != 32:
            raise ValidationError("invalid_wg_pubkey", "AmneziaWG publicKey must decode to 32 bytes")
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("invalid_wg_pubkey", f"Malformed Base64 AmneziaWG publicKey: {exc}") from exc

    addr_raw = params.get("address") or "172.16.0.2/32"
    addresses = [a.strip() for a in addr_raw.split(",") if a.strip()]
    for a in addresses:
        if "/" not in a:
            raise ValidationError("invalid_wg_address", f"Invalid AmneziaWG CIDR address: {a!r}")
        try:
            ipaddress.ip_interface(a)
        except ValueError as exc:
            raise ValidationError("invalid_wg_address", f"Invalid AmneziaWG CIDR address: {a!r}") from exc

    def _p_int(k: str, default: int, lo: int = 0, hi: int = 2_147_483_647) -> int:
        rv = (params.get(k) or "").strip()
        if not rv:
            return default
        try:
            v = int(rv)
        except ValueError as exc:
            raise ValidationError("invalid_awg_param", f"Non-integer AmneziaWG param {k}={rv!r}") from exc
        if not (lo <= v <= hi):
            raise ValidationError("invalid_awg_param", f"AmneziaWG param {k}={v} out of range [{lo}, {hi}]")
        return v

    mtu = _p_int("mtu", 1280, 68, 65535)
    jc = _p_int("jc", 4, 0, 128)
    jmin = _p_int("jmin", 40, 0, 1280)
    jmax = _p_int("jmax", 120, jmin, 1280)
    s1 = _p_int("s1", 0, 0, 1132)
    s2 = _p_int("s2", 0, 0, 1132)
    h1 = _p_int("h1", 1, 1)
    h2 = _p_int("h2", 2, 1)
    h3 = _p_int("h3", 3, 1)
    h4 = _p_int("h4", 4, 1)

    reserved: list[int] = []
    res_raw = (params.get("reserved") or "").strip()
    if res_raw and "," in res_raw:
        parts = [x.strip() for x in res_raw.split(",")]
        if len(parts) == 3 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            reserved = [int(p) for p in parts]

    core = select_core_engine(
        protocol="amneziawg",
        security="none",
        allow_insecure=False,
        transport="udp",
        has_finalmask=(jc > 0),
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )
    canonical_hash = build_canonical_hash(
        {
            "p": "amneziawg",
            "h": host,
            "pt": port,
            "sk": priv_key,
            "pk": pub_key,
            "addr": addresses,
            "mtu": mtu,
            "res": reserved,
            "awg": [jc, jmin, jmax, s1, s2, h1, h2, h3, h4],
        }
    )
    tag = make_outbound_tag(canonical_hash)

    wg_settings: dict = {
        "secretKey": priv_key,
        "address": addresses,
        "peers": [
            {
                "publicKey": pub_key,
                "endpoint": format_endpoint(host, port),
                "allowedIPs": ["0.0.0.0/0", "::/0"],
            }
        ],
        "mtu": mtu,
        "noKernelTun": True,
    }
    if reserved:
        wg_settings["reserved"] = reserved

    outbound: dict = {
        "tag": tag,
        "protocol": "wireguard",
        "settings": wg_settings,
    }
    if jc > 0 and jmax > 0:
        outbound["streamSettings"] = {
            "finalmask": {
                "udp": [
                    {
                        "type": "noise",
                        "settings": {
                            "reset": 0,
                            "noise": [
                                {
                                    "rand": f"{max(8, jmin)}-{max(max(8, jmin), jmax)}",
                                    "delay": "10-20",
                                }
                                for _ in range(min(jc, 5))
                            ],
                        },
                    }
                ]
            }
        }

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="amneziawg",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="udp",
        security="none",
        transport_layer=TransportLayer.UDP,
        allow_insecure=False,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        has_finalmask=(jc > 0),
    )
    return record, outbound
