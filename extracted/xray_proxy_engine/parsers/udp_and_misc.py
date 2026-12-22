from __future__ import annotations

import ipaddress
from urllib.parse import unquote, urlsplit

from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from parsers.normalizer import (
    build_canonical_hash,
    clean_remark,
    format_endpoint,
    make_outbound_tag,
    parse_bool_flag,
    parse_query_params,
    safe_b64decode,
    safe_b64decode_text,
)
from parsers.validators import (
    ALLOWED_HY2_OBFS,
    ALLOWED_TUIC_CC,
    ALLOWED_TUIC_UDP_MODES,
    ValidationError,
    determine_transport_layer,
    parse_strict_json_object_param,
    select_core_engine,
    validate_host_and_port,
)


def _validate_wg_key_32(raw_key: str, category: str, label: str) -> str:
    try:
        decoded = safe_b64decode(raw_key)
    except Exception as exc:
        raise ValidationError(category, f"Malformed Base64 WireGuard {label}") from exc
    if len(decoded) != 32:
        raise ValidationError(category, f"WireGuard {label} must decode to 32 bytes, got {len(decoded)}")
    return raw_key


def _parse_wg_reserved(raw: str) -> list[int]:
    """اعتبارسنجی دقیق ۳ بایت reserved در WireGuard (رفع M-15)."""
    text = (raw or "").strip()
    if not text:
        return []
    if "," in text:
        parts = [p.strip() for p in text.split(",")]
        if len(parts) != 3:
            raise ValidationError("invalid_wg_reserved", f"WireGuard reserved must have exactly 3 bytes, got {len(parts)}")
        vals: list[int] = []
        for p in parts:
            try:
                n = int(p)
            except ValueError as exc:
                raise ValidationError("invalid_wg_reserved", f"Non-numeric WireGuard reserved byte: {p!r}") from exc
            if not (0 <= n <= 255):
                raise ValidationError("invalid_wg_reserved", f"WireGuard reserved byte out of range 0..255: {n}")
            vals.append(n)
        return vals
    try:
        decoded = safe_b64decode(text)
    except Exception as exc:
        raise ValidationError("invalid_wg_reserved", f"Malformed Base64 WireGuard reserved: {text!r}") from exc
    if len(decoded) != 3:
        raise ValidationError("invalid_wg_reserved", f"WireGuard Base64 reserved must decode to 3 bytes, got {len(decoded)}")
    return list(decoded)


def parse_wireguard(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    secret_key = unquote(parsed.username or "").strip()
    if not secret_key:
        raise ValidationError("missing_wg_key", "WireGuard private key is empty")
    _validate_wg_key_32(secret_key, "invalid_wg_key", "privateKey")

    host, port = validate_host_and_port(parsed.hostname, parsed.port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    public_key = unquote(params.get("publickey") or params.get("peerpublickey") or params.get("pbk") or "").strip()
    if not public_key:
        raise ValidationError("missing_wg_pubkey", "WireGuard peer publicKey is empty")
    _validate_wg_key_32(public_key, "invalid_wg_pubkey", "publicKey")

    preshared_key = unquote(params.get("presharedkey") or params.get("psk") or "").strip()
    if preshared_key:
        _validate_wg_key_32(preshared_key, "invalid_wg_psk", "presharedKey")

    addr_raw = params.get("address") or "172.16.0.2/32"
    addresses = [a.strip() for a in addr_raw.split(",") if a.strip()]
    if not addresses:
        raise ValidationError("invalid_wg_address", "WireGuard interface address is empty")
    for a in addresses:
        if "/" not in a:
            raise ValidationError("invalid_wg_address", f"WireGuard address must be CIDR notation (e.g. 172.16.0.2/32), got: {a!r}")
        try:
            ipaddress.ip_interface(a)
        except ValueError as exc:
            raise ValidationError("invalid_wg_address", f"Invalid WireGuard CIDR address: {a!r}") from exc

    mtu_raw = params.get("mtu", "").strip()
    if mtu_raw:
        try:
            mtu = int(mtu_raw)
        except ValueError as exc:
            raise ValidationError("invalid_wg_mtu", f"Non-numeric WireGuard MTU: {mtu_raw!r}") from exc
        if not (68 <= mtu <= 65535):
            raise ValidationError("invalid_wg_mtu", f"WireGuard MTU out of range 68..65535: {mtu}")
    else:
        mtu = 1420
    reserved = _parse_wg_reserved(params.get("reserved", ""))

    canonical_hash = build_canonical_hash(
        {
            "p": "wireguard",
            "h": host,
            "pt": port,
            "sk": secret_key,
            "pk": public_key,
            "psk": preshared_key,
            "addr": addresses,
            "mtu": mtu,
            "res": reserved,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    core = select_core_engine(
        protocol="wireguard",
        security="none",
        allow_insecure=False,
        transport="udp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    if core == CoreEngine.XRAY:
        peer_obj: dict = {
            "publicKey": public_key,
            "endpoint": format_endpoint(host, port),
            "allowedIPs": ["0.0.0.0/0", "::/0"],
        }
        if preshared_key:
            peer_obj["preSharedKey"] = preshared_key

        wg_settings: dict = {
            "secretKey": secret_key,
            "address": addresses,
            "peers": [peer_obj],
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
    else:
        outbound = {
            "type": "wireguard",
            "tag": tag,
            "server": host,
            "server_port": port,
            "local_address": addresses,
            "private_key": secret_key,
            "peer_public_key": public_key,
            "mtu": mtu,
        }
        if preshared_key:
            outbound["pre_shared_key"] = preshared_key
        if reserved:
            outbound["reserved"] = reserved

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="wireguard",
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
    )
    return record, outbound


def parse_hysteria2(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    if parsed.password is not None:
        password = unquote(f"{parsed.username or ''}:{parsed.password}").strip()
    else:
        password = unquote(parsed.username or "").strip()

    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    sni = params.get("sni") or params.get("peer") or host
    allow_insecure = parse_bool_flag(params.get("insecure") or params.get("allowinsecure"))
    obfs_type = params.get("obfs", "").strip().lower()
    obfs_password = unquote(params.get("obfs-password") or params.get("obfs_password") or "")
    if obfs_type not in ALLOWED_HY2_OBFS:
        raise ValidationError(
            "unsupported_hy2_obfs",
            f"Unsupported Hysteria2 obfs '{obfs_type}' (only 'salamander' is supported)",
        )
    if obfs_type == "salamander" and not obfs_password:
        raise ValidationError("invalid_hy2_obfs", "Hysteria2 obfs=salamander requires obfs-password")
    mport = params.get("mport", "")
    hop_interval = (params.get("hop_interval") or params.get("hop-interval") or params.get("mport_interval") or "").strip()
    fm_param = params.get("fm", "") or params.get("finalmask", "")
    fm_obj = parse_strict_json_object_param(fm_param, "invalid_finalmask_json", "fm")
    has_finalmask = fm_obj is not None

    canonical_hash = build_canonical_hash(
        {
            "p": "hysteria2",
            "h": host,
            "pt": port,
            "pw": password,
            "sni": sni,
            "obfs": obfs_type,
            "opw": obfs_password,
            "mp": mport,
            "hi": hop_interval,
            "ai": allow_insecure,
            "fm": fm_param,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    core = select_core_engine(
        protocol="hysteria2",
        security="tls",
        allow_insecure=allow_insecure,
        transport="quic",
        has_finalmask=has_finalmask,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    if core == CoreEngine.SINGBOX:
        outbound: dict = {
            "type": "hysteria2",
            "tag": tag,
            "server": host,
            "server_port": port,
            "password": password,
            "tls": {
                "enabled": True,
                "server_name": sni,
                "insecure": allow_insecure,
            },
        }
        if obfs_type == "salamander" and obfs_password:
            outbound["obfs"] = {"type": "salamander", "password": obfs_password}
        if mport:
            ports_list = [p.strip().replace("-", ":") for p in mport.split(",") if p.strip()]
            if ports_list:
                outbound["server_ports"] = ports_list
                if hop_interval:
                    outbound["hop_interval"] = hop_interval if not hop_interval.isdigit() else f"{hop_interval}s"
    else:
        stream: dict = {
            "network": "hysteria",
            "hysteriaSettings": {
                "version": 2,
                "auth": password,
            },
            "security": "tls",
            "tlsSettings": {
                "serverName": sni,
                "alpn": ["h3"],
            },
        }
        if allow_insecure:
            stream["tlsSettings"]["allowInsecure"] = True
        udp_masks: list[dict] = []
        if obfs_type == "salamander" and obfs_password:
            udp_masks.append({"type": "salamander", "settings": {"password": obfs_password}})
        if fm_obj is not None:
            stream["finalmask"] = dict(fm_obj)
            existing_udp = fm_obj.get("udp")
            if isinstance(existing_udp, list):
                udp_masks.extend(existing_udp)
        if mport:
            # udphop طبق الزام Xray-core v26 بعد از salamander/noise قرار می‌گیرد
            if not any(isinstance(m, dict) and m.get("type") == "udphop" for m in udp_masks):
                uh_s: dict = {"port": mport}
                if hop_interval:
                    uh_s["interval"] = hop_interval
                udp_masks.append({"type": "udphop", "settings": uh_s})
        if udp_masks:
            fm_block = stream.setdefault("finalmask", {})
            fm_block["udp"] = udp_masks
        outbound = {
            "tag": tag,
            "protocol": "hysteria",
            "settings": {"version": 2, "address": host, "port": port},
            "streamSettings": stream,
        }

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="hysteria2",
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
        has_finalmask=has_finalmask,
    )
    return record, outbound


def parse_tuic(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    uuid = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    if not uuid:
        raise ValidationError("missing_tuic_uuid", "TUIC UUID is empty")

    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    sni = params.get("sni") or host
    alpn = [a.strip() for a in params.get("alpn", "h3").split(",") if a.strip()]
    allow_insecure = parse_bool_flag(params.get("allow_insecure") or params.get("allowinsecure") or params.get("insecure"))
    cc = (params.get("congestion_control") or "bbr").strip().lower()
    if cc not in ALLOWED_TUIC_CC:
        raise ValidationError("invalid_tuic_param", f"Unsupported TUIC congestion_control: {cc!r}")
    udp_mode = (params.get("udp_relay_mode") or "native").strip().lower()
    if udp_mode not in ALLOWED_TUIC_UDP_MODES:
        raise ValidationError("invalid_tuic_param", f"Unsupported TUIC udp_relay_mode: {udp_mode!r}")
    zero_rtt = parse_bool_flag(params.get("reduce_rtt") or params.get("zero_rtt"))

    core = select_core_engine(
        protocol="tuic",
        security="tls",
        allow_insecure=allow_insecure,
        transport="quic",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    canonical_hash = build_canonical_hash(
        {
            "p": "tuic",
            "h": host,
            "pt": port,
            "u": uuid,
            "pw": password,
            "sni": sni,
            "cc": cc,
            "um": udp_mode,
            "alpn": alpn,
            "zrtt": zero_rtt,
            "ai": allow_insecure,
        }
    )
    tag = make_outbound_tag(canonical_hash)

    outbound: dict = {
        "type": "tuic",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "password": password,
        "congestion_control": cc,
        "udp_relay_mode": udp_mode,
        "zero_rtt_handshake": zero_rtt,
        "tls": {
            "enabled": True,
            "server_name": sni,
            "alpn": alpn,
            "insecure": allow_insecure,
        },
    }

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="tuic",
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


def parse_anytls(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    if parsed.password is not None:
        password = unquote(f"{parsed.username or ''}:{parsed.password}").strip()
    else:
        password = unquote(parsed.username or "").strip()

    if not password:
        raise ValidationError("missing_anytls_password", "AnyTLS password is empty")

    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    sni = params.get("sni") or host
    allow_insecure = parse_bool_flag(params.get("insecure") or params.get("allowinsecure"))
    fp = params.get("fp") or "chrome"
    alpn = [a.strip() for a in params.get("alpn", "").split(",") if a.strip()]

    core = select_core_engine(
        protocol="anytls",
        security="tls",
        allow_insecure=allow_insecure,
        transport="tcp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    canonical_hash = build_canonical_hash(
        {
            "p": "anytls",
            "h": host,
            "pt": port,
            "pw": password,
            "sni": sni,
            "fp": fp,
            "alpn": alpn,
            "ai": allow_insecure,
        }
    )
    tag = make_outbound_tag(canonical_hash)

    tls_cfg: dict = {
        "enabled": True,
        "server_name": sni,
        "insecure": allow_insecure,
    }
    if fp:
        tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
    if alpn:
        tls_cfg["alpn"] = alpn

    outbound: dict = {
        "type": "anytls",
        "tag": tag,
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls_cfg,
    }
    pad_raw = (params.get("padding_scheme") or params.get("padding") or "").strip()
    if pad_raw:
        pad_lines = [ln.strip() for ln in pad_raw.replace(";", "\n").splitlines() if ln.strip()]
        if pad_lines:
            outbound["padding_scheme"] = pad_lines

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="anytls",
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


def parse_naive(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    scheme = parsed.scheme.lower()
    is_quic = "quic" in scheme

    username = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    sni = params.get("sni") or host
    allow_insecure = parse_bool_flag(params.get("insecure") or params.get("allowinsecure"))
    transport = "quic" if is_quic else "tcp"

    core = select_core_engine(
        protocol="naive",
        security="tls",
        allow_insecure=allow_insecure,
        transport=transport,
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    canonical_hash = build_canonical_hash(
        {
            "p": "naive",
            "h": host,
            "pt": port,
            "u": username,
            "pw": password,
            "tr": transport,
            "sni": sni,
            "ai": allow_insecure,
        }
    )
    tag = make_outbound_tag(canonical_hash)

    outbound: dict = {
        "type": "naive",
        "tag": tag,
        "server": host,
        "server_port": port,
        "username": username,
        "password": password,
        "tls": {
            "enabled": True,
            "server_name": sni,
            "insecure": allow_insecure,
        },
    }
    if is_quic:
        outbound["quic"] = True

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="naive",
        remark=remark,
        server_host=host,
        server_port=port,
        transport=transport,
        security="tls",
        transport_layer=TransportLayer.UDP if is_quic else TransportLayer.TCP,
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=sni,
    )
    return record, outbound


def parse_socks(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    scheme = parsed.scheme.lower()
    version = "4" if scheme == "socks4" else "5"
    remark = clean_remark(parsed.fragment)

    username = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    if username and not password and "@" in raw_uri:
        try:
            decoded = safe_b64decode_text(username)
            if ":" in decoded and decoded.isprintable():
                username, password = decoded.split(":", 1)
        except Exception:
            pass

    raw_port = parsed.port if parsed.port is not None else 1080
    host, port = validate_host_and_port(parsed.hostname, raw_port)

    canonical_hash = build_canonical_hash(
        {
            "p": "socks",
            "v": version,
            "h": host,
            "pt": port,
            "u": username,
            "pw": password,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    # رفع M-16: Xray فقط SOCKS5 را پشتیبانی می‌کند؛ SOCKS4 باید به sing-box هدایت یا در نبود آن رد شود
    core = select_core_engine(
        protocol=("socks4" if version == "4" else "socks5"),
        security="none",
        allow_insecure=False,
        transport="tcp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    if core == CoreEngine.XRAY:
        server_obj: dict = {"address": host, "port": port}
        if username or password:
            server_obj["users"] = [{"user": username, "pass": password}]
        outbound: dict = {
            "tag": tag,
            "protocol": "socks",
            "settings": {"servers": [server_obj]},
        }
    else:
        outbound = {
            "type": "socks",
            "tag": tag,
            "server": host,
            "server_port": port,
            "version": version,
        }
        if username:
            outbound["username"] = username
        if password:
            outbound["password"] = password

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="socks",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="tcp",
        security="none",
        transport_layer=determine_transport_layer("socks", "tcp"),
        allow_insecure=False,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
    )
    return record, outbound


def parse_http_proxy(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    from utils.sub_fetcher import is_likely_subscription_url

    if is_likely_subscription_url(raw_uri):
        raise ValidationError(
            "subscription_url_not_proxy",
            "HTTP/HTTPS URL has path/query typical of a subscription link, not a proxy (use --fetch-subs to expand)",
        )
    parsed = urlsplit(raw_uri)
    scheme = parsed.scheme.lower()
    is_https = scheme == "https"
    remark = clean_remark(parsed.fragment)

    username = unquote(parsed.username or "").strip()
    password = unquote(parsed.password or "").strip()
    raw_port = parsed.port if parsed.port is not None else (443 if is_https else 8080)
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    sni = params.get("sni") or host
    allow_insecure = parse_bool_flag(params.get("insecure") or params.get("allowinsecure"))
    security = "tls" if is_https else "none"

    canonical_hash = build_canonical_hash(
        {
            "p": "http",
            "sec": security,
            "h": host,
            "pt": port,
            "u": username,
            "pw": password,
            "sni": sni if is_https else "",
            "ai": allow_insecure if is_https else False,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    core = select_core_engine(
        protocol="http",
        security=security,
        allow_insecure=allow_insecure,
        transport="tcp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    if core == CoreEngine.XRAY:
        server_obj: dict = {"address": host, "port": port}
        if username or password:
            server_obj["users"] = [{"user": username, "pass": password}]
        outbound: dict = {
            "tag": tag,
            "protocol": "http",
            "settings": {"servers": [server_obj]},
        }
        if is_https:
            tls_cfg: dict = {"serverName": sni, "fingerprint": "chrome"}
            if allow_insecure:
                tls_cfg["allowInsecure"] = True
            outbound["streamSettings"] = {
                "network": "raw",
                "security": "tls",
                "tlsSettings": tls_cfg,
            }
    else:
        outbound = {
            "type": "http",
            "tag": tag,
            "server": host,
            "server_port": port,
        }
        if username:
            outbound["username"] = username
        if password:
            outbound["password"] = password
        if is_https:
            outbound["tls"] = {"enabled": True, "server_name": sni, "insecure": allow_insecure}

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="https" if is_https else "http",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="tcp",
        security=security,
        transport_layer=TransportLayer.TCP,
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=sni if is_https else "",
    )
    return record, outbound
