from __future__ import annotations

from urllib.parse import unquote, urlsplit

from models.schemas import CoreEngine, ProxyRecord
from parsers.normalizer import (
    build_canonical_hash,
    clean_remark,
    make_outbound_tag,
    parse_bool_flag,
    parse_query_params,
    safe_b64decode_text,
)
from parsers.validators import (
    SINGBOX_ALLOWED_SS_PLUGINS,
    SS_PLUGIN_ALIASES,
    ValidationError,
    determine_transport_layer,
    parse_strict_json_object_param,
    select_core_engine,
    validate_host_and_port,
    validate_reality_params,
    validate_ss_2022_password,
    validate_transport_and_security,
)
from parsers.vless_vmess import (
    _normalize_transport_name,
    build_singbox_tls_and_transport,
    build_xray_stream_settings,
)

_VALID_SS_METHODS: frozenset[str] = frozenset(
    {
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "chacha20-poly1305",
        "none",
        "plain",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "aes-128-cfb",
        "aes-256-cfb",
        "rc4-md5",
    }
)


def parse_trojan(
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
        raise ValidationError("missing_password", "Trojan password is empty")

    # رفع BUG-M3: پورت پیش‌فرض ۴۴۳ برای لینک‌های Trojan بدون پورت صریح
    raw_port = parsed.port if parsed.port is not None else 443
    host, port = validate_host_and_port(parsed.hostname, raw_port)
    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    transport = _normalize_transport_name(params.get("type", "tcp"))
    security = (params.get("security") or "tls").lower()
    validate_transport_and_security("trojan", transport, security)
    host_header = params.get("host", "")
    # رفع BUG-C1: استفاده از host_header به‌عنوان SNI در لینک‌های CDN بدون sni= صریح
    sni_raw = params.get("sni") or params.get("peer") or params.get("servername") or ""
    sni = sni_raw or (host_header.split(",")[0].strip() if host_header else "") or host
    fp = params.get("fp") or params.get("fingerprint") or ("chrome" if security in {"tls", "reality"} else "")
    alpn = [a.strip() for a in params.get("alpn", "").split(",") if a.strip()]
    allow_insecure = parse_bool_flag(params.get("allowinsecure") or params.get("insecure"))
    pcs = params.get("pcs") or params.get("pinnedpeercertsha256") or ""
    pbk = params.get("pbk", "")
    sid = params.get("sid", "")
    spx = params.get("spx", "")
    path = params.get("path", "")
    service_name = params.get("servicename", "")
    grpc_mode = params.get("mode", "")
    header_type = params.get("headertype", "")
    xhttp_mode = params.get("mode", "") if transport == "xhttp" else ""
    ech = params.get("ech", "")
    vcn = params.get("vcn") or params.get("verifypeercertbyname") or ""
    pqv = params.get("pqv", "")
    xhttp_extra = params.get("extra", "")
    if transport == "xhttp" and xhttp_extra:
        parse_strict_json_object_param(xhttp_extra, "invalid_xhttp_extra_json", "extra")
    fm_param = params.get("fm", "") or params.get("finalmask", "")
    fm_obj = parse_strict_json_object_param(fm_param, "invalid_finalmask_json", "fm")
    has_finalmask = fm_obj is not None

    if security == "reality":
        validate_reality_params(pbk, sid, transport=transport)

    canonical_hash = build_canonical_hash(
        {
            "p": "trojan",
            "h": host,
            "pt": port,
            "pw": password,
            "tr": transport,
            "sec": security,
            "sni": sni,
            "pbk": pbk,
            "sid": sid,
            "path": path,
            "hh": host_header,
            "sn": service_name,
            "fp": fp,
            "alpn": alpn,
            "pcs": pcs,
            "spx": spx,
            "gm": grpc_mode,
            "ht": header_type,
            "xm": xhttp_mode,
            "ks": params.get("seed", ""),
            "ech": ech,
            "vcn": vcn,
            "pqv": pqv,
            "ex": xhttp_extra,
            "ai": allow_insecure,
            "fm": fm_param,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    core = select_core_engine(
        protocol="trojan",
        security=security,
        allow_insecure=allow_insecure,
        transport=transport,
        has_finalmask=has_finalmask,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    if core == CoreEngine.XRAY:
        stream = build_xray_stream_settings(
            transport=transport,
            security=security,
            host_addr=host,
            sni=sni,
            alpn=alpn,
            fp=fp,
            allow_insecure=allow_insecure,
            pcs=pcs,
            pbk=pbk,
            sid=sid,
            spx=spx,
            path=path,
            host_header=host_header,
            service_name=service_name,
            grpc_mode=grpc_mode,
            header_type=header_type,
            xhttp_mode=xhttp_mode,
            kcp_seed=params.get("seed", ""),
            ech=ech,
            vcn=vcn,
            pqv=pqv,
            xhttp_extra=xhttp_extra,
            finalmask_raw=fm_param,
        )
        outbound: dict = {
            "tag": tag,
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": port, "password": password}]},
            "streamSettings": stream,
        }
    else:
        tls_obj, tr_obj = build_singbox_tls_and_transport(
            transport=transport,
            security=security,
            host_addr=host,
            sni=sni,
            alpn=alpn,
            fp=fp,
            allow_insecure=allow_insecure,
            pbk=pbk,
            sid=sid,
            path=path,
            host_header=host_header,
            service_name=service_name,
            header_type=header_type,
            ech=ech,
        )
        outbound = {
            "type": "trojan",
            "tag": tag,
            "server": host,
            "server_port": port,
            "password": password,
        }
        if tls_obj:
            outbound["tls"] = tls_obj
        if tr_obj:
            outbound["transport"] = tr_obj

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="trojan",
        remark=remark,
        server_host=host,
        server_port=port,
        transport=transport,
        security=security,
        transport_layer=determine_transport_layer("trojan", transport),
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=sni,
        host_header=host_header,
        has_finalmask=has_finalmask,
    )
    return record, outbound


def _decode_ss_userinfo(userinfo: str) -> tuple[str, str]:
    raw = unquote(userinfo).strip()
    if ":" in raw:
        maybe_method, maybe_pw = raw.split(":", 1)
        if maybe_method.lower() in _VALID_SS_METHODS:
            return maybe_method.lower(), maybe_pw

    try:
        decoded = safe_b64decode_text(raw)
        if ":" in decoded:
            method, pw = decoded.split(":", 1)
            return method.strip().lower(), pw.strip()
    except Exception:
        pass

    if ":" in raw:
        method, pw = raw.split(":", 1)
        return method.strip().lower(), pw.strip()

    raise ValidationError("invalid_ss_userinfo", "Cannot parse Shadowsocks method:password")


def parse_shadowsocks(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    body = raw_uri[5:].strip()
    main_part, _, frag_part = body.partition("#")
    remark = clean_remark(frag_part)
    main_part, _, query_part = main_part.partition("?")
    params = parse_query_params(query_part)

    if "@" not in main_part:
        try:
            decoded_full = safe_b64decode_text(main_part.rstrip("/"))
        except Exception as exc:
            raise ValidationError("invalid_ss_base64", f"Failed decoding legacy SS URI: {exc}")
        if "@" not in decoded_full:
            raise ValidationError("invalid_ss_format", "Decoded legacy SS URI missing '@'")
        userinfo, hostport = decoded_full.rsplit("@", 1)
    else:
        userinfo, hostport = main_part.rsplit("@", 1)

    hostport = hostport.rstrip("/")
    method, password = _decode_ss_userinfo(userinfo)
    if not method or not password:
        raise ValidationError("invalid_ss_auth", "Empty Shadowsocks method or password")
    validate_ss_2022_password(method, password)

    parsed_hp = urlsplit(f"ss://{hostport}")
    host, port = validate_host_and_port(parsed_hp.hostname, parsed_hp.port)

    plugin_raw = params.get("plugin", "").strip()
    plugin_name = ""
    plugin_opts = ""
    if plugin_raw:
        if ";" in plugin_raw:
            raw_pname, plugin_opts = plugin_raw.split(";", 1)
        else:
            raw_pname = plugin_raw
        norm_pname = SS_PLUGIN_ALIASES.get(raw_pname.strip().lower(), raw_pname.strip().lower())
        if norm_pname not in SINGBOX_ALLOWED_SS_PLUGINS:
            raise ValidationError(
                "unsupported_ss_plugin",
                f"Unsupported Shadowsocks plugin: {raw_pname!r} (allowed: obfs-local, v2ray-plugin)",
            )
        plugin_name = norm_pname

    preferred_core = select_core_engine(
        protocol="shadowsocks",
        security="none",
        allow_insecure=False,
        transport="tcp",
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
        has_plugin=bool(plugin_name),
    )

    canonical_hash = build_canonical_hash(
        {
            "p": "shadowsocks",
            "h": host,
            "pt": port,
            "m": method,
            "pw": password,
            "pl": plugin_raw,
        }
    )
    tag = make_outbound_tag(canonical_hash)

    if preferred_core == CoreEngine.XRAY:
        outbound: dict = {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": host,
                        "port": port,
                        "method": method,
                        "password": password,
                    }
                ]
            },
            "streamSettings": {"network": "raw", "security": "none"},
        }
    else:
        outbound = {
            "type": "shadowsocks",
            "tag": tag,
            "server": host,
            "server_port": port,
            "method": method,
            "password": password,
        }
        if plugin_name:
            outbound["plugin"] = plugin_name
        if plugin_opts:
            outbound["plugin_opts"] = plugin_opts

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="shadowsocks",
        remark=remark,
        server_host=host,
        server_port=port,
        transport="tcp",
        security="none",
        transport_layer=determine_transport_layer("shadowsocks", "tcp"),
        allow_insecure=False,
        core_engine=preferred_core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni="",
        host_header="",
    )
    return record, outbound
