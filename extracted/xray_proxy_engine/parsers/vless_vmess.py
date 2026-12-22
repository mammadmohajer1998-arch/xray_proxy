from __future__ import annotations

from urllib.parse import unquote, urlsplit

from utils import json_compat as orjson

from models.schemas import CoreEngine, ProxyRecord
from parsers.normalizer import (
    build_canonical_hash,
    clean_remark,
    make_outbound_tag,
    parse_bool_flag,
    parse_int_safe,
    parse_query_params,
    safe_b64decode_text,
)
from parsers.validators import (
    ALLOWED_VMESS_CIPHERS,
    ValidationError,
    determine_transport_layer,
    parse_strict_json_object_param,
    select_core_engine,
    validate_host_and_port,
    validate_reality_params,
    validate_transport_and_security,
    validate_vless_flow,
)


def _normalize_transport_name(net: str) -> str:
    n = (net or "tcp").strip().lower()
    mapping = {
        "raw": "tcp",
        "tcp": "tcp",
        "ws": "ws",
        "websocket": "ws",
        "grpc": "grpc",
        "xhttp": "xhttp",
        "splithttp": "xhttp",
        "httpupgrade": "httpupgrade",
        "h2": "http",
        "http": "http",
        "kcp": "kcp",
        "mkcp": "kcp",
        "quic": "quic",
    }
    return mapping.get(n, n)


def _try_parse_json_param(raw: str) -> dict | None:
    if not raw:
        return None
    text = unquote(raw).strip()
    if not text:
        return None
    try:
        obj = orjson.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def build_xray_stream_settings(
    *,
    transport: str,
    security: str,
    host_addr: str,
    sni: str,
    alpn: list[str],
    fp: str,
    allow_insecure: bool,
    pcs: str,
    pbk: str,
    sid: str,
    spx: str,
    path: str,
    host_header: str,
    service_name: str,
    grpc_mode: str,
    header_type: str,
    xhttp_mode: str,
    kcp_seed: str,
    ech: str = "",
    vcn: str = "",
    pqv: str = "",
    xhttp_extra: str = "",
    finalmask_raw: str = "",
) -> dict:
    """ساخت دقیق streamSettings مطابق استاندارد Xray-core v26+ و XTLS/libXray 2026."""
    xray_net = "raw" if transport == "tcp" else transport
    stream: dict = {
        "network": xray_net,
        "security": security,
    }

    if security == "tls":
        tls_cfg: dict = {
            "serverName": sni or host_addr,
            "fingerprint": fp or "chrome",
        }
        if alpn:
            tls_cfg["alpn"] = alpn
        if pcs:
            tls_cfg["pinnedPeerCertSha256"] = pcs
        elif allow_insecure:
            tls_cfg["allowInsecure"] = True
        if ech:
            tls_cfg["echConfigList"] = ech
        if vcn:
            tls_cfg["verifyPeerCertByName"] = vcn
        stream["tlsSettings"] = tls_cfg

    elif security == "reality":
        reality_cfg: dict = {
            "show": False,
            "fingerprint": fp or "chrome",
            "serverName": sni or host_addr,
            "publicKey": pbk,
            "shortId": sid,
        }
        if spx:
            reality_cfg["spiderX"] = spx
        if pqv:
            reality_cfg["mldsa65Verify"] = pqv
        stream["realitySettings"] = reality_cfg

    if transport == "tcp":
        if header_type == "http":
            req_headers: dict = {}
            if host_header:
                req_headers["Host"] = [h.strip() for h in host_header.split(",") if h.strip()]
            stream["rawSettings"] = {
                "header": {
                    "type": "http",
                    "request": {
                        "path": [path or "/"],
                        "headers": req_headers,
                    },
                }
            }
    elif transport == "ws":
        ws_cfg: dict = {"path": path or "/"}
        if host_header:
            ws_cfg["host"] = host_header
        stream["wsSettings"] = ws_cfg
    elif transport == "httpupgrade":
        hu_cfg: dict = {"path": path or "/"}
        if host_header:
            hu_cfg["host"] = host_header
        stream["httpupgradeSettings"] = hu_cfg
    elif transport == "xhttp":
        xhttp_cfg: dict = {"path": path or "/"}
        if host_header:
            xhttp_cfg["host"] = host_header
        if xhttp_mode:
            xhttp_cfg["mode"] = xhttp_mode
        extra_obj = _try_parse_json_param(xhttp_extra)
        if isinstance(extra_obj, dict):
            xhttp_cfg["extra"] = extra_obj
        stream["xhttpSettings"] = xhttp_cfg
    elif transport == "grpc":
        grpc_cfg: dict = {"serviceName": service_name or path.lstrip("/")}
        if grpc_mode == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif transport == "kcp":
        kcp_cfg: dict = {"header": {"type": header_type or "none"}}
        if kcp_seed:
            kcp_cfg["seed"] = kcp_seed
        stream["kcpSettings"] = kcp_cfg
        # نگاشت سازگار با Xray-core v26 (جلوگیری از نادیده گرفته شدن بی‌صدای headerType/seed در mKCP)
        if (header_type and header_type != "none") or kcp_seed:
            legacy_settings: dict = {}
            if header_type and header_type != "none":
                legacy_settings["header"] = {"type": header_type}
            if kcp_seed:
                legacy_settings["seed"] = kcp_seed
            fm_block = stream.setdefault("finalmask", {})
            udp_masks = fm_block.setdefault("udp", [])
            udp_masks.append({"type": "mkcp-legacy", "settings": legacy_settings})

    # تزریق واقعی FinalMask (fm=) مطابق استاندارد Xray-core v26+ (ادغام ایمن با mkcp-legacy | رفع BUG-M1)
    if finalmask_raw:
        fm_obj = _try_parse_json_param(finalmask_raw)
        if fm_obj is not None:
            existing_fm = stream.get("finalmask")
            if isinstance(existing_fm, dict) and existing_fm:
                merged_fm = dict(fm_obj)
                for k_dir in ("tcp", "udp"):
                    ex_list = existing_fm.get(k_dir)
                    if isinstance(ex_list, list) and ex_list:
                        new_list = list(merged_fm.get(k_dir) or []) if isinstance(merged_fm.get(k_dir), list) else []
                        for item in ex_list:
                            if item not in new_list:
                                new_list.append(item)
                        merged_fm[k_dir] = new_list
                stream["finalmask"] = merged_fm
            else:
                stream["finalmask"] = fm_obj

    return stream


def build_singbox_tls_and_transport(
    *,
    transport: str,
    security: str,
    host_addr: str,
    sni: str,
    alpn: list[str],
    fp: str,
    allow_insecure: bool,
    pbk: str,
    sid: str,
    path: str,
    host_header: str,
    service_name: str,
    header_type: str,
    ech: str = "",
) -> tuple[dict | None, dict | None]:
    """ساخت دقیق tls و transport مطابق اسکیمای سخت‌گیرانه sing-box 1.13–1.14+."""
    tls_obj: dict | None = None
    if security in {"tls", "reality"}:
        tls_obj = {
            "enabled": True,
            "server_name": sni or host_addr,
            "insecure": bool(allow_insecure) if security == "tls" else False,
        }
        if alpn and security == "tls":
            tls_obj["alpn"] = alpn
        if fp:
            tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
        if ech and security == "tls":
            tls_obj["ech"] = {"enabled": True, "config": [ech]}
        if security == "reality":
            tls_obj["reality"] = {
                "enabled": True,
                "public_key": pbk,
                "short_id": sid,
            }

    tr_obj: dict | None = None
    if transport == "ws":
        tr_obj = {"type": "ws", "path": path or "/"}
        if host_header:
            tr_obj["headers"] = {"Host": host_header}
    elif transport == "grpc":
        tr_obj = {"type": "grpc", "service_name": service_name or path.lstrip("/")}
    elif transport == "httpupgrade":
        tr_obj = {"type": "httpupgrade", "path": path or "/"}
        if host_header:
            tr_obj["host"] = host_header
    elif transport == "http" or (transport == "tcp" and header_type == "http"):
        tr_obj = {"type": "http", "path": path or "/"}
        if host_header:
            tr_obj["host"] = [h.strip() for h in host_header.split(",") if h.strip()]

    return tls_obj, tr_obj


def parse_vless(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    parsed = urlsplit(raw_uri)
    uuid = unquote(parsed.username or "").strip()
    if not uuid:
        raise ValidationError("missing_uuid", "VLESS UUID is empty")

    params = parse_query_params(parsed.query)
    remark = clean_remark(parsed.fragment)

    transport = _normalize_transport_name(params.get("type", "tcp"))
    security = (params.get("security") or "none").lower()
    if security == "xtls":
        security = "tls"
    validate_transport_and_security("vless", transport, security)

    # رفع BUG-M3: پشتیبانی از پورت پیش‌فرض هنگام حذف صریح پورت در لینک استاندارد
    raw_port = parsed.port if parsed.port is not None else (443 if security in {"tls", "reality"} else 80)
    host, port = validate_host_and_port(parsed.hostname, raw_port)

    encryption = params.get("encryption") or "none"
    flow = params.get("flow", "")
    sni_raw = params.get("sni") or params.get("servername") or params.get("peer") or ""
    fp = params.get("fp") or params.get("fingerprint") or ("chrome" if security in {"tls", "reality"} else "")
    alpn = [a.strip() for a in params.get("alpn", "").split(",") if a.strip()]
    allow_insecure = parse_bool_flag(params.get("allowinsecure") or params.get("insecure"))
    pcs = params.get("pcs") or params.get("pinnedpeercertsha256") or ""
    ech = params.get("ech", "")
    vcn = params.get("vcn") or params.get("verifypeercertbyname") or ""
    pqv = params.get("pqv", "")
    pbk = params.get("pbk", "")
    sid = params.get("sid", "")
    spx = params.get("spx", "")
    path = params.get("path", "")
    host_header = params.get("host", "")
    # رفع BUG-C1 و BUG-M2: استفاده از host_header به‌عنوان SNI در لینک‌های CDN بدون sni= صریح
    effective_sni = sni_raw or (host_header.split(",")[0].strip() if host_header else "") or host
    service_name = params.get("servicename", "")
    grpc_mode = params.get("mode", "")
    header_type = params.get("headertype", "")
    xhttp_mode = params.get("mode", "") if transport == "xhttp" else ""
    xhttp_extra = params.get("extra", "")
    if transport == "xhttp" and xhttp_extra:
        parse_strict_json_object_param(xhttp_extra, "invalid_xhttp_extra_json", "extra")
    if transport == "xhttp":
        flat_xhttp: dict = {}
        if params.get("xpaddingbytes"):
            flat_xhttp["xPaddingBytes"] = params["xpaddingbytes"]
        if params.get("scmaxeachpostbytes"):
            flat_xhttp["scMaxEachPostBytes"] = params["scmaxeachpostbytes"]
        if params.get("nogrpcheader"):
            flat_xhttp["noGRPCHeader"] = parse_bool_flag(params["nogrpcheader"])
        dl_json_raw = params.get("downloadsettings", "")
        if dl_json_raw:
            dl_obj = parse_strict_json_object_param(dl_json_raw, "invalid_xhttp_extra_json", "downloadSettings")
            if dl_obj is not None:
                flat_xhttp["downloadSettings"] = dl_obj
        elif params.get("dl_addr"):
            dl_addr_h, dl_addr_p = validate_host_and_port(params["dl_addr"], params.get("dl_port") or port)
            dl_sec = (params.get("dl_security") or security or "tls").strip().lower()
            dl_sni = (params.get("dl_sni") or effective_sni or dl_addr_h).strip()
            dl_obj_flat: dict = {
                "address": dl_addr_h,
                "port": dl_addr_p,
                "network": "xhttp",
                "security": dl_sec,
                "xhttpSettings": {"path": params.get("dl_path") or path or "/", "mode": params.get("dl_mode") or xhttp_mode or "auto"},
            }
            if dl_sec == "tls":
                dl_obj_flat["tlsSettings"] = {"serverName": dl_sni}
            flat_xhttp["downloadSettings"] = dl_obj_flat
        if flat_xhttp:
            base_ex = _try_parse_json_param(xhttp_extra) or {}
            base_ex.update(flat_xhttp)
            xhttp_extra = orjson.dumps(base_ex).decode("utf-8")
    kcp_seed = params.get("seed", "")
    fm_param = params.get("fm", "") or params.get("finalmask", "")
    fm_obj = parse_strict_json_object_param(fm_param, "invalid_finalmask_json", "fm")
    has_finalmask = fm_obj is not None

    if security == "reality":
        validate_reality_params(pbk, sid, transport=transport)
    if flow:
        validate_vless_flow(flow, security, transport)

    canonical_hash = build_canonical_hash(
        {
            "p": "vless",
            "h": host,
            "pt": port,
            "u": uuid,
            "enc": encryption,
            "fl": flow,
            "tr": transport,
            "sec": security,
            "sni": effective_sni,
            "pbk": pbk,
            "sid": sid,
            "pqv": pqv,
            "ech": ech,
            "vcn": vcn,
            "path": path,
            "hh": host_header,
            "sn": service_name,
            "ht": header_type,
            "fp": fp,
            "alpn": alpn,
            "pcs": pcs,
            "spx": spx,
            "gm": grpc_mode,
            "xm": xhttp_mode,
            "ks": kcp_seed,
            "ex": xhttp_extra,
            "ai": allow_insecure,
            "fm": fm_param,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    core = select_core_engine(
        protocol="vless",
        security=security,
        allow_insecure=allow_insecure,
        transport=transport,
        has_finalmask=has_finalmask,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
        encryption=encryption,
    )

    if core == CoreEngine.XRAY:
        user_obj: dict = {"id": uuid, "encryption": encryption}
        if flow:
            user_obj["flow"] = flow
        stream = build_xray_stream_settings(
            transport=transport,
            security=security,
            host_addr=host,
            sni=effective_sni,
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
            kcp_seed=kcp_seed,
            ech=ech,
            vcn=vcn,
            pqv=pqv,
            xhttp_extra=xhttp_extra,
            finalmask_raw=fm_param,
        )
        outbound: dict = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
            "streamSettings": stream,
        }
    else:
        tls_obj, tr_obj = build_singbox_tls_and_transport(
            transport=transport,
            security=security,
            host_addr=host,
            sni=effective_sni,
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
            "type": "vless",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": uuid,
        }
        if flow:
            outbound["flow"] = flow
        if tls_obj:
            outbound["tls"] = tls_obj
        if tr_obj:
            outbound["transport"] = tr_obj

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="vless",
        remark=remark,
        server_host=host,
        server_port=port,
        transport=transport,
        security=security,
        transport_layer=determine_transport_layer("vless", transport),
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=effective_sni,
        host_header=host_header,
        has_finalmask=has_finalmask,
    )
    return record, outbound


def parse_vmess(
    raw_uri: str,
    json_filename: str,
    enable_dual_core: bool = True,
    force_core: CoreEngine | None = None,
) -> tuple[ProxyRecord, dict]:
    body = raw_uri[8:].strip()
    if not body:
        raise ValidationError("empty_vmess", "Empty VMess payload")

    if "@" not in body or body.startswith("ey"):
        b64_part, _, frag_part = body.partition("#")
        try:
            decoded_str = safe_b64decode_text(b64_part)
            data = orjson.loads(decoded_str)
            if not isinstance(data, dict):
                raise ValidationError("invalid_vmess_json", "VMess JSON payload is not an object")
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError("invalid_vmess_json", f"Failed to decode VMess Base64 JSON: {exc}")

        host, port = validate_host_and_port(str(data.get("add", "")), data.get("port"))
        uuid = str(data.get("id", "")).strip()
        if not uuid:
            raise ValidationError("missing_uuid", "VMess id/UUID is empty")

        alter_id = parse_int_safe(data.get("aid"), 0)
        if alter_id < 0 or alter_id > 65535:
            raise ValidationError("invalid_vmess_aid", f"Invalid VMess alterId: {alter_id}")
        cipher = str(data.get("scy") or data.get("security") or "auto").strip().lower() or "auto"
        if cipher not in ALLOWED_VMESS_CIPHERS:
            raise ValidationError("invalid_vmess_cipher", f"Unsupported VMess cipher: {cipher}")
        transport = _normalize_transport_name(str(data.get("net") or "tcp"))
        tls_raw = str(data.get("tls") or "").strip().lower()
        if tls_raw in {"", "none", "0", "false"}:
            security = "none"
        elif tls_raw in {"tls", "1", "true"}:
            security = "tls"
        else:
            security = tls_raw
        validate_transport_and_security("vmess", transport, security)
        sni = str(data.get("sni") or "").strip()
        host_header = str(data.get("host") or "").strip()
        path = str(data.get("path") or "").strip()
        header_type = str(data.get("type") or "").strip().lower()
        fp = str(data.get("fp") or "").strip() or ("chrome" if security == "tls" else "")
        alpn_raw = str(data.get("alpn") or "").strip()
        alpn = [a.strip() for a in alpn_raw.split(",") if a.strip()]
        allow_insecure = parse_bool_flag(data.get("allowInsecure") or data.get("insecure") or data.get("skip-cert-verify"))
        remark = clean_remark(str(data.get("ps") or frag_part or ""))
        service_name = path if transport == "grpc" else ""
        grpc_mode = header_type if transport == "grpc" else ""
        xhttp_mode = header_type if transport == "xhttp" else ""
    else:
        parsed = urlsplit(raw_uri)
        uuid = unquote(parsed.username or "").strip()
        if not uuid:
            raise ValidationError("missing_uuid", "VMess URI UUID is empty")
        params = parse_query_params(parsed.query)
        remark = clean_remark(parsed.fragment)
        alter_id = parse_int_safe(params.get("aid"), 0)
        if alter_id < 0 or alter_id > 65535:
            raise ValidationError("invalid_vmess_aid", f"Invalid VMess alterId: {alter_id}")
        cipher = (params.get("encryption") or params.get("scy") or "auto").strip().lower() or "auto"
        if cipher not in ALLOWED_VMESS_CIPHERS:
            raise ValidationError("invalid_vmess_cipher", f"Unsupported VMess cipher: {cipher}")
        transport = _normalize_transport_name(params.get("type", "tcp"))
        sec_raw = (params.get("security") or "none").strip().lower()
        security = "none" if sec_raw in {"", "none"} else sec_raw
        validate_transport_and_security("vmess", transport, security)
        raw_port = parsed.port if parsed.port is not None else (443 if security == "tls" else 80)
        host, port = validate_host_and_port(parsed.hostname, raw_port)
        sni = params.get("sni") or params.get("servername") or params.get("peer") or ""
        host_header = params.get("host", "")
        path = params.get("path", "")
        header_type = params.get("headertype", "")
        fp = params.get("fp", "") or ("chrome" if security == "tls" else "")
        alpn = [a.strip() for a in params.get("alpn", "").split(",") if a.strip()]
        allow_insecure = parse_bool_flag(params.get("allowinsecure") or params.get("insecure"))
        service_name = params.get("servicename", "")
        # رفع BUG-M1: استخراج صحیح mode=multi برای gRPC در فرمت URI
        grpc_mode = params.get("mode", "") if transport == "grpc" else header_type
        xhttp_mode = params.get("mode", "") if transport == "xhttp" else ""

    effective_sni = sni or (host_header.split(",")[0].strip() if host_header else "") or host

    canonical_hash = build_canonical_hash(
        {
            "p": "vmess",
            "h": host,
            "pt": port,
            "u": uuid,
            "aid": alter_id,
            "c": cipher,
            "tr": transport,
            "sec": security,
            "sni": effective_sni,
            "path": path,
            "hh": host_header,
            "ht": header_type,
            "fp": fp,
            "alpn": alpn,
            "sn": service_name,
            "gm": grpc_mode,
            "xm": xhttp_mode,
            "ai": allow_insecure,
        }
    )
    tag = make_outbound_tag(canonical_hash)
    core = select_core_engine(
        protocol="vmess",
        security=security,
        allow_insecure=allow_insecure,
        transport=transport,
        has_finalmask=False,
        enable_dual_core=enable_dual_core,
        force_core=force_core,
    )

    if core == CoreEngine.XRAY:
        stream = build_xray_stream_settings(
            transport=transport,
            security=security,
            host_addr=host,
            sni=effective_sni,
            alpn=alpn,
            fp=fp,
            allow_insecure=allow_insecure,
            pcs="",
            pbk="",
            sid="",
            spx="",
            path=path,
            host_header=host_header,
            service_name=service_name,
            grpc_mode=grpc_mode,
            header_type=header_type,
            xhttp_mode=xhttp_mode,
            kcp_seed=path if transport == "kcp" else "",
        )
        outbound: dict = {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": host,
                        "port": port,
                        "users": [{"id": uuid, "alterId": alter_id, "security": cipher}],
                    }
                ]
            },
            "streamSettings": stream,
        }
    else:
        tls_obj, tr_obj = build_singbox_tls_and_transport(
            transport=transport,
            security=security,
            host_addr=host,
            sni=effective_sni,
            alpn=alpn,
            fp=fp,
            allow_insecure=allow_insecure,
            pbk="",
            sid="",
            path=path,
            host_header=host_header,
            service_name=service_name,
            header_type=header_type,
        )
        outbound = {
            "type": "vmess",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "security": cipher,
            "alter_id": alter_id,
        }
        if tls_obj:
            outbound["tls"] = tls_obj
        if tr_obj:
            outbound["transport"] = tr_obj

    record = ProxyRecord(
        canonical_hash=canonical_hash,
        raw_uri=raw_uri,
        protocol="vmess",
        remark=remark,
        server_host=host,
        server_port=port,
        transport=transport,
        security=security,
        transport_layer=determine_transport_layer("vmess", transport),
        allow_insecure=allow_insecure,
        core_engine=core,
        outbound_tag=tag,
        json_filename=json_filename,
        sni=effective_sni,
        host_header=host_header,
    )
    return record, outbound
