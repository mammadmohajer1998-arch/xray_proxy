from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from functools import lru_cache

from utils import json_compat as orjson

from config import AppConfig
from models.schemas import CoreEngine, ProxyRecord, TransportLayer
from parsers.normalizer import format_endpoint
from utils.upstream import (
    UPSTREAM_OUTBOUND_TAG,
    UpstreamProxy,
    build_singbox_upstream_outbound,
    build_xray_upstream_outbound,
)

# ماسک‌های انتهایی UDP که طبق الزام Xray-core v26 باید بعد از noise قرار بگیرند
_UDP_TAIL_MASK_TYPES = frozenset({"udphop", "xicmp", "xdns"})
_RAW_OUTBOUNDS_SENTINEL = b'"__XRAY_RAW_OUTBOUNDS_SLOT__"'


def _is_ip_literal(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _insert_udp_noise_safely(stream: dict, noise_mask: dict) -> None:
    """درج ماسک UDP noise پیش از udphop/xicmp در streamSettings.finalmask.udp."""
    fm = stream.setdefault("finalmask", {})
    udp_list = fm.setdefault("udp", [])
    if not isinstance(udp_list, list):
        udp_list = []
        fm["udp"] = udp_list
    if any(isinstance(m, dict) and m.get("type") == "noise" for m in udp_list):
        return
    insert_at = len(udp_list)
    for i, m in enumerate(udp_list):
        if isinstance(m, dict) and str(m.get("type", "")).lower() in _UDP_TAIL_MASK_TYPES:
            insert_at = i
            break
    udp_list.insert(insert_at, orjson.loads(orjson.dumps(noise_mask)))


def _insert_tcp_fragment_safely(stream: dict, frag_mask: dict) -> None:
    """درج ماسک TCP fragment در streamSettings.finalmask.tcp (بدون تکرار)."""
    fm = stream.setdefault("finalmask", {})
    tcp_list = fm.setdefault("tcp", [])
    if not isinstance(tcp_list, list):
        tcp_list = []
        fm["tcp"] = tcp_list
    if any(isinstance(m, dict) and m.get("type") == "fragment" for m in tcp_list):
        return
    tcp_list.insert(0, orjson.loads(orjson.dumps(frag_mask)))


def _prepare_xray_outbound(
    ob: dict,
    record: ProxyRecord,
    *,
    orig_host: str,
    target_ip: str,
    target_port: int,
    needs_addr_rewrite: bool,
    pinned_cert_sha256: str | None,
    upstream_tag: str | None,
    finalmask_tcp: dict | None,
    finalmask_udp: dict | None,
    utls_fp_override: str | None,
    tcp_nodelay: bool,
    alpn_override: str | None,
) -> dict:
    """اعمال تغییرات زمان اجرا روی Outbound مخصوص Xray-core."""
    if needs_addr_rewrite:
        settings = ob.get("settings")
        if isinstance(settings, dict):
            if "vnext" in settings and isinstance(settings["vnext"], list):
                for item in settings["vnext"]:
                    if isinstance(item, dict) and "address" in item:
                        item["address"] = target_ip
                        if target_port:
                            item["port"] = target_port
            elif "servers" in settings and isinstance(settings["servers"], list):
                for item in settings["servers"]:
                    if isinstance(item, dict) and "address" in item:
                        item["address"] = target_ip
                        if target_port:
                            item["port"] = target_port
            elif "address" in settings:
                settings["address"] = target_ip
                if target_port and "port" in settings:
                    settings["port"] = target_port
            elif "peers" in settings and isinstance(settings["peers"], list):
                for peer in settings["peers"]:
                    if isinstance(peer, dict) and "endpoint" in peer:
                        peer["endpoint"] = format_endpoint(target_ip, target_port)

        stream = ob.get("streamSettings")
        if isinstance(stream, dict):
            sec = stream.get("security")
            if sec == "tls":
                tls_cfg = stream.setdefault("tlsSettings", {})
                if not tls_cfg.get("serverName"):
                    tls_cfg["serverName"] = record.sni or orig_host
            elif sec == "reality":
                rel_cfg = stream.setdefault("realitySettings", {})
                if not rel_cfg.get("serverName"):
                    rel_cfg["serverName"] = record.sni or orig_host

            net = stream.get("network", "")
            host_key_map = {"ws": "wsSettings", "httpupgrade": "httpupgradeSettings", "xhttp": "xhttpSettings"}
            if net in host_key_map:
                net_cfg = stream.setdefault(host_key_map[net], {})
                hdrs_d = net_cfg.get("headers")
                has_hdr_host = isinstance(hdrs_d, dict) and any(
                    str(k).lower() == "host" and str(v or "").strip() for k, v in hdrs_d.items()
                )
                if not net_cfg.get("host") and not has_hdr_host:
                    net_cfg["host"] = record.host_header or orig_host

    if utls_fp_override:
        stream = ob.get("streamSettings")
        if isinstance(stream, dict):
            if stream.get("security") == "tls":
                stream.setdefault("tlsSettings", {})["fingerprint"] = utls_fp_override
            elif stream.get("security") == "reality":
                stream.setdefault("realitySettings", {})["fingerprint"] = utls_fp_override

    if alpn_override:
        alpn_list = [a.strip() for a in str(alpn_override).split(",") if a.strip()]
        if alpn_list:
            stream = ob.get("streamSettings")
            if isinstance(stream, dict) and stream.get("security") == "tls":
                stream.setdefault("tlsSettings", {})["alpn"] = alpn_list

    pin_clean = (pinned_cert_sha256 or "").strip()
    if pin_clean:
        stream = ob.get("streamSettings")
        if isinstance(stream, dict) and stream.get("security") == "tls":
            tls_cfg = stream.setdefault("tlsSettings", {})
            tls_cfg.pop("allowInsecure", None)
            tls_cfg["pinnedPeerCertSha256"] = pin_clean

    if finalmask_tcp is not None:
        _insert_tcp_fragment_safely(ob.setdefault("streamSettings", {}), finalmask_tcp)

    if finalmask_udp is not None:
        _insert_udp_noise_safely(ob.setdefault("streamSettings", {}), finalmask_udp)

    if not target_ip:
        # برای دامنه‌های مبهم بدون resolved_ip، از DNS داخلی DoH خود Xray استفاده شود نه DNS مسموم سیستم‌عامل
        sockopt = ob.setdefault("streamSettings", {}).setdefault("sockopt", {})
        sockopt.setdefault("domainStrategy", "UseIP")

    if tcp_nodelay and record.transport_layer == TransportLayer.TCP:
        sockopt = ob.setdefault("streamSettings", {}).setdefault("sockopt", {})
        sockopt.setdefault("tcpNoDelay", True)

    if upstream_tag:
        ob.pop("proxySettings", None)
        sockopt = ob.setdefault("streamSettings", {}).setdefault("sockopt", {})
        sockopt["dialerProxy"] = upstream_tag

    return ob


def _prepare_singbox_outbound(
    ob: dict,
    record: ProxyRecord,
    *,
    orig_host: str,
    target_ip: str,
    target_port: int,
    needs_addr_rewrite: bool,
    upstream_tag: str | None,
    utls_fp_override: str | None,
    alpn_override: str | None,
) -> dict:
    """اعمال تغییرات زمان اجرا روی Outbound مخصوص sing-box 1.13–1.14+."""
    if needs_addr_rewrite:
        if "server" in ob:
            ob["server"] = target_ip
        if "server_port" in ob and target_port:
            ob["server_port"] = target_port

        tls_cfg = ob.get("tls")
        if isinstance(tls_cfg, dict) and tls_cfg.get("enabled") and not tls_cfg.get("server_name"):
            tls_cfg["server_name"] = record.sni or orig_host

        tr_cfg = ob.get("transport")
        if isinstance(tr_cfg, dict):
            tr_type = tr_cfg.get("type", "")
            if tr_type == "ws":
                headers = tr_cfg.setdefault("headers", {})
                if not any(str(k).lower() == "host" and str(v or "").strip() for k, v in headers.items()):
                    headers["Host"] = record.host_header or orig_host
            elif tr_type == "httpupgrade" and not tr_cfg.get("host"):
                tr_cfg["host"] = record.host_header or orig_host

    if utls_fp_override:
        tls_cfg = ob.get("tls")
        if isinstance(tls_cfg, dict) and tls_cfg.get("enabled"):
            tls_cfg["utls"] = {"enabled": True, "fingerprint": utls_fp_override}

    if alpn_override:
        alpn_list = [a.strip() for a in str(alpn_override).split(",") if a.strip()]
        if alpn_list:
            tls_cfg = ob.get("tls")
            if isinstance(tls_cfg, dict) and tls_cfg.get("enabled"):
                tls_cfg["alpn"] = alpn_list

    if not target_ip:
        # ارجاع دامنه‌های مبهم sing-box به سرور DoH داخلی (جلوگیری از DNS مسموم سیستم‌عامل)
        ob.setdefault("domain_resolver", "doh-dns")

    if upstream_tag:
        ob["detour"] = upstream_tag

    return ob


def prepare_outbound_for_runtime(
    record: ProxyRecord,
    outbound: dict,
    *,
    pinned_cert_sha256: str | None = None,
    upstream_tag: str | None = None,
    address_override: tuple[str, int | None] | None = None,
    finalmask_tcp: dict | None = None,
    finalmask_udp: dict | None = None,
    utls_fp_override: str | None = None,
    utls_rotate: bool = False,
    inplace: bool = False,
    tcp_nodelay: bool = False,
    alpn_override: str | None = None,
) -> dict:
    """
    آماده‌سازی Outbound جهت اجرا:
    - تزریق resolved_ip یا address_override (آی‌پی تمیز کلودفلر) با حفظ کامل SNI و هدر Host
    - تزریق pinnedPeerCertSha256 برای نجات allowInsecure=1 روی Xray v26+
    - تزریق FinalMask TCP (میکرو-فرگمنت) و UDP (نویز پیش از udphop/xicmp) + چرخش اثرانگشت uTLS
    - زنجیره‌سازی داخلی با dialerProxy (Xray v26.9.9+) یا detour (sing-box 1.13–1.14+)
    """
    if utls_rotate and not utls_fp_override and record.security in {"tls", "reality"}:
        from utils.utls_rotator import pick_utls_fingerprint
        utls_fp_override = pick_utls_fingerprint(record.canonical_hash)
    orig_host = record.server_host

    target_ip = address_override[0] if address_override else record.resolved_ip
    target_port = (
        address_override[1]
        if (address_override and address_override[1] is not None)
        else record.server_port
    )

    # Zero-Copy Fast-Path: اگر هیچ تغییری روی Outbound لازم نباشد، از کپی JSON صرف‌نظر کن
    needs_addr_rewrite = bool(target_ip and (target_ip != orig_host or target_port != record.server_port))
    needs_mutation = (
        needs_addr_rewrite
        or (not target_ip)
        or bool(utls_fp_override)
        or bool(alpn_override)
        or bool(tcp_nodelay and record.core_engine == CoreEngine.XRAY and record.transport_layer == TransportLayer.TCP)
        or bool(pinned_cert_sha256)
        or (finalmask_tcp is not None)
        or (finalmask_udp is not None)
        or bool(upstream_tag)
    )
    if not needs_mutation:
        return outbound

    ob = outbound if inplace else orjson.loads(orjson.dumps(outbound))

    if record.core_engine == CoreEngine.XRAY:
        return _prepare_xray_outbound(
            ob,
            record,
            orig_host=orig_host,
            target_ip=target_ip,
            target_port=target_port,
            needs_addr_rewrite=needs_addr_rewrite,
            pinned_cert_sha256=pinned_cert_sha256,
            upstream_tag=upstream_tag,
            finalmask_tcp=finalmask_tcp,
            finalmask_udp=finalmask_udp,
            utls_fp_override=utls_fp_override,
            tcp_nodelay=tcp_nodelay,
            alpn_override=alpn_override,
        )

    return _prepare_singbox_outbound(
        ob,
        record,
        orig_host=orig_host,
        target_ip=target_ip,
        target_port=target_port,
        needs_addr_rewrite=needs_addr_rewrite,
        upstream_tag=upstream_tag,
        utls_fp_override=utls_fp_override,
        alpn_override=alpn_override,
    )


_KNOWN_DOH_BOOTSTRAP_IPS: dict[str, str] = {
    "cloudflare-dns.com": "1.1.1.1",
    "1.1.1.1": "1.1.1.1",
    "1.0.0.1": "1.0.0.1",
    "dns.google": "8.8.8.8",
    "8.8.8.8": "8.8.8.8",
    "dns.quad9.net": "9.9.9.9",
    "dns.alidns.com": "223.5.5.5",
}

_KNOWN_DOH_IP_TO_SNI: dict[str, str] = {
    "1.1.1.1": "cloudflare-dns.com",
    "1.0.0.1": "cloudflare-dns.com",
    "8.8.8.8": "dns.google",
    "8.8.4.4": "dns.google",
    "9.9.9.9": "dns.quad9.net",
    "223.5.5.5": "dns.alidns.com",
}


def _normalize_rfc8484_doh_path(path: str) -> str:
    """تبدیل مسیرهای JSON-DoH (/resolve) به مسیر استاندارد RFC 8484 باینری (/dns-query)."""
    p = (path or "").strip()
    if not p or p == "/" or p.rstrip("/") == "/resolve":
        return "/dns-query"
    return p


@lru_cache(maxsize=32)
def _format_xray_doh_servers_cached(doh_urls: tuple[str, ...]) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    from urllib.parse import urlsplit

    servers: list[str] = []
    seen: set[str] = set()
    bootstrap_hosts: dict[str, str] = {}

    for u in doh_urls:
        raw_u = u.strip()
        if raw_u.startswith("https+local://"):
            norm_u = "https://" + raw_u[len("https+local://") :]
        elif raw_u.startswith("https://"):
            norm_u = raw_u
        else:
            continue
        p = urlsplit(norm_u)
        host = (p.hostname or "").lower()
        if not host:
            continue
        port_part = f":{p.port}" if p.port and p.port != 443 else ""
        host_fmt = f"[{host}]" if ":" in host else host
        path = _normalize_rfc8484_doh_path(p.path)
        entry = f"https+local://{host_fmt}{port_part}{path}"
        if entry in seen:
            continue
        seen.add(entry)
        servers.append(entry)
        if host in _KNOWN_DOH_BOOTSTRAP_IPS and _KNOWN_DOH_BOOTSTRAP_IPS[host] != host:
            bootstrap_hosts[host] = _KNOWN_DOH_BOOTSTRAP_IPS[host]
        if len(servers) >= 3:
            break

    if not servers:
        servers = ["https+local://1.1.1.1/dns-query", "https+local://dns.google/dns-query"]
        bootstrap_hosts["dns.google"] = "8.8.8.8"
    return tuple(servers), tuple(bootstrap_hosts.items())


def _format_xray_doh_servers(doh_urls: tuple[str, ...]) -> tuple[list[str], dict[str, str]]:
    """نسخه کش‌شده ساخت لیست سرورهای DoH باینری (RFC 8484) و Bootstrap hosts برای Xray."""
    srvs, hosts = _format_xray_doh_servers_cached(tuple(doh_urls))
    return list(srvs), dict(hosts)


def _build_xray_batch_skeleton(
    records: Sequence[ProxyRecord],
    outbounds: list[object],
    port: int,
    auth_password: str,
    config: AppConfig,
    *,
    has_udp: bool = False,
    upstream: UpstreamProxy | None = None,
    doh_servers: tuple[str, ...] = (),
    socks_port: int | None = None,
    handshake_timeout_sec: int | None = None,
) -> dict[str, object]:
    """سازنده واحد اسکلت کانفیگ دسته‌ای Xray (مشترک بین مسیر استاندارد و Raw-Byte Spliced برای حفظ تقارن ۱۰۰٪)."""
    accounts: list[dict[str, str]] = []
    rules: list[dict[str, object]] = []
    has_unresolved = False

    for rec in records:
        tag = rec.outbound_tag
        accounts.append({"user": tag, "pass": auth_password})
        rules.append({"type": "field", "user": [tag], "outboundTag": tag})
        if not rec.resolved_ip:
            has_unresolved = True

    if upstream is not None:
        outbounds.append(build_xray_upstream_outbound(upstream, UPSTREAM_OUTBOUND_TAG))

    outbounds.append({"tag": "__block__", "protocol": "blackhole", "settings": {}})
    # قانون انتهایی مسدودکننده برای جلوگیری از عبور ترافیک بی‌نام از اولین Outbound
    block_inbounds = ["http-in", "socks-in"] if socks_port is not None else ["http-in"]
    rules.append({"type": "field", "inboundTag": block_inbounds, "outboundTag": "__block__"})
    buffer_kb = config.xray_policy_buffer_udp_kb if has_udp else config.xray_policy_buffer_tcp_kb

    inbounds: list[dict[str, object]] = [
        {
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http",
            "settings": {"accounts": accounts, "allowTransparent": False},
        }
    ]
    if socks_port is not None:
        inbounds.append(
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": int(socks_port),
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": accounts,
                    "udp": True,
                    "ip": "127.0.0.1",
                },
            }
        )

    full_config: dict[str, object] = {
        "log": {"loglevel": "none"},
        "policy": {
            "levels": {
                "0": {
                    "handshake": max(2, int(handshake_timeout_sec if handshake_timeout_sec is not None else config.xray_policy_handshake)),
                    "connIdle": config.xray_policy_conn_idle,
                    "uplinkOnly": 0,
                    "downlinkOnly": 0,
                    "bufferSize": buffer_kb,
                }
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    if has_unresolved or (upstream is not None and not _is_ip_literal(upstream.host)):
        doh_srvs, doh_hosts = _format_xray_doh_servers(doh_servers or config.doh_endpoints)
        dns_obj: dict[str, object] = {"servers": doh_srvs, "queryStrategy": "UseIPv4"}
        if doh_hosts:
            dns_obj["hosts"] = doh_hosts
        full_config["dns"] = dns_obj
    return full_config


def build_xray_batch_config(
    items: list[tuple[ProxyRecord, dict]],
    port: int,
    auth_password: str,
    config: AppConfig,
    *,
    has_udp: bool = False,
    upstream: UpstreamProxy | None = None,
    doh_servers: tuple[str, ...] = (),
    socks_port: int | None = None,
    handshake_timeout_sec: int | None = None,
) -> bytes:
    records = [rec for rec, _ in items]
    outbounds: list[object] = [ob for _, ob in items]
    full_config = _build_xray_batch_skeleton(
        records,
        outbounds,
        port,
        auth_password,
        config,
        has_udp=has_udp,
        upstream=upstream,
        doh_servers=doh_servers,
        socks_port=socks_port,
        handshake_timeout_sec=handshake_timeout_sec,
    )
    return orjson.dumps(full_config)


def build_xray_batch_config_raw_spliced(
    raw_items: list[tuple[ProxyRecord, bytes]],
    port: int,
    auth_password: str,
    config: AppConfig,
    has_udp: bool = False,
    upstream: UpstreamProxy | None = None,
    doh_servers: tuple[str, ...] = (),
    socks_port: int | None = None,
    handshake_timeout_sec: int | None = None,
) -> bytes:
    """
    ساخت کانفیگ دسته‌ای Xray بدون Parse/Serialize دیکشنری Outboundها (Zero-Parse Raw-Byte Splicing):
    - بایت‌های خام JSON هر Outbound مستقیم از mmap خوانده و با b",".join() در آرایه outbounds تزریق می‌شود.
    - دقیقاً از همان _build_xray_batch_skeleton مسیر استاندارد استفاده می‌کند (تقارن ۱۰۰٪ ترتیب Outboundها).
    """
    cleaned_chunks: list[bytes] = []
    for rec, raw_b in raw_items:
        trimmed = raw_b.strip()
        if not trimmed:
            raise ValueError(f"Empty raw outbound JSON bytes for record {rec.canonical_hash}")
        cleaned_chunks.append(trimmed)
    records = [rec for rec, _ in raw_items]
    seed_outbounds: list[object] = ["__XRAY_RAW_OUTBOUNDS_SLOT__"] if cleaned_chunks else []
    full_config = _build_xray_batch_skeleton(
        records,
        seed_outbounds,
        port,
        auth_password,
        config,
        has_udp=has_udp,
        upstream=upstream,
        doh_servers=doh_servers,
        socks_port=socks_port,
        handshake_timeout_sec=handshake_timeout_sec,
    )
    template_bytes = orjson.dumps(full_config)
    if not cleaned_chunks:
        return template_bytes
    if _RAW_OUTBOUNDS_SENTINEL not in template_bytes:
        raise ValueError("Raw-spliced Xray config template missing outbound sentinel")
    return template_bytes.replace(_RAW_OUTBOUNDS_SENTINEL, b",".join(cleaned_chunks), 1)


@lru_cache(maxsize=32)
def _build_singbox_doh_dns_bytes(doh_urls: tuple[str, ...]) -> bytes:
    """
    ساخت بخش DNS کاملاً سازگار با sing-box 1.13–1.14+:
    - تبدیل مسیر /resolve به /dns-query مطابق RFC 8484
    - استفاده از server به‌صورت IP معتبر و tls.server_name صرفاً به‌صورت دامنه معتبر (هرگز IP خام خلاف RFC 6066)
    """
    from urllib.parse import urlsplit
    import ipaddress

    servers: list[dict] = []
    seen_ip_path: set[tuple[str, str]] = set()
    for u in doh_urls:
        if not u.startswith("https://"):
            continue
        p = urlsplit(u)
        host = (p.hostname or "").lower()
        if not host:
            continue
        port = p.port or 443
        path = _normalize_rfc8484_doh_path(p.path)
        try:
            ipaddress.ip_address(host)
            host_is_ip = True
        except ValueError:
            host_is_ip = False

        server_ip = host if host_is_ip else _KNOWN_DOH_BOOTSTRAP_IPS.get(host, "")
        if not server_ip:
            continue
        key = (server_ip, path)
        if key in seen_ip_path:
            continue
        seen_ip_path.add(key)
        tag = "doh-dns" if not servers else f"doh-dns-{len(servers)}"
        sni_name = _KNOWN_DOH_IP_TO_SNI.get(host, "") if host_is_ip else host
        tls_cfg: dict[str, object] = {"enabled": True}
        if sni_name:
            tls_cfg["server_name"] = sni_name
        servers.append(
            {
                "type": "https",
                "tag": tag,
                "server": server_ip,
                "server_port": port,
                "path": path,
                "tls": tls_cfg,
            }
        )
        if len(servers) >= 2:
            break

    if not servers:
        servers.append(
            {
                "type": "https",
                "tag": "doh-dns",
                "server": "1.1.1.1",
                "server_port": 443,
                "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
            }
        )

    return orjson.dumps({
        "servers": servers,
        "final": "doh-dns",
        "strategy": "ipv4_only",
    })


def _build_singbox_doh_dns(doh_urls: tuple[str, ...]) -> dict:
    """ساخت کش‌شده بخش DNS سازگار با sing-box 1.13–1.14+ (صفر urlsplit تکراری در هر دسته)."""
    return orjson.loads(_build_singbox_doh_dns_bytes(tuple(doh_urls)))


def build_singbox_batch_config(
    items: list[tuple[ProxyRecord, dict]],
    port: int,
    auth_password: str,
    *,
    upstream: UpstreamProxy | None = None,
    doh_servers: tuple[str, ...] = (),
    socks_port: int | None = None,
) -> bytes:
    """
    ساخت کانفیگ تک‌پورت HTTP کاربری sing-box 1.13–1.14+:
    - حذف کامل خروجی direct پیش‌فرض (ضد نشت ۱۰۰٪ IP میزبان)
    - استفاده از استاندارد Rule Actions (action: "route" و قانون انتهایی action: "reject")
    """
    users: list[dict[str, str]] = []
    rules: list[dict[str, object]] = []
    outbounds: list[dict] = []

    for rec, outbound in items:
        tag = rec.outbound_tag
        users.append({"username": tag, "password": auth_password})
        rules.append({"auth_user": [tag], "action": "route", "outbound": tag})
        outbounds.append(outbound)

    if upstream is not None:
        outbounds.append(build_singbox_upstream_outbound(upstream, UPSTREAM_OUTBOUND_TAG))

    # مسدودسازی قطعی تمام ترافیک‌های سرگردان/بی‌نام بدون هیچ مسیر direct
    rules.append({"action": "reject"})

    inbounds: list[dict[str, object]] = [
        {
            "type": "http",
            "tag": "http-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": users,
        }
    ]
    if socks_port is not None:
        inbounds.append(
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": int(socks_port),
                "users": users,
            }
        )

    full_config: dict[str, object] = {
        "log": {"disabled": True, "level": "panic"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules},
    }
    if any(not rec.resolved_ip for rec, _ in items) or (upstream is not None and not _is_ip_literal(upstream.host)):
        full_config["dns"] = _build_singbox_doh_dns(doh_servers)
        full_config["route"]["default_domain_resolver"] = "doh-dns"  # type: ignore[index]
    return orjson.dumps(full_config)
