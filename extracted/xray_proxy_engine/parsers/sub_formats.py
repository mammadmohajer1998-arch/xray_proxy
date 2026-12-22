from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import quote

from utils import json_compat as orjson

_MESSY_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|wireguard|wg|amneziawg|awg|anytls|naive\+https|naive\+quic|naive|http2|shadowtls|juicity|mieru|ssh|socks5h|socks5|socks4|socks)://[^\s<>\"'\\`]+",
    re.IGNORECASE,
)


def _q(val: Any) -> str:
    return quote(str(val or "").strip(), safe="")


def _q_params(pairs: list[tuple[str, Any]]) -> str:
    parts: list[str] = []
    for k, v in pairs:
        if v is None:
            continue
        s = str(v).strip()
        if s != "":
            parts.append(f"{k}={quote(s, safe=':/,._-')}")
    return "&".join(parts)


def _fmt_host(host: str) -> str:
    h = host.strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if len(s) >= 2:
            return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            pass
    return s


def _split_flow_items(inner: str) -> list[str]:
    """تقسیم آیتم‌های Flow-Style YAML (مانند {a: 1, b: [x, y], c: "k,v"}) بدون نیاز به PyYAML."""
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    quote_ch = ""
    esc = False
    for ch in inner:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if quote_ch:
            cur.append(ch)
            if ch == "\\" and quote_ch == '"':
                esc = True
            elif ch == quote_ch:
                quote_ch = ""
            continue
        if ch in ('"', "'"):
            quote_ch = ch
            cur.append(ch)
        elif ch in ("{", "["):
            depth += 1
            cur.append(ch)
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                items.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _parse_flow_value(raw: str) -> Any:
    s = raw.strip()
    if s.startswith("{") and s.endswith("}"):
        out: dict[str, Any] = {}
        for item in _split_flow_items(s[1:-1]):
            k, sep, v = item.partition(":")
            if sep:
                key = str(_parse_scalar(k)).strip()
                if key:
                    out[key] = _parse_flow_value(v)
        return out
    if s.startswith("[") and s.endswith("]"):
        return [_parse_flow_value(x) for x in _split_flow_items(s[1:-1])]
    return _parse_scalar(s)


def _strip_yaml_comment(line: str) -> str:
    quote_ch = ""
    for i, ch in enumerate(line):
        if quote_ch:
            if ch == quote_ch:
                quote_ch = ""
        elif ch in ('"', "'"):
            quote_ch = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def parse_clash_yaml_proxies(text: str) -> list[dict[str, Any]]:
    """
    پارسر خالص پایتون برای بخش `proxies:` فایل‌های Clash / Mihomo YAML:
    - بدون وابستگی به PyYAML (صددرصد سازگار با ویندوز ۱۱ و اندروید ۱۶ Termux)
    - پشتیبانی کامل از هر دو سبک Flow-Style (`- {name: ..., type: ...}`) و Block-Style چندخطی (با nested maps مانند ws-opts/reality-opts/grpc-opts).
    """
    lines = text.splitlines()
    in_proxies = False
    proxies_indent = -1
    entries: list[dict[str, Any]] = []
    cur_item: dict[str, Any] | None = None
    cur_item_indent = -1
    sub_map_key: str | None = None
    sub_map_indent = -1

    for raw_ln in lines:
        cleaned = _strip_yaml_comment(raw_ln).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.lstrip(" ")

        if not in_proxies:
            if stripped == "proxies:" or stripped.startswith("proxies: "):
                in_proxies = True
                proxies_indent = indent
            continue

        # خروج از بخش proxies: وقتی به کلید هم‌سطح جدید می‌رسیم
        if indent <= proxies_indent and not stripped.startswith("-"):
            break

        if stripped.startswith("- ") or stripped == "-":
            if cur_item is not None:
                entries.append(cur_item)
                cur_item = None
            sub_map_key = None
            sub_map_indent = -1
            rest = stripped[1:].strip()
            if rest.startswith("{") and rest.endswith("}"):
                parsed_obj = _parse_flow_value(rest)
                if isinstance(parsed_obj, dict):
                    entries.append(parsed_obj)
                continue
            cur_item = {}
            cur_item_indent = indent
            if rest and ":" in rest:
                k, _, v = rest.partition(":")
                k_s = str(_parse_scalar(k)).strip()
                v_s = v.strip()
                if v_s:
                    cur_item[k_s] = _parse_flow_value(v_s)
                else:
                    cur_item[k_s] = {}
                    sub_map_key = k_s
                    sub_map_indent = indent + 2
            continue

        if cur_item is None:
            continue

        if sub_map_key is not None and indent > sub_map_indent:
            if isinstance(cur_item.get(sub_map_key), dict) and ":" in stripped:
                sk, _, sv = stripped.partition(":")
                sk_s = str(_parse_scalar(sk)).strip()
                sv_s = sv.strip()
                if sv_s:
                    cur_item[sub_map_key][sk_s] = _parse_flow_value(sv_s)
                else:
                    cur_item[sub_map_key][sk_s] = {}
            elif stripped.startswith("- "):
                if not isinstance(cur_item.get(sub_map_key), list):
                    cur_item[sub_map_key] = []
                cur_item[sub_map_key].append(_parse_flow_value(stripped[2:].strip()))
            continue

        if indent > cur_item_indent and ":" in stripped:
            sub_map_key = None
            k, _, v = stripped.partition(":")
            k_s = str(_parse_scalar(k)).strip()
            v_s = v.strip()
            if v_s:
                cur_item[k_s] = _parse_flow_value(v_s)
            else:
                cur_item[k_s] = {}
                sub_map_key = k_s
                sub_map_indent = indent

    if cur_item is not None:
        entries.append(cur_item)
    return entries


def clash_proxy_to_uri(p: dict[str, Any]) -> str | None:
    """تبدیل یک دیکشنری پراکسی Clash/Mihomo به لینک استاندارد URI."""
    ptype = str(p.get("type") or "").strip().lower()
    server = str(p.get("server") or "").strip()
    try:
        port = int(p.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not ptype or not server or not (1 <= port <= 65535):
        return None

    name = str(p.get("name") or "").strip()
    frag = f"#{quote(name, safe='')}" if name else ""
    host_s = _fmt_host(server)

    if ptype == "vless":
        uid = str(p.get("uuid") or "").strip()
        if not uid:
            return None
        net = str(p.get("network") or "tcp").strip().lower()
        tls_on = bool(p.get("tls"))
        ropts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}
        sec = "reality" if ropts else ("tls" if tls_on else "none")
        sni = str(p.get("servername") or p.get("sni") or "").strip()
        fp = str(p.get("client-fingerprint") or p.get("fingerprint") or "").strip()
        flow = str(p.get("flow") or "").strip()
        alpn = p.get("alpn")
        alpn_s = ",".join(str(x) for x in alpn) if isinstance(alpn, list) else str(alpn or "")
        ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
        grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
        headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
        path = str(ws_opts.get("path") or "").strip()
        host_hdr = str(headers.get("Host") or headers.get("host") or "").strip()
        svc = str(grpc_opts.get("grpc-service-name") or "").strip()
        qs = _q_params(
            [
                ("encryption", p.get("encryption") or "none"),
                ("security", sec),
                ("type", net),
                ("sni", sni),
                ("fp", fp),
                ("flow", flow),
                ("alpn", alpn_s),
                ("pbk", ropts.get("public-key")),
                ("sid", ropts.get("short-id")),
                ("path", path),
                ("host", host_hdr),
                ("serviceName", svc),
                ("allowInsecure", "1" if p.get("skip-cert-verify") else None),
            ]
        )
        return f"vless://{uid}@{host_s}:{port}?{qs}{frag}"

    if ptype == "vmess":
        uid = str(p.get("uuid") or "").strip()
        if not uid:
            return None
        net = str(p.get("network") or "tcp").strip().lower()
        ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
        grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
        headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
        vm = {
            "v": "2",
            "ps": name or f"{server}:{port}",
            "add": server,
            "port": str(port),
            "id": uid,
            "aid": str(p.get("alterId") or 0),
            "scy": str(p.get("cipher") or "auto"),
            "net": net,
            "type": "none",
            "host": str(headers.get("Host") or headers.get("host") or p.get("servername") or ""),
            "path": str(ws_opts.get("path") or grpc_opts.get("grpc-service-name") or ""),
            "tls": "tls" if p.get("tls") else "",
            "sni": str(p.get("servername") or p.get("sni") or ""),
            "fp": str(p.get("client-fingerprint") or ""),
        }
        if p.get("skip-cert-verify"):
            vm["allowInsecure"] = 1
        b64 = base64.b64encode(orjson.dumps(vm)).decode("ascii")
        return f"vmess://{b64}"

    if ptype == "trojan":
        pw = str(p.get("password") or "").strip()
        if not pw:
            return None
        net = str(p.get("network") or "tcp").strip().lower()
        ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
        grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
        headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
        qs = _q_params(
            [
                ("security", "tls"),
                ("type", net),
                ("sni", p.get("sni") or p.get("servername")),
                ("fp", p.get("client-fingerprint")),
                ("path", ws_opts.get("path")),
                ("host", headers.get("Host") or headers.get("host")),
                ("serviceName", grpc_opts.get("grpc-service-name")),
                ("allowInsecure", "1" if p.get("skip-cert-verify") else None),
            ]
        )
        return f"trojan://{_q(pw)}@{host_s}:{port}?{qs}{frag}"

    if ptype in {"ss", "shadowsocks"}:
        cipher = str(p.get("cipher") or "").strip()
        pw = str(p.get("password") or "").strip()
        if not cipher or not pw:
            return None
        b64 = base64.urlsafe_b64encode(f"{cipher}:{pw}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{b64}@{host_s}:{port}{frag}"

    if ptype in {"hysteria2", "hy2"}:
        pw = str(p.get("password") or "").strip()
        if not pw:
            return None
        qs = _q_params(
            [
                ("sni", p.get("sni")),
                ("obfs", p.get("obfs")),
                ("obfs-password", p.get("obfs-password")),
                ("insecure", "1" if p.get("skip-cert-verify") else None),
            ]
        )
        return f"hysteria2://{_q(pw)}@{host_s}:{port}" + (f"?{qs}" if qs else "") + frag

    if ptype == "tuic":
        uid = str(p.get("uuid") or "").strip()
        pw = str(p.get("password") or "").strip()
        if not uid:
            return None
        qs = _q_params(
            [
                ("sni", p.get("sni")),
                ("congestion_control", p.get("congestion-controller") or "bbr"),
                ("udp_relay_mode", p.get("udp-relay-mode") or "native"),
                ("allow_insecure", "1" if p.get("skip-cert-verify") else None),
            ]
        )
        return f"tuic://{_q(uid)}:{_q(pw)}@{host_s}:{port}?{qs}{frag}"

    if ptype == "anytls":
        pw = str(p.get("password") or "").strip()
        if not pw:
            return None
        qs = _q_params(
            [
                ("sni", p.get("sni")),
                ("fp", p.get("client-fingerprint")),
                ("insecure", "1" if p.get("skip-cert-verify") else None),
            ]
        )
        return f"anytls://{_q(pw)}@{host_s}:{port}" + (f"?{qs}" if qs else "") + frag

    if ptype == "wireguard":
        sk = str(p.get("private-key") or "").strip()
        pk = str(p.get("public-key") or "").strip()
        if not sk or not pk:
            return None
        addr = p.get("ip") or "172.16.0.2/32"
        if isinstance(addr, str) and "/" not in addr:
            addr = f"{addr}/32"
        qs = _q_params([("publickey", pk), ("address", addr), ("mtu", p.get("mtu") or 1420)])
        return f"wireguard://{_q(sk)}@{host_s}:{port}?{qs}{frag}"

    if ptype in {"socks5", "socks"}:
        u = str(p.get("username") or "").strip()
        pw = str(p.get("password") or "").strip()
        auth = f"{_q(u)}:{_q(pw)}@" if u else ""
        return f"socks5://{auth}{host_s}:{port}{frag}"

    if ptype == "http":
        u = str(p.get("username") or "").strip()
        pw = str(p.get("password") or "").strip()
        auth = f"{_q(u)}:{_q(pw)}@" if u else ""
        scheme = "https" if p.get("tls") else "http"
        return f"{scheme}://{auth}{host_s}:{port}{frag}"

    return None


def _singbox_outbound_to_uri(ob: dict[str, Any]) -> str | None:
    otype = str(ob.get("type") or "").strip().lower()
    if otype in {"direct", "block", "dns", "selector", "urltest", ""}:
        return None
    server = str(ob.get("server") or "").strip()
    try:
        port = int(ob.get("server_port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not server or not (1 <= port <= 65535):
        return None

    tag = str(ob.get("tag") or "").strip()
    tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
    tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
    ropts = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}

    clash_equiv: dict[str, Any] = {
        "name": tag,
        "type": "ss" if otype == "shadowsocks" else ("socks5" if otype == "socks" else otype),
        "server": server,
        "port": port,
        "uuid": ob.get("uuid"),
        "password": ob.get("password"),
        "cipher": ob.get("method") or ob.get("security") or "auto",
        "flow": ob.get("flow"),
        "tls": bool(tls.get("enabled")),
        "servername": tls.get("server_name") or "",
        "sni": tls.get("server_name") or "",
        "skip-cert-verify": bool(tls.get("insecure")),
        "client-fingerprint": utls.get("fingerprint") or "",
        "alpn": tls.get("alpn") or [],
        "network": tr.get("type") or "tcp",
        "username": ob.get("username"),
        "private-key": ob.get("private_key"),
        "public-key": ob.get("peer_public_key"),
        "mtu": ob.get("mtu"),
    }
    if ropts and ropts.get("enabled"):
        clash_equiv["reality-opts"] = {
            "public-key": ropts.get("public_key") or "",
            "short-id": ropts.get("short_id") or "",
        }
    if tr.get("type") == "ws":
        clash_equiv["ws-opts"] = {"path": tr.get("path") or "/", "headers": tr.get("headers") or {}}
    elif tr.get("type") == "grpc":
        clash_equiv["grpc-opts"] = {"grpc-service-name": tr.get("service_name") or ""}
    if otype == "hysteria2" and isinstance(ob.get("obfs"), dict):
        clash_equiv["obfs"] = ob["obfs"].get("type")
        clash_equiv["obfs-password"] = ob["obfs"].get("password")
    return clash_proxy_to_uri(clash_equiv)


def _xray_outbound_to_uri(ob: dict[str, Any]) -> str | None:
    proto = str(ob.get("protocol") or "").strip().lower()
    if proto in {"freedom", "blackhole", "dns", ""}:
        return None
    settings = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
    stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
    tag = str(ob.get("tag") or "").strip()
    frag = f"#{quote(tag, safe='')}" if tag else ""

    net = str(stream.get("network") or "tcp").strip().lower()
    if net == "raw":
        net = "tcp"
    sec = str(stream.get("security") or "none").strip().lower()
    tls_s = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
    real_s = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
    ws_s = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
    grpc_s = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
    ws_hdr = ws_s.get("headers") if isinstance(ws_s.get("headers"), dict) else {}

    sni = str(real_s.get("serverName") or tls_s.get("serverName") or "").strip()
    fp = str(real_s.get("fingerprint") or tls_s.get("fingerprint") or "").strip()
    alpn = tls_s.get("alpn")
    alpn_s = ",".join(str(x) for x in alpn) if isinstance(alpn, list) else ""

    if proto == "vless":
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
            return None
        v0 = vnext[0]
        users = v0.get("users")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            return None
        host = str(v0.get("address") or "").strip()
        port = int(v0.get("port") or 0)
        uid = str(users[0].get("id") or "").strip()
        if not host or not (1 <= port <= 65535) or not uid:
            return None
        qs = _q_params(
            [
                ("encryption", users[0].get("encryption") or "none"),
                ("flow", users[0].get("flow")),
                ("security", sec),
                ("type", net),
                ("sni", sni),
                ("fp", fp),
                ("alpn", alpn_s),
                ("pbk", real_s.get("publicKey")),
                ("sid", real_s.get("shortId")),
                ("spx", real_s.get("spiderX")),
                ("path", ws_s.get("path")),
                ("host", ws_s.get("host") or ws_hdr.get("Host")),
                ("serviceName", grpc_s.get("serviceName")),
                ("allowInsecure", "1" if tls_s.get("allowInsecure") else None),
            ]
        )
        return f"vless://{uid}@{_fmt_host(host)}:{port}?{qs}{frag}"

    if proto == "vmess":
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
            return None
        v0 = vnext[0]
        users = v0.get("users")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            return None
        host = str(v0.get("address") or "").strip()
        port = int(v0.get("port") or 0)
        uid = str(users[0].get("id") or "").strip()
        if not host or not (1 <= port <= 65535) or not uid:
            return None
        vm = {
            "v": "2",
            "ps": tag or f"{host}:{port}",
            "add": host,
            "port": str(port),
            "id": uid,
            "aid": str(users[0].get("alterId") or 0),
            "scy": str(users[0].get("security") or "auto"),
            "net": net,
            "type": "none",
            "host": str(ws_s.get("host") or ws_hdr.get("Host") or sni),
            "path": str(ws_s.get("path") or grpc_s.get("serviceName") or ""),
            "tls": "tls" if sec == "tls" else "",
            "sni": sni,
            "fp": fp,
        }
        return "vmess://" + base64.b64encode(orjson.dumps(vm)).decode("ascii")

    if proto == "trojan":
        servers = settings.get("servers")
        if not isinstance(servers, list) or not servers or not isinstance(servers[0], dict):
            return None
        s0 = servers[0]
        host = str(s0.get("address") or "").strip()
        port = int(s0.get("port") or 0)
        pw = str(s0.get("password") or "").strip()
        if not host or not (1 <= port <= 65535) or not pw:
            return None
        qs = _q_params(
            [
                ("security", sec if sec != "none" else "tls"),
                ("type", net),
                ("sni", sni),
                ("fp", fp),
                ("path", ws_s.get("path")),
                ("host", ws_s.get("host") or ws_hdr.get("Host")),
                ("serviceName", grpc_s.get("serviceName")),
                ("allowInsecure", "1" if tls_s.get("allowInsecure") else None),
            ]
        )
        return f"trojan://{_q(pw)}@{_fmt_host(host)}:{port}?{qs}{frag}"

    if proto == "shadowsocks":
        servers = settings.get("servers")
        if not isinstance(servers, list) or not servers or not isinstance(servers[0], dict):
            return None
        s0 = servers[0]
        host = str(s0.get("address") or "").strip()
        port = int(s0.get("port") or 0)
        method = str(s0.get("method") or "").strip()
        pw = str(s0.get("password") or "").strip()
        if not host or not (1 <= port <= 65535) or not method or not pw:
            return None
        b64 = base64.urlsafe_b64encode(f"{method}:{pw}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{b64}@{_fmt_host(host)}:{port}{frag}"

    return None


def extract_uris_from_clash_yaml(text: str) -> list[str]:
    """استخراج لینک‌های استاندارد پراکسی از ساب Clash/Mihomo YAML."""
    out: list[str] = []
    for p in parse_clash_yaml_proxies(text):
        uri = clash_proxy_to_uri(p)
        if uri:
            out.append(uri)
    return out


def extract_uris_from_json_config(text: str) -> list[str]:
    """استخراج لینک‌های استاندارد پراکسی از کانفیگ JSON هسته‌های Xray-core و sing-box."""
    try:
        data = orjson.loads(text)
    except Exception:
        return []
    outbounds: list[dict[str, Any]] = []
    if isinstance(data, dict):
        obs = data.get("outbounds")
        if isinstance(obs, list):
            outbounds = [x for x in obs if isinstance(x, dict)]
        elif "protocol" in data or "type" in data:
            outbounds = [data]
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                if isinstance(item.get("outbounds"), list):
                    outbounds.extend(x for x in item["outbounds"] if isinstance(x, dict))
                elif "protocol" in item or "type" in item:
                    outbounds.append(item)

    uris: list[str] = []
    for ob in outbounds:
        uri = _xray_outbound_to_uri(ob) if "protocol" in ob else _singbox_outbound_to_uri(ob)
        if uri:
            uris.append(uri)
    return uris


def extract_uris_from_messy_text(text: str) -> list[str]:
    """استخراج لینک‌های پراکسی پنهان در متن‌های درهم‌ریخته (تلگرام، Markdown، HTML یا JSON)."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _MESSY_URI_RE.finditer(text):
        uri = m.group(0).rstrip(".,;)]}")
        if uri and uri not in seen:
            seen.add(uri)
            out.append(uri)
    return out
