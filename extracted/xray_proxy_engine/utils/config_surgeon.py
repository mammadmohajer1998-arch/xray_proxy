"""Smart Proxy Config Surgeon, Stealth Auditor & CDN Clean-IP Mass Cloner.

Inspired by v2rayN, Hiddify, BPB-Panel & MahsaNG:
- Deeply inspects any proxy URI (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, etc.).
- Computes a 0-100 Stealth & Security Score with exact actionable warnings.
- One-click URI mutation: inject uTLS fp, normalize ALPN, harden TLS (remove allowInsecure),
  override SNI/Host/Address:Port, rename remark, and generate Fragment + Mux.Cool Xray JSON.
- Mass-clones any CDN-backed proxy (WS/gRPC/XHTTP/HTTPUpgrade) across Top-N Clean Cloudflare IPs.
"""
from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from utils import json_compat as orjson

from parsers.registry import parse_uri
from parsers.validators import DEPRECATED_XRAY_V26_TRANSPORTS
from utils.cf_cleaner import build_revived_uri
from utils.country_meta import apply_remark_to_uri

VALID_UTLS_FPS: tuple[str, ...] = ("chrome", "firefox", "safari", "ios", "edge", "android", "random", "randomized")
CDN_FRIENDLY_TRANSPORTS: frozenset[str] = frozenset({"ws", "grpc", "xhttp", "splithttp", "httpupgrade"})


@dataclass(slots=True)
class SurgeonAuditReport:
    ok: bool
    protocol: str = ""
    server: str = ""
    port: int = 0
    transport: str = ""
    security: str = ""
    sni: str = ""
    host_header: str = ""
    fingerprint: str = ""
    alpn: str = ""
    allow_insecure: bool = False
    core_engine: str = ""
    remark: str = ""
    cdn_cloneable: bool = False
    stealth_score: int = 0
    stealth_grade: str = "Weak"
    issues: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    outbound_json: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_uri_params(raw_uri: str, protocol: str) -> tuple[str, str]:
    """Extract (fingerprint, alpn) cleanly from URI query string or VMess base64 JSON."""
    if protocol == "vmess" and raw_uri.lower().startswith("vmess://"):
        b64_part = raw_uri[8:].strip().split("#", 1)[0]
        pad = "=" * ((4 - len(b64_part) % 4) % 4)
        try:
            obj = json.loads(base64.b64decode(b64_part + pad).decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                return str(obj.get("fp") or ""), str(obj.get("alpn") or "")
        except Exception:
            return "", ""
    try:
        q = dict(parse_qsl(urlsplit(raw_uri).query, keep_blank_values=True))
        return str(q.get("fp") or ""), str(q.get("alpn") or "")
    except Exception:
        return "", ""


def audit_proxy_uri(raw_uri: str) -> SurgeonAuditReport:
    """Parse and evaluate Stealth & Security Score (0-100) for any supported proxy URI."""
    uri = (raw_uri or "").strip()
    if not uri:
        return SurgeonAuditReport(ok=False, error="لینک پراکسی خالی است")
    try:
        rec, ob = parse_uri(uri, json_filename="surgeon", enable_dual_core=True)
    except Exception as exc:
        return SurgeonAuditReport(ok=False, error=f"خطای پارس لینک: {exc}")

    fp, alpn = _extract_uri_params(uri, rec.protocol)
    score = 100
    issues: list[str] = []
    recs: list[str] = []

    sec = (rec.security or "none").lower()
    tr = (rec.transport or "tcp").lower()

    if rec.protocol in {"vless", "vmess", "trojan"} and sec in {"none", ""}:
        score -= 42
        issues.append("NO_TLS: ترافیک بدون رمزنگاری TLS/REALITY است (بسیار آسیب‌پذیر در برابر DPI)")
        recs.append("استفاده از TLS یا REALITY توصیه می‌شود")
    elif sec == "reality":
        score += 5  # Bonus for REALITY anti-probing
        if not fp:
            score -= 10
            issues.append("MISSING_UTLS_FP: اثرانگشت uTLS روی REALITY تنظیم نشده است")
            recs.append("مقدار fp=chrome یا fp=randomized تزریق کنید")
    elif sec == "tls":
        if not fp:
            score -= 12
            issues.append("MISSING_UTLS_FP: بدون uTLS ممکن است اثرانگشت Go/TLS توسط فایروال شناسایی شود")
            recs.append("تزریق fp=chrome یا fp=firefox پیشنهاد می‌شود")
        if not alpn:
            score -= 6
            issues.append("MISSING_ALPN: مقدار ALPN تنظیم نشده است")
            recs.append("تنظیم alpn=h2,http/1.1 باعث شباهت بیشتر به مرورگر واقعی می‌شود")

    if rec.allow_insecure:
        score -= 22
        issues.append("ALLOW_INSECURE: تایید گواهی TLS غیرفعال است (ریسک حملات MITM)")
        recs.append("گزینه «سخت‌سازی TLS (حذف allowInsecure)» را فعال کنید")

    if tr in DEPRECATED_XRAY_V26_TRANSPORTS:
        score -= 15
        issues.append(f"DEPRECATED_TRANSPORT: ترنسپورت {tr} در Xray v26 منسوخ شده و نیازمند sing-box است")
        recs.append("در صورت امکان به xhttp، ws یا grpc مهاجرت کنید")

    if rec.protocol == "shadowsocks":
        method = str(ob.get("settings", {}).get("servers", [{}])[0].get("method", "") or ob.get("method", "")).lower()
        if method in {"none", "plain", "rc4-md5", "aes-128-cfb", "aes-256-cfb"}:
            score -= 35
            issues.append(f"WEAK_SS_CIPHER: الگوریتم رمزنگاری ضعیف ({method})")
            recs.append("از aes-256-gcm، chacha20-ietf-poly1305 یا 2022-blake3-* استفاده کنید")

    if sec == "tls" and rec.server_port not in {443, 8443, 2053, 2083, 2087, 2096}:
        score -= 5
        issues.append(f"NON_STD_TLS_PORT: پورت {rec.server_port} خارج از پورت‌های استاندارد HTTPS است")

    score = max(0, min(100, score))
    if score >= 85:
        grade = "Stealth-Elite"
    elif score >= 68:
        grade = "Good"
    elif score >= 45:
        grade = "Caution"
    else:
        grade = "Weak"

    return SurgeonAuditReport(
        ok=True,
        protocol=rec.protocol,
        server=rec.server_host,
        port=rec.server_port,
        transport=rec.transport,
        security=rec.security,
        sni=rec.sni,
        host_header=rec.host_header,
        fingerprint=fp,
        alpn=alpn,
        allow_insecure=rec.allow_insecure,
        core_engine=rec.core_engine.value,
        remark=rec.remark,
        cdn_cloneable=(tr in CDN_FRIENDLY_TRANSPORTS and rec.protocol in {"vless", "vmess", "trojan"}),
        stealth_score=score,
        stealth_grade=grade,
        issues=issues,
        recommendations=recs,
        outbound_json=ob,
    )


def build_fragment_mux_xray_config(
    outbound: dict[str, Any],
    *,
    enable_fragment: bool = True,
    fragment_packets: str = "tlshello",
    fragment_length: str = "10-20",
    fragment_interval: str = "10-20",
    enable_mux: bool = False,
    mux_concurrency: int = 8,
    socks_port: int = 10808,
    http_port: int = 10809,
) -> dict[str, Any]:
    """Build a complete import-ready Xray JSON config with optional Fragment sockopt & Mux.Cool."""
    ob = orjson.loads(orjson.dumps(outbound))
    ob["tag"] = "proxy"
    if enable_mux and ob.get("protocol") in {"vless", "vmess", "trojan", "shadowsocks"}:
        # Never force Mux on XTLS Vision flow
        has_vision = False
        try:
            users = ob.get("settings", {}).get("vnext", [{}])[0].get("users", [{}])
            has_vision = any("vision" in str(u.get("flow", "")).lower() for u in users)
        except Exception:
            has_vision = False
        if not has_vision:
            ob["mux"] = {"enabled": True, "concurrency": max(1, min(32, int(mux_concurrency)))}

    outbounds: list[dict[str, Any]] = [ob]
    if enable_fragment:
        ss = ob.setdefault("streamSettings", {})
        so = ss.setdefault("sockopt", {})
        so["dialerProxy"] = "fragment"
        outbounds.append(
            {
                "tag": "fragment",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "AsIs",
                    "fragment": {
                        "packets": fragment_packets or "tlshello",
                        "length": fragment_length or "10-20",
                        "interval": fragment_interval or "10-20",
                    },
                },
                "streamSettings": {"sockopt": {"tcpNoDelay": True, "tcpKeepAliveIdle": 100}},
            }
        )
    outbounds.extend([{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}])

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": int(socks_port), "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": int(http_port), "protocol": "http"},
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": ["geoip:private", "geoip:ir"], "outboundTag": "direct"},
                {"type": "field", "domain": ["regexp:.*\\.ir$"], "outboundTag": "direct"},
            ],
        },
    }


def mutate_proxy_uri(
    raw_uri: str,
    *,
    fingerprint: str = "",
    alpn: str = "",
    harden_tls: bool = False,
    sni_override: str = "",
    host_override: str = "",
    address_override: str = "",
    port_override: int | None = None,
    remark_override: str = "",
    enable_fragment_json: bool = False,
    enable_mux_json: bool = False,
) -> dict[str, Any]:
    """Mutate & optimize a proxy URI and return before/after audit + optional Fragment/Mux Xray JSON."""
    before = audit_proxy_uri(raw_uri)
    if not before.ok:
        return {"ok": False, "error": before.error}

    uri = raw_uri.strip()
    applied: list[str] = []

    if address_override.strip():
        addr = address_override.strip()
        p_ov = port_override
        if ":" in addr and not addr.startswith("[") and p_ov is None:
            hp, pp = addr.rsplit(":", 1)
            if pp.isdigit():
                addr, p_ov = hp.strip(), int(pp)
        uri = build_revived_uri(uri, addr, p_ov)
        applied.append(f"address={addr}" + (f":{p_ov}" if p_ov else ""))

    if before.protocol == "vmess" and uri.lower().startswith("vmess://"):
        b64_part = uri[8:].strip().split("#", 1)[0]
        pad = "=" * ((4 - len(b64_part) % 4) % 4)
        obj = json.loads(base64.b64decode(b64_part + pad).decode("utf-8", errors="replace"))
        if fingerprint and fingerprint.lower() in VALID_UTLS_FPS:
            obj["fp"] = fingerprint.lower()
            applied.append(f"fp={fingerprint.lower()}")
        if alpn.strip():
            obj["alpn"] = alpn.strip()
            applied.append(f"alpn={alpn.strip()}")
        if sni_override.strip():
            obj["sni"] = sni_override.strip()
            applied.append(f"sni={sni_override.strip()}")
        if host_override.strip():
            obj["host"] = host_override.strip()
            applied.append(f"host={host_override.strip()}")
        if harden_tls:
            for k_rm in ("allowInsecure", "insecure", "skip-cert-verify"):
                obj.pop(k_rm, None)
            applied.append("harden_tls")
        if remark_override.strip():
            obj["ps"] = remark_override.strip()
            applied.append("remark")
        enc = base64.b64encode(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
        uri = f"vmess://{enc}"
    elif before.protocol in {"vless", "trojan", "hysteria2", "hy2", "tuic"}:
        sp = urlsplit(uri)
        q_pairs = parse_qsl(sp.query, keep_blank_values=True)
        q_map: dict[str, str] = {k: v for k, v in q_pairs}
        if fingerprint and fingerprint.lower() in VALID_UTLS_FPS:
            q_map["fp"] = fingerprint.lower()
            applied.append(f"fp={fingerprint.lower()}")
        if alpn.strip():
            q_map["alpn"] = alpn.strip()
            applied.append(f"alpn={alpn.strip()}")
        if sni_override.strip():
            q_map["sni"] = sni_override.strip()
            applied.append(f"sni={sni_override.strip()}")
        if host_override.strip():
            q_map["host"] = host_override.strip()
            applied.append(f"host={host_override.strip()}")
        if harden_tls:
            for k_rm in ("allowInsecure", "insecure", "skip-cert-verify"):
                q_map.pop(k_rm, None)
            applied.append("harden_tls")
        frag = quote(remark_override.strip(), safe="") if remark_override.strip() else sp.fragment
        if remark_override.strip():
            applied.append("remark")
        new_query = urlencode(q_map, safe=",:/")
        uri = urlunsplit((sp.scheme, sp.netloc, sp.path, new_query, frag))
    elif remark_override.strip():
        uri = apply_remark_to_uri(uri, remark_override.strip())
        applied.append("remark")

    after = audit_proxy_uri(uri)
    xray_json = None
    if after.ok and after.core_engine == "xray" and (enable_fragment_json or enable_mux_json):
        xray_json = build_fragment_mux_xray_config(
            after.outbound_json,
            enable_fragment=enable_fragment_json,
            enable_mux=enable_mux_json,
        )

    return {
        "ok": True,
        "original_uri": raw_uri.strip(),
        "mutated_uri": uri,
        "applied_mutations": applied,
        "before": before.to_dict(),
        "after": after.to_dict(),
        "score_delta": after.stealth_score - before.stealth_score,
        "xray_json": xray_json,
    }


def clone_with_clean_ips(
    raw_uri: str,
    clean_ips: list[str] | str,
    *,
    max_clones: int = 30,
    remark_prefix: str = "CF-Clean",
    fingerprint: str = "chrome",
    harden_tls: bool = True,
) -> dict[str, Any]:
    """Mass-clone a CDN-backed proxy URI across a list of Clean IPs with uTLS & remark tagging."""
    base_audit = audit_proxy_uri(raw_uri)
    if not base_audit.ok:
        return {"ok": False, "error": base_audit.error}

    if isinstance(clean_ips, str):
        ip_list = [
            tok.strip()
            for line in clean_ips.splitlines()
            for tok in line.split(",")
            if tok.strip() and not tok.strip().startswith("#")
        ]
    else:
        ip_list = [str(x).strip() for x in clean_ips if str(x).strip()]

    dedup_ips = list(dict.fromkeys(ip_list))[: max(1, min(100, int(max_clones)))]
    if not dedup_ips:
        return {"ok": False, "error": "لیست آی‌پی تمیز خالی است"}

    cloned_uris: list[str] = []
    for idx, ep in enumerate(dedup_ips, start=1):
        host_part = ep.split("#", 1)[0].strip()
        if not host_part:
            continue
        rmk = f"{remark_prefix}-{idx:02d}-{host_part}"
        res = mutate_proxy_uri(
            raw_uri,
            fingerprint=fingerprint,
            harden_tls=harden_tls,
            address_override=host_part,
            remark_override=rmk,
        )
        if res.get("ok") and res.get("mutated_uri"):
            cloned_uris.append(res["mutated_uri"])

    plain_txt = "\n".join(cloned_uris)
    b64_txt = base64.b64encode(plain_txt.encode("utf-8")).decode("ascii") if plain_txt else ""
    return {
        "ok": True,
        "count": len(cloned_uris),
        "cdn_cloneable": base_audit.cdn_cloneable,
        "warning": "" if base_audit.cdn_cloneable else "هشدار: ترنسپورت این لینک WS/gRPC/XHTTP نیست؛ ممکن است پشت CDN کلودفلر نباشد.",
        "uris": cloned_uris,
        "base64": b64_txt,
    }
