"""Multi-Format Subscription & Config Exporter (Base64, Clash/Mihomo, sing-box 1.14+, Xray, Shadowrocket/Surge/QuanX).

Clash YAML rendering & routing domain constants live in storage/clash_renderer.py and are
re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import base64
import re
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from models.schemas import PRIVATE_LAN_IPV4_CIDRS, CoreEngine, HealthyProxyRecord
from parsers.normalizer import parse_query_params
from parsers.registry import parse_uri
from storage.clash_renderer import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    AI_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    KYC_BANK_DOMAIN_SUFFIXES,
    VALID_ROUTING_MODES,
    _SAFE_TAG_RE,
    _build_clash_entries_with_meta,
    _has_ai_unlock,
    _is_bank_ready_candidate,
    _render_clash_yaml,
    _uri_to_clash_dict,
    _yaml_quote,
    render_clash_from_records,
)
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines


def _build_singbox_standard_reality_outbound(uri: str, tag: str) -> dict[str, Any] | None:
    """تبدیل لینک VLESS/Trojan REALITY استاندارد (بدون MLKEM/xhttp) به Outbound سازگار با sing-box 1.14+."""
    from parsers.vless_vmess import build_singbox_tls_and_transport

    low = uri.lower()
    if "mlkem" in low or "pqv=" in low:
        return None
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    if scheme not in {"vless", "trojan"}:
        return None
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    cred = unquote(parsed.username or "").strip()
    if not host or not cred or not (1 <= port <= 65535):
        return None
    params = parse_query_params(parsed.query)
    if (params.get("security") or "").lower() != "reality":
        return None
    transport = (params.get("type") or "tcp").strip().lower()
    if transport == "raw":
        transport = "tcp"
    if transport not in {"tcp", "grpc"}:
        return None
    pbk = (params.get("pbk") or "").strip()
    if not pbk:
        return None
    sid = (params.get("sid") or "").strip()
    sni = params.get("sni") or params.get("servername") or host
    fp = params.get("fp") or params.get("fingerprint") or "chrome"
    alpn = [a.strip() for a in params.get("alpn", "").split(",") if a.strip()]
    tls_obj, tr_obj = build_singbox_tls_and_transport(
        transport=transport,
        security="reality",
        host_addr=host,
        sni=sni,
        alpn=alpn,
        fp=fp,
        allow_insecure=False,
        pbk=pbk,
        sid=sid,
        path=params.get("path", ""),
        host_header=params.get("host", ""),
        service_name=params.get("servicename", ""),
        header_type=params.get("headertype", ""),
    )
    if scheme == "vless":
        ob: dict[str, Any] = {
            "type": "vless",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": cred,
        }
        flow = (params.get("flow") or "").strip()
        if flow:
            ob["flow"] = flow
    else:
        ob = {
            "type": "trojan",
            "tag": tag,
            "server": host,
            "server_port": port,
            "password": cred,
        }
    if tls_obj:
        ob["tls"] = tls_obj
    if tr_obj:
        ob["transport"] = tr_obj
    return ob


def build_singbox_from_records(
    recs: list[HealthyProxyRecord],
    *,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
    max_nodes: int = 120,
    rules_base_url: str = "",
) -> dict[str, Any]:
    """
    ساخت پروفایل استاندارد sing-box 1.14+:
    - پشتیبانی از REALITY استاندارد (فقط REALITY دارای MLKEM768 ناسازگار با sing-box استوک رد می‌شود).
    - مسیریابی واقعی ایران (`.ir` و بانک‌ها مستقیم، بلاک تبلیغات با `action: reject`، گروه `ai-auto` و `bank-select`، DNS ضدنشت DoH).
    """
    mode = routing_mode if routing_mode in VALID_ROUTING_MODES else "iran-smart"
    proxy_obs: list[dict[str, Any]] = []
    tags: list[str] = []
    ai_tags: list[str] = []
    kyc_tags: list[str] = []

    for idx, h in enumerate(recs[: max(1, max_nodes)], start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        tag = f"p_{idx}_{(h.country_code or 'xx').lower()}_{h.protocol}"
        ob: dict[str, Any] | None = None
        if h.security == "reality":
            if "mlkem" in u.lower() or "pqv=" in u.lower():
                continue
            ob = _build_singbox_standard_reality_outbound(u, tag)
        else:
            try:
                _, ob = parse_uri(u, json_filename="export", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                ob["tag"] = tag
            except Exception:
                ob = None
        if ob is None:
            continue
        proxy_obs.append(ob)
        tags.append(tag)
        if _has_ai_unlock(h):
            ai_tags.append(tag)
        if _is_bank_ready_candidate(h):
            kyc_tags.append(tag)

    outbounds: list[dict[str, Any]] = []
    if tags:
        outbounds.append({"type": "selector", "tag": "proxy", "outbounds": ["auto", *tags]})
        outbounds.append(
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": list(tags),
                "url": "http://cp.cloudflare.com/generate_204",
                "interval": "3m",
            }
        )
        if mode == "iran-smart":
            outbounds.append(
                {
                    "type": "selector",
                    "tag": "ai-proxy",
                    "outbounds": [*ai_tags[:25], "auto", "proxy"] if ai_tags else ["auto", "proxy"],
                }
            )
            outbounds.append(
                {
                    "type": "selector",
                    "tag": "bank-proxy",
                    "outbounds": [*kyc_tags[:20], "proxy"] if kyc_tags else ["proxy"],
                }
            )
        outbounds.extend(proxy_obs)
    outbounds.append({"type": "direct", "tag": "direct"})

    r_base = (rules_base_url or "").strip().rstrip("/")
    route_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    rule_sets: list[dict[str, Any]] = []
    if r_base and mode == "iran-smart":
        rule_sets.append({"tag": "iran-direct", "type": "remote", "format": "source", "url": f"{r_base}/iran_direct.json", "download_detour": "direct"})
        if block_ads:
            rule_sets.append({"tag": "iran-ads", "type": "remote", "format": "source", "url": f"{r_base}/iran_ads.json", "download_detour": "direct"})
            route_rules.append({"rule_set": "iran-ads", "action": "reject"})
        route_rules.append({"rule_set": "iran-direct", "outbound": "direct"})
        if tags:
            rule_sets.append({"tag": "ai-domains", "type": "remote", "format": "source", "url": f"{r_base}/ai_domains.json", "download_detour": "direct"})
            rule_sets.append({"tag": "kyc-bank", "type": "remote", "format": "source", "url": f"{r_base}/kyc_bank.json", "download_detour": "direct"})
            route_rules.append({"rule_set": "ai-domains", "outbound": "ai-proxy"})
            route_rules.append({"rule_set": "kyc-bank", "outbound": "bank-proxy"})
    else:
        if block_ads:
            route_rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})
        if mode == "iran-smart":
            route_rules.append({"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "outbound": "direct"})
            if tags:
                route_rules.append({"domain_suffix": list(AI_DOMAIN_SUFFIXES), "outbound": "ai-proxy"})
                route_rules.append({"domain_suffix": list(KYC_BANK_DOMAIN_SUFFIXES), "outbound": "bank-proxy"})

    dns_cfg: dict[str, Any] = {
        "servers": [
            {
                "type": "https",
                "tag": "remote-doh",
                "server": "1.1.1.1",
                "server_port": 443,
                "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                "detour": "proxy" if tags else "direct",
            },
            {"type": "local", "tag": "local-dns"},
        ],
        "rules": (
            [{"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "server": "local-dns"}]
            if mode == "iran-smart"
            else []
        ),
        "final": "remote-doh",
        "strategy": "ipv4_only",
    }

    return {
        "log": {"level": "warn"},
        "dns": dns_cfg,
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": outbounds,
        "route": {
            "rules": route_rules,
            **({"rule_set": rule_sets} if rule_sets else {}),
            "final": "proxy" if tags else "direct",
            "default_domain_resolver": "local-dns",
            "auto_detect_interface": True,
        },
    }


def build_xray_from_records(
    recs: list[HealthyProxyRecord],
    *,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
    max_nodes: int = 80,
) -> dict[str, Any]:
    """ساخت پروفایل استاندارد Xray Balanced (leastPing) همراه با DNS ضدنشت DoH و مسیریابی هوشمند ایران."""
    mode = routing_mode if routing_mode in VALID_ROUTING_MODES else "iran-smart"
    proxy_obs: list[dict[str, Any]] = []
    tags: list[str] = []
    for idx, h in enumerate(recs[: max(1, max_nodes)], start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        try:
            _, ob = parse_uri(u, json_filename="export", enable_dual_core=False, force_core=CoreEngine.XRAY)
            tag = f"proxy-{idx:03d}"
            ob["tag"] = tag
            proxy_obs.append(ob)
            tags.append(tag)
        except Exception:
            continue

    outbounds = [
        *proxy_obs,
        {"tag": "direct", "protocol": "freedom", "settings": {}},
        {"tag": "block", "protocol": "blackhole", "settings": {}},
    ]

    rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(PRIVATE_LAN_IPV4_CIDRS), "outboundTag": "direct"},
    ]
    if block_ads:
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES], "outboundTag": "block"})
    if mode == "iran-smart":
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in IRAN_DIRECT_DOMAIN_SUFFIXES],
                "outboundTag": "direct",
            }
        )
    if tags:
        rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "auto-balancer"})
    else:
        rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})

    cfg: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": [
                "https+local://1.1.1.1/dns-query",
                {"address": "1.1.1.1", "domains": ["domain:ir", "domain:shaparak.ir"]},
            ]
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": (
                [{"tag": "auto-balancer", "selector": ["proxy-"], "strategy": {"type": "leastPing"}}]
                if tags
                else []
            ),
            "rules": rules,
        },
    }
    if tags:
        cfg["observatory"] = {
            "subjectSelector": ["proxy-"],
            "probeURL": "http://cp.cloudflare.com/generate_204",
            "probeInterval": "1m",
        }
    return cfg


class MultiFormatExporter:
    """
    صادرکننده چندفرمتی شی‌ءگرا (نسخه v57 — مسیریابی هوشمند ایران + DNS ضدنشت + گروه‌های کشوری/AI/بانکی):
    - تولید خروجی Base64، Clash/Mihomo YAML، sing-box JSON (1.14+)، Xray Balanced JSON
    - دسته‌بندی خودکار بر اساس کشور (`by_country/<CC>.txt`) و پروتکل (`by_protocol/<proto>.txt`)
    """

    def __init__(self, output_dir: Path) -> None:
        self._out_dir = output_dir
        self._exp_dir = output_dir / "exports"

    @property
    def exports_dir(self) -> Path:
        return self._exp_dir

    def export_all(
        self,
        healthy_records: list[HealthyProxyRecord],
        *,
        cut_hashes: set[str] | None = None,
        min_clean_score: int = 70,
        routing_mode: str = "iran-smart",
        block_ads: bool = True,
    ) -> dict[str, Any]:
        """تولید یکپارچه تمامی خروجی‌های چندفرمتی از لیست نهایی پراکسی‌های سالم."""
        cuts = cut_hashes or set()
        eff_mode = routing_mode if routing_mode in VALID_ROUTING_MODES else "iran-smart"
        active = [h for h in healthy_records if h.canonical_hash not in cuts]
        active.sort(
            key=lambda h: (
                0 if h.is_clean_residential else 1,
                -(h.clean_score or 0),
                -(h.real_speed_kbps or h.speed_kbps or 0.0),
                h.ping_ms,
            )
        )
        clean_recs = [
            h
            for h in active
            if h.clean_score is not None and h.clean_score >= min_clean_score and bool(h.is_clean_residential)
        ]

        self._exp_dir.mkdir(parents=True, exist_ok=True)
        (self._exp_dir / "by_country").mkdir(parents=True, exist_ok=True)
        (self._exp_dir / "by_protocol").mkdir(parents=True, exist_ok=True)
        (self._exp_dir / "by_cdn").mkdir(parents=True, exist_ok=True)

        ver_uris = list(dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in active if (h.working_uri or h.revived_uri or h.raw_uri)))
        cln_uris = list(dict.fromkeys(h.working_uri or h.revived_uri or h.raw_uri for h in clean_recs if (h.working_uri or h.revived_uri or h.raw_uri)))

        ver_b64 = base64.b64encode("\n".join(ver_uris).encode("utf-8")) if ver_uris else b""
        cln_b64 = base64.b64encode("\n".join(cln_uris).encode("utf-8")) if cln_uris else b""
        atomic_write_bytes(self._exp_dir / "verified_base64.txt", ver_b64, fsync=False)
        atomic_write_bytes(self._exp_dir / "clean_base64.txt", cln_b64, fsync=False)

        clash_ver_yaml, clash_ver_cnt = render_clash_from_records(active, routing_mode=eff_mode, block_ads=block_ads)
        clash_cln_yaml, _ = render_clash_from_records(clean_recs, routing_mode=eff_mode, block_ads=block_ads)
        atomic_write_bytes(self._exp_dir / "clash_verified.yaml", clash_ver_yaml.encode("utf-8"), fsync=False)
        atomic_write_bytes(self._exp_dir / "clash_clean.yaml", clash_cln_yaml.encode("utf-8"), fsync=False)

        sb_ver = build_singbox_from_records(active, routing_mode=eff_mode, block_ads=block_ads, max_nodes=120)
        sb_cln = build_singbox_from_records(clean_recs, routing_mode=eff_mode, block_ads=block_ads, max_nodes=120)
        xr_bal = build_xray_from_records(active, routing_mode=eff_mode, block_ads=block_ads, max_nodes=80)
        atomic_write_bytes(self._exp_dir / "singbox_verified.json", orjson.dumps(sb_ver, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "singbox_clean.json", orjson.dumps(sb_cln, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "xray_balanced.json", orjson.dumps(xr_bal, option=orjson.OPT_INDENT_2), fsync=False)

        from utils.cdn_detector import annotate_cdn_on_healthy
        by_cc: dict[str, list[str]] = defaultdict(list)
        by_proto: dict[str, list[str]] = defaultdict(list)
        by_cdn: dict[str, list[str]] = defaultdict(list)
        cdn_items_meta: list[dict[str, Any]] = []
        for h in active:
            annotate_cdn_on_healthy(h)
            u = h.working_uri or h.revived_uri or h.raw_uri
            if not u:
                continue
            cc = (h.country_code or "XX").upper()
            pr = (h.protocol or "other").lower()
            cdn_lbl = (h.cdn_type or ("Cloudflare" if h.is_cloudflare else "Direct")).strip() or "Direct"
            by_cc[cc].append(u)
            by_proto[pr].append(u)
            by_cdn[cdn_lbl].append(u)
            cdn_items_meta.append({
                "uri": u,
                "protocol": h.protocol,
                "country_code": cc,
                "scan_route": h.scan_route,
                "ping_ms": round(float(h.ping_ms or 0.0), 1),
                "is_cdn": bool(h.is_cdn),
                "cdn_type": cdn_lbl,
                "exit_ipv4": h.exit_ipv4,
                "dpi_profile": h.dpi_profile,
            })

        for cc, uris in by_cc.items():
            safe_cc = re.sub(r"[^A-Z0-9_-]", "", cc) or "XX"
            atomic_write_lines(self._exp_dir / "by_country" / f"{safe_cc}.txt", list(dict.fromkeys(uris)))
        for pr, uris in by_proto.items():
            safe_pr = re.sub(r"[^a-z0-9_-]", "", pr) or "other"
            atomic_write_lines(self._exp_dir / "by_protocol" / f"{safe_pr}.txt", list(dict.fromkeys(uris)))
        cdn_counts: dict[str, int] = {}
        for cdn_k, uris in by_cdn.items():
            uniq_u = list(dict.fromkeys(uris))
            cdn_counts[cdn_k] = len(uniq_u)
            safe_cdn = re.sub(r"[^A-Za-z0-9_-]", "", cdn_k) or "Direct"
            atomic_write_lines(self._exp_dir / "by_cdn" / f"{safe_cdn}.txt", uniq_u)
        cdn_summary_payload = {
            "total_healthy": len(cdn_items_meta),
            "cdn_total": sum(1 for x in cdn_items_meta if x["is_cdn"]),
            "direct_total": sum(1 for x in cdn_items_meta if not x["is_cdn"]),
            "by_cdn_type": dict(sorted(cdn_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "proxies": cdn_items_meta,
        }
        atomic_write_bytes(
            self._exp_dir / "cdn_summary.json",
            orjson.dumps(cdn_summary_payload, option=orjson.OPT_INDENT_2),
            fsync=False,
        )

        from utils.rule_sets import (
            ensure_local_rule_sets,
            render_quantumultx_list,
            render_shadowrocket_sub,
            render_surge_profile,
        )
        ensure_local_rule_sets(self._out_dir)
        from utils.iran_direct_rules import (
            SecurityProfile,
            build_xray_chocolate4u_from_records,
            write_iran_direct_single_exports,
        )
        xr_c4u = build_xray_chocolate4u_from_records(
            active,
            security=SecurityProfile(block_ads=block_ads),
            max_nodes=80,
        )
        atomic_write_bytes(
            self._exp_dir / "xray_balanced_chocolate4u.json",
            orjson.dumps(xr_c4u, option=orjson.OPT_INDENT_2),
            fsync=False,
        )
        iran_direct_info = write_iran_direct_single_exports(
            self._out_dir,
            active[0] if active else None,
            block_ads=block_ads,
        )
        iran_direct_info["files"]["balanced_chocolate4u"] = str(self._exp_dir / "xray_balanced_chocolate4u.json")
        sr_bytes = render_shadowrocket_sub(ver_uris, status_line=f"Alive:{len(ver_uris)} | Clean:{len(cln_uris)}")
        surge_txt, surge_cnt = render_surge_profile(active, routing_mode=eff_mode, block_ads=block_ads)
        quanx_txt, quanx_cnt = render_quantumultx_list(active)
        atomic_write_bytes(self._exp_dir / "shadowrocket.txt", sr_bytes, fsync=False)
        atomic_write_bytes(self._exp_dir / "surge.conf", surge_txt.encode("utf-8"), fsync=False)
        atomic_write_bytes(self._exp_dir / "quanx.txt", quanx_txt.encode("utf-8"), fsync=False)

        sb_proxy_cnt = sum(1 for ob in sb_ver.get("outbounds", []) if str(ob.get("tag", "")).startswith("p_"))
        xr_proxy_cnt = sum(1 for ob in xr_bal.get("outbounds", []) if str(ob.get("tag", "")).startswith("proxy-"))
        balancer_info: dict[str, Any] = {}
        try:
            from utils.qos_balancer import export_smart_balancer_suite
            balancer_info = export_smart_balancer_suite(
                self._out_dir,
                active,
                routing_mode=eff_mode,
                block_ads=block_ads,
            )
        except Exception:
            balancer_info = {}

        return {
            "routing_mode": eff_mode,
            "balancer_nodes": int(balancer_info.get("xray_nodes", 0) or 0),
            "block_ads": bool(block_ads),
            "verified_count": len(ver_uris),
            "clean_count": len(cln_uris),
            "clash_verified_count": clash_ver_cnt,
            "singbox_verified_count": sb_proxy_cnt,
            "xray_balanced_count": xr_proxy_cnt,
            "surge_count": surge_cnt,
            "quanx_count": quanx_cnt,
            "countries": sorted(by_cc.keys()),
            "protocols": sorted(by_proto.keys()),
            "cdn_counts": cdn_counts,
            "iran_direct_single_export": iran_direct_info,
        }
