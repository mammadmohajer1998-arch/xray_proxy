"""Multi-Edge Self-Healing Cloudflare & Multi-CDN Failover Exporter (v86 Refactored).

Wraps each top Cloudflare or non-CF CDN proxy (Fastly/Gcore/CloudFront/ArvanCloud/BunnyCDN)
with 3-5 Clean Edge IPs from DISTINCT /24 subnets and exports ready-to-import self-healing
failover profiles for Xray (Observatory + leastPing), sing-box 1.14+ (urltest + selector),
Clash/Mihomo (per-node fallback + url-test), and expanded URIs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from models.schemas import PRIVATE_LAN_IPV4_CIDRS, CoreEngine, HealthyProxyRecord
from parsers.registry import parse_uri
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    _uri_to_clash_dict,
    _yaml_quote,
)
from utils import json_compat as orjson
from utils.cdn_detector import annotate_cdn_on_healthy
from utils.cf_cleaner import CleanCfEndpoint, build_revived_uri
from utils.country_meta import apply_remark_to_uri
from utils.io_helpers import atomic_write_bytes, atomic_write_lines

_SAFE_TAG = re.compile(r"[^a-zA-Z0-9_-]+")


def _slash24_key(ip: str) -> str:
    parts = (ip or "").strip().split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}"
    return (ip or "").strip()


def select_diverse_clean_edges(
    endpoints: list[CleanCfEndpoint],
    *,
    max_edges: int = 4,
) -> list[CleanCfEndpoint]:
    """انتخاب ۳ تا ۵ آی‌پی تمیز لبه با اولویت ساب‌نت‌های /24 کاملاً مجزا و کمترین پینگ."""
    if not endpoints:
        return []
    ordered = sorted(endpoints, key=lambda e: float(e.latency_ms or 9999.0))
    chosen: list[CleanCfEndpoint] = []
    used_24: set[str] = set()
    used_ip: set[str] = set()
    cap = max(1, min(8, int(max_edges)))

    for ep in ordered:
        if len(chosen) >= cap:
            break
        k24 = _slash24_key(ep.ip)
        if ep.ip in used_ip or k24 in used_24:
            continue
        used_ip.add(ep.ip)
        used_24.add(k24)
        chosen.append(ep)

    for ep in ordered:
        if len(chosen) >= cap:
            break
        if ep.ip in used_ip:
            continue
        used_ip.add(ep.ip)
        chosen.append(ep)

    return chosen


def _build_failover_xray_config(
    xray_obs: list[dict[str, Any]],
    *,
    selector_prefix: str,
    balancer_tag: str,
    socks_port: int,
    http_port: int,
    probe_interval: str,
    routing_mode: str,
    block_ads: bool,
) -> dict[str, Any]:
    """سازنده واحد کانفیگ Xray Observatory + leastPing برای هر دو بسته CF و Multi-CDN."""
    rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(PRIVATE_LAN_IPV4_CIDRS), "outboundTag": "direct"},
    ]
    if block_ads:
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES], "outboundTag": "block"})
    if routing_mode == "iran-smart":
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in IRAN_DIRECT_DOMAIN_SUFFIXES], "outboundTag": "direct"})
    rules.append({"type": "field", "network": "tcp,udp", "balancerTag": balancer_tag if xray_obs else "direct"})

    balancers = (
        [
            {
                "tag": balancer_tag,
                "selector": [selector_prefix],
                "strategy": {"type": "leastPing"},
                "fallbackTag": xray_obs[0]["tag"],
            }
        ]
        if xray_obs
        else []
    )
    return {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https+local://1.1.1.1/dns-query", {"address": "1.1.1.1", "domains": ["domain:ir"]}]},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": http_port, "protocol": "http"},
        ],
        "outbounds": [
            *xray_obs,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "observatory": {
            "subjectSelector": [selector_prefix],
            "probeURL": "http://cp.cloudflare.com/generate_204",
            "probeInterval": probe_interval,
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": balancers,
            "rules": rules,
        },
    }


def _build_failover_singbox_config(
    sb_obs: list[dict[str, Any]],
    sb_tags: list[str],
    *,
    proxy_tag: str,
    auto_tag: str,
    mixed_port: int,
    interval: str,
    tolerance: int,
    routing_mode: str,
    block_ads: bool,
) -> dict[str, Any]:
    """سازنده واحد کانفیگ sing-box 1.14+ (selector + urltest + typed DoH + default_domain_resolver)."""
    outbounds: list[dict[str, Any]] = []
    if sb_tags:
        outbounds.append({"type": "selector", "tag": proxy_tag, "outbounds": [auto_tag, *sb_tags]})
        outbounds.append(
            {
                "type": "urltest",
                "tag": auto_tag,
                "outbounds": list(sb_tags),
                "url": "http://cp.cloudflare.com/generate_204",
                "interval": interval,
                "tolerance": tolerance,
            }
        )
        outbounds.extend(sb_obs)
    outbounds.append({"type": "direct", "tag": "direct"})

    rules: list[dict[str, Any]] = [{"action": "sniff"}, {"ip_is_private": True, "outbound": "direct"}]
    if block_ads:
        rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})
    if routing_mode == "iran-smart":
        rules.append({"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "outbound": "direct"})

    final_tag = proxy_tag if sb_tags else "direct"
    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "remote-doh",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                    "detour": final_tag,
                },
                {"type": "local", "tag": "local-dns"},
            ],
            "final": "remote-doh",
            "strategy": "ipv4_only",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixed_port}],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_tag,
            "default_domain_resolver": "local-dns",
            "auto_detect_interface": True,
        },
    }


def _render_failover_clash_yaml(
    clash_entries: list[dict[str, Any]],
    node_groups: list[tuple[str, list[str]]],
    *,
    mixed_port: int,
    main_group: str,
    auto_group: str,
    fallback_group: str | None,
    interval: int,
    tolerance: int,
    routing_mode: str,
) -> str:
    """سازنده واحد پروفایل Clash/Mihomo YAML برای هر دو بسته CF و Multi-CDN."""
    lines = [
        f"mixed-port: {mixed_port}",
        "allow-lan: false",
        "mode: rule",
        "unified-delay: true",
        "tcp-concurrent: true",
        "proxies:",
    ]
    all_names: list[str] = []
    for ce in clash_entries:
        all_names.append(str(ce["name"]))
        lines.append("  - " + orjson.dumps(ce).decode("utf-8"))

    lines.append("proxy-groups:")
    if fallback_group:
        lines.extend([
            f"  - name: {main_group}",
            "    type: select",
            "    proxies:",
            f"      - {auto_group}",
            f"      - {fallback_group}",
        ])
        for grp_nm, _ in node_groups:
            lines.append(f"      - {_yaml_quote(grp_nm)}")
    lines.extend([
        f"  - name: {auto_group}",
        "    type: url-test",
        "    url: http://cp.cloudflare.com/generate_204",
        f"    interval: {interval}",
        f"    tolerance: {tolerance}",
        "    proxies:",
    ])
    for nm in (all_names or ["DIRECT"]):
        lines.append(f"      - {_yaml_quote(nm)}")

    if fallback_group:
        lines.extend([
            f"  - name: {fallback_group}",
            "    type: fallback",
            "    url: http://cp.cloudflare.com/generate_204",
            f"    interval: {interval}",
            "    proxies:",
        ])
        for nm in (all_names or ["DIRECT"]):
            lines.append(f"      - {_yaml_quote(nm)}")

    for grp_nm, mems in node_groups:
        lines.extend([
            f"  - name: {_yaml_quote(grp_nm)}",
            "    type: fallback",
            "    url: http://cp.cloudflare.com/generate_204",
            f"    interval: {interval}",
            "    proxies:",
        ])
        for m in mems:
            lines.append(f"      - {_yaml_quote(m)}")

    lines.extend([
        "rules:",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    ])
    if routing_mode == "iran-smart":
        for d in IRAN_DIRECT_DOMAIN_SUFFIXES[:15]:
            lines.append(f"  - DOMAIN-SUFFIX,{d},DIRECT")
        lines.append("  - GEOIP,IR,DIRECT,no-resolve")
    lines.append(f"  - MATCH,{main_group if fallback_group else auto_group}")
    lines.append("")
    return "\n".join(lines)


@dataclass(slots=True)
class MultiEdgeExportResult:
    source_cf_nodes: int = 0
    edges_per_node: int = 0
    total_edge_variants: int = 0
    xray_outbounds: int = 0
    singbox_outbounds: int = 0
    clash_proxies: int = 0
    files: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_cf_nodes": self.source_cf_nodes,
            "edges_per_node": self.edges_per_node,
            "total_edge_variants": self.total_edge_variants,
            "xray_outbounds": self.xray_outbounds,
            "singbox_outbounds": self.singbox_outbounds,
            "clash_proxies": self.clash_proxies,
            "files": self.files or {},
        }


def build_cf_multi_edge_bundle(
    healthy_records: list[HealthyProxyRecord],
    clean_cf_endpoints: list[CleanCfEndpoint],
    *,
    output_dir: Path,
    cut_hashes: set[str] | None = None,
    max_cf_nodes: int = 12,
    edges_per_node: int = 4,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> MultiEdgeExportResult:
    """تولید کامل بسته Failover چند-آی‌پی برای نودهای کلودفلری سالم (Xray + sing-box 1.14+ + Clash + URIs)."""
    cuts = cut_hashes or set()
    diverse_edges = select_diverse_clean_edges(clean_cf_endpoints, max_edges=edges_per_node)
    if not diverse_edges:
        return MultiEdgeExportResult()

    cf_nodes: list[HealthyProxyRecord] = []
    for h in healthy_records:
        if h.canonical_hash in cuts:
            continue
        cls = annotate_cdn_on_healthy(h)
        if cls.cdn_type.startswith("Cloudflare") and h.security != "reality":
            cf_nodes.append(h)

    cf_nodes.sort(
        key=lambda h: (
            0 if h.is_clean_residential else 1,
            -(h.clean_score or 0),
            float(h.ping_ms or 9999.0),
        )
    )
    selected_nodes = cf_nodes[: max(1, int(max_cf_nodes))]
    if not selected_nodes:
        return MultiEdgeExportResult()

    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)

    expanded_uris: list[str] = []
    xray_obs: list[dict[str, Any]] = []
    sb_obs: list[dict[str, Any]] = []
    sb_tags: list[str] = []
    clash_entries: list[dict[str, Any]] = []
    clash_node_groups: list[tuple[str, list[str]]] = []

    for n_idx, h in enumerate(selected_nodes, start=1):
        base_uri = h.raw_uri or h.working_uri
        if not base_uri:
            continue
        node_slug = _SAFE_TAG.sub("", f"cf{n_idx}_{(h.country_code or 'xx').lower()}_{h.protocol}")
        group_clash_names: list[str] = []

        for e_idx, ep in enumerate(diverse_edges, start=1):
            use_port = ep.port if h.security == "tls" else None
            edge_uri_raw = build_revived_uri(base_uri, ep.ip, new_port=use_port)
            edge_rem = f"{(h.remark or node_slug)[:48]} [Edge-{e_idx}:{_slash24_key(ep.ip)}]"
            edge_uri = apply_remark_to_uri(edge_uri_raw, edge_rem)
            expanded_uris.append(edge_uri)

            xr_tag = f"cf-edge-{n_idx:02d}-{e_idx}"
            try:
                _, xr_ob = parse_uri(edge_uri, json_filename="cf_failover", enable_dual_core=False, force_core=CoreEngine.XRAY)
                xr_ob["tag"] = xr_tag
                xray_obs.append(xr_ob)
            except Exception:
                pass

            sb_tag = f"cf_{n_idx:02d}_e{e_idx}"
            try:
                _, sb_ob = parse_uri(edge_uri, json_filename="cf_failover", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                sb_ob["tag"] = sb_tag
                sb_obs.append(sb_ob)
                sb_tags.append(sb_tag)
            except Exception:
                pass

            cl_name = f"CF-{n_idx:02d}-E{e_idx}-{h.country_code or 'XX'}-{_slash24_key(ep.ip)}"
            cl_d = _uri_to_clash_dict(edge_uri, cl_name)
            if cl_d is not None:
                clash_entries.append(cl_d)
                group_clash_names.append(cl_name)

        if group_clash_names:
            clash_node_groups.append((f"CF-Node-{n_idx:02d}-{h.country_code or 'XX'}", group_clash_names))

    uris_path = exp_dir / "cf_multi_edge_uris.txt"
    xr_path = exp_dir / "cf_multi_edge_xray.json"
    sb_path = exp_dir / "cf_multi_edge_singbox.json"
    cl_path = exp_dir / "cf_multi_edge_clash.yaml"

    xr_cfg = _build_failover_xray_config(
        xray_obs,
        selector_prefix="cf-edge-",
        balancer_tag="cf-multi-edge-auto",
        socks_port=10808,
        http_port=10809,
        probe_interval="30s",
        routing_mode=routing_mode,
        block_ads=block_ads,
    )
    sb_cfg = _build_failover_singbox_config(
        sb_obs,
        sb_tags,
        proxy_tag="proxy",
        auto_tag="cf-auto",
        mixed_port=2080,
        interval="45s",
        tolerance=40,
        routing_mode=routing_mode,
        block_ads=block_ads,
    )
    cl_yaml = _render_failover_clash_yaml(
        clash_entries,
        clash_node_groups,
        mixed_port=7890,
        main_group="CF-MULTI-EDGE",
        auto_group="CF-AUTO-FASTEST",
        fallback_group="CF-FALLBACK",
        interval=45,
        tolerance=40,
        routing_mode=routing_mode,
    )

    from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

    c4u_path = exp_dir / "cf_multi_edge_xray_chocolate4u.json"
    xr_c4u_cfg = build_multi_proxy_xray_chocolate4u_lite(
        xray_obs,
        remarks="CF Multi-Edge Failover [Iran-Direct Secure Lite · Chocolate4U]",
        selector_prefix="cf-edge-",
        balancer_tag="cf-multi-edge-auto",
        probe_interval="30s",
        security=SecurityProfile(block_ads=block_ads),
        socks_port=10808,
        http_port=10809,
    )
    atomic_write_lines(uris_path, list(dict.fromkeys(expanded_uris)), fsync=False)
    atomic_write_bytes(xr_path, orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(c4u_path, orjson.dumps(xr_c4u_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(sb_path, orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(cl_path, cl_yaml.encode("utf-8"), fsync=False)

    return MultiEdgeExportResult(
        source_cf_nodes=len(selected_nodes),
        edges_per_node=len(diverse_edges),
        total_edge_variants=len(expanded_uris),
        xray_outbounds=len(xray_obs),
        singbox_outbounds=len(sb_obs),
        clash_proxies=len(clash_entries),
        files={
            "uris": str(uris_path),
            "xray": str(xr_path),
            "xray_chocolate4u": str(c4u_path),
            "singbox": str(sb_path),
            "clash": str(cl_path),
        },
    )


def build_multi_cdn_failover_bundles(
    healthy_records: list[HealthyProxyRecord],
    clean_edges_by_cdn: dict[str, list[Any]],
    *,
    output_dir: Path,
    max_nodes_per_cdn: int = 8,
    edges_per_node: int = 3,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """
    گسترش بسته‌بندی Multi-Edge Failover برای تمام CDNهای غیرکلودفلر (Fastly، Gcore، CloudFront، ArvanCloud، BunnyCDN — v86):
    - برای هر نود سالم CDN، ۳ تا ۵ آی‌پی لبه تمیز از ساب‌نت‌های /24 مجزا تولید و در فایل‌های واحد ذخیره می‌کند.
    """
    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)
    e_cnt = max(2, min(8, int(edges_per_node)))

    xr_obs: list[dict[str, Any]] = []
    sb_obs: list[dict[str, Any]] = []
    sb_tags: list[str] = []
    clash_proxies: list[dict[str, Any]] = []
    clash_groups: list[tuple[str, list[str]]] = []
    all_uris: list[str] = []
    by_cdn_counts: dict[str, int] = {}
    node_idx = 0

    for cdn_name, raw_edges in sorted(clean_edges_by_cdn.items()):
        if not raw_edges or cdn_name.startswith("Cloudflare"):
            continue
        cf_compat_edges = [
            CleanCfEndpoint(ip=str(e.ip), port=int(getattr(e, "port", 443) or 443), latency_ms=float(getattr(e, "latency_ms", 80.0)))
            for e in raw_edges
            if getattr(e, "ip", None)
        ]
        diverse = select_diverse_clean_edges(cf_compat_edges, max_edges=e_cnt)
        if not diverse:
            continue

        cdn_nodes = [
            h for h in healthy_records
            if h.dpi_cut_passed is not False
            and h.dpi_status != "dpi_cut"
            and h.cdn_type == cdn_name
            and h.security != "reality"
        ]
        cdn_nodes.sort(key=lambda h: h.ping_ms)
        cdn_nodes = cdn_nodes[: max(1, int(max_nodes_per_cdn))]
        if not cdn_nodes:
            continue
        by_cdn_counts[cdn_name] = len(cdn_nodes)

        for h in cdn_nodes:
            node_idx += 1
            base_u = h.working_uri or h.revived_uri or h.raw_uri
            if not base_u:
                continue
            grp_tags: list[str] = []
            for e_idx, ep in enumerate(diverse, start=1):
                edge_u = build_revived_uri(base_u, ep.ip, ep.port)
                if not edge_u:
                    continue
                all_uris.append(edge_u)
                safe_cdn = cdn_name.lower().replace(" ", "-")
                tag_x = f"mcdn-{safe_cdn}-{node_idx:02d}-e{e_idx}"
                try:
                    _, x_ob = parse_uri(edge_u, json_filename="multi_cdn_edge", enable_dual_core=False, force_core=CoreEngine.XRAY)
                    x_ob["tag"] = tag_x
                    xr_obs.append(x_ob)
                except Exception:
                    pass
                try:
                    _, s_ob = parse_uri(edge_u, json_filename="multi_cdn_edge", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                    s_ob["tag"] = tag_x
                    sb_obs.append(s_ob)
                    sb_tags.append(tag_x)
                except Exception:
                    pass
                cl_name = f"{cdn_name}-{node_idx:02d}-E{e_idx}"
                cl_d = _uri_to_clash_dict(edge_u, cl_name)
                if cl_d is not None:
                    clash_proxies.append(cl_d)
                    grp_tags.append(cl_name)
            if grp_tags:
                clash_groups.append((f"{cdn_name}-Node-{node_idx:02d}", grp_tags))

    if not all_uris:
        return {"source_nodes": 0, "total_variants": 0, "by_cdn": {}, "files": []}

    xr_cfg = _build_failover_xray_config(
        xr_obs,
        selector_prefix="mcdn-",
        balancer_tag="mcdn-least-ping",
        socks_port=10858,
        http_port=10859,
        probe_interval="45s",
        routing_mode=routing_mode,
        block_ads=block_ads,
    )
    sb_cfg = _build_failover_singbox_config(
        sb_obs,
        sb_tags,
        proxy_tag="mcdn-proxy",
        auto_tag="mcdn-auto",
        mixed_port=2091,
        interval="2m",
        tolerance=80,
        routing_mode=routing_mode,
        block_ads=block_ads,
    )
    cl_yaml = _render_failover_clash_yaml(
        clash_proxies,
        clash_groups,
        mixed_port=7895,
        main_group="MULTI-CDN-AUTO",
        auto_group="MULTI-CDN-AUTO",
        fallback_group=None,
        interval=120,
        tolerance=80,
        routing_mode=routing_mode,
    )

    from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

    mcdn_c4u_cfg = build_multi_proxy_xray_chocolate4u_lite(
        xr_obs,
        remarks="Multi-CDN Failover [Iran-Direct Secure Lite · Chocolate4U]",
        selector_prefix="mcdn-",
        balancer_tag="mcdn-least-ping",
        probe_interval="45s",
        security=SecurityProfile(block_ads=block_ads),
        socks_port=10858,
        http_port=10859,
    )
    atomic_write_bytes(exp_dir / "multi_cdn_failover_xray.json", orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(exp_dir / "multi_cdn_failover_xray_chocolate4u.json", orjson.dumps(mcdn_c4u_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(exp_dir / "multi_cdn_failover_singbox.json", orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(exp_dir / "multi_cdn_failover_clash.yaml", cl_yaml.encode("utf-8"), fsync=False)
    atomic_write_lines(exp_dir / "multi_cdn_failover_uris.txt", all_uris, preserve_nonempty_if_empty=False, fsync=False)

    return {
        "source_nodes": sum(by_cdn_counts.values()),
        "total_variants": len(all_uris),
        "xray_outbounds": len(xr_obs),
        "singbox_outbounds": len(sb_obs),
        "clash_proxies": len(clash_proxies),
        "by_cdn": by_cdn_counts,
        "files": [
            "exports/multi_cdn_failover_xray.json",
            "exports/multi_cdn_failover_xray_chocolate4u.json",
            "exports/multi_cdn_failover_singbox.json",
            "exports/multi_cdn_failover_clash.yaml",
            "exports/multi_cdn_failover_uris.txt",
        ],
    }
