"""Smart Composite QoS Index (0-100), Persona Auto-Tagger & Self-Healing Multi-Core Balancer Exporter.

Inspired by MetaCubeX/mihomo, beck-8/subs-check, Karing & Xray-core burstObservatory:
- Computes a unified QoS Index (0-100) per healthy node from latency, speed, stability/jitter,
  IP cleanliness, KYC bank-readiness, NAT type, unlocks, uptime, and route quality.
- Automatically assigns Use-Case Personas:
  * Gaming  (low ping + low jitter + UDP FullCone/Restricted)
  * AI      (ChatGPT / Claude / Gemini unlock + clean IP)
  * Banking (Bank-Ready / high KYC + clean residential)
  * Stream  (high throughput + Netflix / YouTube / Disney unlock)
  * Daily   (Iran direct route + verified 64KB + responsive ping)
- Exports 3 self-healing, zero-downtime load-balanced configs:
  1) Xray v26 Observatory Balancer (`burstObservatory` + `leastPing` + `leastLoad`)
  2) Mihomo / Clash Meta Smart Balancer (`url-test` + `fallback` + `load-balance consistent-hashing`)
  3) sing-box 1.14+ Strict Auto-Balancer (`urltest` + `action: sniff` + typed DNS)
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from models.schemas import HealthyProxyRecord, ScanRoute
from parsers.registry import parse_uri
from storage.multi_exporter import (
    _build_singbox_standard_reality_outbound,
    _uri_to_clash_dict,
    _yaml_quote,
)
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes


@dataclass(slots=True)
class QoSNodeScore:
    canonical_hash: str
    uri: str
    protocol: str
    country_code: str
    scan_route: str
    ping_ms: float
    speed_kbps: float | None
    clean_score: int | None
    kyc_score: int | None
    qos_score: int
    qos_grade: str
    personas: list[str] = field(default_factory=list)
    remark: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def score_healthy_record(rec: HealthyProxyRecord) -> QoSNodeScore:
    """Compute composite 0-100 QoS Index and automatic Use-Case Personas for one healthy proxy."""
    eff_ping = float(rec.warm_ping_ms if (rec.warm_ping_ms is not None and rec.warm_ping_ms > 0) else (rec.ping_ms or 999.0))
    eff_speed = rec.real_speed_kbps if rec.real_speed_kbps is not None else rec.speed_kbps

    # 1) Latency component (0..32)
    if eff_ping <= 90:
        s_lat = 32
    elif eff_ping <= 180:
        s_lat = 27
    elif eff_ping <= 320:
        s_lat = 21
    elif eff_ping <= 550:
        s_lat = 14
    else:
        s_lat = 6

    # 2) Speed & Anti-DPI component (0..22)
    if eff_speed is not None and eff_speed > 0:
        if eff_speed >= 2048:
            s_spd = 22
        elif eff_speed >= 800:
            s_spd = 18
        elif eff_speed >= 250:
            s_spd = 14
        else:
            s_spd = 9
    elif rec.dpi_cut_passed is True or rec.dpi_status == "ok":
        s_spd = 14
    else:
        s_spd = 8

    # 3) IP Cleanliness & KYC component (0..22)
    s_ip = 10
    if rec.clean_score is not None:
        s_ip = int(round((max(0, min(100, rec.clean_score)) / 100.0) * 18))
        if rec.is_clean_residential:
            s_ip += 2
    if rec.kyc_grade == "Bank-Ready" or (rec.kyc_score is not None and rec.kyc_score >= 85):
        s_ip = min(22, s_ip + 4)

    # 4) Stability, Uptime & Security component (0..14)
    s_stab = 8
    if rec.stability_score is not None:
        s_stab = int(round((max(0, min(100, rec.stability_score)) / 100.0) * 10))
    elif rec.uptime_pct is not None:
        s_stab = int(round((max(0.0, min(100.0, rec.uptime_pct)) / 100.0) * 10))
    if rec.security_status == "clean":
        s_stab += 4
    elif rec.security_status in {"mitm", "tampered", "dns_leak"}:
        s_stab = max(0, s_stab - 8)
    elif not rec.allow_insecure and rec.security in {"reality", "tls"}:
        s_stab += 2

    # 5) Route & Capabilities Bonus (0..10)
    s_bonus = 0
    if rec.scan_route == ScanRoute.IRAN.value:
        s_bonus += 5
    elif rec.scan_route in {ScanRoute.IRAN_CLEAN_CF.value, ScanRoute.IRAN_FRAGMENT.value, ScanRoute.IRAN_NOISE.value}:
        s_bonus += 3
    if rec.nat_type == "FullCone":
        s_bonus += 3
    elif rec.udp_ok:
        s_bonus += 1
    if rec.site_unlocks:
        s_bonus += 2

    qos = max(0, min(100, s_lat + s_spd + s_ip + s_stab + min(10, s_bonus)))
    if qos >= 85:
        grade = "S-Tier"
    elif qos >= 72:
        grade = "A-Tier"
    elif qos >= 58:
        grade = "B-Tier"
    else:
        grade = "C-Tier"

    # Persona Auto-Tagging
    personas: list[str] = []
    unlocks_l = (rec.site_unlocks or "").lower()
    if eff_ping <= 220 and (rec.nat_type in {"FullCone", "Restricted"} or rec.udp_ok is True) and (rec.jitter_ms is None or rec.jitter_ms <= 35):
        personas.append("Gaming")
    if any(k in unlocks_l for k in ("gpt", "openai", "claude", "gemini")) or (rec.is_clean_residential and (rec.clean_score or 0) >= 80):
        personas.append("AI")
    if rec.kyc_grade == "Bank-Ready" or (rec.kyc_score is not None and rec.kyc_score >= 85) or (rec.is_clean_residential and (rec.clean_score or 0) >= 88 and rec.ip_churn_count == 0):
        personas.append("Banking")
    if (eff_speed is not None and eff_speed >= 700) or any(k in unlocks_l for k in ("nf", "netflix", "yt", "youtube", "disney")):
        personas.append("Stream")
    if rec.scan_route != ScanRoute.PROXY.value and eff_ping <= 350:
        personas.append("Daily")
    if not personas:
        personas.append("Daily")

    return QoSNodeScore(
        canonical_hash=rec.canonical_hash,
        uri=rec.working_uri or rec.revived_uri or rec.raw_uri,
        protocol=rec.protocol,
        country_code=(rec.country_code or "--").upper(),
        scan_route=rec.scan_route or "Iran",
        ping_ms=round(eff_ping, 1),
        speed_kbps=round(eff_speed, 1) if eff_speed is not None else None,
        clean_score=rec.clean_score,
        kyc_score=rec.kyc_score,
        qos_score=qos,
        qos_grade=grade,
        personas=personas,
        remark=rec.remark,
    )


def rank_pool_by_qos(records: list[HealthyProxyRecord], *, cut_hashes: set[str] | None = None) -> list[tuple[HealthyProxyRecord, QoSNodeScore]]:
    cut = cut_hashes or set()
    scored = [(r, score_healthy_record(r)) for r in records if r.canonical_hash not in cut]
    scored.sort(key=lambda pair: (-pair[1].qos_score, pair[1].ping_ms))
    return scored


def build_xray_observatory_balancer(
    ranked: list[tuple[HealthyProxyRecord, QoSNodeScore]],
    *,
    max_nodes: int = 24,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """Build an Xray-core v26 config with burstObservatory + leastPing & leastLoad balancers."""
    outbounds: list[dict[str, Any]] = []
    all_tags: list[str] = []
    ai_tags: list[str] = []
    bank_tags: list[str] = []

    for idx, (rec, q) in enumerate(ranked[: max(1, max_nodes)], start=1):
        try:
            _, ob = parse_uri(q.uri, json_filename="bal", enable_dual_core=False)
        except Exception:
            continue
        tag = f"qos-{idx:02d}-{q.country_code.lower()}"
        ob["tag"] = tag
        outbounds.append(ob)
        all_tags.append(tag)
        if "AI" in q.personas:
            ai_tags.append(tag)
        if "Banking" in q.personas:
            bank_tags.append(tag)

    outbounds.extend([{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}])

    balancers: list[dict[str, Any]] = [
        {"tag": "bal-least-ping", "selector": ["qos-"], "strategy": {"type": "leastPing"}},
        {"tag": "bal-least-load", "selector": ["qos-"], "strategy": {"type": "leastLoad"}},
    ]
    if ai_tags:
        balancers.append({"tag": "bal-ai", "selector": ai_tags, "strategy": {"type": "leastPing"}})
    if bank_tags:
        balancers.append({"tag": "bal-bank", "selector": bank_tags, "strategy": {"type": "leastPing"}})

    rules: list[dict[str, Any]] = []
    if block_ads:
        rules.append({"type": "field", "domain": ["domain:doubleclick.net", "domain:googlesyndication.com"], "outboundTag": "block"})
    if routing_mode == "iran-smart":
        rules.append({"type": "field", "ip": ["geoip:private", "geoip:ir"], "outboundTag": "direct"})
        rules.append({"type": "field", "domain": ["regexp:.*\\.ir$"], "outboundTag": "direct"})
    if ai_tags:
        rules.append({"type": "field", "domain": ["domain:openai.com", "domain:chatgpt.com", "domain:anthropic.com", "domain:claude.ai", "domain:gemini.google.com"], "balancerTag": "bal-ai"})
    if bank_tags:
        rules.append({"type": "field", "domain": ["domain:paypal.com", "domain:stripe.com", "domain:wise.com"], "balancerTag": "bal-bank"})
    rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "bal-least-ping"})

    return {
        "log": {"loglevel": "warning"},
        "burstObservatory": {
            "subjectSelector": ["qos-"],
            "pingConfig": {
                "destination": "http://cp.cloudflare.com/generate_204",
                "interval": "30s",
                "sampling": 3,
                "timeout": "4s",
            },
        },
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10809, "protocol": "http"},
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": balancers,
            "rules": rules,
        },
    }


def build_mihomo_smart_balancer_yaml(
    ranked: list[tuple[HealthyProxyRecord, QoSNodeScore]],
    *,
    max_nodes: int = 32,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> str:
    """Build a Mihomo / Clash Meta YAML with url-test, fallback, consistent-hashing load-balance & persona groups."""
    proxies: list[dict[str, Any]] = []
    all_names: list[str] = []
    by_persona: dict[str, list[str]] = {"AI": [], "Banking": [], "Gaming": [], "Stream": []}

    for idx, (_rec, q) in enumerate(ranked[: max(1, max_nodes)], start=1):
        base_name = f"Q{q.qos_score}-{q.country_code}-{q.protocol.upper()}-{idx:02d}"
        cdict = _uri_to_clash_dict(q.uri, base_name)
        if cdict is None:
            continue
        cdict["name"] = base_name
        proxies.append(cdict)
        all_names.append(base_name)
        for p_tag in by_persona:
            if p_tag in q.personas:
                by_persona[p_tag].append(base_name)

    lines: list[str] = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "find-process-mode: strict",
        "proxies:",
    ]
    for pr in proxies:
        items = ", ".join(f"{k}: {_yaml_quote(v)}" for k, v in pr.items() if v is not None and v != "")
        lines.append(f"  - {{{items}}}")

    def _emit_group(name: str, gtype: str, members: list[str], extra: dict[str, Any] | None = None) -> None:
        lines.append(f"  - name: {_yaml_quote(name)}")
        lines.append(f"    type: {gtype}")
        if extra:
            for ek, ev in extra.items():
                lines.append(f"    {ek}: {_yaml_quote(ev) if isinstance(ev, str) else ev}")
        lines.append("    proxies:")
        for m in members:
            lines.append(f"      - {_yaml_quote(m)}")

    fallback_m = all_names or ["DIRECT"]
    lines.append("proxy-groups:")
    _emit_group("🚀 Smart-Select", "select", ["⚡ Auto-Fastest", "🛡️ Auto-Fallback", "⚖️ Load-Balance-Sticky", "⚖️ Load-Balance-Speed", *fallback_m])
    _emit_group("⚡ Auto-Fastest", "url-test", fallback_m, {"url": "http://cp.cloudflare.com/generate_204", "interval": 120, "tolerance": 40})
    _emit_group("🛡️ Auto-Fallback", "fallback", fallback_m, {"url": "http://cp.cloudflare.com/generate_204", "interval": 60})
    _emit_group("⚖️ Load-Balance-Sticky", "load-balance", fallback_m, {"strategy": "consistent-hashing", "url": "http://cp.cloudflare.com/generate_204", "interval": 180})
    _emit_group("⚖️ Load-Balance-Speed", "load-balance", fallback_m, {"strategy": "round-robin", "url": "http://cp.cloudflare.com/generate_204", "interval": 180})
    _emit_group("🤖 AI-Nodes", "url-test", by_persona["AI"] or ["⚡ Auto-Fastest"], {"url": "http://cp.cloudflare.com/generate_204", "interval": 180})
    _emit_group("🏦 Banking-KYC", "fallback", by_persona["Banking"] or ["⚖️ Load-Balance-Sticky"], {"url": "http://cp.cloudflare.com/generate_204", "interval": 180})
    _emit_group("🎮 Gaming-UDP", "url-test", by_persona["Gaming"] or ["⚡ Auto-Fastest"], {"url": "http://cp.cloudflare.com/generate_204", "interval": 120})
    _emit_group("🎬 Streaming-4K", "url-test", by_persona["Stream"] or ["⚖️ Load-Balance-Speed"], {"url": "http://cp.cloudflare.com/generate_204", "interval": 180})

    lines.append("rules:")
    if block_ads:
        lines.append("  - DOMAIN-SUFFIX,doubleclick.net,REJECT")
        lines.append("  - DOMAIN-SUFFIX,googlesyndication.com,REJECT")
    if routing_mode == "iran-smart":
        lines.append("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
        lines.append("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        lines.append("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
        lines.append("  - DOMAIN-SUFFIX,ir,DIRECT")
    for dom in ("openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "gemini.google.com"):
        lines.append(f"  - DOMAIN-SUFFIX,{dom},🤖 AI-Nodes")
    for dom in ("paypal.com", "stripe.com", "wise.com"):
        lines.append(f"  - DOMAIN-SUFFIX,{dom},🏦 Banking-KYC")
    for dom in ("netflix.com", "youtube.com", "googlevideo.com", "disneyplus.com"):
        lines.append(f"  - DOMAIN-SUFFIX,{dom},🎬 Streaming-4K")
    lines.append("  - MATCH,🚀 Smart-Select")
    return "\n".join(lines) + "\n"


def build_singbox_urltest_balancer(
    ranked: list[tuple[HealthyProxyRecord, QoSNodeScore]],
    *,
    max_nodes: int = 24,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """Build strict sing-box 1.14+ schema config with urltest auto-selector & persona routing."""
    node_outbounds: list[dict[str, Any]] = []
    all_tags: list[str] = []
    ai_tags: list[str] = []
    bank_tags: list[str] = []

    for idx, (_rec, q) in enumerate(ranked[: max(1, max_nodes)], start=1):
        tag = f"Q{q.qos_score}-{q.country_code}-{idx:02d}"
        ob = _build_singbox_standard_reality_outbound(q.uri, tag)
        if ob is None:
            try:
                _, sb_ob = parse_uri(q.uri, json_filename="sb_bal", enable_dual_core=True)
                if isinstance(sb_ob, dict) and sb_ob.get("type"):
                    ob = dict(sb_ob)
                    ob["tag"] = tag
            except Exception:
                ob = None
        if ob is None:
            continue
        node_outbounds.append(ob)
        all_tags.append(tag)
        if "AI" in q.personas:
            ai_tags.append(tag)
        if "Banking" in q.personas:
            bank_tags.append(tag)

    pool_tags = all_tags or ["direct"]
    outbounds: list[dict[str, Any]] = [
        {"type": "selector", "tag": "proxy", "outbounds": ["auto-fastest", "ai-auto", "bank-select", *pool_tags, "direct"], "default": "auto-fastest"},
        {"type": "urltest", "tag": "auto-fastest", "outbounds": pool_tags, "url": "http://cp.cloudflare.com/generate_204", "interval": "2m", "tolerance": 50},
        {"type": "urltest", "tag": "ai-auto", "outbounds": ai_tags or pool_tags, "url": "http://cp.cloudflare.com/generate_204", "interval": "3m", "tolerance": 60},
        {"type": "selector", "tag": "bank-select", "outbounds": bank_tags or pool_tags},
        *node_outbounds,
        {"type": "direct", "tag": "direct"},
    ]

    rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if block_ads:
        rules.append({"domain_suffix": ["doubleclick.net", "googlesyndication.com"], "action": "reject"})
    if routing_mode == "iran-smart":
        rules.append({"ip_is_private": True, "outbound": "direct"})
        rules.append({"domain_suffix": [".ir"], "outbound": "direct"})
    rules.append({"domain_suffix": ["openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "gemini.google.com"], "outbound": "ai-auto"})
    rules.append({"domain_suffix": ["paypal.com", "stripe.com", "wise.com"], "outbound": "bank-select"})

    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "dns_remote", "type": "https", "server": "1.1.1.1", "detour": "proxy"},
                {"tag": "dns_local", "type": "local"},
            ],
            "rules": [{"domain_suffix": [".ir"], "server": "dns_local"}] if routing_mode == "iran-smart" else [],
            "final": "dns_remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 10808},
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "proxy",
            "default_domain_resolver": "dns_local",
        },
    }


def export_smart_balancer_suite(
    output_dir: Path,
    records: list[HealthyProxyRecord],
    *,
    cut_hashes: set[str] | None = None,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """Score pool with QoS Index & write all 3 self-healing balancer configs into output/exports/."""
    ranked = rank_pool_by_qos(records, cut_hashes=cut_hashes)
    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)

    xr_cfg = build_xray_observatory_balancer(ranked, routing_mode=routing_mode, block_ads=block_ads)
    mi_yaml = build_mihomo_smart_balancer_yaml(ranked, routing_mode=routing_mode, block_ads=block_ads)
    sb_cfg = build_singbox_urltest_balancer(ranked, routing_mode=routing_mode, block_ads=block_ads)

    from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

    qos_obs = [o for o in xr_cfg.get("outbounds", []) if str(o.get("tag", "")).startswith("qos-")]
    xr_c4u_bal = build_multi_proxy_xray_chocolate4u_lite(
        qos_obs,
        remarks="QoS Smart Balancer [Iran-Direct Secure Lite · Chocolate4U]",
        selector_prefix="qos-",
        balancer_tag="bal-least-ping",
        probe_interval="30s",
        security=SecurityProfile(block_ads=block_ads),
        socks_port=10808,
        http_port=10809,
    )
    atomic_write_bytes(exp_dir / "xray_observatory_balancer.json", orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=True)
    atomic_write_bytes(exp_dir / "xray_observatory_chocolate4u.json", orjson.dumps(xr_c4u_bal, option=orjson.OPT_INDENT_2), fsync=True)
    atomic_write_bytes(exp_dir / "mihomo_smart_balancer.yaml", mi_yaml.encode("utf-8"), fsync=True)
    atomic_write_bytes(exp_dir / "singbox_urltest_balancer.json", orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=True)

    persona_counts: dict[str, int] = {"Gaming": 0, "AI": 0, "Banking": 0, "Stream": 0, "Daily": 0}
    for _, q in ranked:
        for p in q.personas:
            if p in persona_counts:
                persona_counts[p] += 1

    return {
        "total_ranked": len(ranked),
        "xray_nodes": max(0, len(xr_cfg["outbounds"]) - 2),
        "singbox_nodes": max(0, len(sb_cfg["outbounds"]) - 5),
        "persona_counts": persona_counts,
        "top_nodes": [q.to_dict() for _, q in ranked[:50]],
        "files": {
            "xray_balancer": str(exp_dir / "xray_observatory_balancer.json"),
            "xray_balancer_chocolate4u": str(exp_dir / "xray_observatory_chocolate4u.json"),
            "mihomo_balancer": str(exp_dir / "mihomo_smart_balancer.yaml"),
            "singbox_balancer": str(exp_dir / "singbox_urltest_balancer.json"),
        },
    }
