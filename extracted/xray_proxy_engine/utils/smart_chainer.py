from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from models.schemas import IRAN_ENTRY_ROUTES as _IRAN_ENTRY_ROUTES, PRIVATE_LAN_IPV4_CIDRS, CoreEngine, HealthyProxyRecord, ScanRoute
from parsers.registry import parse_uri
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    _uri_to_clash_dict,
    _yaml_quote,
)
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes

@dataclass(slots=True)
class SmartChainPair:
    """جفت دوپرشی هوشمند: نود ورودی مستقیم ایران -> نود خروجی آی‌پی خانگی/KYC."""

    pair_id: int
    entry_tag: str
    exit_tag: str
    entry_country: str
    entry_route: str
    entry_ping_ms: float
    exit_country: str
    exit_ip: str
    exit_clean_score: int | None
    exit_kyc_score: int | None
    exit_kyc_grade: str
    entry_uri: str
    exit_uri: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SmartChainResult:
    entries_available: int = 0
    exits_available: int = 0
    pairs_built: int = 0
    xray_chains: int = 0
    singbox_chains: int = 0
    clash_chains: int = 0
    pairs: list[dict[str, Any]] = field(default_factory=list)
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def select_smart_chain_candidates(
    healthy_records: list[HealthyProxyRecord],
    *,
    cut_hashes: set[str] | None = None,
    min_clean_score: int = 70,
    max_entries: int = 6,
    max_exits: int = 12,
    include_direct_clean_exits: bool = False,
) -> tuple[list[HealthyProxyRecord], list[HealthyProxyRecord]]:
    """
    انتخاب هوشمند دو استخر مکمل:
    - Entry Pool: سریع‌ترین نودهای قابل اتصال مستقیم از ایران (Route='Iran' / 'Iran-CleanCF' / 'Iran-Fragment').
    - Exit Pool: تمیزترین نودهای خانگی/Bank-Ready که روی ایران مستقیم فیلترند (Route='Proxy')
      تا با زنجیره‌سازی پشت Entry ایران، بدون هیچ فیلترشکن کمکی (10808) روی اینترنت ایران کار کنند!
    """
    cuts = cut_hashes or set()
    active = [
        h
        for h in healthy_records
        if h.canonical_hash not in cuts and h.dpi_cut_passed is not False and h.dpi_status != "dpi_cut"
    ]

    entries = [h for h in active if h.scan_route in _IRAN_ENTRY_ROUTES]
    entries.sort(
        key=lambda h: (
            0 if h.scan_route == ScanRoute.IRAN.value else (1 if h.scan_route == ScanRoute.IRAN_CLEAN_CF.value else 2),
            h.ping_ms,
        )
    )
    entries = entries[: max(1, int(max_entries))]
    entry_hashes = {e.canonical_hash for e in entries}

    exits: list[HealthyProxyRecord] = []
    for h in active:
        if h.canonical_hash in entry_hashes:
            continue
        is_clean_or_kyc = (
            h.kyc_grade == "Bank-Ready"
            or (h.kyc_score is not None and h.kyc_score >= 80)
            or (bool(h.is_clean_residential) and (h.clean_score or 0) >= min_clean_score)
            or (h.clean_score is not None and h.clean_score >= min_clean_score)
        )
        if h.scan_route == ScanRoute.PROXY.value and is_clean_or_kyc:
            exits.append(h)
        elif include_direct_clean_exits and is_clean_or_kyc:
            exits.append(h)

    # اگر هیچ نود Proxy با امتیاز بالا نبود، بهترین نودهای Proxy با بالاترین امتیاز را برمی‌دارد
    if not exits:
        exits = [h for h in active if h.scan_route == ScanRoute.PROXY.value and h.canonical_hash not in entry_hashes]

    exits.sort(
        key=lambda h: (
            0 if h.kyc_grade == "Bank-Ready" else 1,
            -(h.kyc_score or 0),
            0 if h.is_clean_residential else 1,
            -(h.clean_score or 0),
            h.ping_ms,
        )
    )
    # یکتاسازی بر اساس Exit-IP تا زنجیره‌ها تکراری نباشند
    dedup_exits: list[HealthyProxyRecord] = []
    seen_ips: set[str] = set()
    for ex in exits:
        ip_k = (ex.exit_ipv4 or "").strip()
        if ip_k and ip_k != "204_ok_ip_blocked":
            if ip_k in seen_ips:
                continue
            seen_ips.add(ip_k)
        dedup_exits.append(ex)
        if len(dedup_exits) >= max(1, int(max_exits)):
            break

    return entries, dedup_exits


def build_xray_smart_chain_config(
    entries: list[HealthyProxyRecord],
    exits: list[HealthyProxyRecord],
    *,
    block_ads: bool = True,
) -> tuple[dict[str, Any], list[SmartChainPair]]:
    """ساخت کانفیگ آماده Xray با `streamSettings.sockopt.dialerProxy` (ورودی ایران -> خروجی خانگی/KYC)."""
    entry_obs: list[tuple[HealthyProxyRecord, str, dict[str, Any]]] = []
    for idx, en in enumerate(entries, start=1):
        u = en.working_uri or en.revived_uri or en.raw_uri
        try:
            _, ob = parse_uri(u, json_filename="smart_chain", enable_dual_core=False, force_core=CoreEngine.XRAY)
            tag = f"iran-entry-{idx:02d}"
            ob["tag"] = tag
            entry_obs.append((en, tag, ob))
        except Exception:
            continue

    exit_obs: list[dict[str, Any]] = []
    pairs: list[SmartChainPair] = []
    if entry_obs:
        for idx, ex in enumerate(exits, start=1):
            u = ex.working_uri or ex.revived_uri or ex.raw_uri
            try:
                _, ob = parse_uri(u, json_filename="smart_chain", enable_dual_core=False, force_core=CoreEngine.XRAY)
            except Exception:
                continue
            en_rec, en_tag, _ = entry_obs[(idx - 1) % len(entry_obs)]
            ex_tag = f"clean-exit-{idx:02d}"
            ob["tag"] = ex_tag
            ob.pop("proxySettings", None)
            stream = ob.setdefault("streamSettings", {})
            sockopt = stream.setdefault("sockopt", {})
            sockopt["dialerProxy"] = en_tag
            exit_obs.append(ob)
            pairs.append(
                SmartChainPair(
                    pair_id=idx,
                    entry_tag=en_tag,
                    exit_tag=ex_tag,
                    entry_country=en_rec.country_code or "IR",
                    entry_route=en_rec.scan_route,
                    entry_ping_ms=round(float(en_rec.ping_ms or 0.0), 1),
                    exit_country=ex.country_code or "XX",
                    exit_ip=ex.exit_ipv4 or "",
                    exit_clean_score=ex.clean_score,
                    exit_kyc_score=ex.kyc_score,
                    exit_kyc_grade=ex.kyc_grade or "",
                    entry_uri=en_rec.working_uri or en_rec.revived_uri or en_rec.raw_uri,
                    exit_uri=u,
                )
            )

    rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(PRIVATE_LAN_IPV4_CIDRS), "outboundTag": "direct"},
        {"type": "field", "domain": [f"domain:{d}" for d in IRAN_DIRECT_DOMAIN_SUFFIXES], "outboundTag": "direct"},
    ]
    if block_ads:
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES], "outboundTag": "block"})
    if exit_obs:
        rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "smart-chain-balancer"})
    else:
        rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})

    cfg: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https+local://1.1.1.1/dns-query"]},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10828,
                "protocol": "socks",
                "settings": {"udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10829,
                "protocol": "http",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
        ],
        "outbounds": [
            *exit_obs,
            *(ob for _, _, ob in entry_obs),
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": (
                [{"tag": "smart-chain-balancer", "selector": ["clean-exit-"], "strategy": {"type": "leastPing"}}]
                if exit_obs
                else []
            ),
            "rules": rules,
        },
    }
    if exit_obs:
        cfg["observatory"] = {
            "subjectSelector": ["clean-exit-"],
            "probeURL": "http://cp.cloudflare.com/generate_204",
            "probeInterval": "1m",
        }
    return cfg, pairs


def build_singbox_smart_chain_config(
    entries: list[HealthyProxyRecord],
    exits: list[HealthyProxyRecord],
    *,
    block_ads: bool = True,
) -> tuple[dict[str, Any], int]:
    """ساخت کانفیگ آماده sing-box 1.14+ با زنجیره `detour` (ورودی ایران -> خروجی خانگی/KYC)."""
    from storage.multi_exporter import _build_singbox_standard_reality_outbound

    def _to_sb_ob(rec: HealthyProxyRecord, tag: str) -> dict[str, Any] | None:
        u = rec.working_uri or rec.revived_uri or rec.raw_uri
        if rec.security == "reality":
            return _build_singbox_standard_reality_outbound(u, tag)
        try:
            _, ob = parse_uri(u, json_filename="smart_chain", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
            ob["tag"] = tag
            return ob
        except Exception:
            return None

    entry_obs: list[tuple[str, dict[str, Any]]] = []
    for idx, en in enumerate(entries, start=1):
        tag = f"iran-entry-{idx:02d}"
        ob = _to_sb_ob(en, tag)
        if ob is not None:
            entry_obs.append((tag, ob))

    exit_obs: list[dict[str, Any]] = []
    exit_tags: list[str] = []
    if entry_obs:
        for idx, ex in enumerate(exits, start=1):
            ex_tag = f"clean-exit-{idx:02d}"
            ob = _to_sb_ob(ex, ex_tag)
            if ob is None:
                continue
            en_tag, _ = entry_obs[(idx - 1) % len(entry_obs)]
            ob["detour"] = en_tag
            exit_obs.append(ob)
            exit_tags.append(ex_tag)

    outbounds: list[dict[str, Any]] = []
    if exit_tags:
        outbounds.append({"type": "selector", "tag": "smart-chain", "outbounds": ["auto-chain", *exit_tags]})
        outbounds.append(
            {
                "type": "urltest",
                "tag": "auto-chain",
                "outbounds": list(exit_tags),
                "url": "http://cp.cloudflare.com/generate_204",
                "interval": "3m",
            }
        )
        outbounds.extend(exit_obs)
        outbounds.extend(ob for _, ob in entry_obs)
    outbounds.append({"type": "direct", "tag": "direct"})

    rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
        {"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "outbound": "direct"},
    ]
    if block_ads:
        rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})

    cfg = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"tag": "remote-doh", "address": "https://1.1.1.1/dns-query", "detour": "smart-chain" if exit_tags else "direct"},
                {"tag": "local-dns", "address": "1.1.1.1", "detour": "direct"},
            ],
            "rules": [{"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "server": "local-dns"}],
            "final": "remote-doh",
            "strategy": "ipv4_only",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2088}],
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "smart-chain" if exit_tags else "direct", "auto_detect_interface": True},
    }
    return cfg, len(exit_tags)


def render_clash_smart_chain_yaml(
    entries: list[HealthyProxyRecord],
    exits: list[HealthyProxyRecord],
    *,
    block_ads: bool = True,
) -> tuple[str, int]:
    """تولید پروفایل Clash / Mihomo YAML با `dialer-proxy` (زنجیره ۲پرشی ورودی ایران -> خروجی خانگی/KYC)."""
    entry_dicts: list[tuple[str, dict[str, Any]]] = []
    for idx, en in enumerate(entries, start=1):
        nm = f"IranEntry-{idx:02d}-{en.country_code or 'IR'}"
        d = _uri_to_clash_dict(en.working_uri or en.revived_uri or en.raw_uri, nm)
        if d is not None:
            entry_dicts.append((nm, d))

    exit_dicts: list[dict[str, Any]] = []
    exit_names: list[str] = []
    if entry_dicts:
        for idx, ex in enumerate(exits, start=1):
            en_nm, _ = entry_dicts[(idx - 1) % len(entry_dicts)]
            ex_nm = f"Chain-{ex.country_code or 'XX'}-{idx:02d}-S{ex.clean_score or 0}"
            d = _uri_to_clash_dict(ex.working_uri or ex.revived_uri or ex.raw_uri, ex_nm)
            if d is None:
                continue
            d["dialer-proxy"] = en_nm
            exit_dicts.append(d)
            exit_names.append(ex_nm)

    lines = [
        "mixed-port: 7892",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "proxies:",
    ]
    for _, ed in entry_dicts:
        lines.append("  - " + orjson.dumps(ed).decode("utf-8"))
    for xd in exit_dicts:
        lines.append("  - " + orjson.dumps(xd).decode("utf-8"))

    lines.extend(
        [
            "proxy-groups:",
            "  - name: SMART-CHAIN",
            "    type: select",
            "    proxies:",
            *(["      - AUTO-CHAIN"] if exit_names else ["      - DIRECT"]),
            *(f"      - {_yaml_quote(n)}" for n in exit_names),
            "  - name: AUTO-CHAIN",
            "    type: url-test",
            "    url: http://cp.cloudflare.com/generate_204",
            "    interval: 300",
            "    proxies:",
            *(f"      - {_yaml_quote(n)}" for n in (exit_names or ["DIRECT"])),
            "rules:",
            "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        ]
    )
    if block_ads:
        for ad in AD_BLOCK_DOMAIN_SUFFIXES:
            lines.append(f"  - DOMAIN-SUFFIX,{ad},REJECT")
    for ir in IRAN_DIRECT_DOMAIN_SUFFIXES:
        lines.append(f"  - DOMAIN-SUFFIX,{ir},DIRECT")
    lines.extend(["  - GEOIP,IR,DIRECT,no-resolve", "  - MATCH,SMART-CHAIN", ""])
    return "\n".join(lines), len(exit_names)


class SmartChainExporter:
    """صادرکننده یکپارچه زنجیره‌های دوپرشی هوشمند (`Iran Entry -> Clean Residential/KYC Exit`)."""

    def __init__(self, output_dir: Path) -> None:
        self._exp_dir = output_dir / "exports"

    def export(
        self,
        healthy_records: list[HealthyProxyRecord],
        *,
        cut_hashes: set[str] | None = None,
        min_clean_score: int = 70,
        max_entries: int = 6,
        max_exits: int = 12,
        include_direct_clean_exits: bool = False,
        block_ads: bool = True,
    ) -> SmartChainResult:
        entries, exits = select_smart_chain_candidates(
            healthy_records,
            cut_hashes=cut_hashes,
            min_clean_score=min_clean_score,
            max_entries=max_entries,
            max_exits=max_exits,
            include_direct_clean_exits=include_direct_clean_exits,
        )
        res = SmartChainResult(entries_available=len(entries), exits_available=len(exits))
        if not entries or not exits:
            return res

        self._exp_dir.mkdir(parents=True, exist_ok=True)
        xr_cfg, pairs = build_xray_smart_chain_config(entries, exits, block_ads=block_ads)
        sb_cfg, sb_cnt = build_singbox_smart_chain_config(entries, exits, block_ads=block_ads)
        cl_yaml, cl_cnt = render_clash_smart_chain_yaml(entries, exits, block_ads=block_ads)

        from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

        chain_exit_obs = [o for o in xr_cfg.get("outbounds", []) if str(o.get("tag", "")).startswith("clean-exit-")]
        chain_entry_obs = [o for o in xr_cfg.get("outbounds", []) if str(o.get("tag", "")).startswith("iran-entry-")]
        xr_c4u_cfg = build_multi_proxy_xray_chocolate4u_lite(
            chain_exit_obs,
            remarks="Smart 2-Hop Chain [Iran-Direct Secure Lite · Chocolate4U]",
            selector_prefix="clean-exit-",
            balancer_tag="smart-chain-balancer",
            probe_interval="1m",
            security=SecurityProfile(block_ads=block_ads),
            socks_port=10828,
            http_port=10829,
            extra_outbounds=chain_entry_obs,
        )

        atomic_write_bytes(self._exp_dir / "smart_chain_xray.json", orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "smart_chain_xray_chocolate4u.json", orjson.dumps(xr_c4u_cfg, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "smart_chain_singbox.json", orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "smart_chain_clash.yaml", cl_yaml.encode("utf-8"), fsync=False)

        res.pairs_built = len(pairs)
        res.xray_chains = len(pairs)
        res.singbox_chains = sb_cnt
        res.clash_chains = cl_cnt
        res.pairs = [p.to_dict() for p in pairs]
        res.files = [
            "exports/smart_chain_xray.json",
            "exports/smart_chain_xray_chocolate4u.json",
            "exports/smart_chain_singbox.json",
            "exports/smart_chain_clash.yaml",
        ]
        return res
