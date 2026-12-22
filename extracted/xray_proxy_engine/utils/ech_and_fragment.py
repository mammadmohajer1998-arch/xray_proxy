"""ECH (Encrypted Client Hello) Auto-Discovery via DoH & Fragment Client Bundle Exporter (v86).

1. Auto-discovers ECH `echConfigList` from DNS HTTPS/SVCB (type=65) records via DoH JSON API
   (supporting both text `ech=<b64>` and RFC 9460 wire-format hex SvcParam key 0x0005),
   and injects it cleanly into Xray (`tlsSettings.echConfigList`) or sing-box 1.14+ (`tls.ech`).
2. Exports ready-to-import Fragment client bundles (`fragment_v2rayng.json`, `fragment_singbox.json`,
   `fragment_uris.txt`) for Layer-3 FinalMask / SmartConfigAutoHealer revived nodes.
"""
from __future__ import annotations

import asyncio
import base64
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from models.schemas import PRIVATE_LAN_IPV4_CIDRS, CoreEngine, HealthyProxyRecord, ScanRoute
from parsers.registry import parse_uri
from storage.multi_exporter import AD_BLOCK_DOMAIN_SUFFIXES, IRAN_DIRECT_DOMAIN_SUFFIXES
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines
from utils.net_socket import http_fetch_raw
from utils.upstream import UpstreamProxy

_ECH_TEXT_RE = re.compile(r'\bech=([A-Za-z0-9+/=_-]{20,})', re.IGNORECASE)
_ECH_CACHE: dict[str, tuple[float, str]] = {}  # domain -> (expires_monotonic, ech_b64)
_DEFAULT_DOH_JSON_URLS: tuple[str, ...] = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


def parse_ech_from_https_rr_data(data_str: str) -> str:
    """استخراج رشته Base64 استاندارد `echConfigList` از داده متنی یا باینری هگز رکورد DNS HTTPS (Type 65)."""
    raw = (data_str or "").strip()
    if not raw:
        return ""
    m = _ECH_TEXT_RE.search(raw)
    if m:
        return m.group(1).strip().strip('"')

    # فرمت RFC 3597 wire-format هگز مانند: "\# 105 0001 00 ..."
    if raw.startswith("\\#") or raw.startswith("#"):
        parts = raw.lstrip("\\#").strip().split()
        if len(parts) >= 2 and parts[0].isdigit():
            hex_str = "".join(parts[1:])
            try:
                wire = bytes.fromhex(hex_str)
            except ValueError:
                return ""
            return parse_ech_from_https_wire(wire)
    return ""


def parse_ech_from_https_wire(wire: bytes) -> str:
    """پارس باینری RFC 9460 HTTPS RDATA و استخراج SvcParam با کلید `0x0005` (ech)."""
    if len(wire) < 4:
        return ""
    pos = 2  # skip SvcPriority (2 bytes)
    # skip TargetName (DNS labels ending with 0x00)
    while pos < len(wire):
        ln = wire[pos]
        pos += 1
        if ln == 0:
            break
        if ln & 0xC0:
            pos += 1
            break
        pos += ln
    # Iterate SvcParams: key(2B) + len(2B) + value(len B)
    while pos + 4 <= len(wire):
        key = int.from_bytes(wire[pos : pos + 2], "big")
        vlen = int.from_bytes(wire[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + vlen > len(wire):
            break
        val = wire[pos : pos + vlen]
        pos += vlen
        if key == 5 and vlen >= 8:
            return base64.b64encode(val).decode("ascii")
    return ""


async def fetch_ech_config_list_via_doh(
    domain: str,
    *,
    doh_urls: tuple[str, ...] = _DEFAULT_DOH_JSON_URLS,
    upstream: UpstreamProxy | None = None,
    timeout: float = 4.0,
    cache_ttl_sec: float = 1800.0,
) -> str:
    """دریافت رکورد `HTTPS` (type=65) از DoH JSON API و استخراج `echConfigList` با کش درون‌حافظه."""
    dom = (domain or "").strip().lower().rstrip(".")
    if not dom or "." not in dom:
        return ""
    now = time.monotonic()
    cached = _ECH_CACHE.get(dom)
    if cached is not None and cached[0] > now:
        return cached[1]

    for base_url in doh_urls:
        sep = "&" if "?" in base_url else "?"
        url = f"{base_url}{sep}name={quote(dom, safe='')}&type=65"
        try:
            st, _, raw_b, err = await http_fetch_raw(
                "GET",
                url,
                headers={"Accept": "application/dns-json"},
                timeout=timeout,
                max_bytes=128 * 1024,
                upstream=upstream,
            )
            if err or st != 200 or not raw_b:
                continue
            doc = orjson.loads(raw_b)
            if not isinstance(doc, dict):
                continue
            answers = doc.get("Answer")
            if not isinstance(answers, list):
                continue
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                if int(ans.get("type") or 0) != 65:
                    continue
                ech_b64 = parse_ech_from_https_rr_data(str(ans.get("data") or ""))
                if ech_b64:
                    ttl = max(60.0, min(cache_ttl_sec, float(ans.get("TTL") or 300)))
                    _ECH_CACHE[dom] = (now + ttl, ech_b64)
                    return ech_b64
        except Exception:
            continue

    _ECH_CACHE[dom] = (now + 180.0, "")
    return ""


def inject_ech_into_outbound(outbound: dict[str, Any], ech_b64: str, *, engine: CoreEngine = CoreEngine.XRAY) -> dict[str, Any]:
    """تزریق استاندارد `echConfigList` در Outbound هسته Xray-core v26+ یا sing-box 1.14+."""
    if not ech_b64 or not isinstance(outbound, dict):
        return outbound
    out = dict(outbound)
    if engine == CoreEngine.SINGBOX:
        tls = out.get("tls")
        if isinstance(tls, dict) and tls.get("enabled") and not (isinstance(tls.get("reality"), dict) and tls["reality"].get("enabled")):
            tls_c = dict(tls)
            tls_c["ech"] = {"enabled": True, "config": [ech_b64]}
            out["tls"] = tls_c
    else:
        stream = out.get("streamSettings")
        if isinstance(stream, dict) and str(stream.get("security") or "").lower() == "tls":
            tls_s = dict(stream.get("tlsSettings") or {})
            tls_s["echConfigList"] = ech_b64
            st_c = dict(stream)
            st_c["tlsSettings"] = tls_s
            out["streamSettings"] = st_c
    return out


async def discover_ech_for_domains(
    domains: list[str] | set[str],
    *,
    upstream: UpstreamProxy | None = None,
    concurrency: int = 8,
    timeout: float = 4.0,
) -> dict[str, str]:
    """کشف موازی ECH برای مجموعه‌ای از SNIها جهت تزریق دسته‌ای بدون سربار تکراری."""
    uniq = sorted({d.strip().lower().rstrip(".") for d in domains if d and "." in d})
    if not uniq:
        return {}
    sem = asyncio.Semaphore(max(1, min(16, int(concurrency))))
    found: dict[str, str] = {}

    async def _one(dom: str) -> None:
        async with sem:
            val = await fetch_ech_config_list_via_doh(dom, upstream=upstream, timeout=timeout)
            if val:
                found[dom] = val

    await asyncio.gather(*(_one(d) for d in uniq), return_exceptions=True)
    return found


@dataclass(slots=True)
class FragmentBundleResult:
    source_nodes: int = 0
    xray_outbounds: int = 0
    singbox_outbounds: int = 0
    fragment_length: str = "40-80"
    fragment_interval: str = "1-5"
    fragment_packets: str = "tlshello"
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def export_fragment_client_bundle(
    healthy_records: list[HealthyProxyRecord],
    *,
    output_dir: Path,
    fragment_packets: str = "tlshello",
    fragment_length: str = "40-80",
    fragment_interval: str = "1-5",
    max_nodes: int = 20,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
    ech_by_sni: dict[str, str] | None = None,
) -> FragmentBundleResult:
    """
    تولید بسته آماده Import کلاینت‌های v2rayNG (Xray) و sing-box 1.14+ از نودهای احیاشده با Fragment / Healer:
    - `exports/fragment_v2rayng.json`: شامل Outbound `fragment` + `dialerProxy: "fragment"` + `observatory` (`leastPing`)
    - `exports/fragment_singbox.json`: شامل `tls.fragment: true` بومی sing-box 1.14+ + `urltest` + `default_domain_resolver`
    - `exports/fragment_uris.txt`: لینک‌های آماده کپی
    """
    res = FragmentBundleResult(
        fragment_packets=fragment_packets,
        fragment_length=fragment_length,
        fragment_interval=fragment_interval,
    )
    # اولویت با نودهای لایه ۳ Fragment/Noise و نودهای Healed؛ در صورت نبود، بهترین نودهای TLS
    frag_routes = {ScanRoute.IRAN_FRAGMENT.value, ScanRoute.IRAN_NOISE.value}
    selected = [
        h for h in healthy_records
        if h.dpi_cut_passed is not False
        and h.dpi_status != "dpi_cut"
        and (h.scan_route in frag_routes or "healed:" in (h.dpi_profile or "") or "frag" in (h.dpi_profile or ""))
    ]
    if not selected:
        selected = [
            h for h in healthy_records
            if h.dpi_cut_passed is not False and h.dpi_status != "dpi_cut" and h.security == "tls"
        ]
    selected.sort(key=lambda h: (0 if h.scan_route in frag_routes else 1, h.ping_ms))
    selected = selected[: max(1, int(max_nodes))]
    res.source_nodes = len(selected)
    if not selected:
        return res

    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)

    xr_obs: list[dict[str, Any]] = []
    sb_obs: list[dict[str, Any]] = []
    sb_tags: list[str] = []
    uris_out: list[str] = []
    ech_map = ech_by_sni or {}

    for idx, h in enumerate(selected, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        if not u:
            continue
        uris_out.append(u)
        sni_key = (h.sni or h.host_header or h.server_host or "").strip().lower()
        ech_val = ech_map.get(sni_key, "")

        # Xray outbound chained via dialerProxy="fragment"
        try:
            _, x_ob = parse_uri(u, json_filename="frag", enable_dual_core=False, force_core=CoreEngine.XRAY)
            x_ob["tag"] = f"frag-node-{idx:02d}"
            stream = dict(x_ob.get("streamSettings") or {})
            sockopt = dict(stream.get("sockopt") or {})
            sockopt["dialerProxy"] = "fragment"
            sockopt["tcpNoDelay"] = True
            stream["sockopt"] = sockopt
            x_ob["streamSettings"] = stream
            if ech_val:
                x_ob = inject_ech_into_outbound(x_ob, ech_val, engine=CoreEngine.XRAY)
            xr_obs.append(x_ob)
        except Exception:
            pass

        # sing-box 1.14+ native TLS fragment outbound
        if h.security != "reality":
            try:
                _, s_ob = parse_uri(u, json_filename="frag", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                tag_s = f"frag-node-{idx:02d}"
                s_ob["tag"] = tag_s
                if isinstance(s_ob.get("tls"), dict) and s_ob["tls"].get("enabled"):
                    tls_s = dict(s_ob["tls"])
                    tls_s["fragment"] = True
                    tls_s["fragment_fallback_delay"] = "500ms"
                    s_ob["tls"] = tls_s
                    if ech_val:
                        s_ob = inject_ech_into_outbound(s_ob, ech_val, engine=CoreEngine.SINGBOX)
                sb_obs.append(s_ob)
                sb_tags.append(tag_s)
            except Exception:
                pass

    xr_rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(PRIVATE_LAN_IPV4_CIDRS), "outboundTag": "direct"},
    ]
    if routing_mode == "iran-smart":
        xr_rules.append({"type": "field", "domain": [f"domain:{d}" for d in IRAN_DIRECT_DOMAIN_SUFFIXES], "outboundTag": "direct"})
    if block_ads:
        xr_rules.append({"type": "field", "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES], "outboundTag": "block"})
    xr_rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "frag-least-ping" if xr_obs else "direct"})

    xr_cfg: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https+local://1.1.1.1/dns-query"]},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10848, "protocol": "socks", "settings": {"udp": True}, "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10849, "protocol": "http", "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
        ],
        "outbounds": [
            *xr_obs,
            {
                "tag": "fragment",
                "protocol": "freedom",
                "settings": {
                    "fragment": {
                        "packets": fragment_packets,
                        "length": fragment_length,
                        "interval": fragment_interval,
                    }
                },
                "streamSettings": {"sockopt": {"tcpNoDelay": True}},
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "observatory": {
            "subjectSelector": ["frag-node-"],
            "probeURL": "http://cp.cloudflare.com/generate_204",
            "probeInterval": "1m",
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [{"tag": "frag-least-ping", "selector": ["frag-node-"], "strategy": {"type": "leastPing"}}] if xr_obs else [],
            "rules": xr_rules,
        },
    }

    sb_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    if routing_mode == "iran-smart":
        sb_rules.append({"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "outbound": "direct"})
    if block_ads:
        sb_rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})
    sb_outbounds: list[dict[str, Any]] = []
    if sb_tags:
        sb_outbounds.append({"type": "selector", "tag": "frag-proxy", "outbounds": ["frag-auto", *sb_tags]})
        sb_outbounds.append({"type": "urltest", "tag": "frag-auto", "outbounds": list(sb_tags), "url": "http://cp.cloudflare.com/generate_204", "interval": "2m", "tolerance": 80})
        sb_outbounds.extend(sb_obs)
    sb_outbounds.append({"type": "direct", "tag": "direct"})

    sb_cfg = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"tag": "remote-doh", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "frag-proxy" if sb_tags else "direct"},
                {"tag": "local-dns", "type": "local"},
            ],
            "rules": [{"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "server": "local-dns"}] if routing_mode == "iran-smart" else [],
            "final": "remote-doh",
            "strategy": "ipv4_only",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2089}],
        "outbounds": sb_outbounds,
        "route": {
            "rules": sb_rules,
            "final": "frag-proxy" if sb_tags else "direct",
            "default_domain_resolver": "local-dns",
            "auto_detect_interface": True,
        },
    }

    from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

    frag_outbound = {
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {
            "fragment": {
                "packets": fragment_packets,
                "length": fragment_length,
                "interval": fragment_interval,
            }
        },
        "streamSettings": {"sockopt": {"tcpNoDelay": True}},
    }
    xr_c4u_cfg = build_multi_proxy_xray_chocolate4u_lite(
        xr_obs,
        remarks="Fragment Bundle [Iran-Direct Secure Lite · Chocolate4U]",
        selector_prefix="frag-node-",
        balancer_tag="frag-least-ping",
        probe_interval="1m",
        security=SecurityProfile(block_ads=block_ads),
        socks_port=10838,
        http_port=10839,
        extra_outbounds=[frag_outbound],
    )
    atomic_write_bytes(exp_dir / "fragment_v2rayng.json", orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(exp_dir / "fragment_v2rayng_chocolate4u.json", orjson.dumps(xr_c4u_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_bytes(exp_dir / "fragment_singbox.json", orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=False)
    atomic_write_lines(exp_dir / "fragment_uris.txt", uris_out, preserve_nonempty_if_empty=False, fsync=False)

    res.xray_outbounds = len(xr_obs)
    res.singbox_outbounds = len(sb_obs)
    res.files = [
        "exports/fragment_v2rayng.json",
        "exports/fragment_v2rayng_chocolate4u.json",
        "exports/fragment_singbox.json",
        "exports/fragment_uris.txt",
    ]
    return res
