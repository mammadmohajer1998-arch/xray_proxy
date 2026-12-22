from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from models.schemas import PRIVATE_LAN_IPV4_CIDRS, CoreEngine, HealthyProxyRecord, ScanRoute
from parsers.registry import parse_uri
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    _uri_to_clash_dict,
    _yaml_quote,
)
from utils import json_compat as orjson
from utils.country_meta import country_code_to_flag
from utils.io_helpers import atomic_write_bytes

DEFAULT_WARP_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
DEFAULT_WARP_ENDPOINT = "162.159.192.1:2408"
DEFAULT_WARP_LOCAL_V4 = "172.16.0.2/32"
DEFAULT_WARP_MASQUE_ENDPOINT = "162.159.198.2:443"
DEFAULT_WARP_MASQUE_SNI = "consumer-masque.cloudflareclient.com"
DEFAULT_AETHER_SOCKS_BIND = "127.0.0.1:1819"

_TCP_ONLY_TRANSPORTS: frozenset[str] = frozenset({"ws", "httpupgrade", "xhttp", "splithttp", "http", "h2"})
_ROUTE_ORDER: dict[str, int] = {
    ScanRoute.IRAN.value: 0,
    ScanRoute.IRAN_CLEAN_CF.value: 1,
    ScanRoute.IRAN_FRAGMENT.value: 2,
    ScanRoute.IRAN_NOISE.value: 3,
    ScanRoute.PROXY.value: 4,
}


def _split_host_port(endpoint: str, default_host: str, default_port: int) -> tuple[str, int]:
    raw = (endpoint or "").strip()
    if not raw:
        return default_host, default_port

    def _valid_port(p_str: str) -> int:
        if p_str.isdigit():
            pv = int(p_str)
            if 1 <= pv <= 65535:
                return pv
        return default_port

    if raw.startswith("[") and "]:" in raw:
        h, _, p_s = raw.rpartition(":")
        return h.strip("[]") or default_host, _valid_port(p_s)
    if ":" in raw and raw.count(":") == 1:
        h, _, p_s = raw.rpartition(":")
        return h.strip() or default_host, _valid_port(p_s)
    return raw.strip("[]"), default_port


@dataclass(slots=True)
class WarpConfig:
    """تنظیمات یکپارچه Cloudflare WARP (WireGuard + MASQUE-H2/H3 + Noise + TLS Fragment)."""

    private_key: str = ""
    local_address_v4: str = DEFAULT_WARP_LOCAL_V4
    local_address_v6: str = ""
    peer_public_key: str = DEFAULT_WARP_PEER_PUBKEY
    endpoint: str = DEFAULT_WARP_ENDPOINT
    reserved: tuple[int, ...] = ()
    mtu: int = 1280
    masque_private_key: str = ""
    masque_peer_public_key: str = ""
    masque_endpoint: str = DEFAULT_WARP_MASQUE_ENDPOINT
    masque_local_v4: str = DEFAULT_WARP_LOCAL_V4
    masque_local_v6: str = ""
    masque_sni: str = DEFAULT_WARP_MASQUE_SNI
    masque_network: str = "h2"
    noise_enabled: bool = True
    noise_rand: str = "10-50"
    noise_delay: str = "5-15"
    before_fragment: bool = False
    endpoint_source: str = ""
    masque_endpoint_source: str = ""
    failover_endpoints: tuple[str, ...] = ()
    masque_failover_endpoints: tuple[str, ...] = ()
    before_failover_enabled: bool = True
    before_failover_count: int = 4
    before_failover_strategy: str = "leastPing"
    before_failover_probe_interval: str = "30s"

    @property
    def has_wireguard(self) -> bool:
        k = (self.private_key or "").strip()
        return bool(k and k != "<YOUR_WARP_PRIVATE_KEY>")

    @property
    def has_masque(self) -> bool:
        k = (self.masque_private_key or "").strip()
        return bool(k and k != "<YOUR_WARP_MASQUE_PRIVATE_KEY>")

    def get_effective_before_endpoints(self, entry_mode: str = "masque") -> list[str]:
        """فهرست یکتای Endpointهای فعال برای لایه ورودی WARP قبل از پراکسی (پشتیبانی از Multi-Endpoint Failover)."""
        mode = (entry_mode or "masque").strip().lower()
        if mode == "aether":
            return []
        is_wg = mode in {"wg", "wireguard", "wireguard-noise"}
        primary = (self.endpoint or DEFAULT_WARP_ENDPOINT).strip() if is_wg else (self.masque_endpoint or DEFAULT_WARP_MASQUE_ENDPOINT).strip()
        extras = self.failover_endpoints if is_wg else self.masque_failover_endpoints
        cap = max(1, min(8, int(self.before_failover_count or 4))) if self.before_failover_enabled else 1
        out: list[str] = []
        seen: set[str] = set()
        for raw_ep in (primary, *extras):
            ep = str(raw_ep or "").strip()
            if ep and ep not in seen:
                seen.add(ep)
                out.append(ep)
                if len(out) >= cap:
                    break
        if not out:
            out.append(DEFAULT_WARP_ENDPOINT if is_wg else DEFAULT_WARP_MASQUE_ENDPOINT)
        return out


def normalize_xray_failover_strategy(strategy: str | None) -> str:
    """نرمال‌سازی استراتژی بالانسر Xray-core (`leastPing` | `leastLoad`)."""
    s = (strategy or "leastPing").strip()
    if s.lower() == "leastload":
        return "leastLoad"
    return "leastPing"


def normalize_probe_interval(interval: str | None) -> str:
    """اعتبارسنجی بازه پایش Observatory در Xray (مثلاً 20s / 30s / 1m)."""
    s = (interval or "30s").strip()
    if s in {"15s", "20s", "30s", "45s", "1m", "2m", "3m"}:
        return s
    return "30s"


def _proxy_prefers_masque(h: Any) -> bool:
    """تشخیص هوشمند نیاز پراکسی به MASQUE-H2 (TCP): پراکسی‌های بدون UDP یا CDN/WS/XHTTP خودکار روی MASQUE-H2 می‌روند."""
    udp_ok = getattr(h, "udp_ok", None)
    if udp_ok is False:
        return True
    if udp_ok is True:
        return False
    tr = str(getattr(h, "transport", "") or "").strip().lower()
    if tr in _TCP_ONLY_TRANSPORTS or bool(getattr(h, "is_cdn", False)) or bool(getattr(h, "is_cloudflare", False)):
        return True
    return False


def _resolve_node_warp_transport(
    h: Any,
    warp: WarpConfig,
    transport_mode: str = "auto",
) -> str:
    """انتخاب پروتکل نهایی WARP برای یک نود خاص (`wireguard` یا `masque`)."""
    mode = (transport_mode or "auto").strip().lower()
    if mode in {"wg", "wireguard"}:
        return "wireguard"
    if mode in {"masque", "masque-h2", "h2", "tcp"}:
        return "masque"
    if warp.has_masque and warp.has_wireguard:
        return "masque" if _proxy_prefers_masque(h) else "wireguard"
    if warp.has_masque:
        return "masque"
    return "wireguard"


def select_warp_chain_candidates(
    healthy_records: list[HealthyProxyRecord],
    *,
    cut_hashes: set[str] | None = None,
    min_clean_score: int = 70,
    max_nodes: int = 25,
) -> list[HealthyProxyRecord]:
    """انتخاب پراکسی‌های سالم و سریع با آی‌پی دیتاسنتر/کثیف جهت تمیزسازی پشت WARP."""
    cuts = cut_hashes or set()
    dirty_fast = [
        h
        for h in healthy_records
        if h.canonical_hash not in cuts
        and h.clean_score is not None
        and (h.clean_score < min_clean_score or not bool(h.is_clean_residential))
    ]
    dirty_fast.sort(key=lambda h: (h.ping_ms, -(h.real_speed_kbps or h.speed_kbps or 0.0)))
    return dirty_fast[: max(1, max_nodes)]


def select_all_healthy_for_warp(
    healthy_records: list[HealthyProxyRecord],
    *,
    cut_hashes: set[str] | None = None,
    country_code: str = "",
    max_nodes: int = 80,
) -> list[HealthyProxyRecord]:
    """انتخاب تمامی پراکسی‌های سالم (با فیلتر اختیاری کشور ۲حرفی) برای زنجیره‌سازی WARP قبل یا بعد."""
    cuts = cut_hashes or set()
    cc_filter = (country_code or "").strip().upper()[:2]
    pool = [
        h
        for h in healthy_records
        if h.canonical_hash not in cuts
        and h.dpi_cut_passed is not False
        and h.dpi_status != "dpi_cut"
        and (not cc_filter or (h.country_code or "").strip().upper() == cc_filter)
    ]
    pool.sort(
        key=lambda h: (
            _ROUTE_ORDER.get(h.scan_route or "", 5),
            float(h.ping_ms or 9999.0) if float(h.ping_ms or 0.0) > 0 else 9999.0,
            -(h.real_speed_kbps or h.speed_kbps or 0.0),
        )
    )
    return pool[: max(1, int(max_nodes))]


# =============================================================================
# سازنده‌های یکپارچه و بدون تکرار Outbound (منبع واحد برای WARP-After و WARP-Before)
# =============================================================================
def attach_dialer_proxy_to_xray_outbound(outbound: dict[str, Any], entry_tag: str, *, tag: str | None = None) -> dict[str, Any]:
    """اتصال ایمن هر Outbound Xray به `entry_tag` از طریق `streamSettings.sockopt.dialerProxy`."""
    ob = orjson.loads(orjson.dumps(outbound))
    if tag is not None:
        ob["tag"] = tag
    stream = ob.setdefault("streamSettings", {})
    if not isinstance(stream, dict):
        stream = {}
        ob["streamSettings"] = stream
    sockopt = stream.setdefault("sockopt", {})
    if not isinstance(sockopt, dict):
        sockopt = {}
        stream["sockopt"] = sockopt
    sockopt["dialerProxy"] = entry_tag
    sockopt.setdefault("tcpNoDelay", True)
    return ob


def _build_xray_wg_outbound(
    tag: str,
    warp: WarpConfig,
    *,
    dialer_proxy: str = "",
    with_noise: bool = False,
    endpoint_override: str = "",
) -> dict[str, Any]:
    """سازنده واحد Outbound WireGuard در Xray-core (قابل استفاده هم برای WARP-After و هم WARP-Before)."""
    priv_key = warp.private_key.strip() or "<YOUR_WARP_PRIVATE_KEY>"
    addrs = [warp.local_address_v4 or DEFAULT_WARP_LOCAL_V4]
    if warp.local_address_v6.strip():
        addrs.append(warp.local_address_v6.strip())
    eff_ep = (endpoint_override or warp.endpoint or DEFAULT_WARP_ENDPOINT).strip()
    wg_settings: dict[str, Any] = {
        "secretKey": priv_key,
        "address": addrs,
        "peers": [
            {
                "publicKey": warp.peer_public_key or DEFAULT_WARP_PEER_PUBKEY,
                "endpoint": eff_ep,
                "allowedIPs": ["0.0.0.0/0", "::/0"],
            }
        ],
        "mtu": max(1200, min(1500, int(warp.mtu or 1280))),
        "noKernelTun": True,
    }
    if warp.reserved:
        wg_settings["reserved"] = list(warp.reserved[:3])

    stream: dict[str, Any] = {}
    if dialer_proxy:
        stream["sockopt"] = {"dialerProxy": dialer_proxy, "tcpNoDelay": True}
    if with_noise:
        stream["finalmask"] = {
            "udp": [
                {
                    "type": "noise",
                    "settings": {
                        "noise": [
                            {
                                "rand": (warp.noise_rand or "10-50").strip() or "10-50",
                                "delay": (warp.noise_delay or "5-15").strip() or "5-15",
                            }
                        ]
                    },
                }
            ]
        }

    ob: dict[str, Any] = {"tag": tag, "protocol": "wireguard", "settings": wg_settings}
    if stream:
        ob["streamSettings"] = stream
    return ob


def _build_xray_masque_outbound(
    tag: str,
    warp: WarpConfig,
    *,
    dialer_proxy: str = "",
    endpoint_override: str = "",
) -> dict[str, Any]:
    """سازنده واحد Outbound MASQUE-H2/H3 در Xray-core v26.10+ (قابل استفاده هم برای WARP-After و هم WARP-Before)."""
    ep_host, ep_port = _split_host_port(endpoint_override or warp.masque_endpoint, "162.159.198.2", 443)
    priv_key = warp.masque_private_key.strip() or "<YOUR_WARP_MASQUE_PRIVATE_KEY>"
    addrs = [warp.masque_local_v4 or DEFAULT_WARP_LOCAL_V4]
    if warp.masque_local_v6.strip():
        addrs.append(warp.masque_local_v6.strip())
    warp_obj: dict[str, Any] = {"privateKey": priv_key, "address": addrs}
    if warp.masque_peer_public_key.strip():
        warp_obj["publicKey"] = warp.masque_peer_public_key.strip()
    alpn = ["h2"] if (warp.masque_network or "h2").lower() == "h2" else ["h3", "h2"]

    sockopt: dict[str, Any] = {"tcpNoDelay": True}
    if dialer_proxy:
        sockopt["dialerProxy"] = dialer_proxy
    return {
        "tag": tag,
        "protocol": "masque",
        "settings": {"address": ep_host, "port": ep_port},
        "streamSettings": {
            "network": "masque",
            "method": "masque",
            "masqueSettings": {"warp": warp_obj},
            "security": "tls",
            "tlsSettings": {
                "serverName": warp.masque_sni or DEFAULT_WARP_MASQUE_SNI,
                "alpn": alpn,
            },
            "sockopt": sockopt,
        },
    }


def build_xray_wg_warp_outbound(tag: str, underlay_tag: str, warp: WarpConfig) -> dict[str, Any]:
    """Outbound بومی WireGuard WARP پشت پراکسی (`Proxy -> WARP`)."""
    return _build_xray_wg_outbound(tag, warp, dialer_proxy=underlay_tag, with_noise=False)


def build_xray_masque_warp_outbound(tag: str, underlay_tag: str, warp: WarpConfig) -> dict[str, Any]:
    """Outbound بومی MASQUE-H2 WARP پشت پراکسی (`Proxy -> WARP`)."""
    return _build_xray_masque_outbound(tag, warp, dialer_proxy=underlay_tag)


def build_xray_wg_warp_entry_outbound(
    tag: str,
    warp: WarpConfig,
    *,
    with_noise: bool | None = None,
    endpoint_override: str = "",
) -> dict[str, Any]:
    """Outbound ورودی WireGuard WARP (+ نویز ضد-DPI) قبل از پراکسی (`WARP -> Proxy`)."""
    use_noise = bool(warp.noise_enabled) if with_noise is None else bool(with_noise)
    return _build_xray_wg_outbound(tag, warp, dialer_proxy="", with_noise=use_noise, endpoint_override=endpoint_override)


def build_xray_masque_warp_entry_outbound(
    tag: str,
    warp: WarpConfig,
    *,
    dialer_proxy: str = "",
    endpoint_override: str = "",
) -> dict[str, Any]:
    """Outbound ورودی MASQUE-H2 WARP قبل از پراکسی (`WARP -> Proxy`)."""
    return _build_xray_masque_outbound(tag, warp, dialer_proxy=dialer_proxy, endpoint_override=endpoint_override)


def build_xray_aether_entry_outbound(tag: str, aether_socks: str = DEFAULT_AETHER_SOCKS_BIND) -> dict[str, Any]:
    """Outbound ورودی متصل به هسته Aether محلی (روش ۲ — SOCKS5 محلی Aether)."""
    raw = (aether_socks or DEFAULT_AETHER_SOCKS_BIND).strip()
    for pref in ("socks5://", "socks5h://", "socks://"):
        if raw.lower().startswith(pref):
            raw = raw[len(pref):]
            break
    host, port = _split_host_port(raw, "127.0.0.1", 1819)
    return {
        "tag": tag,
        "protocol": "socks",
        "settings": {"servers": [{"address": host, "port": port}]},
    }


def _warp_entry_tag_for_index(base_tag: str, idx: int) -> str:
    """تگ ورودی WARP: اولی همیشه `warp-entry` (سازگار با عقب) و بقیه `warp-entry-02`..`warp-entry-0K`."""
    return base_tag if idx == 1 else f"{base_tag}-{idx:02d}"


def build_warp_before_entry_outbounds(
    entry_mode: str,
    warp: WarpConfig | None = None,
    *,
    aether_socks: str = DEFAULT_AETHER_SOCKS_BIND,
    entry_tag: str = "warp-entry",
    use_fragment: bool | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str]:
    """
    ساخت یکپارچه Outboundهای لایه ورودی قبل از پراکسی (`masque` | `wireguard` | `aether`):
    - اگر چند IP:Port تمیز Aether برای WARP در `WarpConfig` موجود و Failover فعال باشد،
      برای هر Endpoint یک Outbound مستقل (`warp-entry`, `warp-entry-02`, ...) می‌سازد.
    - در حالت تک-Endpoint، دقیقاً یک `warp-entry` کلاسیک تولید می‌شود.
    """
    mode = (entry_mode or "masque").strip().lower()
    if mode == "aether":
        return [build_xray_aether_entry_outbound(entry_tag, aether_socks)], None, "aether"
    w_cfg = warp or WarpConfig()
    eff_eps = w_cfg.get_effective_before_endpoints(mode)

    if mode in {"wg", "wireguard"}:
        lbl = "wireguard-noise" if w_cfg.noise_enabled else "wireguard"
        wg_obs = [
            build_xray_wg_warp_entry_outbound(_warp_entry_tag_for_index(entry_tag, i), w_cfg, endpoint_override=ep)
            for i, ep in enumerate(eff_eps, start=1)
        ]
        return wg_obs, {"levels": {"0": {"bufferSize": 0}}}, lbl

    eff_frag = bool(w_cfg.before_fragment) if use_fragment is None else bool(use_fragment)
    if eff_frag:
        frag_ob: dict[str, Any] = {
            "tag": "warp-fragment",
            "protocol": "freedom",
            "settings": {"fragment": {"packets": "tlshello", "length": "40-80", "interval": "1-5"}},
            "streamSettings": {"sockopt": {"tcpNoDelay": True}},
        }
        msq_obs = [
            build_xray_masque_warp_entry_outbound(
                _warp_entry_tag_for_index(entry_tag, i), w_cfg, dialer_proxy="warp-fragment", endpoint_override=ep
            )
            for i, ep in enumerate(eff_eps, start=1)
        ]
        return [*msq_obs, frag_ob], None, "masque-h2+fragment"

    msq_obs = [
        build_xray_masque_warp_entry_outbound(_warp_entry_tag_for_index(entry_tag, i), w_cfg, endpoint_override=ep)
        for i, ep in enumerate(eff_eps, start=1)
    ]
    return msq_obs, None, "masque-h2"


def apply_xray_warp_before_failover_routing(
    doc: dict[str, Any],
    proxy_obs: list[dict[str, Any]],
    *,
    warp_config: WarpConfig | None = None,
    balancer_tag: str = "warp-entry-balancer",
) -> bool:
    """
    تزریق خودکار `observatory` + `routing.balancers` (`leastPing` / `leastLoad`) روی کانفیگ تک‌پراکسی Xray
    وقتی چندین IP:Port تمیز Aether برای WARP قبل از پراکسی ساخته شده باشد (`proxy`, `proxy-w02`, ...):
    - بدون هیچ پورت لوپ‌بک اضافی (۱۰۰٪ سازگار با v2rayNG اندروید، v2rayN ویندوز و TUN).
    - پایش واقعی انتها-به-انتها (`WARP-entry-i -> Proxy -> Internet`) با حفظ ۱۰۰٪ IP خروجی ثابت پراکسی.
    """
    variant_tags = [
        str(o.get("tag") or "")
        for o in proxy_obs
        if str(o.get("tag") or "") == "proxy" or str(o.get("tag") or "").startswith("proxy-w")
    ]
    if len(variant_tags) < 2:
        return False

    eff_strat = normalize_xray_failover_strategy(
        warp_config.before_failover_strategy if warp_config is not None else "leastPing"
    )
    eff_iv = normalize_probe_interval(
        warp_config.before_failover_probe_interval if warp_config is not None else "30s"
    )
    doc["observatory"] = {
        "subjectSelector": ["proxy"],
        "probeURL": "http://cp.cloudflare.com/generate_204",
        "probeInterval": eff_iv,
        "enableConcurrency": True,
    }
    routing = doc.setdefault("routing", {})
    balancers = list(routing.get("balancers") or [])
    balancers = [b for b in balancers if b.get("tag") != balancer_tag]
    balancers.append(
        {
            "tag": balancer_tag,
            "selector": ["proxy"],
            "strategy": {"type": eff_strat},
            "fallbackTag": variant_tags[1],
        }
    )
    routing["balancers"] = balancers
    rules = list(routing.get("rules") or [])
    if not any(r.get("balancerTag") == balancer_tag for r in rules):
        rules.append({"type": "field", "network": "tcp,udp", "balancerTag": balancer_tag})
    routing["rules"] = rules
    return True


def build_single_xray_warp_outbounds(
    ob_clean: dict[str, Any],
    record: Any = None,
    *,
    warp_config: WarpConfig | None = None,
    warp_after: bool = False,
    warp_mode: str = "auto",
    warp_before: bool = False,
    warp_before_mode: str = "masque",
    aether_socks: str = DEFAULT_AETHER_SOCKS_BIND,
    use_fragment: bool | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str, str]:
    """
    منبع واحد (Single Source of Truth) برای تزریق WARP قبل یا بعد از یک پراکسی Xray (کلاینت VPN و اکسپورت تکی):
    - در حالت WARP قبل از پراکسی با ۲ تا ۸ IP:Port تمیز Aether، به ازای هر ورودی WARP یک مسیر Failover
      (`proxy`, `proxy-w02`, ...) می‌سازد تا Xray Observatory به‌طور خودکار روی سریع‌ترین Endpoint زنده سوییچ کند.
    خروجی: (outbounds_list, policy_or_none, warp_after_label, warp_before_label)
    """
    if warp_before and (warp_before_mode.strip().lower() == "aether" or warp_config is not None):
        entry_obs, wg_policy, eff_before = build_warp_before_entry_outbounds(
            warp_before_mode,
            warp_config,
            aether_socks=aether_socks,
            entry_tag="warp-entry",
            use_fragment=use_fragment,
        )
        entry_tags = [
            str(o.get("tag") or "")
            for o in entry_obs
            if str(o.get("tag") or "") == "warp-entry" or str(o.get("tag") or "").startswith("warp-entry-")
        ]
        if len(entry_tags) <= 1:
            chained_proxy = attach_dialer_proxy_to_xray_outbound(ob_clean, entry_tags[0] if entry_tags else "warp-entry", tag="proxy")
            return [chained_proxy, *entry_obs], wg_policy, "", eff_before

        chained_proxies = [
            attach_dialer_proxy_to_xray_outbound(ob_clean, etag, tag=("proxy" if idx == 1 else f"proxy-w{idx:02d}"))
            for idx, etag in enumerate(entry_tags, start=1)
        ]
        return [*chained_proxies, *entry_obs], wg_policy, "", eff_before

    if warp_after and warp_config is not None:
        chosen = _resolve_node_warp_transport(record, warp_config, warp_mode)
        underlay_ob = orjson.loads(orjson.dumps(ob_clean))
        underlay_ob["tag"] = "underlay"
        if chosen == "masque":
            return [build_xray_masque_warp_outbound("proxy", "underlay", warp_config), underlay_ob], None, "masque-h2", ""
        return (
            [build_xray_wg_warp_outbound("proxy", "underlay", warp_config), underlay_ob],
            {"levels": {"0": {"bufferSize": 0}}},
            "wireguard",
            "",
        )

    return [ob_clean], None, "", ""


# =============================================================================
# سازنده‌های مشترک کانفیگ Xray چندنودی + Chocolate4U (حذف تکرار بین After و Before)
# =============================================================================
def _assemble_xray_warp_document(
    *,
    outbounds: list[dict[str, Any]],
    selector_prefix: str,
    balancer_tag: str,
    primary_tags: list[str],
    routing_mode: str,
    block_ads: bool,
    wg_policy: dict[str, Any] | None,
    meta_key: str,
    meta_val: dict[str, Any],
    balancer_strategy: str = "leastPing",
    probe_interval: str = "1m",
) -> dict[str, Any]:
    rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(PRIVATE_LAN_IPV4_CIDRS), "outboundTag": "direct"},
    ]
    if block_ads:
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in AD_BLOCK_DOMAIN_SUFFIXES], "outboundTag": "block"})
    if routing_mode == "iran-smart":
        rules.append({"type": "field", "domain": [f"domain:{d}" for d in IRAN_DIRECT_DOMAIN_SUFFIXES], "outboundTag": "direct"})
    rules.append(
        {"type": "field", "network": "tcp,udp", "balancerTag": balancer_tag}
        if primary_tags
        else {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
    )

    cfg: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https+local://1.1.1.1/dns-query"]},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10818, "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10819, "protocol": "http"},
        ],
        "outbounds": [
            *outbounds,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": (
                [
                    {
                        "tag": balancer_tag,
                        "selector": [selector_prefix],
                        "strategy": {"type": normalize_xray_failover_strategy(balancer_strategy)},
                        "fallbackTag": primary_tags[1] if len(primary_tags) >= 2 else primary_tags[0],
                    }
                ]
                if primary_tags
                else []
            ),
            "rules": rules,
        },
        meta_key: meta_val,
    }
    if wg_policy is not None:
        cfg["policy"] = wg_policy
    if primary_tags:
        cfg["observatory"] = {
            "subjectSelector": [selector_prefix],
            "probeURL": "http://cp.cloudflare.com/generate_204",
            "probeInterval": normalize_probe_interval(probe_interval),
            "enableConcurrency": True,
        }
    return cfg


def _wrap_xray_warp_common_as_chocolate4u(
    xr_cfg: dict[str, Any],
    *,
    remarks: str,
    selector_prefix: str,
    balancer_tag: str,
    extra_tags_pred: Any,
    meta_key: str,
    block_ads: bool = True,
) -> dict[str, Any]:
    from utils.iran_direct_rules import SecurityProfile, build_multi_proxy_xray_chocolate4u_lite

    primary_obs = [o for o in xr_cfg.get("outbounds", []) if str(o.get("tag", "")).startswith(selector_prefix)]
    extra_obs = [o for o in xr_cfg.get("outbounds", []) if extra_tags_pred(str(o.get("tag", "")))]
    xr_obs_iv = str((xr_cfg.get("observatory") or {}).get("probeInterval") or "1m")
    xr_bals = (xr_cfg.get("routing") or {}).get("balancers") or []
    xr_strat = str(((xr_bals[0].get("strategy") or {}).get("type")) if xr_bals else "leastPing")
    c4u = build_multi_proxy_xray_chocolate4u_lite(
        primary_obs,
        remarks=remarks,
        selector_prefix=selector_prefix,
        balancer_tag=balancer_tag,
        balancer_strategy=normalize_xray_failover_strategy(xr_strat),
        probe_interval=normalize_probe_interval(xr_obs_iv),
        security=SecurityProfile(block_ads=block_ads),
        socks_port=10818,
        http_port=10819,
        extra_outbounds=extra_obs,
    )
    if "policy" in xr_cfg:
        c4u["policy"] = xr_cfg["policy"]
    if meta_key in xr_cfg:
        c4u[meta_key] = xr_cfg[meta_key]
    return c4u


def _wrap_xray_warp_as_chocolate4u(xr_cfg: dict[str, Any], *, remarks: str, block_ads: bool = True) -> dict[str, Any]:
    return _wrap_xray_warp_common_as_chocolate4u(
        xr_cfg,
        remarks=remarks,
        selector_prefix="warp-via-",
        balancer_tag="warp-balancer",
        extra_tags_pred=lambda t: t.startswith("underlay-"),
        meta_key="warp_chain_meta",
        block_ads=block_ads,
    )


def _wrap_xray_warp_before_as_chocolate4u(xr_cfg: dict[str, Any], *, remarks: str, block_ads: bool = True) -> dict[str, Any]:
    return _wrap_xray_warp_common_as_chocolate4u(
        xr_cfg,
        remarks=remarks,
        selector_prefix="proxy-via-warp-",
        balancer_tag="warp-before-balancer",
        extra_tags_pred=lambda t: t in {"warp-entry", "warp-fragment"} or t.startswith("warp-entry-"),
        meta_key="warp_before_meta",
        block_ads=block_ads,
    )


def build_xray_warp_chain_config(
    candidates: list[HealthyProxyRecord],
    warp: WarpConfig,
    *,
    transport_mode: str = "wireguard",
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """تولید کانفیگ آماده Xray با زنجیره `Proxy -> WARP` (حالت‌های wireguard | masque | auto)."""
    outbounds: list[dict[str, Any]] = []
    warp_tags: list[str] = []
    wg_used = 0
    masque_used = 0

    for idx, h in enumerate(candidates, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        try:
            _, base_ob = parse_uri(u, json_filename="warp", enable_dual_core=False, force_core=CoreEngine.XRAY)
        except Exception:
            continue
        p_tag = f"underlay-{idx:02d}"
        w_tag = f"warp-via-{idx:02d}"
        base_ob["tag"] = p_tag
        chosen = _resolve_node_warp_transport(h, warp, transport_mode)
        if chosen == "masque":
            warp_ob = build_xray_masque_warp_outbound(w_tag, p_tag, warp)
            masque_used += 1
        else:
            warp_ob = build_xray_wg_warp_outbound(w_tag, p_tag, warp)
            wg_used += 1
        outbounds.extend([warp_ob, base_ob])
        warp_tags.append(w_tag)

    return _assemble_xray_warp_document(
        outbounds=outbounds,
        selector_prefix="warp-via-",
        balancer_tag="warp-balancer",
        primary_tags=warp_tags,
        routing_mode=routing_mode,
        block_ads=block_ads,
        wg_policy=({"levels": {"0": {"bufferSize": 0}}} if wg_used > 0 else None),
        meta_key="warp_chain_meta",
        meta_val={
            "direction": "warp_after_proxy",
            "transport_mode": transport_mode,
            "wireguard_nodes": wg_used,
            "masque_h2_nodes": masque_used,
            "total_nodes": len(warp_tags),
        },
    )


def build_xray_warp_before_chain_config(
    candidates: list[HealthyProxyRecord],
    warp: WarpConfig | None,
    *,
    entry_mode: str = "masque",
    aether_socks: str = DEFAULT_AETHER_SOCKS_BIND,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
    use_fragment: bool | None = None,
) -> dict[str, Any]:
    """تولید کانفیگ آماده Xray با زنجیره `WARP (یا Aether) -> All Healthy Proxies` (حفظ IP خروجی پراکسی)."""
    entry_obs, wg_policy, eff_mode = build_warp_before_entry_outbounds(
        entry_mode,
        warp,
        aether_socks=aether_socks,
        entry_tag="warp-entry",
        use_fragment=use_fragment,
    )
    entry_tags = [
        str(o.get("tag") or "")
        for o in entry_obs
        if str(o.get("tag") or "") == "warp-entry" or str(o.get("tag") or "").startswith("warp-entry-")
    ] or ["warp-entry"]

    parsed_base: list[dict[str, Any]] = []
    for h in candidates:
        u = h.working_uri or h.revived_uri or h.raw_uri
        try:
            _, base_ob = parse_uri(u, json_filename="warp_before", enable_dual_core=False, force_core=CoreEngine.XRAY)
            parsed_base.append(base_ob)
        except Exception:
            continue

    proxy_obs: list[dict[str, Any]] = []
    proxy_tags: list[str] = []
    k_entries = len(entry_tags)
    expand_top = min(len(parsed_base), max(1, 32 // k_entries)) if k_entries >= 2 else 0

    for idx, base_ob in enumerate(parsed_base, start=1):
        if k_entries >= 2 and idx <= expand_top:
            for e_i, etag in enumerate(entry_tags, start=1):
                p_tag = f"proxy-via-warp-{idx:02d}" if e_i == 1 else f"proxy-via-warp-{idx:02d}-e{e_i:02d}"
                proxy_obs.append(attach_dialer_proxy_to_xray_outbound(base_ob, etag, tag=p_tag))
                proxy_tags.append(p_tag)
        else:
            etag = entry_tags[(idx - 1) % k_entries]
            p_tag = f"proxy-via-warp-{idx:02d}"
            proxy_obs.append(attach_dialer_proxy_to_xray_outbound(base_ob, etag, tag=p_tag))
            proxy_tags.append(p_tag)

    entry_eps: list[str] = []
    entry_src = ""
    if eff_mode == "aether":
        entry_eps = [aether_socks]
        entry_src = "aether_socks"
    elif eff_mode.startswith("wireguard"):
        entry_eps = warp.get_effective_before_endpoints("wireguard") if warp is not None else [DEFAULT_WARP_ENDPOINT]
        entry_src = (warp.endpoint_source if warp is not None else "") or "default"
    else:
        entry_eps = warp.get_effective_before_endpoints("masque") if warp is not None else [DEFAULT_WARP_MASQUE_ENDPOINT]
        entry_src = (warp.masque_endpoint_source if warp is not None else "") or "default"
    entry_ep = entry_eps[0] if entry_eps else ""

    eff_strat = normalize_xray_failover_strategy(
        warp.before_failover_strategy if warp is not None else "leastPing"
    )
    eff_iv = (
        normalize_probe_interval(warp.before_failover_probe_interval if warp is not None else "30s")
        if k_entries >= 2
        else "1m"
    )

    return _assemble_xray_warp_document(
        outbounds=[*proxy_obs, *entry_obs],
        selector_prefix="proxy-via-warp-",
        balancer_tag="warp-before-balancer",
        primary_tags=proxy_tags,
        routing_mode=routing_mode,
        block_ads=block_ads,
        wg_policy=wg_policy,
        meta_key="warp_before_meta",
        meta_val={
            "direction": "warp_before_proxy",
            "entry_mode": eff_mode,
            "entry_endpoint": entry_ep,
            "entry_endpoints": entry_eps,
            "entry_failover_count": len(entry_eps),
            "entry_failover_strategy": eff_strat,
            "entry_failover_probe_interval": eff_iv,
            "entry_endpoint_source": entry_src,
            "source_proxies": len(parsed_base),
            "total_nodes": len(proxy_tags),
        },
        balancer_strategy=eff_strat,
        probe_interval=eff_iv,
    )


def build_singbox_warp_chain_config(
    candidates: list[HealthyProxyRecord],
    warp: WarpConfig,
) -> dict[str, Any]:
    """تولید کانفیگ آماده sing-box با زنجیره `Proxy -> WARP` (سازگار با نسخه‌های کلاسیک)."""
    ep_host, ep_port = _split_host_port(warp.endpoint, "162.159.192.1", 2408)
    priv_key = warp.private_key.strip() or "<YOUR_WARP_PRIVATE_KEY>"
    addrs = [warp.local_address_v4 or DEFAULT_WARP_LOCAL_V4]
    if warp.local_address_v6.strip():
        addrs.append(warp.local_address_v6.strip())

    proxy_obs: list[dict[str, Any]] = []
    warp_tags: list[str] = []
    for idx, h in enumerate(candidates, start=1):
        if h.security == "reality":
            continue
        u = h.working_uri or h.revived_uri or h.raw_uri
        try:
            _, base_ob = parse_uri(u, json_filename="warp", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
        except Exception:
            continue
        p_tag = f"underlay_{idx:02d}"
        w_tag = f"warp_via_{idx:02d}"
        base_ob["tag"] = p_tag
        wg_ob: dict[str, Any] = {
            "type": "wireguard",
            "tag": w_tag,
            "server": ep_host,
            "server_port": ep_port,
            "local_address": addrs,
            "private_key": priv_key,
            "peer_public_key": warp.peer_public_key or DEFAULT_WARP_PEER_PUBKEY,
            "mtu": max(1200, min(1500, int(warp.mtu or 1280))),
            "detour": p_tag,
        }
        if warp.reserved:
            wg_ob["reserved"] = list(warp.reserved[:3])
        proxy_obs.extend([wg_ob, base_ob])
        warp_tags.append(w_tag)

    outbounds: list[dict[str, Any]] = []
    if warp_tags:
        outbounds.append({"type": "selector", "tag": "warp-proxy", "outbounds": ["auto-warp", *warp_tags]})
        outbounds.append(
            {
                "type": "urltest",
                "tag": "auto-warp",
                "outbounds": list(warp_tags),
                "url": "http://cp.cloudflare.com/generate_204",
                "interval": "3m",
            }
        )
        outbounds.extend(proxy_obs)
    outbounds.append({"type": "direct", "tag": "direct"})
    return {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2088}],
        "outbounds": outbounds,
        "route": {"final": "warp-proxy" if warp_tags else "direct"},
    }


def build_singbox114_all_warp_config(
    candidates: list[HealthyProxyRecord],
    warp: WarpConfig,
    *,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> dict[str, Any]:
    """تولید کانفیگ سخت‌گیرانه sing-box 1.14+ با ساختار رسمی `endpoints` (WireGuard + `detour`)."""
    from storage.multi_exporter import _build_singbox_standard_reality_outbound

    ep_host, ep_port = _split_host_port(warp.endpoint, "162.159.192.1", 2408)
    priv_key = warp.private_key.strip() or "<YOUR_WARP_PRIVATE_KEY>"
    addrs = [warp.local_address_v4 or DEFAULT_WARP_LOCAL_V4]
    if warp.local_address_v6.strip():
        addrs.append(warp.local_address_v6.strip())

    underlay_obs: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    warp_tags: list[str] = []

    for idx, h in enumerate(candidates, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        p_tag = f"underlay_{idx:02d}"
        w_tag = f"warp_via_{idx:02d}"
        base_ob: dict[str, Any] | None = None
        if h.security == "reality":
            base_ob = _build_singbox_standard_reality_outbound(u, p_tag)
        else:
            try:
                _, base_ob = parse_uri(u, json_filename="warp_sb114", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
                base_ob["tag"] = p_tag
            except Exception:
                base_ob = None
        if base_ob is None:
            continue
        base_ob.pop("detour", None)
        base_ob.pop("domain_strategy", None)
        underlay_obs.append(base_ob)

        peer_obj: dict[str, Any] = {
            "address": ep_host,
            "port": ep_port,
            "public_key": warp.peer_public_key or DEFAULT_WARP_PEER_PUBKEY,
            "allowed_ips": ["0.0.0.0/0", "::/0"],
        }
        if warp.reserved:
            peer_obj["reserved"] = list(warp.reserved[:3])

        endpoints.append(
            {
                "type": "wireguard",
                "tag": w_tag,
                "system": False,
                "mtu": max(1200, min(1500, int(warp.mtu or 1280))),
                "address": addrs,
                "private_key": priv_key,
                "peers": [peer_obj],
                "detour": p_tag,
            }
        )
        warp_tags.append(w_tag)

    outbounds: list[dict[str, Any]] = []
    if warp_tags:
        outbounds.append({"type": "selector", "tag": "warp-proxy", "outbounds": ["auto-warp", *warp_tags]})
        outbounds.append(
            {
                "type": "urltest",
                "tag": "auto-warp",
                "outbounds": list(warp_tags),
                "url": "http://cp.cloudflare.com/generate_204",
                "interval": "2m",
                "tolerance": 60,
            }
        )
        outbounds.extend(underlay_obs)
    outbounds.append({"type": "direct", "tag": "direct"})

    rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    if block_ads:
        rules.append({"domain_suffix": list(AD_BLOCK_DOMAIN_SUFFIXES), "action": "reject"})
    if routing_mode == "iran-smart":
        rules.append({"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "outbound": "direct"})

    final_tag = "warp-proxy" if warp_tags else "direct"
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
            "rules": (
                [{"domain_suffix": list(IRAN_DIRECT_DOMAIN_SUFFIXES), "server": "local-dns"}]
                if routing_mode == "iran-smart"
                else []
            ),
            "final": "remote-doh",
            "strategy": "ipv4_only",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2088}],
        "endpoints": endpoints,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_tag,
            "default_domain_resolver": "local-dns",
            "auto_detect_interface": True,
        },
    }


def build_clash_warp_chain_yaml(
    candidates: list[HealthyProxyRecord],
    warp: WarpConfig,
    *,
    transport_mode: str = "auto",
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> tuple[str, int]:
    """تولید پروفایل Clash / Mihomo YAML برای کل پراکسی‌های سالم پشت WARP با گروه‌های کشوری خودکار."""
    wg_host, wg_port = _split_host_port(warp.endpoint, "162.159.192.1", 2408)
    wg_priv = warp.private_key.strip() or "<YOUR_WARP_PRIVATE_KEY>"
    wg_v4 = (warp.local_address_v4 or DEFAULT_WARP_LOCAL_V4).split("/")[0]
    wg_v6 = (warp.local_address_v6 or "").split("/")[0]

    msq_host, msq_port = _split_host_port(warp.masque_endpoint, "162.159.198.2", 443)
    msq_priv = warp.masque_private_key.strip() or "<YOUR_WARP_MASQUE_PRIVATE_KEY>"
    msq_v4 = warp.masque_local_v4 or DEFAULT_WARP_LOCAL_V4
    if "/" not in msq_v4:
        msq_v4 = f"{msq_v4}/32"

    proxies_list: list[dict[str, Any]] = []
    warp_names: list[str] = []
    by_country: dict[str, list[str]] = defaultdict(list)

    for idx, h in enumerate(candidates, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        cc = (h.country_code or "XX").upper()
        under_nm = f"Underlay-{idx:02d}-{cc}-{h.protocol}"
        cd = _uri_to_clash_dict(u, under_nm)
        if cd is None:
            continue
        chosen = _resolve_node_warp_transport(h, warp, transport_mode)
        if chosen == "masque":
            w_nm = f"WARP-H2-{idx:02d}-{cc}-{h.protocol}"
            w_entry: dict[str, Any] = {
                "name": w_nm,
                "type": "masque",
                "server": msq_host,
                "port": msq_port,
                "private-key": msq_priv,
                "public-key": warp.masque_peer_public_key.strip(),
                "ip": msq_v4,
                "mtu": max(1200, min(1500, int(warp.mtu or 1280))),
                "udp": True,
                "network": (warp.masque_network or "h2").lower(),
                "sni": warp.masque_sni or DEFAULT_WARP_MASQUE_SNI,
                "dialer-proxy": under_nm,
            }
            if warp.masque_local_v6.strip():
                v6_c = warp.masque_local_v6.strip()
                w_entry["ipv6"] = v6_c if "/" in v6_c else f"{v6_c}/128"
        else:
            w_nm = f"WARP-WG-{idx:02d}-{cc}-{h.protocol}"
            w_entry = {
                "name": w_nm,
                "type": "wireguard",
                "server": wg_host,
                "port": wg_port,
                "ip": wg_v4,
                "private-key": wg_priv,
                "public-key": warp.peer_public_key or DEFAULT_WARP_PEER_PUBKEY,
                "mtu": max(1200, min(1500, int(warp.mtu or 1280))),
                "udp": True,
                "dialer-proxy": under_nm,
            }
            if wg_v6:
                w_entry["ipv6"] = wg_v6
            if warp.reserved:
                w_entry["reserved"] = list(warp.reserved[:3])

        proxies_list.extend([cd, w_entry])
        warp_names.append(w_nm)
        if len(cc) == 2 and cc.isalpha() and cc != "XX":
            by_country[cc].append(w_nm)

    top_countries = sorted(by_country.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:8]
    country_groups: list[tuple[str, list[str]]] = [
        (f"{country_code_to_flag(cc)} {cc}-WARP".strip(), nodes) for cc, nodes in top_countries
    ]

    lines: list[str] = [
        "# Xray Proxy Engine — All Healthy Proxies Behind Cloudflare WARP (WireGuard + MASQUE-H2)",
        "mixed-port: 7892",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  nameserver:",
        "    - https://1.1.1.1/dns-query",
        "    - https://8.8.8.8/dns-query",
        "proxies:",
    ]
    for p in proxies_list:
        lines.append("  - " + orjson.dumps(p).decode("utf-8"))

    lines.extend([
        "proxy-groups:",
        "  - name: WARP-ALL",
        "    type: select",
        "    proxies:",
        *(["      - WARP-AUTO", "      - WARP-FALLBACK"] if warp_names else ["      - DIRECT"]),
        *(f"      - {_yaml_quote(gn)}" for gn, _ in country_groups),
        *(f"      - {_yaml_quote(wn)}" for wn in warp_names),
        "  - name: WARP-AUTO",
        "    type: url-test",
        "    url: http://cp.cloudflare.com/generate_204",
        "    interval: 180",
        "    tolerance: 50",
        "    proxies:",
        *(f"      - {_yaml_quote(wn)}" for wn in (warp_names or ["DIRECT"])),
        "  - name: WARP-FALLBACK",
        "    type: fallback",
        "    url: http://cp.cloudflare.com/generate_204",
        "    interval: 180",
        "    proxies:",
        *(f"      - {_yaml_quote(wn)}" for wn in (warp_names[:30] or ["DIRECT"])),
    ])

    for gn, gnodes in country_groups:
        lines.extend([
            f"  - name: {_yaml_quote(gn)}",
            "    type: url-test",
            "    url: http://cp.cloudflare.com/generate_204",
            "    interval: 180",
            "    proxies:",
            *(f"      - {_yaml_quote(n)}" for n in gnodes[:25]),
        ])

    lines.extend([
        "rules:",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    ])
    if block_ads:
        for ad in AD_BLOCK_DOMAIN_SUFFIXES:
            lines.append(f"  - DOMAIN-SUFFIX,{ad},REJECT")
    if routing_mode == "iran-smart":
        for ir in IRAN_DIRECT_DOMAIN_SUFFIXES:
            lines.append(f"  - DOMAIN-SUFFIX,{ir},DIRECT")
        lines.append("  - GEOIP,IR,DIRECT,no-resolve")
    lines.extend(["  - MATCH,WARP-ALL", ""])
    return "\n".join(lines), len(warp_names)


class WarpChainExporter:
    """تولید و ذخیره خودکار فایل‌های زنجیره‌ای WARP (هر دو جهت Proxy->WARP و WARP/Aether->Proxy)."""

    def __init__(self, output_dir: Path) -> None:
        self._exp_dir = output_dir / "exports"

    def export(
        self,
        healthy_records: list[HealthyProxyRecord],
        warp: WarpConfig,
        *,
        cut_hashes: set[str] | None = None,
        min_clean_score: int = 70,
        max_nodes: int = 25,
    ) -> dict[str, int]:
        cands = select_warp_chain_candidates(
            healthy_records, cut_hashes=cut_hashes, min_clean_score=min_clean_score, max_nodes=max_nodes
        )
        if not cands:
            return {"candidates": 0, "xray_chains": 0, "singbox_chains": 0}
        self._exp_dir.mkdir(parents=True, exist_ok=True)
        xr_cfg = build_xray_warp_chain_config(cands, warp, transport_mode="wireguard")
        sb_cfg = build_singbox_warp_chain_config(cands, warp)
        xr_c4u = _wrap_xray_warp_as_chocolate4u(
            xr_cfg,
            remarks="Proxy-over-WARP [Iran-Direct Secure Lite · Chocolate4U]",
        )
        atomic_write_bytes(self._exp_dir / "warp_chained_xray.json", orjson.dumps(xr_cfg, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "warp_chained_xray_chocolate4u.json", orjson.dumps(xr_c4u, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(self._exp_dir / "warp_chained_singbox.json", orjson.dumps(sb_cfg, option=orjson.OPT_INDENT_2), fsync=False)
        return {
            "candidates": len(cands),
            "xray_chains": sum(1 for o in xr_cfg.get("outbounds", []) if str(o.get("tag", "")).startswith("warp-via-")),
            "singbox_chains": sum(1 for o in sb_cfg.get("outbounds", []) if str(o.get("tag", "")).startswith("warp_via_")),
        }

    def export_all_healthy(
        self,
        healthy_records: list[HealthyProxyRecord],
        warp: WarpConfig,
        *,
        cut_hashes: set[str] | None = None,
        country_code: str = "",
        max_nodes: int = 80,
        routing_mode: str = "iran-smart",
        block_ads: bool = True,
    ) -> dict[str, Any]:
        """تولید مجموعه اشتراک‌های «همه پراکسی‌های سالم پشت WARP» (`Proxy -> WARP`)."""
        cands = select_all_healthy_for_warp(
            healthy_records, cut_hashes=cut_hashes, country_code=country_code, max_nodes=max_nodes
        )
        if not cands:
            return {
                "candidates": 0,
                "xray_auto": 0,
                "xray_wg": 0,
                "xray_masque": 0,
                "singbox_chains": 0,
                "clash_chains": 0,
                "files": {},
            }

        self._exp_dir.mkdir(parents=True, exist_ok=True)
        xr_auto = build_xray_warp_chain_config(cands, warp, transport_mode="auto", routing_mode=routing_mode, block_ads=block_ads)
        xr_c4u = _wrap_xray_warp_as_chocolate4u(
            xr_auto,
            remarks="All Healthy Behind WARP (Auto WG+MASQUE-H2) [Chocolate4U Secure Lite]",
            block_ads=block_ads,
        )
        xr_wg = build_xray_warp_chain_config(cands, warp, transport_mode="wireguard", routing_mode=routing_mode, block_ads=block_ads)
        xr_msq = build_xray_warp_chain_config(cands, warp, transport_mode="masque", routing_mode=routing_mode, block_ads=block_ads)
        sb_114 = build_singbox114_all_warp_config(cands, warp, routing_mode=routing_mode, block_ads=block_ads)
        cl_yaml, cl_cnt = build_clash_warp_chain_yaml(cands, warp, transport_mode="auto", routing_mode=routing_mode, block_ads=block_ads)

        files = {
            "warp_all_xray_chocolate4u": self._exp_dir / "warp_all_xray_chocolate4u.json",
            "warp_all_xray": self._exp_dir / "warp_all_xray.json",
            "warp_all_xray_masque": self._exp_dir / "warp_all_xray_masque.json",
            "warp_all_xray_wg": self._exp_dir / "warp_all_xray_wg.json",
            "warp_all_singbox": self._exp_dir / "warp_all_singbox.json",
            "warp_all_clash": self._exp_dir / "warp_all_clash.yaml",
        }
        atomic_write_bytes(files["warp_all_xray_chocolate4u"], orjson.dumps(xr_c4u, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_all_xray"], orjson.dumps(xr_auto, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_all_xray_masque"], orjson.dumps(xr_msq, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_all_xray_wg"], orjson.dumps(xr_wg, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_all_singbox"], orjson.dumps(sb_114, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_all_clash"], cl_yaml.encode("utf-8"), fsync=False)

        meta_auto = xr_auto.get("warp_chain_meta") or {}
        return {
            "candidates": len(cands),
            "xray_auto": int(meta_auto.get("total_nodes", 0)),
            "xray_auto_wg": int(meta_auto.get("wireguard_nodes", 0)),
            "xray_auto_masque": int(meta_auto.get("masque_h2_nodes", 0)),
            "xray_wg": int((xr_wg.get("warp_chain_meta") or {}).get("total_nodes", 0)),
            "xray_masque": int((xr_msq.get("warp_chain_meta") or {}).get("total_nodes", 0)),
            "singbox_chains": len(sb_114.get("endpoints") or []),
            "clash_chains": cl_cnt,
            "files": {k: str(v) for k, v in files.items()},
        }

    def export_all_warp_before(
        self,
        healthy_records: list[HealthyProxyRecord],
        warp: WarpConfig | None,
        *,
        cut_hashes: set[str] | None = None,
        country_code: str = "",
        max_nodes: int = 80,
        aether_socks: str = DEFAULT_AETHER_SOCKS_BIND,
        routing_mode: str = "iran-smart",
        block_ads: bool = True,
        use_fragment: bool | None = None,
    ) -> dict[str, Any]:
        """تولید اشتراک‌های «WARP (روش ۱) یا Aether (روش ۲) قبل از پراکسی‌های سالم» (`WARP -> Proxy`)."""
        cands = select_all_healthy_for_warp(
            healthy_records, cut_hashes=cut_hashes, country_code=country_code, max_nodes=max_nodes
        )
        if not cands:
            return {"candidates": 0, "masque_nodes": 0, "wg_nodes": 0, "aether_nodes": 0, "files": {}}

        self._exp_dir.mkdir(parents=True, exist_ok=True)
        xr_msq = build_xray_warp_before_chain_config(
            cands, warp, entry_mode="masque", routing_mode=routing_mode, block_ads=block_ads, use_fragment=use_fragment
        )
        xr_c4u = _wrap_xray_warp_before_as_chocolate4u(
            xr_msq,
            remarks="WARP(MASQUE-H2) -> All Healthy Proxies [Chocolate4U Secure Lite]",
            block_ads=block_ads,
        )
        xr_wg = build_xray_warp_before_chain_config(
            cands, warp, entry_mode="wireguard", routing_mode=routing_mode, block_ads=block_ads
        )
        xr_ae = build_xray_warp_before_chain_config(
            cands, None, entry_mode="aether", aether_socks=aether_socks, routing_mode=routing_mode, block_ads=block_ads
        )

        files = {
            "warp_before_xray_chocolate4u": self._exp_dir / "warp_before_xray_chocolate4u.json",
            "warp_before_xray_masque": self._exp_dir / "warp_before_xray_masque.json",
            "warp_before_xray_wg": self._exp_dir / "warp_before_xray_wg.json",
            "warp_before_xray_aether": self._exp_dir / "warp_before_xray_aether.json",
        }
        atomic_write_bytes(files["warp_before_xray_chocolate4u"], orjson.dumps(xr_c4u, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_before_xray_masque"], orjson.dumps(xr_msq, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_before_xray_wg"], orjson.dumps(xr_wg, option=orjson.OPT_INDENT_2), fsync=False)
        atomic_write_bytes(files["warp_before_xray_aether"], orjson.dumps(xr_ae, option=orjson.OPT_INDENT_2), fsync=False)

        msq_meta = xr_msq.get("warp_before_meta") or {}
        wg_meta = xr_wg.get("warp_before_meta") or {}
        return {
            "candidates": len(cands),
            "masque_nodes": int(msq_meta.get("total_nodes", 0)),
            "masque_entry_endpoint": str(msq_meta.get("entry_endpoint") or ""),
            "masque_entry_endpoints": list(msq_meta.get("entry_endpoints") or []),
            "masque_entry_failover_count": int(msq_meta.get("entry_failover_count") or 1),
            "masque_entry_source": str(msq_meta.get("entry_endpoint_source") or ""),
            "wg_nodes": int(wg_meta.get("total_nodes", 0)),
            "wg_entry_endpoint": str(wg_meta.get("entry_endpoint") or ""),
            "wg_entry_endpoints": list(wg_meta.get("entry_endpoints") or []),
            "wg_entry_failover_count": int(wg_meta.get("entry_failover_count") or 1),
            "wg_entry_source": str(wg_meta.get("entry_endpoint_source") or ""),
            "aether_nodes": int((xr_ae.get("warp_before_meta") or {}).get("total_nodes", 0)),
            "files": {k: str(v) for k, v in files.items()},
        }
