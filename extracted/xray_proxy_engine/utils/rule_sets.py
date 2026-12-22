from __future__ import annotations

import base64
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from models.schemas import HealthyProxyRecord
from parsers.normalizer import decode_ss_userinfo_uri, decode_vmess_json_uri, parse_bool_flag, parse_query_params
from storage.multi_exporter import (
    AD_BLOCK_DOMAIN_SUFFIXES,
    AI_DOMAIN_SUFFIXES,
    IRAN_DIRECT_DOMAIN_SUFFIXES,
    KYC_BANK_DOMAIN_SUFFIXES,
)
from utils.iran_direct_rules import IRAN_DIRECT_DOMAINS_FULL
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes
from utils.upstream import UpstreamProxy

# ارجاع یکتا به فهرست جامع دامنه‌های دایرکت ایران (بدون تکرار/افزونگی در پروژه)
EXTENDED_IRAN_DIRECT_DOMAINS: tuple[str, ...] = IRAN_DIRECT_DOMAINS_FULL

EXTENDED_AD_BLOCK_DOMAINS: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *AD_BLOCK_DOMAIN_SUFFIXES,
            "sabavision.com",
            "tapsell.ir",
            "adivery.com",
            "kaprila.com",
            "mediaad.org",
            "najva.com",
            "pushe.co",
            "doubleverify.com",
            "adsrvr.org",
            "pubmatic.com",
            "rubiconproject.com",
            "openx.net",
            "amazon-adsystem.com",
            "moatads.com",
            "branch.io",
            "adjust.com",
            "appsflyer.com",
            "amplitude.com",
            "sentry.io",
            "clarity.ms",
        )
    )
)

COMMUNITY_IRAN_DOMAINS_URL = "https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/release/domains.txt"


def _render_clash_rule_provider_yaml(domains: list[str]) -> bytes:
    lines = ["payload:", *(f"  - '+.{d}'" for d in domains), ""]
    return "\n".join(lines).encode("utf-8")


def _render_singbox_ruleset_json(domains: list[str]) -> bytes:
    obj = {
        "version": 2,
        "rules": [{"domain_suffix": domains}],
    }
    return orjson.dumps(obj, option=orjson.OPT_INDENT_2)


def ensure_local_rule_sets(
    output_dir: Path,
    *,
    extra_iran_domains: list[str] | None = None,
    extra_ad_domains: list[str] | None = None,
) -> dict[str, Any]:
    """
    تولید و نگه‌داری فایل‌های محلی Rule-Set در `output/rules/` جهت سرویس‌دهی روی `GET /rules/<file>`:
    - `iran_direct.yaml` & `iran_ads.yaml` (فرمت استاندارد Clash/Mihomo `rule-providers`)
    - `iran_direct.json` & `iran_ads.json` (فرمت استاندارد sing-box 1.12–1.14+ `rule_set` v2)
    - `ai_domains.yaml` & `kyc_bank.yaml`
    """
    rules_dir = output_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)

    ir_domains = list(dict.fromkeys([*EXTENDED_IRAN_DIRECT_DOMAINS, *(extra_iran_domains or [])]))
    ad_domains = list(dict.fromkeys([*EXTENDED_AD_BLOCK_DOMAINS, *(extra_ad_domains or [])]))
    ai_domains = list(AI_DOMAIN_SUFFIXES)
    kyc_domains = list(KYC_BANK_DOMAIN_SUFFIXES)

    atomic_write_bytes(rules_dir / "iran_direct.yaml", _render_clash_rule_provider_yaml(ir_domains), fsync=False)
    atomic_write_bytes(rules_dir / "iran_ads.yaml", _render_clash_rule_provider_yaml(ad_domains), fsync=False)
    atomic_write_bytes(rules_dir / "ai_domains.yaml", _render_clash_rule_provider_yaml(ai_domains), fsync=False)
    atomic_write_bytes(rules_dir / "kyc_bank.yaml", _render_clash_rule_provider_yaml(kyc_domains), fsync=False)

    atomic_write_bytes(rules_dir / "iran_direct.json", _render_singbox_ruleset_json(ir_domains), fsync=False)
    atomic_write_bytes(rules_dir / "iran_ads.json", _render_singbox_ruleset_json(ad_domains), fsync=False)
    atomic_write_bytes(rules_dir / "ai_domains.json", _render_singbox_ruleset_json(ai_domains), fsync=False)
    atomic_write_bytes(rules_dir / "kyc_bank.json", _render_singbox_ruleset_json(kyc_domains), fsync=False)

    return {
        "rules_dir": str(rules_dir),
        "iran_domains_count": len(ir_domains),
        "ad_domains_count": len(ad_domains),
        "files": [
            "iran_direct.yaml",
            "iran_ads.yaml",
            "ai_domains.yaml",
            "kyc_bank.yaml",
            "iran_direct.json",
            "iran_ads.json",
            "ai_domains.json",
            "kyc_bank.json",
        ],
    }


async def sync_community_iran_rules(
    output_dir: Path,
    *,
    source_url: str = COMMUNITY_IRAN_DOMAINS_URL,
    upstream: UpstreamProxy | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """همگام‌سازی اختیاری لیست دامنه‌های ایران از مخزن جامعه (با Fallback ایمن به لیست داخلی در صورت قطعی)."""
    extra: list[str] = []
    synced_online = False
    raw_txt = await _fetch_plain_text_url(source_url, upstream=upstream, timeout=timeout)
    if raw_txt:
        for ln in raw_txt.splitlines():
            d = ln.strip().lower().lstrip("*.")
            if d and not d.startswith("#") and "." in d and " " not in d and len(d) <= 120:
                extra.append(d)
            if len(extra) >= 5000:
                break
        synced_online = bool(extra)
        note = f"همگام‌سازی آنلاین موفق ({len(extra):,} دامنه از مخزن جامعه)" if synced_online else "لیست داخلی جامع فعال است"
    else:
        note = "استفاده از لیست داخلی جامع (منبع آنلاین در دسترس نبود)"

    info = ensure_local_rule_sets(output_dir, extra_iran_domains=extra)
    info["synced_online"] = synced_online
    info["note"] = note
    return info


async def _fetch_plain_text_url(
    url: str,
    *,
    upstream: UpstreamProxy | None = None,
    timeout: float = 15.0,
) -> str:
    from utils.net_socket import http_fetch_raw

    st, _, raw_b, err = await http_fetch_raw("GET", url, timeout=timeout, max_bytes=4 * 1024 * 1024, upstream=upstream)
    if err or st != 200 or not raw_b:
        return ""
    return raw_b.decode("utf-8", errors="replace")


# =============================================================================
# صادرکننده‌های کلاینت‌های iOS / macOS: Shadowrocket، Surge و Quantumult X
# =============================================================================
def build_subscription_headers(
    profile_title: str,
    *,
    matched_nodes: int = 0,
    total_nodes: int = 0,
    update_interval_hours: int = 6,
) -> dict[str, str]:
    """تولید هدرهای استاندارد کلاینت‌های مدرن (v2rayNG / Hiddify / Clash Verge / Shadowrocket)."""
    # نمایش تعداد نودهای زنده در نوار Subscription-Userinfo کلاینت‌ها
    used_b = max(0, int(matched_nodes)) * 1024 * 1024
    tot_b = max(used_b, max(1, int(total_nodes or matched_nodes or 1)) * 1024 * 1024)
    title_b64 = "base64:" + base64.b64encode(profile_title.encode("utf-8")).decode("ascii")
    return {
        "Profile-Title": title_b64,
        "Profile-Update-Interval": str(max(1, int(update_interval_hours))),
        "Subscription-Userinfo": f"upload=0; download={used_b}; total={tot_b}; expire=0",
        "X-Matched-Nodes": str(matched_nodes),
    }


def render_shadowrocket_sub(uris: list[str], *, status_line: str = "") -> bytes:
    """تولید اشتراک استاندارد Shadowrocket (Base64 شامل خط REM/STATUS و لینک‌های استاندارد)."""
    lines: list[str] = []
    if status_line:
        lines.append(f"STATUS={status_line}")
    lines.extend(u for u in uris if u)
    return base64.b64encode("\n".join(lines).encode("utf-8")) if lines else b""


def _uri_to_surge_line(uri: str, name: str) -> str | None:
    """تبدیل لینک‌های استاندارد به فرمت خطی Surge 5 / Shadowrocket conf."""
    low = uri.lower()
    clean_nm = name.replace("=", "-").replace(",", " ").strip() or "Node"
    try:
        if low.startswith("vmess://"):
            vm = decode_vmess_json_uri(uri)
            if vm is None:
                return None
            host, port, uid = str(vm.get("add") or ""), int(vm.get("port") or 0), str(vm.get("id") or "")
            if not host or not port or not uid:
                return None
            parts = [f"{clean_nm} = vmess", host, str(port), f"username={uid}", "vmess-aead=true"]
            if str(vm.get("tls") or "").lower() == "tls":
                parts.append("tls=true")
                if vm.get("sni") or vm.get("host"):
                    parts.append(f"sni={vm.get('sni') or vm.get('host')}")
            if str(vm.get("net") or "").lower() == "ws":
                parts.extend(["ws=true", f"ws-path={vm.get('path') or '/'}"])
                if vm.get("host"):
                    parts.append(f"ws-headers=Host:{vm['host']}")
            return ", ".join(parts)

        p = urlsplit(uri)
        sc = p.scheme.lower()
        host, port = (p.hostname or ""), (p.port or 443)
        if not host:
            return None
        q = parse_query_params(p.query)
        if sc == "trojan":
            pw = unquote(p.username or "").strip()
            parts = [f"{clean_nm} = trojan", host, str(port), f"password={pw}", f"sni={q.get('sni') or host}"]
            if parse_bool_flag(q.get("allowinsecure") or q.get("insecure")):
                parts.append("skip-cert-verify=true")
            if (q.get("type") or "").lower() == "ws":
                parts.extend(["ws=true", f"ws-path={q.get('path') or '/'}"])
            return ", ".join(parts)
        if sc == "ss":
            ss_pair = decode_ss_userinfo_uri(uri)
            if ss_pair is not None:
                m, pw = ss_pair
                return f"{clean_nm} = ss, {host}, {port}, encrypt-method={m}, password={pw}, udp-relay=true"
        if sc in {"hysteria2", "hy2"}:
            pw = unquote(p.username or "").strip()
            parts = [f"{clean_nm} = hysteria2", host, str(port), f"password={pw}", f"sni={q.get('sni') or host}"]
            if parse_bool_flag(q.get("insecure") or q.get("allowinsecure")):
                parts.append("skip-cert-verify=true")
            return ", ".join(parts)
        if sc == "tuic":
            uid, pw = unquote(p.username or "").strip(), unquote(p.password or "").strip()
            return f"{clean_nm} = tuic-v5, {host}, {port}, uuid={uid}, password={pw}, sni={q.get('sni') or host}"
    except Exception:
        return None
    return None


def render_surge_profile(
    records: list[HealthyProxyRecord],
    *,
    custom_names: dict[str, str] | None = None,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
) -> tuple[str, int]:
    """تولید پروفایل آماده Surge (.conf) برای iOS / macOS با گروه AUTO و مسیریابی ایران."""
    proxy_lines: list[str] = []
    names: list[str] = []
    for idx, h in enumerate(records, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        nm = (custom_names.get(h.canonical_hash) if custom_names else None) or f"{h.country_code or 'XX'}-{h.protocol}-{idx}"
        ln = _uri_to_surge_line(u, nm)
        if ln:
            proxy_lines.append(ln)
            names.append(ln.split("=", 1)[0].strip())

    out = [
        "[General]",
        "loglevel = notify",
        "dns-server = 1.1.1.1, 8.8.8.8",
        "skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local",
        "",
        "[Proxy]",
        *proxy_lines,
        "",
        "[Proxy Group]",
        f"PROXY = select, AUTO, {', '.join(names) if names else 'DIRECT'}",
        f"AUTO = url-test, {', '.join(names) if names else 'DIRECT'}, url=http://cp.cloudflare.com/generate_204, interval=300",
        "",
        "[Rule]",
    ]
    if block_ads:
        for ad in AD_BLOCK_DOMAIN_SUFFIXES[:15]:
            out.append(f"DOMAIN-SUFFIX,{ad},REJECT")
    if routing_mode == "iran-smart":
        for ir in IRAN_DIRECT_DOMAIN_SUFFIXES:
            out.append(f"DOMAIN-SUFFIX,{ir},DIRECT")
        out.append("GEOIP,IR,DIRECT")
    out.extend(["FINAL,PROXY", ""])
    return "\n".join(out), len(names)


def render_quantumultx_list(
    records: list[HealthyProxyRecord],
    *,
    custom_names: dict[str, str] | None = None,
) -> tuple[str, int]:
    """تولید فهرست سرورهای استاندارد Quantumult X (iOS) قابل Import در `[server_remote]`."""
    out: list[str] = []
    for idx, h in enumerate(records, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        tag = ((custom_names.get(h.canonical_hash) if custom_names else None) or f"{h.country_code or 'XX'}-{h.protocol}-{idx}").replace(",", " ")
        low = u.lower()
        try:
            if low.startswith("vmess://"):
                vm = decode_vmess_json_uri(u)
                if vm is None:
                    continue
                host, port, uid = str(vm.get("add") or ""), int(vm.get("port") or 0), str(vm.get("id") or "")
                if not host or not port or not uid:
                    continue
                opts = [f"vmess={host}:{port}", "method=chacha20-poly1305", f"password={uid}", "aead=true"]
                if str(vm.get("tls") or "").lower() == "tls":
                    opts.append("obfs=wss" if str(vm.get("net") or "").lower() == "ws" else "obfs=over-tls")
                    if vm.get("sni") or vm.get("host"):
                        opts.append(f"obfs-host={vm.get('sni') or vm.get('host')}")
                elif str(vm.get("net") or "").lower() == "ws":
                    opts.append("obfs=ws")
                if vm.get("path"):
                    opts.append(f"obfs-uri={vm['path']}")
                opts.append(f"tag={tag}")
                out.append(", ".join(opts))
            elif low.startswith("trojan://"):
                p = urlsplit(u)
                host, port, pw = (p.hostname or ""), (p.port or 443), unquote(p.username or "").strip()
                if not host or not pw:
                    continue
                q = parse_query_params(p.query)
                opts = [f"trojan={host}:{port}", f"password={pw}", "over-tls=true", f"tls-host={q.get('sni') or host}"]
                if parse_bool_flag(q.get("allowinsecure") or q.get("insecure")):
                    opts.append("tls-verification=false")
                opts.append(f"tag={tag}")
                out.append(", ".join(opts))
            elif low.startswith("ss://"):
                p = urlsplit(u)
                host, port = (p.hostname or ""), (p.port or 443)
                ss_pair = decode_ss_userinfo_uri(u)
                if host and ss_pair is not None:
                    m, pw = ss_pair
                    out.append(f"shadowsocks={host}:{port}, method={m}, password={pw}, udp-relay=true, tag={tag}")
            elif low.startswith("vless://"):
                p = urlsplit(u)
                host, port, uid = (p.hostname or ""), (p.port or 443), unquote(p.username or "").strip()
                if not host or not uid:
                    continue
                q = parse_query_params(p.query)
                opts = [f"vless={host}:{port}", "method=none", f"password={uid}"]
                if (q.get("security") or "").lower() == "tls":
                    opts.append("obfs=wss" if (q.get("type") or "").lower() == "ws" else "obfs=over-tls")
                    opts.append(f"obfs-host={q.get('sni') or q.get('host') or host}")
                opts.append(f"tag={tag}")
                out.append(", ".join(opts))
        except Exception:
            continue
    return ("\n".join(out) + ("\n" if out else "")), len(out)
