"""Clash / Mihomo YAML proxy converter, rule-set constants, and subscription renderer.

Extracted from storage/multi_exporter.py so Clash YAML rendering and routing domain
constants are cleanly decoupled from sing-box/Xray JSON exporters and file I/O.
All symbols are re-exported in storage/multi_exporter.py for 100% backward compatibility.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from urllib.parse import unquote, urlsplit

from models.schemas import PRIVATE_LAN_IPV4_CIDRS, HealthyProxyRecord
from parsers.normalizer import decode_ss_userinfo_uri, decode_vmess_json_uri, parse_bool_flag, parse_query_params
from utils import json_compat as orjson
from utils.country_meta import country_code_to_flag

_SAFE_TAG_RE = re.compile(r"[^a-zA-Z0-9_\- .()]+")

VALID_ROUTING_MODES: frozenset[str] = frozenset({"iran-smart", "global"})

# دامنه‌های پرتردد و بانکی/پرداختی ایران برای عبور مستقیم بدون فیلترشکن در حالت Iran-Smart
IRAN_DIRECT_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "ir",
    "shaparak.ir",
    "snapp.ir",
    "tapsi.ir",
    "digikala.com",
    "divar.ir",
    "aparat.com",
    "filimo.com",
    "namava.ir",
    "cafebazaar.ir",
    "myket.ir",
    "zarinpal.com",
    "zibal.ir",
    "blu.bank",
    "bankmellat.ir",
    "mellatbank.ir",
    "bmi.ir",
    "bsi.ir",
    "bpi.ir",
    "tejaratbank.ir",
    "enbank.ir",
    "sb24.ir",
    "refah-bank.ir",
    "banksepah.ir",
    "bank-maskan.ir",
    "keshavarzi.ir",
    "mci.ir",
    "irancell.ir",
    "rightel.ir",
    "shatel.ir",
)

AD_BLOCK_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads.yahoo.com",
    "taboola.com",
    "outbrain.com",
    "scorecardresearch.com",
    "mixpanel.com",
    "hotjar.com",
    "app-measurement.com",
    "adnxs.com",
    "criteo.com",
    "yektanet.com",
)

AI_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "claude.ai",
    "anthropic.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "perplexity.ai",
    "cursor.sh",
    "cursor.com",
)

KYC_BANK_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "paypal.com",
    "paypalobjects.com",
    "stripe.com",
    "wise.com",
    "binance.com",
    "revolut.com",
    "payoneer.com",
    "coinbase.com",
)


def _yaml_quote(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
    return f'"{escaped}"'


def _has_ai_unlock(rec: HealthyProxyRecord) -> bool:
    u = (rec.site_unlocks or "").upper()
    return any(tok in u for tok in ("GPT", "CLAUDE", "GEMINI", "OPENAI"))


def _is_bank_ready_candidate(rec: HealthyProxyRecord) -> bool:
    if rec.kyc_score is not None and rec.kyc_score >= 80:
        return True
    if rec.kyc_grade == "Bank-Ready":
        return True
    return bool(rec.is_clean_residential and (rec.clean_score or 0) >= 80)


def _uri_to_clash_dict(uri: str, fallback_name: str) -> dict[str, Any] | None:
    """تبدیل لینک استاندارد پراکسی سالم به دیکشنری آماده Clash / Mihomo YAML (شامل vless/vmess/trojan/ss/hy2/tuic/anytls/wireguard)."""
    if not uri or "://" not in uri:
        return None
    low = uri.lower()
    try:
        if low.startswith("vmess://"):
            vm = decode_vmess_json_uri(uri)
            if vm is None:
                return None
            host = str(vm.get("add") or "").strip()
            port = int(vm.get("port") or 0)
            uid = str(vm.get("id") or "").strip()
            if not host or not (1 <= port <= 65535) or not uid:
                return None
            net = str(vm.get("net") or "tcp").strip().lower()
            entry: dict[str, Any] = {
                "name": fallback_name,
                "type": "vmess",
                "server": host,
                "port": port,
                "uuid": uid,
                "alterId": int(vm.get("aid") or 0),
                "cipher": str(vm.get("scy") or "auto"),
                "udp": True,
                "network": net,
            }
            if str(vm.get("tls") or "").lower() == "tls":
                entry["tls"] = True
                if vm.get("sni") or vm.get("host"):
                    entry["servername"] = str(vm.get("sni") or vm.get("host"))
                if parse_bool_flag(vm.get("allowInsecure")):
                    entry["skip-cert-verify"] = True
                if vm.get("fp"):
                    entry["client-fingerprint"] = str(vm.get("fp"))
            if net == "ws":
                entry["ws-opts"] = {
                    "path": str(vm.get("path") or "/"),
                    "headers": {"Host": str(vm.get("host") or host)},
                }
            elif net == "grpc" and vm.get("path"):
                entry["grpc-opts"] = {"grpc-service-name": str(vm.get("path"))}
            return entry

        parsed = urlsplit(uri)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip()
        port = parsed.port or 443
        if not host or not (1 <= port <= 65535):
            return None
        params = parse_query_params(parsed.query)

        if scheme == "vless":
            uid = unquote(parsed.username or "").strip()
            if not uid:
                return None
            net = (params.get("type") or "tcp").lower()
            sec = (params.get("security") or "none").lower()
            entry = {
                "name": fallback_name,
                "type": "vless",
                "server": host,
                "port": port,
                "uuid": uid,
                "udp": True,
                "network": "tcp" if net == "raw" else net,
            }
            if params.get("flow"):
                entry["flow"] = params["flow"]
            if sec in {"tls", "reality"}:
                entry["tls"] = True
                if params.get("sni") or host:
                    entry["servername"] = params.get("sni") or host
                if params.get("fp"):
                    entry["client-fingerprint"] = params["fp"]
                if parse_bool_flag(params.get("allowinsecure") or params.get("insecure")):
                    entry["skip-cert-verify"] = True
                if sec == "reality":
                    entry["reality-opts"] = {
                        "public-key": params.get("pbk", ""),
                        "short-id": params.get("sid", ""),
                    }
            if net == "ws":
                entry["ws-opts"] = {
                    "path": params.get("path") or "/",
                    "headers": {"Host": params.get("host") or params.get("sni") or host},
                }
            elif net == "grpc" and params.get("servicename"):
                entry["grpc-opts"] = {"grpc-service-name": params["servicename"]}
            return entry

        if scheme == "trojan":
            pw = unquote(parsed.username or "").strip()
            if not pw:
                return None
            net = (params.get("type") or "tcp").lower()
            entry = {
                "name": fallback_name,
                "type": "trojan",
                "server": host,
                "port": port,
                "password": pw,
                "udp": True,
                "sni": params.get("sni") or host,
                "skip-cert-verify": parse_bool_flag(params.get("allowinsecure") or params.get("insecure")),
            }
            if net == "ws":
                entry["network"] = "ws"
                entry["ws-opts"] = {
                    "path": params.get("path") or "/",
                    "headers": {"Host": params.get("host") or params.get("sni") or host},
                }
            elif net == "grpc" and params.get("servicename"):
                entry["network"] = "grpc"
                entry["grpc-opts"] = {"grpc-service-name": params["servicename"]}
            return entry

        if scheme == "ss":
            ss_pair = decode_ss_userinfo_uri(uri)
            if ss_pair is not None:
                method, pw = ss_pair
                return {
                    "name": fallback_name,
                    "type": "ss",
                    "server": host,
                    "port": port,
                    "cipher": method,
                    "password": pw,
                    "udp": True,
                }

        if scheme in {"hysteria2", "hy2"}:
            pw = unquote(parsed.username or "").strip()
            entry = {
                "name": fallback_name,
                "type": "hysteria2",
                "server": host,
                "port": port,
                "password": pw,
                "sni": params.get("sni") or host,
                "skip-cert-verify": parse_bool_flag(params.get("insecure") or params.get("allowinsecure")),
            }
            if params.get("obfs"):
                entry["obfs"] = params["obfs"]
                if params.get("obfs-password"):
                    entry["obfs-password"] = params["obfs-password"]
            return entry

        if scheme == "tuic":
            uid = unquote(parsed.username or "").strip()
            pw = unquote(parsed.password or "").strip()
            return {
                "name": fallback_name,
                "type": "tuic",
                "server": host,
                "port": port,
                "uuid": uid,
                "password": pw,
                "sni": params.get("sni") or host,
                "udp-relay-mode": params.get("udp_relay_mode") or "native",
                "congestion-controller": params.get("congestion_control") or "bbr",
                "skip-cert-verify": parse_bool_flag(params.get("allow_insecure") or params.get("insecure")),
            }

        if scheme == "anytls":
            pw = unquote(parsed.username or "").strip()
            if not pw:
                return None
            entry = {
                "name": fallback_name,
                "type": "anytls",
                "server": host,
                "port": port,
                "password": pw,
                "sni": params.get("sni") or host,
                "udp": True,
                "skip-cert-verify": parse_bool_flag(params.get("insecure") or params.get("allowinsecure")),
            }
            if params.get("fp"):
                entry["client-fingerprint"] = params["fp"]
            return entry

        if scheme in {"wireguard", "wg"}:
            priv_key = unquote(parsed.username or "").strip()
            pub_key = (params.get("publickey") or params.get("pubkey") or "").strip()
            if not priv_key or not pub_key:
                return None
            raw_addr = (params.get("address") or "172.16.0.2/32").split(",")
            ip_v4 = raw_addr[0].strip().split("/")[0] if raw_addr else "172.16.0.2"
            entry = {
                "name": fallback_name,
                "type": "wireguard",
                "server": host,
                "port": port,
                "ip": ip_v4,
                "private-key": priv_key,
                "public-key": pub_key,
                "udp": True,
                "mtu": int(params.get("mtu") or 1280),
            }
            if len(raw_addr) > 1 and ":" in raw_addr[1]:
                entry["ipv6"] = raw_addr[1].strip().split("/")[0]
            if params.get("reserved"):
                try:
                    entry["reserved"] = [int(x.strip()) for x in params["reserved"].split(",") if x.strip()]
                except ValueError:
                    pass
            return entry
    except Exception:
        return None
    return None


def _render_clash_yaml(
    proxies: list[dict[str, Any]],
    *,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
    meta_by_name: dict[str, HealthyProxyRecord] | None = None,
    rules_base_url: str = "",
) -> str:
    """
    تولید فایل کامل و استاندارد Clash / Mihomo YAML (نسخه v57 — مسیریابی واقعی ایران + DNS ضدنشت + گروه‌بندی کشوری/AI/بانکی):
    - حالت `iran-smart`: عبور مستقیم دامنه‌ها و بانک‌های ایرانی (`*.ir` / `GEOIP,IR`), مسدودسازی تبلیغات،
      گروه‌های تفکیک‌شده کشوری، گروه اختصاصی `AI-Unlocked` و `Bank-Ready`، به‌همراه `AUTO` و `FALLBACK`.
    - حالت `global`: عبور مستقیم فقط برای LAN و ترافیک عمومی از `PROXY`.
    """
    mode = routing_mode if routing_mode in VALID_ROUTING_MODES else "iran-smart"
    meta = meta_by_name or {}

    lines: list[str] = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  default-nameserver:",
        "    - 1.1.1.1",
        "    - 8.8.8.8",
        "  nameserver:",
        "    - https://cloudflare-dns.com/dns-query",
        "    - https://dns.google/dns-query",
    ]
    if mode == "iran-smart":
        lines.extend(
            [
                "  nameserver-policy:",
                "    '+.ir': [1.1.1.1, 8.8.8.8]",
                "    '+.shaparak.ir': [1.1.1.1, 8.8.8.8]",
            ]
        )

    lines.append("proxies:")
    names: list[str] = []
    by_country: dict[str, list[str]] = defaultdict(list)
    ai_names: list[str] = []
    kyc_names: list[str] = []

    for p in proxies:
        nm = str(p.get("name") or "proxy")
        names.append(nm)
        lines.append("  - " + orjson.dumps(p).decode("utf-8"))
        rec = meta.get(nm)
        if rec is not None:
            cc = (rec.country_code or "").upper()
            if len(cc) == 2 and cc.isalpha() and cc != "XX":
                by_country[cc].append(nm)
            if _has_ai_unlock(rec):
                ai_names.append(nm)
            if _is_bank_ready_candidate(rec):
                kyc_names.append(nm)

    # ساخت گروه‌های کشوری (حداکثر ۸ کشور پرجمعیت‌تر)
    top_countries = sorted(by_country.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:8]
    country_group_names: list[str] = []
    for cc, _ in top_countries:
        flg = country_code_to_flag(cc)
        country_group_names.append(f"{flg} {cc}".strip())

    lines.append("proxy-groups:")

    # 1. PROXY (اصلی انتخابی)
    lines.append("  - name: PROXY")
    lines.append("    type: select")
    lines.append("    proxies:")
    if names:
        lines.append("      - AUTO")
        lines.append("      - FALLBACK")
        for cg in country_group_names:
            lines.append(f"      - {_yaml_quote(cg)}")
        for nm in names:
            lines.append(f"      - {_yaml_quote(nm)}")
    else:
        lines.append("      - DIRECT")

    # 2. AUTO (url-test)
    lines.append("  - name: AUTO")
    lines.append("    type: url-test")
    lines.append("    url: http://cp.cloudflare.com/generate_204")
    lines.append("    interval: 300")
    lines.append("    tolerance: 50")
    lines.append("    proxies:")
    for nm in (names or ["DIRECT"]):
        lines.append(f"      - {_yaml_quote(nm)}")

    # 3. FALLBACK (Failover خودکار)
    lines.append("  - name: FALLBACK")
    lines.append("    type: fallback")
    lines.append("    url: http://cp.cloudflare.com/generate_204")
    lines.append("    interval: 300")
    lines.append("    proxies:")
    for nm in (names[:30] or ["DIRECT"]):
        lines.append(f"      - {_yaml_quote(nm)}")

    if mode == "iran-smart":
        # 4. AI-Unlocked Group
        lines.append('  - name: "AI-Unlocked"')
        lines.append("    type: select")
        lines.append("    proxies:")
        if ai_names:
            for nm in ai_names[:30]:
                lines.append(f"      - {_yaml_quote(nm)}")
        lines.append("      - AUTO")
        lines.append("      - PROXY")

        # 5. Bank-Ready Group (ثابت بدون چرخش ناخواسته IP)
        lines.append('  - name: "Bank-Ready"')
        lines.append("    type: select")
        lines.append("    proxies:")
        if kyc_names:
            for nm in kyc_names[:25]:
                lines.append(f"      - {_yaml_quote(nm)}")
        lines.append("      - PROXY")

    # 6. Per-country auto groups
    for (cc, c_nodes), cg_name in zip(top_countries, country_group_names):
        lines.append(f"  - name: {_yaml_quote(cg_name)}")
        lines.append("    type: url-test")
        lines.append("    url: http://cp.cloudflare.com/generate_204")
        lines.append("    interval: 300")
        lines.append("    proxies:")
        for nm in c_nodes[:25]:
            lines.append(f"      - {_yaml_quote(nm)}")

    r_base = (rules_base_url or "").strip().rstrip("/")
    if r_base and mode == "iran-smart":
        lines.extend(
            [
                "rule-providers:",
                "  iran_direct:",
                "    type: http",
                "    behavior: domain",
                f"    url: {_yaml_quote(r_base + '/iran_direct.yaml')}",
                "    path: ./rules/iran_direct.yaml",
                "    interval: 86400",
                "  iran_ads:",
                "    type: http",
                "    behavior: domain",
                f"    url: {_yaml_quote(r_base + '/iran_ads.yaml')}",
                "    path: ./rules/iran_ads.yaml",
                "    interval: 86400",
                "  ai_domains:",
                "    type: http",
                "    behavior: domain",
                f"    url: {_yaml_quote(r_base + '/ai_domains.yaml')}",
                "    path: ./rules/ai_domains.yaml",
                "    interval: 86400",
                "  kyc_bank:",
                "    type: http",
                "    behavior: domain",
                f"    url: {_yaml_quote(r_base + '/kyc_bank.yaml')}",
                "    path: ./rules/kyc_bank.yaml",
                "    interval: 86400",
            ]
        )

    lines.append("rules:")
    lines.extend(
        [
            "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        ]
    )
    if r_base and mode == "iran-smart":
        if block_ads:
            lines.append("  - RULE-SET,iran_ads,REJECT")
        lines.append("  - RULE-SET,iran_direct,DIRECT")
        lines.append("  - RULE-SET,ai_domains,AI-Unlocked")
        lines.append("  - RULE-SET,kyc_bank,Bank-Ready")
        lines.append("  - GEOIP,IR,DIRECT,no-resolve")
    else:
        if block_ads:
            for ad_dom in AD_BLOCK_DOMAIN_SUFFIXES:
                lines.append(f"  - DOMAIN-SUFFIX,{ad_dom},REJECT")

        if mode == "iran-smart":
            for ir_dom in IRAN_DIRECT_DOMAIN_SUFFIXES:
                lines.append(f"  - DOMAIN-SUFFIX,{ir_dom},DIRECT")
            for ai_dom in AI_DOMAIN_SUFFIXES:
                lines.append(f"  - DOMAIN-SUFFIX,{ai_dom},AI-Unlocked")
            for bk_dom in KYC_BANK_DOMAIN_SUFFIXES:
                lines.append(f"  - DOMAIN-SUFFIX,{bk_dom},Bank-Ready")
            lines.append("  - GEOIP,IR,DIRECT,no-resolve")

    lines.append("  - MATCH,PROXY")
    lines.append("")
    return "\n".join(lines)


def _build_clash_entries_with_meta(
    recs: list[HealthyProxyRecord],
    *,
    custom_names: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, HealthyProxyRecord]]:
    out: list[dict[str, Any]] = []
    meta_by_name: dict[str, HealthyProxyRecord] = {}
    used_names: set[str] = set()
    for idx, h in enumerate(recs, start=1):
        u = h.working_uri or h.revived_uri or h.raw_uri
        if custom_names and h.canonical_hash in custom_names:
            base_nm = custom_names[h.canonical_hash].strip() or f"node-{idx}"
        else:
            base_nm = _SAFE_TAG_RE.sub("", f"{h.country_code or 'XX'}-{h.protocol}-{idx}").strip() or f"node-{idx}"
            if h.clean_score is not None:
                base_nm = f"{base_nm}-S{h.clean_score}"
        nm = base_nm
        if nm in used_names:
            suf = idx
            while f"{base_nm}-{suf}" in used_names:
                suf += 1
            nm = f"{base_nm}-{suf}"
        d = _uri_to_clash_dict(u, nm)
        if d is not None:
            used_names.add(nm)
            out.append(d)
            meta_by_name[nm] = h
    return out, meta_by_name


def render_clash_from_records(
    recs: list[HealthyProxyRecord],
    *,
    routing_mode: str = "iran-smart",
    block_ads: bool = True,
    custom_names: dict[str, str] | None = None,
    rules_base_url: str = "",
) -> tuple[str, int]:
    """تولید مستقیم Clash/Mihomo YAML از لیست HealthyProxyRecordها."""
    entries, meta = _build_clash_entries_with_meta(recs, custom_names=custom_names)
    return _render_clash_yaml(entries, routing_mode=routing_mode, block_ads=block_ads, meta_by_name=meta, rules_base_url=rules_base_url), len(entries)

