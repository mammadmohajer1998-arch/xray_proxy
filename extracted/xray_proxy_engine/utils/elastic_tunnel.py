"""Frozen-Exit / Elastic-Entry Live Tunnel Engine (v87).

Decouples censorship-bypass (Elastic Entry Layer: 2-5 fast direct-Iran proxies
ALL strictly from ONE SINGLE COUNTRY) from external identity (Frozen Exit Layer:
exactly 1 clean residential / Bank-Ready proxy chained over the elastic entry pool).

- Strict Same-Country Entry Invariant: every selected entry node shares the exact
  same ISO-2 country_code (either user-selected or auto-picked for the richest/fastest
  single-country entry pool up to 5 nodes).
- Xray-core v26+: uses an internal loopback bridge (`frozen-exit` -> `dialerProxy:
  entry-bridge` -> local SOCKS5 -> `observatory` + `leastPing` balancer across `entry-01..05`).
- sing-box 1.14+: uses native `frozen-exit.detour = "elastic-entry-auto"` (`urltest`
  over `entry-01..05`).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from models.schemas import IRAN_ENTRY_ROUTES as _IRAN_ENTRY_ROUTES, CoreEngine, HealthyProxyRecord, ScanRoute
from parsers.registry import parse_uri
from utils import json_compat as orjson
from utils.country_meta import (
    country_code_to_flag,
    get_country_full_name,
    is_valid_country_code as _is_valid_country,
    normalize_country_code,
)
from utils.io_helpers import atomic_write_bytes
from utils.vpn_client import (
    VpnClientConfig,
    build_singbox_client_config,
    build_xray_client_config,
)

_ROUTE_PRIORITY: dict[str, int] = {
    ScanRoute.IRAN.value: 0,
    ScanRoute.IRAN_CLEAN_CF.value: 1,
    ScanRoute.IRAN_FRAGMENT.value: 2,
    ScanRoute.IRAN_NOISE.value: 3,
}


def _node_dict(item: HealthyProxyRecord | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, dict):
        uri = str(item.get("uri") or item.get("working_uri") or item.get("revived_uri") or item.get("raw_uri") or "").strip()
        cc = normalize_country_code(str(item.get("country_code") or ""))
        return {
            "canonical_hash": str(item.get("canonical_hash") or uri),
            "uri": uri,
            "protocol": str(item.get("protocol") or ""),
            "remark": str(item.get("remark") or ""),
            "server": str(item.get("server") or item.get("server_host") or ""),
            "exit_ipv4": str(item.get("exit_ipv4") or ""),
            "country_code": cc,
            "scan_route": str(item.get("scan_route") or ScanRoute.IRAN.value),
            "ping_ms": float(item.get("ping_ms") or 9999.0),
            "clean_score": item.get("clean_score"),
            "is_clean_residential": bool(item.get("is_clean_residential", False)),
            "kyc_score": item.get("kyc_score"),
            "kyc_grade": str(item.get("kyc_grade") or ""),
            "dpi_status": str(item.get("dpi_status") or ""),
            "dpi_cut_passed": item.get("dpi_cut_passed"),
        }
    uri = (item.working_uri or item.revived_uri or item.raw_uri or "").strip()
    return {
        "canonical_hash": item.canonical_hash or uri,
        "uri": uri,
        "protocol": item.protocol,
        "remark": item.remark,
        "server": f"{item.server_host}:{item.server_port}",
        "exit_ipv4": item.exit_ipv4 or "",
        "country_code": normalize_country_code(item.country_code),
        "scan_route": item.scan_route or ScanRoute.IRAN.value,
        "ping_ms": float(item.ping_ms or 9999.0),
        "clean_score": item.clean_score,
        "is_clean_residential": bool(item.is_clean_residential),
        "kyc_score": item.kyc_score,
        "kyc_grade": item.kyc_grade or "",
        "dpi_status": item.dpi_status or "",
        "dpi_cut_passed": item.dpi_cut_passed,
    }


def list_entry_countries(
    pool: list[HealthyProxyRecord] | list[dict[str, Any]],
    *,
    exclude_hashes: set[str] | None = None,
) -> list[dict[str, Any]]:
    """فهرست تمام کشورهای دارای نود ورودی مستقیم ایران (جهت انتخاب کشور واحد در رابط کاربری)."""
    excl = exclude_hashes or set()
    by_cc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_uri: set[str] = set()
    for raw in pool:
        nd = _node_dict(raw)
        if not nd["uri"] or nd["uri"] in seen_uri or nd["canonical_hash"] in excl:
            continue
        if nd["dpi_cut_passed"] is False or nd["dpi_status"] == "dpi_cut":
            continue
        if nd["scan_route"] not in _IRAN_ENTRY_ROUTES:
            continue
        cc = nd["country_code"]
        if not _is_valid_country(cc):
            continue
        seen_uri.add(nd["uri"])
        by_cc[cc].append(nd)

    summary: list[dict[str, Any]] = []
    for cc, items in by_cc.items():
        items.sort(key=lambda x: (_ROUTE_PRIORITY.get(x["scan_route"], 5), x["ping_ms"]))
        top5 = items[:5]
        avg_p = round(sum(x["ping_ms"] for x in top5) / max(1, len(top5)), 1)
        summary.append(
            {
                "country_code": cc,
                "country_name": get_country_full_name(cc),
                "country_flag": country_code_to_flag(cc),
                "count": len(items),
                "top5_avg_ping_ms": avg_p,
                "fastest_ping_ms": round(top5[0]["ping_ms"], 1),
            }
        )
    summary.sort(key=lambda r: (-min(5, r["count"]), -r["count"], r["top5_avg_ping_ms"]))
    return summary


@dataclass(slots=True)
class ElasticTunnelPlan:
    exit_node: dict[str, Any]
    entry_nodes: list[dict[str, Any]]
    entry_country: str
    entry_country_name: str
    entry_country_flag: str
    exit_country: str
    exit_country_name: str
    exit_country_flag: str
    same_country_enforced: bool = True
    available_entry_countries: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def select_same_country_elastic_plan(
    pool: list[HealthyProxyRecord] | list[dict[str, Any]],
    *,
    exit_uri: str = "",
    entry_country: str = "",
    entry_count: int = 5,
    prefer_same_country_as_exit: bool = True,
) -> ElasticTunnelPlan:
    """
    طراحی تونل «خروجی منجمد، ورودی کشسان» با تضمین سخت یکسان بودن کشور تمام ۵ پروکسی ورودی:
    - ۱ نود خروجی منجمد (انتخاب صریح کاربر یا بهترین نود Bank-Ready / Clean Residential).
    - حداکثر ۵ (یا `entry_count`) نود ورودی مستقیم ایران که همگی ۱۰۰٪ از یک کشور واحد هستند.
    """
    target_cnt = max(2, min(5, int(entry_count or 5)))
    normalized = [_node_dict(x) for x in pool]
    active = [
        nd for nd in normalized
        if nd["uri"] and nd["dpi_cut_passed"] is not False and nd["dpi_status"] != "dpi_cut"
    ]
    if not active:
        raise ValueError("هیچ پراکسی سالمی برای ساخت تونل خروجی منجمد یافت نشد.")

    # 1) انتخاب نود خروجی منجمد (Frozen Exit)
    chosen_exit: dict[str, Any] | None = None
    if exit_uri and exit_uri.strip():
        u_want = exit_uri.strip()
        chosen_exit = next((nd for nd in active if nd["uri"] == u_want), None)
        if chosen_exit is None:
            # اجازه استفاده از URI سفارشی کاربر به عنوان خروجی منجمد
            rec_e, _ = parse_uri(u_want, json_filename="elastic_exit", enable_dual_core=True)
            chosen_exit = {
                "canonical_hash": rec_e.canonical_hash or u_want,
                "uri": u_want,
                "protocol": rec_e.protocol,
                "remark": rec_e.remark or f"{rec_e.protocol}@{rec_e.server_host}",
                "server": f"{rec_e.server_host}:{rec_e.server_port}",
                "exit_ipv4": "",
                "country_code": "",
                "scan_route": ScanRoute.PROXY.value,
                "ping_ms": 0.0,
                "clean_score": None,
                "is_clean_residential": False,
                "kyc_score": None,
                "kyc_grade": "",
                "dpi_status": "",
                "dpi_cut_passed": True,
            }
    else:
        ranked_exits = sorted(
            active,
            key=lambda nd: (
                0 if nd["kyc_grade"] == "Bank-Ready" else 1,
                -(nd["kyc_score"] or 0),
                0 if nd["is_clean_residential"] else 1,
                -(nd["clean_score"] or 0),
                0 if nd["scan_route"] == ScanRoute.PROXY.value else 1,
                nd["ping_ms"],
            ),
        )
        chosen_exit = ranked_exits[0]

    if chosen_exit is None:
        raise ValueError("هیچ نود خروجی معتبری برای ساخت تونل کشسان انتخاب نشد.")
    exit_cc = normalize_country_code(str(chosen_exit.get("country_code") or ""))
    excl_keys = {chosen_exit["canonical_hash"], chosen_exit["uri"]}

    # 2) گروه‌بندی نودهای ورودی مستقیم ایران بر اساس کشور واحد
    by_country: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_uri: set[str] = set()
    for nd in active:
        if nd["canonical_hash"] in excl_keys or nd["uri"] in excl_keys or nd["uri"] in seen_uri:
            continue
        if nd["scan_route"] not in _IRAN_ENTRY_ROUTES:
            continue
        cc = nd["country_code"]
        if not _is_valid_country(cc):
            continue
        seen_uri.add(nd["uri"])
        by_country[cc].append(nd)

    avail_countries = list_entry_countries(active, exclude_hashes={chosen_exit["canonical_hash"]})
    if not by_country:
        raise ValueError("هیچ نود ورودی مستقیم ایران دارای کد کشور معتبر برای لایه کشسان یافت نشد.")

    for items in by_country.values():
        items.sort(key=lambda x: (_ROUTE_PRIORITY.get(x["scan_route"], 5), x["ping_ms"]))

    req_cc = normalize_country_code(entry_country) if (entry_country and entry_country.strip().lower() != "auto") else ""
    notes: list[str] = []

    if req_cc:
        if req_cc not in by_country or not by_country[req_cc]:
            avail_txt = ", ".join(f"{c['country_code']}({c['count']})" for c in avail_countries[:8])
            raise ValueError(f"در کشور انتخابی {req_cc} هیچ نود ورودی مستقیم ایران یافت نشد. کشورهای موجود: {avail_txt}")
        selected_cc = req_cc
    else:
        # انتخاب هوشمند بهترین «یک کشور واحد» با بیشترین پوشش تا target_cnt (۵ نود) و کمترین پینگ
        def _cc_rank(cc_code: str) -> tuple[int, int, int, float]:
            arr = by_country[cc_code]
            usable = min(target_cnt, len(arr))
            avg_p = sum(x["ping_ms"] for x in arr[:usable]) / max(1, usable)
            full_bonus = 0 if usable >= target_cnt else (1 if usable >= 2 else 2)
            same_as_exit = 0 if (prefer_same_country_as_exit and exit_cc and cc_code == exit_cc) else 1
            return (full_bonus, -usable, same_as_exit, avg_p)

        selected_cc = min(by_country.keys(), key=_cc_rank)

    # انتخاب حداکثر target_cnt (پیش‌فرض ۵) ورودی متمایز از همان کشور واحد
    picked_entries: list[dict[str, Any]] = []
    seen_srv: set[str] = set()
    for nd in by_country[selected_cc]:
        srv_k = nd["server"] or nd["uri"]
        if srv_k in seen_srv:
            continue
        seen_srv.add(srv_k)
        picked_entries.append(nd)
        if len(picked_entries) >= target_cnt:
            break
    if len(picked_entries) < target_cnt:
        for nd in by_country[selected_cc]:
            if nd not in picked_entries:
                picked_entries.append(nd)
            if len(picked_entries) >= target_cnt:
                break

    if len(picked_entries) < target_cnt:
        notes.append(
            f"در کشور {selected_cc} ({get_country_full_name(selected_cc)}) مجموعاً {len(picked_entries)} نود ورودی مستقیم موجود بود (از سقف {target_cnt})."
        )

    # تضمین سخت (Invariant): ۱۰۰٪ نودهای ورودی از دقیقاً یک کشور واحد هستند
    entry_ccs = {nd["country_code"] for nd in picked_entries}
    if entry_ccs != {selected_cc}:
        raise RuntimeError(f"Same-country entry invariant violated: {entry_ccs} != {{{selected_cc}}}")

    return ElasticTunnelPlan(
        exit_node=chosen_exit,
        entry_nodes=picked_entries,
        entry_country=selected_cc,
        entry_country_name=get_country_full_name(selected_cc),
        entry_country_flag=country_code_to_flag(selected_cc),
        exit_country=exit_cc or "--",
        exit_country_name=get_country_full_name(exit_cc) if exit_cc else "Unknown",
        exit_country_flag=country_code_to_flag(exit_cc),
        same_country_enforced=True,
        available_entry_countries=avail_countries,
        notes=notes,
    )


def build_xray_elastic_entry_config(
    entry_outbounds: list[dict[str, Any]],
    exit_outbound: dict[str, Any],
    cfg: VpnClientConfig,
    *,
    bridge_port: int | None = None,
) -> dict[str, Any]:
    """
    ساخت کانفیگ زنده Xray-core برای تونل «خروجی منجمد، ورودی کشسان»:
    - `frozen-exit` از طریق `dialerProxy: "entry-bridge"` به پورت SOCKS5 داخلی (`entry-bridge-in`) وصل می‌شود.
    - ترافیک `entry-bridge-in` توسط `observatory` + `balancerTag: "elastic-entry-auto"` (`leastPing`)
      روی ۲ تا ۵ نود ورودی هم‌کشور (`entry-01`..`entry-05`) خودترمیم می‌شود.
    - در نتیجه IP خروجی `frozen-exit` هرگز تغییر نمی‌کند حتی اگر هر کدام از ورودی‌ها قطع شود!
    """
    if not entry_outbounds:
        raise ValueError("لیست Outboundهای ورودی برای تونل کشسان خالی است.")
    b_port = int(bridge_port or (cfg.http_port + 11 if cfg.http_port < 65500 else cfg.socks_port - 11))
    if b_port in {cfg.socks_port, cfg.http_port}:
        b_port = 10868

    base = build_xray_client_config(exit_outbound, cfg)
    frozen = dict(exit_outbound)
    frozen["tag"] = "frozen-exit"
    frozen.pop("proxySettings", None)
    ss = dict(frozen.get("streamSettings") or {})
    so = dict(ss.get("sockopt") or {})
    so["dialerProxy"] = "entry-bridge"
    ss["sockopt"] = so
    frozen["streamSettings"] = ss

    entry_obs: list[dict[str, Any]] = []
    for idx, ob in enumerate(entry_outbounds[:5], start=1):
        c = dict(ob)
        c["tag"] = f"entry-{idx:02d}"
        entry_obs.append(c)

    bridge_ob = {
        "tag": "entry-bridge",
        "protocol": "socks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": b_port}]},
    }
    tail_obs = [o for o in base["outbounds"] if o.get("tag") != "proxy"]
    base["outbounds"] = [frozen, bridge_ob, *entry_obs, *tail_obs]

    base["inbounds"].append(
        {
            "tag": "entry-bridge-in",
            "listen": "127.0.0.1",
            "port": b_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"},
        }
    )
    base["observatory"] = {
        "subjectSelector": ["entry-"],
        "probeURL": "http://cp.cloudflare.com/generate_204",
        "probeInterval": "20s",
        "enableConcurrency": True,
    }
    routing = base.setdefault("routing", {})
    routing["balancers"] = [
        {
            "tag": "elastic-entry-auto",
            "selector": ["entry-"],
            "strategy": {"type": "leastPing"},
            "fallbackTag": entry_obs[0]["tag"],
        }
    ]
    existing_rules = list(routing.get("rules") or [])
    # قانون پل داخلی در ابتدای قوانین قرار می‌گیرد تا ترافیک dialerProxy همیشه روی بالانسر ورودی‌های هم‌کشور برود
    routing["rules"] = [
        {"type": "field", "inboundTag": ["entry-bridge-in"], "balancerTag": "elastic-entry-auto"},
        *existing_rules,
        {"type": "field", "inboundTag": ["socks-in", "http-in"], "outboundTag": "frozen-exit"},
    ]
    return base


def build_singbox_elastic_entry_config(
    entry_outbounds: list[dict[str, Any]],
    exit_outbound: dict[str, Any],
    cfg: VpnClientConfig,
    *,
    enable_tun: bool = False,
) -> dict[str, Any]:
    """
    ساخت کانفیگ زنده sing-box 1.14+ برای تونل «خروجی منجمد، ورودی کشسان»:
    - گروه `urltest` (`elastic-entry-auto`) روی ۲ تا ۵ نود ورودی هم‌کشور (`entry-01..05`).
    - نود `frozen-exit` با `detour: "elastic-entry-auto"` متصل شده و `route.final = "frozen-exit"`.
    """
    if not entry_outbounds:
        raise ValueError("لیست Outboundهای ورودی برای تونل کشسان sing-box خالی است.")
    base = build_singbox_client_config(exit_outbound, cfg, enable_tun=enable_tun)

    frozen = dict(exit_outbound)
    frozen.pop("domain_strategy", None)
    frozen["tag"] = "frozen-exit"
    frozen["detour"] = "elastic-entry-auto"

    entry_obs: list[dict[str, Any]] = []
    entry_tags: list[str] = []
    for idx, ob in enumerate(entry_outbounds[:5], start=1):
        c = dict(ob)
        c.pop("domain_strategy", None)
        c.pop("detour", None)
        t = f"entry-{idx:02d}"
        c["tag"] = t
        entry_obs.append(c)
        entry_tags.append(t)

    tail_obs = [o for o in base["outbounds"] if o.get("tag") != "proxy"]
    base["outbounds"] = [
        frozen,
        {
            "type": "urltest",
            "tag": "elastic-entry-auto",
            "outbounds": entry_tags,
            "url": "http://cp.cloudflare.com/generate_204",
            "interval": "30s",
            "tolerance": 40,
        },
        *entry_obs,
        *tail_obs,
    ]
    for srv in base.get("dns", {}).get("servers", []):
        if srv.get("detour") == "proxy":
            srv["detour"] = "frozen-exit"
    base["route"]["final"] = "frozen-exit"
    return base


def export_elastic_tunnel_bundle(
    plan: ElasticTunnelPlan,
    cfg: VpnClientConfig,
    *,
    output_dir: Path,
) -> dict[str, Any]:
    """ذخیره خروجی‌های آماده Import (Xray + sing-box + نقشه JSON) برای تونل خروجی منجمد / ورودی کشسان هم‌کشور."""
    exp_dir = output_dir / "exports"
    exp_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {}

    xr_entries: list[dict[str, Any]] = []
    sb_entries: list[dict[str, Any]] = []
    for nd in plan.entry_nodes:
        try:
            _, xob = parse_uri(nd["uri"], json_filename="elastic", enable_dual_core=False, force_core=CoreEngine.XRAY)
            xr_entries.append(xob)
        except Exception:
            pass
        try:
            _, sob = parse_uri(nd["uri"], json_filename="elastic", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
            sb_entries.append(sob)
        except Exception:
            pass

    xr_ok = False
    try:
        _, xr_exit = parse_uri(plan.exit_node["uri"], json_filename="elastic", enable_dual_core=False, force_core=CoreEngine.XRAY)
        if xr_entries:
            xr_doc = build_xray_elastic_entry_config(xr_entries, xr_exit, cfg)
            p_xr = exp_dir / "elastic_frozen_xray.json"
            atomic_write_bytes(p_xr, orjson.dumps(xr_doc, option=orjson.OPT_INDENT_2), fsync=False)
            files["xray"] = str(p_xr)
            xr_ok = True
    except Exception:
        pass

    sb_ok = False
    try:
        _, sb_exit = parse_uri(plan.exit_node["uri"], json_filename="elastic", enable_dual_core=True, force_core=CoreEngine.SINGBOX)
        if sb_entries:
            sb_doc = build_singbox_elastic_entry_config(sb_entries, sb_exit, cfg)
            p_sb = exp_dir / "elastic_frozen_singbox.json"
            atomic_write_bytes(p_sb, orjson.dumps(sb_doc, option=orjson.OPT_INDENT_2), fsync=False)
            files["singbox"] = str(p_sb)
            sb_ok = True
    except Exception:
        pass

    p_plan = exp_dir / "elastic_frozen_plan.json"
    atomic_write_bytes(p_plan, orjson.dumps(plan.to_dict(), option=orjson.OPT_INDENT_2), fsync=False)
    files["plan"] = str(p_plan)

    return {
        "xray_ready": xr_ok,
        "singbox_ready": sb_ok,
        "xray_entries": len(xr_entries),
        "singbox_entries": len(sb_entries),
        "entry_country": plan.entry_country,
        "exit_country": plan.exit_country,
        "files": files,
    }
