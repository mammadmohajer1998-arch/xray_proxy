"""Modular v86 Web Dashboard API Routes.

Handles:
- POST /api/tools/multi-cdn/scan          (Multi-CDN Clean-IP scan + Multi-CDN Failover export)
- POST /api/tools/ech-lookup              (DoH HTTPS/SVCB type=65 ECH auto-discovery)
- POST /api/tools/fragment-bundle/build   (Ready-to-import v2rayNG & sing-box 1.14+ Fragment bundle)
- GET  /api/isp-profiles                  (List & inspect per-ISP survival profiles)
- POST /api/client/connect-multinode      (2..6 node Observatory leastPing / urltest VPN connect)
- POST /api/client/failover               (Trigger VPN client auto-failover respecting Sticky Bank Lock)
- GET  /api/client/telemetry              (Live latency sparkline & failover stats)
- POST /api/sub-quarantine/clear          (Reset/unquarantine subscription backoff in SQLite)
"""
from __future__ import annotations

import asyncio
from typing import Any

from utils.vpn_client import VALID_CLIENT_SETTING_KEYS, VpnClientConfig
from web_routes.http_helpers import _safe_int

V86_MODULAR_API_ROUTES: tuple[str, ...] = (
    "/api/tools/multi-cdn/scan",
    "/api/tools/ech-lookup",
    "/api/tools/fragment-bundle/build",
    "/api/isp-profiles",
    "/api/client/connect-multinode",
    "/api/client/failover",
    "/api/client/telemetry",
    "/api/sub-quarantine/clear",
)


async def handle_v86_routes(
    server: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیریاب ماژولار قابلیت‌های نسخه v86."""

    if method == "POST" and path == "/api/tools/multi-cdn/scan":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.multi_cdn_cleaner import SUPPORTED_MULTI_CDNS, find_clean_multi_cdn_endpoints
        from utils.multi_edge_failover import build_multi_cdn_failover_bundles

        req_cdns = payload.get("cdns")
        if isinstance(req_cdns, str) and req_cdns.strip():
            cdn_list = [c.strip() for c in req_cdns.split(",") if c.strip()]
        elif isinstance(req_cdns, list) and req_cdns:
            cdn_list = [str(c).strip() for c in req_cdns if str(c).strip()]
        else:
            cdn_list = list(SUPPORTED_MULTI_CDNS)
        sample_n = _safe_int(payload.get("sample_per_cdn"), 18, min_val=6, max_val=60, name="sample_per_cdn")
        target_n = _safe_int(payload.get("target_per_cdn"), 4, min_val=1, max_val=12, name="target_per_cdn")
        found_map = await find_clean_multi_cdn_endpoints(
            cdn_list, target_count_per_cdn=target_n, sample_size_per_cdn=sample_n, timeout_sec=2.0
        )
        failover_res: dict[str, Any] = {}
        if bool(payload.get("build_failover", True)) and found_map:
            pool_recs = await server._load_healthy_pool_for_composer(settings)
            if pool_recs:
                failover_res = await asyncio.to_thread(
                    build_multi_cdn_failover_bundles,
                    pool_recs,
                    found_map,
                    output_dir=out_dir,
                    edges_per_node=int(settings.get("cf_multi_edge_count") or 4),
                    routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
                    block_ads=bool(settings.get("export_block_ads", True)),
                )
        serialized = {
            cdn: [{"ip": e.ip, "port": e.port, "latency_ms": e.latency_ms} for e in eps]
            for cdn, eps in found_map.items()
        }
        total_found = sum(len(v) for v in serialized.values())
        server._bus.emit("log", level="ok" if total_found else "warn", message=f"اسکن Multi-CDN Clean-IP: {total_found} آی‌پی تمیز در {len(serialized)} CDN یافت شد")
        await server._send_json(
            writer,
            {"ok": True, "total_found": total_found, "endpoints": serialized, "failover": failover_res},
        )
        return True

    if method == "POST" and path == "/api/tools/ech-lookup":
        payload = server._parse_json_body(body)
        domain = str(payload.get("domain") or "").strip().lower()
        if not domain or "." not in domain:
            await server._send_json(writer, {"ok": False, "error": "دامنه معتبر وارد کنید (مثلاً cloudflare-ech.com)"}, status=400, reason="Bad Request")
            return True
        settings = await server._load_settings()
        up = server._resolve_upstream(settings) if bool(payload.get("use_upstream", False)) else None
        from utils.ech_and_fragment import fetch_ech_config_list_via_doh
        ech_b64 = await fetch_ech_config_list_via_doh(domain, upstream=up, timeout=4.5)
        await server._send_json(
            writer,
            {"ok": True, "domain": domain, "found": bool(ech_b64), "ech_config_list": ech_b64},
        )
        return True

    if method == "POST" and path == "/api/tools/fragment-bundle/build":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        pool_recs = await server._load_healthy_pool_for_composer(settings)
        if not pool_recs:
            await server._send_json(writer, {"ok": False, "error": "پراکسی سالمی برای ساخت بسته Fragment یافت نشد؛ ابتدا اسکن انجام دهید."}, status=400, reason="Bad Request")
            return True
        from utils.ech_and_fragment import discover_ech_for_domains, export_fragment_client_bundle
        ech_map: dict[str, str] = {}
        if bool(payload.get("auto_ech", False)):
            sni_set = {(h.sni or h.host_header or h.server_host).strip().lower() for h in pool_recs[:15] if h.security == "tls"}
            ech_map = await discover_ech_for_domains(sni_set, upstream=server._resolve_upstream(settings))
        fb_res = await asyncio.to_thread(
            export_fragment_client_bundle,
            pool_recs,
            output_dir=out_dir,
            fragment_packets=str(payload.get("packets") or "tlshello"),
            fragment_length=str(payload.get("length") or "40-80"),
            fragment_interval=str(payload.get("interval") or "1-5"),
            max_nodes=_safe_int(payload.get("max_nodes"), 20, min_val=1, max_val=50, name="max_nodes"),
            routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
            block_ads=bool(settings.get("export_block_ads", True)),
            ech_by_sni=ech_map,
        )
        server._bus.emit("log", level="ok", message=f"بسته Fragment کلاینت ساخته شد: {fb_res.source_nodes} نود (Xray={fb_res.xray_outbounds} | sing-box={fb_res.singbox_outbounds})")
        await server._send_json(writer, {"ok": True, "result": fb_res.to_dict(), "ech_count": len(ech_map)})
        return True

    if method == "GET" and path == "/api/isp-profiles":
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.isp_survival_profiler import list_isp_survival_profiles, load_isp_survival_profile
        req_isp = (query.get("isp", [""])[0] or "").strip()
        profiles = await asyncio.to_thread(list_isp_survival_profiles, out_dir)
        selected = await asyncio.to_thread(load_isp_survival_profile, out_dir, isp_key=req_isp) if req_isp else None
        await server._send_json(
            writer,
            {"ok": True, "count": len(profiles), "profiles": profiles, "selected": selected},
        )
        return True

    if method == "POST" and path == "/api/client/connect-multinode":
        payload = server._parse_json_body(body)
        cur_s = await server._load_settings()
        cfg_patch = {k: v for k, v in payload.items() if k in VALID_CLIENT_SETTING_KEYS}
        if cfg_patch:
            cur_s = await asyncio.to_thread(server._store.save, cfg_patch, sync_dotenv=False)
        c_cfg = VpnClientConfig.from_settings(cur_s)
        c_cfg.multi_node = True
        if payload.get("count"):
            c_cfg.multi_node_count = _safe_int(payload.get("count"), 4, min_val=2, max_val=6, name="count")
        nodes_in = payload.get("nodes")
        if not isinstance(nodes_in, list) or len(nodes_in) < 2:
            nodes_in, _ = await server._collect_client_nodes(cur_s)
        xr_exp, sb_exp, _ = server._resolve_core_paths(cur_s)
        out_dir = server._resolve_output_dir(cur_s)
        try:
            st_cl = await server._vpn_client.connect_multi_node(
                nodes_in, c_cfg, output_dir=out_dir, xray_path=xr_exp, singbox_path=sb_exp
            )
        except (ValueError, FileNotFoundError) as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True
        await server._send_json(writer, {"ok": True, "client": st_cl})
        return True

    if method == "POST" and path == "/api/client/failover":
        cur_s = await server._load_settings()
        if not server._vpn_client._fallback_pool:
            c_nodes, _ = await server._collect_client_nodes(cur_s)
            server._vpn_client.set_fallback_pool(c_nodes)
        ok_fo, detail = await server._vpn_client.trigger_failover_once()
        status_code = 200 if ok_fo else 409
        await server._send_json(
            writer,
            {"ok": ok_fo, "detail": detail, "client": server._vpn_client.status()},
            status=status_code,
            reason="OK" if ok_fo else "Conflict",
        )
        return True

    if method == "GET" and path == "/api/client/telemetry":
        st_cl = server._vpn_client.status()
        await server._send_json(
            writer,
            {
                "ok": True,
                "connected": st_cl.get("connected", False),
                "multi_node_active": st_cl.get("multi_node_active", False),
                "failover_count": st_cl.get("failover_count", 0),
                "fallback_pool_size": st_cl.get("fallback_pool_size", 0),
                "sparkline": st_cl.get("telemetry_sparkline", []),
            },
        )
        return True

    if method == "POST" and path == "/api/sub-quarantine/clear":
        payload = server._parse_json_body(body)
        target_url = str(payload.get("url") or "").strip()
        settings = await server._load_settings()
        ns = server._build_app_config(settings)[0]
        cleared = 0
        if ns.db_path.is_file():
            import sqlite3
            def _clear_q() -> int:
                con = sqlite3.connect(str(ns.db_path), timeout=5.0)
                try:
                    if target_url:
                        cur = con.execute(
                            "UPDATE sub_sources SET zero_yield_streak = 0, quarantined_until = '' WHERE url = ?",
                            (target_url,),
                        )
                    else:
                        cur = con.execute("UPDATE sub_sources SET zero_yield_streak = 0, quarantined_until = ''")
                    con.commit()
                    return int(cur.rowcount or 0)
                finally:
                    con.close()
            cleared = await asyncio.to_thread(_clear_q)
        await server._send_json(writer, {"ok": True, "cleared": cleared})
        return True

    return False
