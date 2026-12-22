"""Modular v87 Innovative Features Web Dashboard API Routes.

Handles all 6 v87 innovations:
1. Frozen-Exit / Same-Country 5-Entry Elastic Tunnel:
   - GET  /api/v87/elastic/countries
   - POST /api/v87/elastic/plan
   - POST /api/client/connect-elastic
2. Evolutionary Anti-DPI Genome Optimizer & ISP DNA Recipe:
   - POST /api/tools/dpi-genome/evolve
   - POST /api/tools/dpi-genome/decode
3. Active Honeypot & Trap Counter-Intelligence:
   - POST /api/tools/honeypot-audit
4. Circadian 24x7 Censorship Radar & Predictive Pre-Warming:
   - GET  /api/v87/circadian-radar
5. Banking Continuity Vault & Impossible-Travel Guard:
   - GET  /api/v87/vault
   - POST /api/v87/vault/save
   - POST /api/v87/vault/delete
   - POST /api/v87/vault/check-node
6. Greedy Minimum Set-Cover Sub Optimizer & 64KB Self-Feeding Edge Harvester:
   - GET  /api/v87/sub-optimize
   - POST /api/v87/sub-optimize/prune
   - GET  /api/v87/harvested-edges
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from utils.vpn_client import VALID_CLIENT_SETTING_KEYS, VpnClientConfig
from web_routes.http_helpers import _safe_float, _safe_int

V87_MODULAR_API_ROUTES: tuple[str, ...] = (
    "/api/v87/elastic/countries",
    "/api/v87/elastic/plan",
    "/api/client/connect-elastic",
    "/api/tools/dpi-genome/evolve",
    "/api/tools/dpi-genome/decode",
    "/api/tools/honeypot-audit",
    "/api/v87/circadian-radar",
    "/api/v87/vault",
    "/api/v87/vault/save",
    "/api/v87/vault/delete",
    "/api/v87/vault/check-node",
    "/api/v87/sub-optimize",
    "/api/v87/sub-optimize/prune",
    "/api/v87/harvested-edges",
)


async def handle_v87_routes(
    server: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیریاب ماژولار ۶ قابلیت خلاقانه نسخه v87."""

    # --- 1. Frozen-Exit / Same-Country 5-Entry Elastic Tunnel ---
    if method == "GET" and path == "/api/v87/elastic/countries":
        settings = await server._load_settings()
        nodes, src = await server._collect_client_nodes(settings)
        from utils.elastic_tunnel import list_entry_countries
        countries = await asyncio.to_thread(list_entry_countries, nodes)
        await server._send_json(
            writer,
            {"ok": True, "source": src, "total_nodes": len(nodes), "countries": countries},
        )
        return True

    if method == "POST" and path == "/api/v87/elastic/plan":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        nodes, _ = await server._collect_client_nodes(settings)
        from utils.elastic_tunnel import export_elastic_tunnel_bundle, select_same_country_elastic_plan
        try:
            plan = await asyncio.to_thread(
                select_same_country_elastic_plan,
                nodes,
                exit_uri=str(payload.get("exit_uri") or "").strip(),
                entry_country=str(payload.get("entry_country") or settings.get("elastic_entry_country") or "").strip(),
                entry_count=_safe_int(payload.get("entry_count") or settings.get("elastic_entry_count"), 5, min_val=2, max_val=5, name="entry_count"),
            )
            exported = await asyncio.to_thread(
                export_elastic_tunnel_bundle,
                plan,
                VpnClientConfig.from_settings(settings),
                output_dir=out_dir,
            )
        except ValueError as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        await server._send_json(writer, {"ok": True, "plan": plan.to_dict(), "exported": exported})
        return True

    if method == "POST" and path == "/api/client/connect-elastic":
        payload = server._parse_json_body(body)
        cur_s = await server._load_settings()
        cfg_patch = {k: v for k, v in payload.items() if k in VALID_CLIENT_SETTING_KEYS}
        if cfg_patch:
            cur_s = await asyncio.to_thread(server._store.save, cfg_patch, sync_dotenv=False)
        c_cfg = VpnClientConfig.from_settings(cur_s)
        nodes_in = payload.get("nodes")
        if not isinstance(nodes_in, list) or len(nodes_in) < 2:
            nodes_in, _ = await server._collect_client_nodes(cur_s)
        xr_exp, sb_exp, _ = server._resolve_core_paths(cur_s)
        out_dir = server._resolve_output_dir(cur_s)
        try:
            st_cl = await server._vpn_client.connect_elastic_frozen(
                nodes_in,
                c_cfg,
                output_dir=out_dir,
                exit_uri=str(payload.get("exit_uri") or "").strip(),
                entry_country=str(payload.get("entry_country") or cur_s.get("elastic_entry_country") or "").strip(),
                entry_count=_safe_int(payload.get("entry_count") or cur_s.get("elastic_entry_count"), 5, min_val=2, max_val=5, name="entry_count"),
                xray_path=xr_exp,
                singbox_path=sb_exp,
            )
        except (ValueError, FileNotFoundError) as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True
        await server._send_json(writer, {"ok": True, "client": st_cl})
        return True

    # --- 2. Evolutionary Anti-DPI Genome Optimizer ---
    if method == "POST" and path == "/api/tools/dpi-genome/evolve":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        cfg_g, _ = server._build_app_config(settings)
        out_dir = server._resolve_output_dir(settings)
        from utils.dpi_genome import run_evolutionary_dpi_lab
        from utils.port_pool import PortPool
        pp = PortPool(cfg_g.core_port_range_start, cfg_g.core_port_range_end)
        gens = _safe_int(payload.get("generations"), 3, min_val=1, max_val=5, name="generations")
        psz = _safe_int(payload.get("pop_size"), 6, min_val=4, max_val=10, name="pop_size")
        isp_k = str(payload.get("isp_key") or "default").strip() or "default"
        res = await run_evolutionary_dpi_lab(
            cfg_g, pp, isp_key=isp_k, generations=gens, pop_size=psz, output_dir=out_dir
        )
        server._bus.emit("log", level="ok", message=f"آزمایشگاه تکامل ژنتیکی DPI پایان یافت: {res['dna_recipe']} (fitness={res['best']['fitness']})")
        await server._send_json(writer, {"ok": True, "genome": res})
        return True

    if method == "POST" and path == "/api/tools/dpi-genome/decode":
        payload = server._parse_json_body(body)
        recipe = str(payload.get("recipe") or "").strip()
        from utils.dpi_genome import decode_isp_dna
        try:
            isp_k, g = decode_isp_dna(recipe)
        except ValueError as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        await server._send_json(
            writer,
            {"ok": True, "isp_key": isp_k, "genome": g.to_dict(), "dpi_profile": g.to_dpi_profile().tcp_finalmask},
        )
        return True

    # --- 3. Active Honeypot & Trap Counter-Intelligence ---
    if method == "POST" and path == "/api/tools/honeypot-audit":
        payload = server._parse_json_body(body)
        from scanner.honeypot_detector import audit_node_for_honeypot
        to_s = _safe_float(payload.get("timeout"), 4.5, min_val=1.5, max_val=15.0, name="timeout")
        if payload.get("use_client") and server._vpn_client.connected:
            st_c = server._vpn_client.status()
            rep = await audit_node_for_honeypot(
                node_id="active_vpn_client",
                proxy_host="127.0.0.1",
                proxy_port=int(st_c.get("http_port") or 10819),
                exit_ipv4=str((st_c.get("active_node") or {}).get("exit_ipv4") or ""),
                timeout_sec=to_s,
            )
            await server._send_json(writer, {"ok": True, "report": rep.to_dict()})
            return True
        if payload.get("use_gateway") and server._gateway is not None and server._gateway.running:
            rep = await audit_node_for_honeypot(
                node_id="local_gateway",
                proxy_host="127.0.0.1",
                proxy_port=int(server._gateway.bound_port),
                timeout_sec=to_s,
            )
            await server._send_json(writer, {"ok": True, "report": rep.to_dict()})
            return True
        raw_uri = str(payload.get("uri") or "").strip()
        if not raw_uri:
            await server._send_json(
                writer,
                {"ok": False, "error": "لینک پراکسی (uri) یا اتصال فعال کلاینت VPN / درگاه محلی الزامی است."},
                status=400,
                reason="Bad Request",
            )
            return True
        settings = await server._load_settings()
        cfg_h, up_h = server._build_app_config(settings)
        from cores.singbox_runner import SingBoxRunner
        from cores.xray_runner import XrayRunner
        from models.schemas import CoreEngine
        from parsers.registry import parse_uri
        from utils.port_pool import PortPool
        import secrets as _sec
        try:
            rec_h, ob_h = parse_uri(raw_uri, json_filename="hp", enable_dual_core=cfg_h.enable_dual_core)
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": f"لینک نامعتبر: {exc}"}, status=400, reason="Bad Request")
            return True
        runner = SingBoxRunner(cfg_h) if rec_h.core_engine == CoreEngine.SINGBOX else XrayRunner(cfg_h)
        if not runner.is_available():
            await server._send_json(writer, {"ok": False, "error": f"باینری {rec_h.core_engine.value} یافت نشد"}, status=400, reason="Bad Request")
            return True
        pp = PortPool(cfg_h.core_port_range_start, cfg_h.core_port_range_end)
        h_cm = pp.lease()
        h_lease = await h_cm.__aenter__()
        handle = None
        try:
            pw = _sec.token_hex(6)
            use_up = up_h if bool(payload.get("use_upstream", False)) else None
            handle = await runner.start_batch([(rec_h, ob_h)], h_lease.port, pw, False, upstream=use_up)
            rep = await audit_node_for_honeypot(
                node_id=rec_h.canonical_hash or raw_uri[:32],
                proxy_host="127.0.0.1",
                proxy_port=handle.port,
                username=rec_h.outbound_tag,
                password=pw,
                timeout_sec=to_s,
            )
        finally:
            try:
                if handle is not None:
                    try:
                        await runner.stop_instance(handle)
                    except Exception:
                        pass
            finally:
                if hasattr(runner, "cleanup"):
                    try:
                        runner.cleanup()
                    except Exception:
                        pass
                await h_cm.__aexit__(None, None, None)
        await server._send_json(writer, {"ok": True, "report": rep.to_dict()})
        return True

    # --- 4. Circadian 24x7 Censorship Radar & Predictive Pre-Warming ---
    if method == "GET" and path == "/api/v87/circadian-radar":
        settings = await server._load_settings()
        cfg_c, _ = server._build_app_config(settings)
        req_isp = (query.get("isp", ["default"])[0] or "default").strip()
        from utils.circadian_radar import build_circadian_heatmap, select_prewarm_candidates
        rows: list[dict[str, Any]] = []
        if cfg_c.db_path.is_file():
            async with server._open_db(cfg_c.db_path) as db_cr:
                rows = await db_cr.load_hourly_telemetry(isp_key=req_isp)
                if not rows and req_isp != "all":
                    rows = await db_cr.load_hourly_telemetry(isp_key="all")
        hm = await asyncio.to_thread(build_circadian_heatmap, rows, isp_key=req_isp if rows else "all")
        pool_nodes, _ = await server._collect_client_nodes(settings)
        prewarm = await asyncio.to_thread(select_prewarm_candidates, pool_nodes, hm["next_hour_prediction"], limit=6)
        await server._send_json(writer, {"ok": True, "radar": hm, "prewarm_candidates": prewarm})
        return True

    # --- 5. Banking Continuity Vault & Impossible-Travel Guard ---
    if method == "GET" and path == "/api/v87/vault":
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.banking_vault import BankingVaultStore
        store_v = BankingVaultStore(out_dir / "banking_vault.json")
        accs = await asyncio.to_thread(store_v.list_accounts)
        await server._send_json(writer, {"ok": True, "accounts": [a.to_dict() for a in accs]})
        return True

    if method == "POST" and path == "/api/v87/vault/save":
        payload = server._parse_json_body(body, strict_object=True)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.banking_vault import BankingVaultStore
        store_v = BankingVaultStore(out_dir / "banking_vault.json")
        acc = await asyncio.to_thread(store_v.upsert_account, payload)
        all_accs = await asyncio.to_thread(store_v.list_accounts)
        await server._send_json(writer, {"ok": True, "account": acc.to_dict(), "accounts": [a.to_dict() for a in all_accs]})
        return True

    if method == "POST" and path == "/api/v87/vault/delete":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.banking_vault import BankingVaultStore
        store_v = BankingVaultStore(out_dir / "banking_vault.json")
        ok_del = await asyncio.to_thread(store_v.delete_account, str(payload.get("account_name") or ""))
        all_accs = await asyncio.to_thread(store_v.list_accounts)
        await server._send_json(writer, {"ok": True, "deleted": ok_del, "accounts": [a.to_dict() for a in all_accs]})
        return True

    if method == "POST" and path == "/api/v87/vault/check-node":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.banking_vault import BankingVaultStore, evaluate_vault_node_compatibility, recommend_vault_nodes
        store_v = BankingVaultStore(out_dir / "banking_vault.json")
        acc = await asyncio.to_thread(store_v.get_account, str(payload.get("account_name") or ""))
        if acc is None:
            await server._send_json(writer, {"ok": False, "error": "حساب بانکی مورد نظر در خزانه یافت نشد."}, status=404, reason="Not Found")
            return True
        cand = payload.get("node") if isinstance(payload.get("node"), dict) else None
        verdict = evaluate_vault_node_compatibility(acc, cand).to_dict() if cand else None
        pool_nodes, _ = await server._collect_client_nodes(settings)
        recs = await asyncio.to_thread(recommend_vault_nodes, acc, pool_nodes, limit=5)
        if bool(payload.get("record_login", False)) and cand and verdict and verdict["allowed"]:
            acc_upd = await asyncio.to_thread(
                store_v.record_login,
                acc.account_name,
                exit_ip=str(cand.get("exit_ipv4") or ""),
                country_code=str(cand.get("country_code") or ""),
                city=str(cand.get("city") or ""),
                lat=cand.get("latitude"),
                lon=cand.get("longitude"),
                asn=str(cand.get("asn") or ""),
                isp=str(cand.get("isp") or ""),
            )
            if acc_upd is not None:
                acc = acc_upd
        await server._send_json(
            writer,
            {"ok": True, "account": acc.to_dict(), "verdict": verdict, "recommended_nodes": recs},
        )
        return True

    # --- 6. Greedy Minimum Set-Cover Sub Optimizer & 64KB Self-Feeding Edge Harvester ---
    if method == "GET" and path == "/api/v87/sub-optimize":
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        rep_p = out_dir / "sub_optimization_report.json"
        if rep_p.is_file():
            from utils import json_compat as orjson
            data = await asyncio.to_thread(lambda: orjson.loads(rep_p.read_bytes()))
            await server._send_json(writer, {"ok": True, "has_report": True, "report": data})
            return True
        # Fallback: compute from SQLite healthy_proxies.sub_source_url if available
        cfg_s, _ = server._build_app_config(settings)
        s_map: dict[str, set[str]] = {}
        if cfg_s.db_path.is_file():
            import sqlite3
            def _load_sub_map() -> dict[str, set[str]]:
                con = sqlite3.connect(str(cfg_s.db_path), timeout=5.0)
                try:
                    m: dict[str, set[str]] = {}
                    for ch, su in con.execute("SELECT canonical_hash, sub_source_url FROM healthy_proxies WHERE sub_source_url != ''"):
                        m.setdefault(str(su), set()).add(str(ch))
                    return m
                except sqlite3.OperationalError:
                    return {}
                finally:
                    con.close()
            s_map = await asyncio.to_thread(_load_sub_map)
        if not s_map:
            await server._send_json(writer, {"ok": True, "has_report": False, "report": None})
            return True
        from utils.sub_optimizer import optimize_subscription_set_cover
        rep_obj = await asyncio.to_thread(optimize_subscription_set_cover, s_map)
        await server._send_json(writer, {"ok": True, "has_report": True, "report": rep_obj.to_dict()})
        return True

    if method == "POST" and path == "/api/v87/sub-optimize/prune":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        urls_to_prune = payload.get("redundant_urls")
        if not isinstance(urls_to_prune, list) or not urls_to_prune:
            rep_p = out_dir / "sub_optimization_report.json"
            if rep_p.is_file():
                from utils import json_compat as orjson
                doc = await asyncio.to_thread(lambda: orjson.loads(rep_p.read_bytes()))
                urls_to_prune = doc.get("redundant_urls") or []
        sub_p = Path(str(settings.get("sub_file") or "sub.txt"))
        if not sub_p.is_absolute():
            sub_p = server._root / sub_p
        from utils.sub_optimizer import prune_redundant_subs_from_file
        removed, remaining = await asyncio.to_thread(prune_redundant_subs_from_file, sub_p, urls_to_prune or [])
        await server._send_json(writer, {"ok": True, "removed": removed, "remaining": remaining, "sub_path": str(sub_p)})
        return True

    if method == "GET" and path == "/api/v87/harvested-edges":
        settings = await server._load_settings()
        cfg_e, _ = server._build_app_config(settings)
        req_isp = (query.get("isp", ["all"])[0] or "all").strip()
        edges: list[dict[str, Any]] = []
        if cfg_e.db_path.is_file():
            async with server._open_db(cfg_e.db_path) as db_e:
                edges = await db_e.get_harvested_edges(isp_key=req_isp, limit=100)
        by_cdn: dict[str, int] = {}
        for e in edges:
            k = str(e.get("cdn_type") or "Other")
            by_cdn[k] = by_cdn.get(k, 0) + 1
        await server._send_json(writer, {"ok": True, "count": len(edges), "by_cdn": by_cdn, "edges": edges})
        return True

    return False
