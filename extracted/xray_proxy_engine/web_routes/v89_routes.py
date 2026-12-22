"""Modular v89 Same-Country / Same-Region 5-Proxy Failover Batch API Routes.

Routes:
  - GET  /api/v89/region-batch/catalog      -> List available countries & regions in current healthy pool
  - POST /api/v89/region-batch/build        -> Build & export 5-proxy same-country/same-region Failover Batches
  - POST /api/client/connect-region-batch   -> 1-click live VPN connection to a regional Failover Batch
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from utils.vpn_client import VALID_CLIENT_SETTING_KEYS, VpnClientConfig
from web_routes.http_helpers import _safe_int

V89_MODULAR_API_ROUTES: tuple[str, ...] = (
    "/api/v89/region-batch/catalog",
    "/api/v89/region-batch/build",
    "/api/client/connect-region-batch",
    "/api/export/single-proxy",
    "/api/export/iran-direct-rules",
    "/api/warp/ensure-keys",
    "/api/warp/status",
    "/api/warp/clear-keys",
)

_WARP_BEFORE_SUB_MAP: dict[str, tuple[str, str, str]] = {
    "warp-before": ("chocolate4u", "masque", "warp_before_xray_chocolate4u.json"),
    "warp-before-chocolate4u": ("chocolate4u", "masque", "warp_before_xray_chocolate4u.json"),
    "warp-before-xray": ("xray", "masque", "warp_before_xray_masque.json"),
    "warp-before-masque": ("xray", "masque", "warp_before_xray_masque.json"),
    "warp-before-wg": ("xray", "wireguard", "warp_before_xray_wg.json"),
    "warp-before-aether": ("xray", "aether", "warp_before_xray_aether.json"),
}

_WARP_ALL_SUB_MAP: dict[str, tuple[str, str, str, str]] = {
    "warp-all": ("chocolate4u", "auto", "application/json; charset=utf-8", "warp_all_xray_chocolate4u.json"),
    "warp-all-chocolate4u": ("chocolate4u", "auto", "application/json; charset=utf-8", "warp_all_xray_chocolate4u.json"),
    "warp-all-xray": ("xray", "auto", "application/json; charset=utf-8", "warp_all_xray.json"),
    "warp-all-masque": ("xray", "masque", "application/json; charset=utf-8", "warp_all_xray_masque.json"),
    "warp-all-wg": ("xray", "wireguard", "application/json; charset=utf-8", "warp_all_xray_wg.json"),
    "warp-all-singbox": ("singbox", "wireguard", "application/json; charset=utf-8", "warp_all_singbox.json"),
    "warp-all-clash": ("clash", "auto", "text/yaml; charset=utf-8", "warp_all_clash.yaml"),
}


async def handle_warp_subscription(
    server: Any,
    profile: str,
    query: dict[str, list[str]],
    settings: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیریاب یکپارچه و بدون تکرار برای هر دو خانواده ساب `/sub/warp-all-*` و `/sub/warp-before-*`."""
    prof_low = (profile or "").strip().lower()
    is_before = prof_low in _WARP_BEFORE_SUB_MAP
    is_after = prof_low in _WARP_ALL_SUB_MAP
    if not is_before and not is_after:
        return False

    from utils import json_compat as orjson
    from utils.rule_sets import build_subscription_headers
    from utils.warp_chainer import (
        WarpChainExporter,
        _wrap_xray_warp_as_chocolate4u,
        _wrap_xray_warp_before_as_chocolate4u,
        build_clash_warp_chain_yaml,
        build_singbox114_all_warp_config,
        build_xray_warp_before_chain_config,
        build_xray_warp_chain_config,
        select_all_healthy_for_warp,
    )
    from utils.warp_toolkit import ensure_warp_credentials

    out_dir = server._resolve_output_dir(settings)
    exp_dir = out_dir / "exports"
    rmode = str(settings.get("export_routing_mode") or "iran-smart")
    block_ads = bool(settings.get("export_block_ads", True))
    max_nodes = max(5, min(200, int(settings.get("warp_sub_max_nodes") or 80)))
    def_cc = str(settings.get("warp_default_country") or "").strip().upper()[:2]
    q_cc = (query.get("country", [def_cc])[0] or def_cc).strip().upper()[:2]
    q_refresh = (query.get("refresh", ["0"])[0] or "0").lower() in {"1", "true", "yes"}
    aether_bind = str(settings.get("aether_bind_socks") or "127.0.0.1:1819").strip() or "127.0.0.1:1819"

    if is_before:
        fmt, def_mode, fname = _WARP_BEFORE_SUB_MAP[prof_low]
        mime = "application/json; charset=utf-8"
        q_mode = (query.get("mode", [def_mode])[0] or def_mode).strip().lower()
        def_frag = bool(settings.get("warp_before_fragment", False))
        q_frag = (
            (query.get("fragment", ["0"])[0] or "0").lower() in {"1", "true", "yes"}
            if "fragment" in query
            else def_frag
        )
        can_use_cache = (not q_cc and q_mode == def_mode and q_frag == def_frag and not q_refresh)
    else:
        fmt, def_mode, mime, fname = _WARP_ALL_SUB_MAP[prof_low]
        q_mode = (query.get("mode", [def_mode])[0] or def_mode).strip().lower()
        q_frag = False
        can_use_cache = (not q_cc and q_mode == def_mode and not q_refresh)

    cached_path = exp_dir / fname
    if can_use_cache and cached_path.is_file():
        raw_b = await asyncio.to_thread(cached_path.read_bytes)
        await server._send_response(
            writer,
            200,
            "OK",
            raw_b,
            content_type=mime,
            extra_headers=build_subscription_headers(f"XrayEngine-{profile}", matched_nodes=1, total_nodes=1),
        )
        return True

    pool_recs = await server._load_healthy_pool_for_composer(settings)
    if not pool_recs:
        await server._send_json(
            writer,
            {"ok": False, "error": "هیچ پراکسی سالمی یافت نشد؛ ابتدا یک اسکن انجام دهید."},
            status=404,
            reason="Not Found",
        )
        return True

    sel_cands = select_all_healthy_for_warp(pool_recs, country_code=q_cc, max_nodes=max_nodes)
    if not sel_cands:
        await server._send_json(
            writer,
            {"ok": False, "error": f"پراکسی سالمی برای کشور {q_cc or 'ALL'} یافت نشد."},
            status=404,
            reason="Not Found",
        )
        return True

    w_cfg = None
    if not (is_before and q_mode == "aether"):
        _, _, ae_exp = server._resolve_core_paths(settings)
        w_cfg, _ = await ensure_warp_credentials(
            out_dir,
            settings=settings,
            upstream=server._resolve_upstream(settings),
            need_wireguard=(True if is_after else (q_mode in {"wg", "wireguard"})),
            need_masque=(True if is_after else (q_mode not in {"wg", "wireguard"})),
            timeout=12.0,
            use_aether_clean_ip=bool(settings.get("warp_use_aether_clean_ip", True)),
            aether_auto_scan=is_before,
            aether_use_binary=bool(settings.get("warp_aether_use_binary", True)),
            project_root=server._root,
            aether_manager=server._aether,
            explicit_aether_bin=ae_exp,
        )

    if is_before:
        if can_use_cache:
            await asyncio.to_thread(
                WarpChainExporter(out_dir).export_all_warp_before,
                pool_recs,
                w_cfg,
                max_nodes=max_nodes,
                aether_socks=aether_bind,
                routing_mode=rmode,
                block_ads=block_ads,
                use_fragment=q_frag,
            )
            raw_b = await asyncio.to_thread(cached_path.read_bytes)
        else:
            xr_doc = await asyncio.to_thread(
                build_xray_warp_before_chain_config,
                sel_cands,
                w_cfg,
                entry_mode=q_mode,
                aether_socks=aether_bind,
                routing_mode=rmode,
                block_ads=block_ads,
                use_fragment=q_frag,
            )
            if fmt == "chocolate4u":
                xr_doc = await asyncio.to_thread(
                    _wrap_xray_warp_before_as_chocolate4u,
                    xr_doc,
                    remarks=f"WARP-Before({q_mode}) -> {q_cc or 'ALL'} [Chocolate4U]",
                    block_ads=block_ads,
                )
            raw_b = orjson.dumps(xr_doc, option=orjson.OPT_INDENT_2)
    else:
        if w_cfg is None:
            raise RuntimeError('WARP credentials unavailable')
        if can_use_cache:
            await asyncio.to_thread(
                WarpChainExporter(out_dir).export_all_healthy,
                pool_recs,
                w_cfg,
                max_nodes=max_nodes,
                routing_mode=rmode,
                block_ads=block_ads,
            )
            raw_b = await asyncio.to_thread(cached_path.read_bytes)
        elif fmt == "clash":
            cl_s, _ = await asyncio.to_thread(
                build_clash_warp_chain_yaml, sel_cands, w_cfg, transport_mode=q_mode, routing_mode=rmode, block_ads=block_ads
            )
            raw_b = cl_s.encode("utf-8")
        elif fmt == "singbox":
            sb_d = await asyncio.to_thread(
                build_singbox114_all_warp_config, sel_cands, w_cfg, routing_mode=rmode, block_ads=block_ads
            )
            raw_b = orjson.dumps(sb_d, option=orjson.OPT_INDENT_2)
        else:
            xr_d = await asyncio.to_thread(
                build_xray_warp_chain_config, sel_cands, w_cfg, transport_mode=q_mode, routing_mode=rmode, block_ads=block_ads
            )
            if fmt == "chocolate4u":
                xr_d = await asyncio.to_thread(
                    _wrap_xray_warp_as_chocolate4u,
                    xr_d,
                    remarks=f"All Healthy Behind WARP ({q_cc or 'ALL'} · {q_mode}) [Chocolate4U]",
                    block_ads=block_ads,
                )
            raw_b = orjson.dumps(xr_d, option=orjson.OPT_INDENT_2)

    await server._send_response(
        writer,
        200,
        "OK",
        raw_b,
        content_type=mime,
        extra_headers=build_subscription_headers(
            f"XrayEngine-{profile}" + (f"-{q_cc}" if q_cc else ""),
            matched_nodes=len(sel_cands),
            total_nodes=len(pool_recs),
        ),
    )
    return True


def _resolve_db_path(server: Any, settings: dict[str, Any]) -> Path:
    out_dir = server._resolve_output_dir(settings)
    raw_db = str(settings.get("db_path") or "").strip()
    if raw_db:
        p = Path(raw_db)
        return p if p.is_absolute() else (server._root / p)
    return out_dir / "proxy_scanner.db"


async def handle_v89_routes(
    server: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیریاب ماژولار دسته‌بندی ۵تایی هم‌کشور/هم‌منطقه (Failover Batch — v89)."""

    if method == "GET" and path == "/api/v89/region-batch/catalog":
        settings = await server._load_settings()
        nodes, src = await server._collect_client_nodes(settings)
        db_p = _resolve_db_path(server, settings)
        direct_only = (query.get("direct_iran_only", ["0"])[0] in {"1", "true", "yes"})
        clean_only = (query.get("clean_only", ["0"])[0] in {"1", "true", "yes"})
        from utils.regional_batch import list_country_region_catalog, load_ip_geo_lookup_from_sqlite

        ip_geo = await asyncio.to_thread(load_ip_geo_lookup_from_sqlite, db_p)
        bs_q = _safe_int(query.get("batch_size", [""])[0] or settings.get("regional_batch_size"), 5, min_val=2, max_val=50, name="batch_size")
        catalog = await asyncio.to_thread(
            list_country_region_catalog,
            nodes,
            batch_size=bs_q,
            ip_geo_map=ip_geo,
            direct_iran_only=direct_only,
            clean_only=clean_only,
        )
        await server._send_json(
            writer,
            {
                "ok": True,
                "source": src,
                "total_nodes": len(nodes),
                "countries": catalog,
            },
        )
        return True

    if method == "POST" and path == "/api/v89/region-batch/build":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        db_p = _resolve_db_path(server, settings)
        nodes, src = await server._collect_client_nodes(settings)
        from utils.regional_batch import (
            build_regional_failover_batches,
            export_regional_failover_batches,
            load_ip_geo_lookup_from_sqlite,
        )

        bs = _safe_int(payload.get("batch_size") or settings.get("regional_batch_size"), 5, min_val=2, max_val=50, name="batch_size")
        max_b = _safe_int(payload.get("max_batches") or settings.get("regional_batch_max_batches"), 12, min_val=1, max_val=32, name="max_batches")
        cc = str(payload.get("country_code") if "country_code" in payload else (settings.get("regional_batch_country") or "")).strip().upper()
        reg = str(payload.get("preferred_region") if "preferred_region" in payload else (settings.get("regional_batch_region") or "")).strip()
        strat = str(payload.get("strategy") or settings.get("regional_batch_strategy") or "leastPing").strip()
        direct_only = bool(payload.get("direct_iran_only", settings.get("regional_batch_direct_iran_only", False)))
        clean_only = bool(payload.get("clean_only", settings.get("regional_batch_clean_only", False)))

        ip_geo = await asyncio.to_thread(load_ip_geo_lookup_from_sqlite, db_p)
        batches = await asyncio.to_thread(
            build_regional_failover_batches,
            nodes,
            batch_size=bs,
            min_nodes=2,
            max_batches=max_b,
            country_code=cc,
            preferred_region=reg,
            strategy=strat,
            direct_iran_only=direct_only,
            clean_only=clean_only,
            ip_geo_map=ip_geo,
        )
        if not batches:
            await server._send_json(
                writer,
                {"ok": False, "error": "هیچ دسته هم‌کشور با حداقل ۲ پراکسی سالم در استخر فعلی یافت نشد."},
                status=400,
                reason="Bad Request",
            )
            return True

        manifest = await asyncio.to_thread(
            export_regional_failover_batches,
            batches,
            output_dir=out_dir,
            client_cfg=VpnClientConfig.from_settings(settings),
            routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
            block_ads=bool(settings.get("export_block_ads", True)),
        )
        await server._send_json(writer, {"ok": True, "source": src, "manifest": manifest})
        return True

    if method == "POST" and path == "/api/client/connect-region-batch":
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
        db_p = _resolve_db_path(server, cur_s)
        try:
            st_cl = await server._vpn_client.connect_regional_batch(
                nodes_in,
                c_cfg,
                output_dir=out_dir,
                db_path=db_p,
                country_code=str(payload.get("country_code") or "").strip(),
                preferred_region=str(payload.get("preferred_region") or "").strip(),
                batch_size=_safe_int(payload.get("batch_size") or cur_s.get("regional_batch_size"), 5, min_val=2, max_val=50, name="batch_size"),
                strategy=str(payload.get("strategy") or cur_s.get("regional_batch_strategy") or "leastPing").strip(),
                direct_iran_only=bool(payload.get("direct_iran_only", False)),
                clean_only=bool(payload.get("clean_only", False)),
                xray_path=xr_exp,
                singbox_path=sb_exp,
            )
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        await server._send_json(writer, {"ok": True, "client": st_cl})
        return True

    if method == "GET" and path == "/api/warp/status":
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        from utils.warp_toolkit import get_warp_credentials_status

        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)
        await server._send_json(writer, {"ok": True, "warp_status": st_w})
        return True

    if method == "POST" and path == "/api/warp/clear-keys":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        clear_wg = bool(payload.get("wireguard", True))
        clear_msq = bool(payload.get("masque", True))
        from utils.warp_toolkit import clear_warp_credentials, get_warp_credentials_status

        removed = await asyncio.to_thread(clear_warp_credentials, out_dir, clear_wg=clear_wg, clear_masque=clear_msq)
        if clear_wg:
            settings = await asyncio.to_thread(
                server._store.save,
                {"warp_private_key": "", "warp_reserved": ""},
                sync_dotenv=False,
            )
        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)
        await server._send_json(writer, {"ok": True, "removed": removed, "warp_status": st_w})
        return True

    if method == "POST" and path == "/api/warp/ensure-keys":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        up_obj = server._resolve_upstream(settings, payload.get("upstream") if "upstream" in payload else None)
        force_ref = bool(payload.get("force_refresh", False))
        build_all = bool(payload.get("build_all_healthy", True))
        country_f = str(payload.get("country") or settings.get("warp_default_country") or "").strip().upper()[:2]
        max_n_w = _safe_int(payload.get("max_nodes") or settings.get("warp_sub_max_nodes"), 80, min_val=5, max_val=200, name="max_nodes")

        from utils.warp_chainer import WarpChainExporter
        from utils.warp_toolkit import ensure_warp_credentials, get_warp_credentials_status

        _, _, ae_exp = server._resolve_core_paths(settings)
        w_cfg, w_meta = await ensure_warp_credentials(
            out_dir,
            settings=settings,
            upstream=up_obj,
            need_wireguard=True,
            need_masque=True,
            force_refresh=force_ref,
            timeout=15.0,
            use_aether_clean_ip=bool(settings.get("warp_use_aether_clean_ip", True)),
            aether_auto_scan=bool(payload.get("scan_aether_endpoints", False)),
            aether_use_binary=bool(settings.get("warp_aether_use_binary", True)),
            project_root=server._root,
            aether_manager=server._aether,
            explicit_aether_bin=ae_exp,
        )
        save_w: dict[str, Any] = {}
        if w_cfg.has_wireguard:
            save_w["warp_private_key"] = w_cfg.private_key
            save_w["warp_endpoint"] = w_cfg.endpoint
            save_w["warp_reserved"] = ",".join(str(x) for x in w_cfg.reserved[:3])
        if w_cfg.masque_endpoint and str(w_meta.get("masque_endpoint_source") or "").startswith("aether"):
            save_w["warp_masque_endpoint"] = w_cfg.masque_endpoint
        if save_w:
            settings = await asyncio.to_thread(server._store.save, save_w, sync_dotenv=False)
        export_info: dict[str, Any] = {}
        before_info: dict[str, Any] = {}
        aether_bind = str(settings.get("aether_bind_socks") or "127.0.0.1:1819").strip() or "127.0.0.1:1819"
        if build_all:
            pool_recs = await server._load_healthy_pool_for_composer(settings)
            if pool_recs:
                w_exp = WarpChainExporter(out_dir)
                export_info = await asyncio.to_thread(
                    w_exp.export_all_healthy,
                    pool_recs,
                    w_cfg,
                    country_code=country_f,
                    max_nodes=max_n_w,
                    routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
                    block_ads=bool(settings.get("export_block_ads", True)),
                )
                before_info = await asyncio.to_thread(
                    w_exp.export_all_warp_before,
                    pool_recs,
                    w_cfg,
                    country_code=country_f,
                    max_nodes=max_n_w,
                    aether_socks=aether_bind,
                    routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
                    block_ads=bool(settings.get("export_block_ads", True)),
                    use_fragment=bool(settings.get("warp_before_fragment", False)),
                )
        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)
        await server._send_json(
            writer,
            {
                "ok": bool(w_meta.get("wireguard_ready") or w_meta.get("masque_ready")),
                "credentials": w_meta,
                "warp_status": st_w,
                "export": export_info,
                "warp_before_export": before_info,
                "sub_urls": {
                    "chocolate4u": "/sub/warp-all-chocolate4u",
                    "xray_auto": "/sub/warp-all-xray",
                    "xray_masque": "/sub/warp-all-masque",
                    "xray_wg": "/sub/warp-all-wg",
                    "singbox": "/sub/warp-all-singbox",
                    "clash": "/sub/warp-all-clash",
                },
                "warp_before_sub_urls": {
                    "chocolate4u": "/sub/warp-before-chocolate4u",
                    "masque": "/sub/warp-before-masque",
                    "wg": "/sub/warp-before-wg",
                    "aether": "/sub/warp-before-aether",
                },
            },
        )
        return True

    def _parse_sec_flag(key: str, default: bool) -> bool:
        if method == "POST":
            return bool(payload.get(key, default))
        if key not in query:
            return default
        return query.get(key, ["1" if default else "0"])[0].lower() not in {"0", "false", "no"}

    if path == "/api/export/iran-direct-rules" and method in {"GET", "POST"}:
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        payload = server._parse_json_body(body) if method == "POST" else {}
        fmt = str(payload.get("format") or query.get("format", ["chocolate4u"])[0] or "chocolate4u").strip().lower()
        extra_d = payload.get("extra_domains") if "extra_domains" in payload else (query.get("extra_domains", [""])[0] or "")
        extra_c = payload.get("extra_cidrs") if "extra_cidrs" in payload else (query.get("extra_cidrs", [""])[0] or "")
        dl_flag = (
            bool(payload.get("download", False))
            if method == "POST"
            else (query.get("download", ["1"])[0] not in {"0", "false", "no"})
        )
        from utils.iran_direct_rules import SecurityProfile, load_iran_direct_rule_data, render_iran_direct_rules_file

        sec_prof = SecurityProfile(
            block_ads=_parse_sec_flag("block_ads", bool(settings.get("export_block_ads", True))),
            block_malware=_parse_sec_flag("block_malware", True),
            block_bittorrent=_parse_sec_flag("block_bittorrent", True),
            block_webrtc_stun=_parse_sec_flag("block_webrtc_stun", True),
            block_quic=_parse_sec_flag("block_quic", True),
            block_risky_ports=_parse_sec_flag("block_risky_ports", True),
            block_ipv6=_parse_sec_flag("block_ipv6", True),
            harden_tls=_parse_sec_flag("harden_tls", True),
        )
        raw_b, ct, fname = await asyncio.to_thread(
            render_iran_direct_rules_file,
            fmt,
            output_dir=out_dir,
            security=sec_prof,
            extra_domains=extra_d,
            extra_cidrs=extra_c,
        )
        if dl_flag:
            await server._send_response(
                writer,
                200,
                "OK",
                raw_b,
                content_type=ct,
                extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
            return True
        doms, cidrs = await asyncio.to_thread(
            load_iran_direct_rule_data,
            output_dir=out_dir,
            extra_domains=extra_d,
            extra_cidrs=extra_c,
        )
        await server._send_json(
            writer,
            {
                "ok": True,
                "format": fmt,
                "filename": fname,
                "content_type": ct,
                "content": raw_b.decode("utf-8", errors="replace"),
                "iran_domains_count": len(doms),
                "iran_cidrs_count": len(cidrs),
            },
        )
        return True

    if path == "/api/export/single-proxy" and method in {"GET", "POST"}:
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        payload = server._parse_json_body(body) if method == "POST" else {}

        uri = str(payload.get("uri") or query.get("uri", [""])[0] or "").strip()
        chash = str(payload.get("canonical_hash") or query.get("hash", [""])[0] or "").strip()
        remark = str(payload.get("remark") or query.get("remark", [""])[0] or "").strip()
        fmt = str(payload.get("format") or query.get("format", ["xray-chocolate4u"])[0] or "xray-chocolate4u").strip().lower()
        enable_tun = (
            bool(payload.get("enable_tun", False))
            if method == "POST"
            else (query.get("enable_tun", ["0"])[0] in {"1", "true", "yes"})
        )
        block_ads = (
            bool(payload.get("block_ads", settings.get("export_block_ads", True)))
            if method == "POST"
            else (query.get("block_ads", ["1"])[0] not in {"0", "false", "no"})
        )
        block_malware = _parse_sec_flag("block_malware", True)
        block_bittorrent = _parse_sec_flag("block_bittorrent", True)
        block_webrtc_stun = _parse_sec_flag("block_webrtc_stun", True)
        block_quic = _parse_sec_flag("block_quic", True)
        block_risky_ports = _parse_sec_flag("block_risky_ports", True)
        block_ipv6 = _parse_sec_flag("block_ipv6", True)
        harden_tls = _parse_sec_flag("harden_tls", True)
        include_geo = (
            bool(payload.get("include_geo_tags", False))
            if method == "POST"
            else (query.get("include_geo_tags", ["0"])[0] in {"1", "true", "yes"})
        )
        allow_lan = (
            bool(payload.get("allow_lan", settings.get("client_allow_lan", False)))
            if method == "POST"
            else (query.get("allow_lan", ["0"])[0] in {"1", "true", "yes"})
        )
        extra_d = payload.get("extra_domains") if "extra_domains" in payload else (query.get("extra_domains", [""])[0] or "")
        extra_c = payload.get("extra_cidrs") if "extra_cidrs" in payload else (query.get("extra_cidrs", [""])[0] or "")
        dl_flag = (
            bool(payload.get("download", False))
            if method == "POST"
            else (query.get("download", ["1"])[0] not in {"0", "false", "no"})
        )

        proxy_obj: Any = None
        if uri:
            proxy_obj = {"uri": uri, "remark": remark}
        else:
            nodes, _ = await server._collect_client_nodes(settings)
            if chash:
                proxy_obj = next((n for n in nodes if str(n.get("canonical_hash") or "") == chash), None)
            if proxy_obj is None and nodes:
                proxy_obj = nodes[0]
        if proxy_obj is None:
            await server._send_json(
                writer,
                {"ok": False, "error": "هیچ پراکسی سالمی برای اکسپورت یافت نشد؛ ابتدا یک پراکسی انتخاب یا اسکن کنید."},
                status=400,
                reason="Bad Request",
            )
            return True

        from utils.iran_direct_rules import export_single_proxy_with_iran_direct

        warp_after = _parse_sec_flag("warp_after", False)
        warp_mode = str(payload.get("warp_mode") or query.get("warp_mode", ["auto"])[0] or "auto").strip().lower()
        warp_before = _parse_sec_flag("warp_before", False)
        warp_before_mode = str(payload.get("warp_before_mode") or query.get("warp_before_mode", ["masque"])[0] or "masque").strip().lower()
        aether_bind = str(settings.get("aether_bind_socks") or "127.0.0.1:1819").strip() or "127.0.0.1:1819"
        warp_cfg_obj = None
        if warp_before and warp_before_mode != "aether":
            from utils.warp_toolkit import ensure_warp_credentials

            up_w = server._resolve_upstream(settings)
            _, _, ae_exp = server._resolve_core_paths(settings)
            warp_cfg_obj, _ = await ensure_warp_credentials(
                out_dir,
                settings=settings,
                upstream=up_w,
                need_wireguard=(warp_before_mode in {"wg", "wireguard"}),
                need_masque=(warp_before_mode not in {"wg", "wireguard"}),
                timeout=12.0,
                use_aether_clean_ip=bool(settings.get("warp_use_aether_clean_ip", True)),
                aether_auto_scan=True,
                aether_use_binary=bool(settings.get("warp_aether_use_binary", True)),
                project_root=server._root,
                aether_manager=server._aether,
                explicit_aether_bin=ae_exp,
            )
        elif warp_after and not warp_before:
            from utils.warp_toolkit import ensure_warp_credentials

            up_w = server._resolve_upstream(settings)
            warp_cfg_obj, _ = await ensure_warp_credentials(
                out_dir,
                settings=settings,
                upstream=up_w,
                need_wireguard=(warp_mode in {"auto", "wg", "wireguard"}),
                need_masque=(warp_mode in {"auto", "masque", "masque-h2", "h2", "tcp"}),
                timeout=12.0,
            )

        try:
            res = await asyncio.to_thread(
                export_single_proxy_with_iran_direct,
                proxy_obj,
                fmt=fmt,
                output_dir=out_dir,
                enable_tun=enable_tun,
                block_ads=block_ads,
                block_malware=block_malware,
                block_bittorrent=block_bittorrent,
                block_webrtc_stun=block_webrtc_stun,
                block_quic=block_quic,
                block_risky_ports=block_risky_ports,
                block_ipv6=block_ipv6,
                harden_tls=harden_tls,
                include_geo_tags=include_geo,
                socks_port=int(settings.get("client_socks_port") or 10808),
                http_port=int(settings.get("client_http_port") or 10809),
                allow_lan=allow_lan,
                extra_domains=extra_d,
                extra_cidrs=extra_c,
                warp_config=warp_cfg_obj,
                warp_mode=warp_mode,
                warp_before=warp_before,
                warp_before_mode=warp_before_mode,
                aether_socks=aether_bind,
            )
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True

        if dl_flag:
            await server._send_response(
                writer,
                200,
                "OK",
                res["content_bytes"],
                content_type=res["content_type"],
                extra_headers={"Content-Disposition": f'attachment; filename="{res["filename"]}"'},
            )
            return True

        await server._send_json(
            writer,
            {
                "ok": True,
                "format": res["format"],
                "filename": res["filename"],
                "content_type": res["content_type"],
                "content": res["content_text"],
                "proxy_remark": res["proxy_remark"],
                "iran_domains_count": res["iran_domains_count"],
                "iran_cidrs_count": res["iran_cidrs_count"],
                "private_cidrs_count": res["private_cidrs_count"],
                "enable_tun": res["enable_tun"],
                "block_ads": res["block_ads"],
                "block_malware": bool(res.get("block_malware", False)),
                "security_profile": res.get("security_profile", {}),
                "lite_mode": bool(res.get("lite_mode", False)),
            },
        )
        return True

    return False
