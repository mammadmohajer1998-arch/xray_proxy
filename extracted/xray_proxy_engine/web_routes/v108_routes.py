"""Modular v108 Web Routes — Comprehensive Iran Bypass (.dat Builder + Crawler + Device App Scanner)
and Creative Dashboard Studios (Failure Autopsy, Run Diff & Visual Reports, Gold Pool, Node VS Arena,
Route Simulator + Hop Flow, Storage/Cache Maintenance, Output Explorer & Settings Backup/Restore).
"""
from __future__ import annotations

import asyncio
import secrets
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.dashboard_extras import (
    analyze_scan_failures,
    build_all_outputs_zip_bytes,
    build_full_backup_payload,
    compute_run_diff,
    diff_settings_vs_defaults,
    generate_visual_report,
    get_storage_stats,
    list_output_files,
    load_gold_pool,
    remove_gold_node,
    resolve_safe_output_file,
    restore_full_backup_payload,
    run_storage_maintenance,
    save_gold_pool,
    simulate_client_route,
    upsert_gold_node,
)
from utils.iran_bypass_dat import (
    build_iran_bypass_dat_bundle,
    crawl_iran_bypass_sources,
    get_iran_bypass_overview,
    load_bypass_store,
    save_bypass_store,
    scan_installed_iranian_apps,
    verify_candidates_for_iran_bypass,
)
from utils.web_security import SECRET_SETTING_KEYS
from utils.upstream import parse_upstream_url

V108_EXACT_ROUTES: frozenset[str] = frozenset(
    {
        "/api/iran-bypass/state",
        "/api/iran-bypass/scan-device",
        "/api/iran-bypass/crawl",
        "/api/iran-bypass/verify-candidates",
        "/api/iran-bypass/custom",
        "/api/iran-bypass/build-dat",
        "/api/analytics/failures",
        "/api/analytics/run-diff",
        "/api/reports/export",
        "/api/gold-pool",
        "/api/gold-pool/add",
        "/api/gold-pool/remove",
        "/api/gold-pool/test",
        "/api/tools/node-arena",
        "/api/client/simulate-route",
        "/api/client/connections",
        "/api/storage/stats",
        "/api/storage/maintain",
        "/api/files/explorer",
        "/api/files/preview",
        "/api/files/raw",
        "/api/files/export-zip",
        "/api/backup/export",
        "/api/backup/import",
        "/api/backup/diff",
    }
)


async def _probe_single_uri_live(
    server: Any,
    raw_uri: str,
    *,
    settings: dict[str, Any],
    timeout_sec: float = 6.0,
    run_benchmark: bool = False,
    site_targets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """تست زنده واقعی تک‌لینک از طریق Xray/sing-box محلی (برای Gold Pool و Node VS Arena)."""
    from cores.singbox_runner import SingBoxRunner
    from cores.xray_runner import XrayRunner
    from models.schemas import CoreEngine, TransportLayer, TriageClass
    from parsers.extra_protocols import is_record_strict_secure
    from parsers.registry import parse_uri
    from parsers.validators import ValidationError
    from scanner.ip_prober import IpProber
    from utils.port_pool import PortPool

    cfg, up_cfg = server._build_app_config(settings)
    try:
        rec, ob = parse_uri(raw_uri, json_filename="arena", enable_dual_core=cfg.enable_dual_core)
    except ValidationError as exc:
        return {"ok": False, "alive": False, "uri": raw_uri, "error": f"{exc.category}: {exc.message}"}

    sec_ok, sec_reason = is_record_strict_secure(rec)
    runner = XrayRunner(cfg) if rec.core_engine == CoreEngine.XRAY else SingBoxRunner(cfg)
    if not runner.is_available():
        return {
            "ok": True,
            "alive": False,
            "uri": raw_uri,
            "protocol": rec.protocol,
            "remark": rec.remark,
            "server": f"{rec.server_host}:{rec.server_port}",
            "security_ok": sec_ok,
            "security_reason": sec_reason,
            "error": f"هسته {rec.core_engine.value} نصب نیست",
        }

    pool = PortPool(31200, 31900)
    handle = None
    lease_cm = pool.lease()
    port_lease = await lease_cm.__aenter__()
    pw = secrets.token_hex(6)
    try:
        has_udp = rec.transport_layer == TransportLayer.UDP
        handle = await runner.start_batch(
            [(rec, ob)], port_lease.port, pw, has_udp, upstream=up_cfg if settings.get("upstream_mode") == "only" else None
        )
        prober = IpProber(cfg)
        out = await prober.probe_proxy(
            port=handle.port, username=rec.outbound_tag, password=pw, record=rec, timeout_sec=timeout_sec
        )
        alive = out.triage == TriageClass.ALIVE
        res: dict[str, Any] = {
            "ok": True,
            "alive": alive,
            "uri": raw_uri,
            "protocol": rec.protocol,
            "remark": rec.remark or f"{rec.server_host}:{rec.server_port}",
            "server": f"{rec.server_host}:{rec.server_port}",
            "core": rec.core_engine.value,
            "ping_ms": round(float(out.ping_ms), 1) if (alive and out.ping_ms is not None) else None,
            "exit_ipv4": out.exit_ipv4 if alive else "",
            "country_code": out.country_code if alive else "",
            "security_ok": sec_ok,
            "security_reason": sec_reason,
            "speed_kbps": None,
            "jitter_ms": None,
            "stability_score": None,
            "unlocks": [],
            "error": "" if alive else (out.error_message or out.triage.value),
        }
        if alive and run_benchmark:
            spd, _up_ok, jit, stab = await prober.probe_serial_benchmark(
                port=handle.port,
                username=rec.outbound_tag,
                password=pw,
                download_bytes=262_144,
                timeout_sec=max(6.0, timeout_sec),
                test_upload=False,
                stability_rounds=3,
            )
            res["speed_kbps"] = round(float(spd), 1) if spd is not None else None
            res["jitter_ms"] = round(float(jit), 1) if jit is not None else None
            res["stability_score"] = int(stab) if stab is not None else None
        if alive and site_targets:
            res["unlocks"] = await prober.probe_site_unlocks(
                port=handle.port,
                username=rec.outbound_tag,
                password=pw,
                targets=site_targets,
                timeout_sec=min(5.0, timeout_sec),
            )
        return res
    except Exception as exc:
        return {
            "ok": True,
            "alive": False,
            "uri": raw_uri,
            "protocol": rec.protocol,
            "remark": rec.remark,
            "server": f"{rec.server_host}:{rec.server_port}",
            "security_ok": sec_ok,
            "error": str(exc)[:160],
        }
    finally:
        try:
            if handle is not None:
                await runner.stop_instance(handle)
        finally:
            await lease_cm.__aexit__(None, None, None)


async def handle_v108_routes(
    server: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    from web_server import _parse_json_dict, _safe_float, _safe_int

    if path not in V108_EXACT_ROUTES:
        return False

    settings = await server._load_settings()
    out_dir = server._resolve_output_dir(settings)
    raw_db = str(settings.get("db_path") or "").strip()
    db_path = server._resolve_path(raw_db) if raw_db else (out_dir / "proxy_scanner.db")

    # =========================================================================
    # A. Comprehensive Iran Bypass (.dat Builder + Crawler + Smart Device Scan)
    # =========================================================================
    if method == "GET" and path == "/api/iran-bypass/state":
        data = await asyncio.to_thread(get_iran_bypass_overview, out_dir)
        await server._send_json(writer, data)
        return True

    if method == "POST" and path == "/api/iran-bypass/scan-device":
        payload = _parse_json_dict(body)
        plat_ov = str(payload.get("platform") or "auto")
        sim_pkgs = payload.get("packages") if isinstance(payload.get("packages"), list) else None
        sim_win = payload.get("windows_entries") if isinstance(payload.get("windows_entries"), list) else None
        res = await asyncio.to_thread(
            scan_installed_iranian_apps,
            platform_override=plat_ov,
            simulated_packages=sim_pkgs,
            simulated_windows_entries=sim_win,
        )
        store = load_bypass_store(out_dir)
        # ادغام هوشمند با لیست قبلی کشف‌شده (حفظ وضعیت enabled کاربر)
        prev_by_key = {
            (str(d.get("platform", "")), str(d.get("identifier", "")).lower()): d
            for d in store.get("detected_apps", [])
            if isinstance(d, dict)
        }
        merged_apps: list[dict[str, Any]] = []
        seen_k: set[tuple[str, str]] = set()
        for app in res["detected_apps"]:
            k = (str(app["platform"]), str(app["identifier"]).lower())
            if k in prev_by_key:
                app["enabled"] = bool(prev_by_key[k].get("enabled", True))
            merged_apps.append(app)
            seen_k.add(k)
        for k, old_app in prev_by_key.items():
            if k not in seen_k:
                merged_apps.append(old_app)
        store["detected_apps"] = merged_apps
        store["last_device_scan_at"] = res["scanned_at"]
        save_bypass_store(out_dir, store)
        server._bus.emit(
            "log",
            level="ok",
            message=f"📱💻 اسکن هوشمند دستگاه ({res['platform']}): {res['detected_count']} برنامه ایرانی شناسایی شد",
        )
        await server._send_json(writer, {"ok": True, **res, "store": store})
        return True

    if method == "POST" and path == "/api/iran-bypass/crawl":
        payload = _parse_json_dict(body)
        store = load_bypass_store(out_dir)
        custom_urls = payload.get("custom_urls") if isinstance(payload.get("custom_urls"), list) else store.get("custom_crawl_urls", [])
        use_up = bool(payload.get("use_upstream", True))
        up_str = str(payload.get("upstream") or settings.get("upstream") or "").strip() if use_up else ""
        up_obj = None
        if up_str:
            try:
                up_obj = parse_upstream_url(up_str)
            except Exception:
                up_obj = None
        discover_gh = bool(payload.get("discover_github_repos", True))
        verify_persian = bool(payload.get("verify_direct_persian", True))
        raw_cands = payload.get("candidate_domains")
        cand_list = (
            [str(x).strip() for x in raw_cands if str(x).strip()]
            if isinstance(raw_cands, list)
            else ([ln.strip() for ln in str(raw_cands).splitlines() if ln.strip()] if isinstance(raw_cands, str) and raw_cands.strip() else None)
        )
        gh_tok = str(settings.get("github_token") or "").strip()
        res = await crawl_iran_bypass_sources(
            output_dir=out_dir,
            custom_urls=custom_urls,
            upstream=up_obj,
            timeout_sec=_safe_float(payload.get("timeout"), 12.0, min_val=3.0, max_val=30.0),
            discover_github_repos=discover_gh,
            github_token=gh_tok,
            verify_direct_persian=verify_persian,
            candidate_domains=cand_list,
            max_verify=_safe_int(payload.get("max_verify"), 20, min_val=1, max_val=80),
        )
        server._bus.emit(
            "log",
            level="ok" if res["sources_ok"] > 0 else "warn",
            message=(
                f"🕷️ خزش حرفه‌ای بایپس ایران: {res['sources_ok']}/{res['sources_total']} منبع موفق "
                f"(+{res.get('github_discovered_count', 0)} مخزن گیت‌هاب) · {res['crawled_domains_total']} دامنه · "
                f"{res['crawled_cidrs_total']} CIDR · {res.get('filtered_out_count', 0)} مورد فیلترشده حذف شد"
            ),
        )
        await server._send_json(writer, {**res, "overview": get_iran_bypass_overview(out_dir)})
        return True

    if method == "POST" and path == "/api/iran-bypass/verify-candidates":
        payload = _parse_json_dict(body)
        raw_t = payload.get("targets") or payload.get("domains") or ""
        if isinstance(raw_t, list):
            targets = [str(x).strip() for x in raw_t if str(x).strip()]
        else:
            targets = [x.strip() for x in str(raw_t).replace(",", "\n").splitlines() if x.strip()]
        if not targets:
            await server._send_json(writer, {"ok": False, "error": "حداقل یک دامنه یا آی‌پی برای بررسی وارد کنید"}, status=400)
            return True
        res = await verify_candidates_for_iran_bypass(
            targets[:60],
            output_dir=out_dir,
            timeout_sec=_safe_float(payload.get("timeout"), 4.5, min_val=1.5, max_val=12.0),
            save_to_store=bool(payload.get("save", True)),
        )
        server._bus.emit(
            "log",
            level="ok",
            message=(
                f"🔎 راستی‌آزمایی مستقیم فارسی/IP ایران: {res['approved_count']}/{res['tested_count']} مجاز به بایپس · "
                f"{res['rejected_filtered_count']} سایت فیلترشده مسدود از بایپس"
            ),
        )
        await server._send_json(writer, {**res, "overview": get_iran_bypass_overview(out_dir)})
        return True

    if method == "POST" and path == "/api/iran-bypass/custom":
        payload = _parse_json_dict(body)
        store = load_bypass_store(out_dir)
        for lk in (
            "manual_domains",
            "manual_cidrs",
            "manual_android_packages",
            "manual_windows_processes",
            "excluded_domains",
            "custom_crawl_urls",
        ):
            if lk in payload:
                val = payload[lk]
                if isinstance(val, str):
                    store[lk] = [ln.strip() for ln in val.splitlines() if ln.strip()]
                elif isinstance(val, list):
                    store[lk] = [str(x).strip() for x in val if str(x).strip()]
        if isinstance(payload.get("detected_apps"), list):
            store["detected_apps"] = payload["detected_apps"]
        saved = save_bypass_store(out_dir, store)
        await server._send_json(writer, {"ok": True, "store": saved, "overview": get_iran_bypass_overview(out_dir)})
        return True

    if method == "POST" and path == "/api/iran-bypass/build-dat":
        payload = _parse_json_dict(body)
        install_bin = bool(payload.get("install_to_bin", True))
        include_cat = bool(payload.get("include_catalog_apps", True))
        res = await asyncio.to_thread(
            build_iran_bypass_dat_bundle,
            out_dir,
            project_root=server._root,
            install_to_bin=install_bin,
            include_catalog_apps=include_cat,
        )
        server._bus.emit(
            "log",
            level="ok",
            message=(
                f"📦 فایل‌های geosite.dat ({res['ir_domains_total']} دامنه) و geoip.dat ({res['ir_cidrs_total']} CIDR) "
                f"+ {res['android_packages_total']} پکیج اندروید و {res['windows_processes_total']} برنامه ویندوز ساخته شدند"
            ),
        )
        await server._send_json(writer, res)
        return True

    # =========================================================================
    # B. Failure Autopsy, Run Diff & Visual Report Studio
    # =========================================================================
    if method == "GET" and path == "/api/analytics/failures":
        rid = _safe_int((query.get("run_id") or ["0"])[0], 0, min_val=0, max_val=10_000_000)
        res = await asyncio.to_thread(analyze_scan_failures, db_path, run_id=rid)
        await server._send_json(writer, res)
        return True

    if method == "GET" and path == "/api/analytics/run-diff":
        ra = _safe_int((query.get("run_a") or ["0"])[0], 0, min_val=0, max_val=10_000_000)
        rb = _safe_int((query.get("run_b") or ["0"])[0], 0, min_val=0, max_val=10_000_000)
        res = await asyncio.to_thread(compute_run_diff, db_path, run_a=ra, run_b=rb)
        await server._send_json(writer, res)
        return True

    if method == "POST" and path == "/api/reports/export":
        payload = _parse_json_dict(body)
        res = await asyncio.to_thread(
            generate_visual_report,
            db_path,
            run_id=_safe_int(payload.get("run_id"), 0, min_val=0, max_val=10_000_000),
            route=str(payload.get("route") or "all"),
            countries=str(payload.get("countries") or ""),
            protocols=str(payload.get("protocols") or ""),
            min_clean_score=_safe_int(payload.get("min_clean_score"), 0, min_val=0, max_val=100),
            max_ping_ms=_safe_float(payload.get("max_ping_ms"), 0.0, min_val=0.0, max_val=60000.0),
            clean_only=bool(payload.get("clean_only", False)),
            kyc_only=bool(payload.get("kyc_only", False)),
            unique_ip=bool(payload.get("unique_ip", False)),
            sort_by=str(payload.get("sort_by") or "ping"),
            limit=_safe_int(payload.get("limit"), 200, min_val=1, max_val=5000),
            fmt=str(payload.get("format") or "md"),
        )
        await server._send_json(writer, res, status=200 if res.get("ok") else 400)
        return True

    # =========================================================================
    # C. Pinned Gold Pool ("⭐ پراکسی‌های طلایی من")
    # =========================================================================
    if method == "GET" and path == "/api/gold-pool":
        items = await asyncio.to_thread(load_gold_pool, out_dir)
        await server._send_json(writer, {"ok": True, "items": items, "count": len(items)})
        return True

    if method == "POST" and path == "/api/gold-pool/add":
        payload = _parse_json_dict(body)
        try:
            items = await asyncio.to_thread(upsert_gold_node, out_dir, payload)
        except ValueError as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400)
            return True
        await server._send_json(writer, {"ok": True, "items": items, "count": len(items)})
        return True

    if method == "POST" and path == "/api/gold-pool/remove":
        payload = _parse_json_dict(body)
        nid = str(payload.get("id") or payload.get("uri") or "").strip()
        items = await asyncio.to_thread(remove_gold_node, out_dir, nid)
        await server._send_json(writer, {"ok": True, "items": items, "count": len(items)})
        return True

    if method == "POST" and path == "/api/gold-pool/test":
        payload = _parse_json_dict(body)
        items = await asyncio.to_thread(load_gold_pool, out_dir)
        if not items:
            await server._send_json(writer, {"ok": True, "items": [], "alive_count": 0, "tested": 0})
            return True
        from datetime import datetime, timezone
        now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        sem = asyncio.Semaphore(3)
        alive_cnt = 0

        async def _check_gold(it: dict[str, Any]) -> None:
            nonlocal alive_cnt
            async with sem:
                res = await _probe_single_uri_live(
                    server, str(it.get("uri") or ""), settings=settings, timeout_sec=_safe_float(payload.get("timeout"), 5.5, min_val=2.0, max_val=15.0)
                )
                it["last_checked_at"] = now_iso
                if res.get("alive"):
                    alive_cnt += 1
                    it["last_status"] = "alive"
                    it["ping_ms"] = res.get("ping_ms")
                    if res.get("exit_ipv4"):
                        it["exit_ipv4"] = res["exit_ipv4"]
                    if res.get("country_code"):
                        it["country_code"] = res["country_code"]
                else:
                    it["last_status"] = f"dead: {res.get('error') or 'timeout'}"

        await asyncio.gather(*(_check_gold(it) for it in items[:25]))
        await asyncio.to_thread(save_gold_pool, out_dir, items)
        server._bus.emit("log", level="ok", message=f"⭐ تست فوری طلایی‌ها: {alive_cnt}/{min(len(items), 25)} نود زنده")
        await server._send_json(writer, {"ok": True, "items": items, "alive_count": alive_cnt, "tested": min(len(items), 25)})
        return True

    # =========================================================================
    # D. Node VS Arena (Head-to-Head Comparison of 2..4 Nodes)
    # =========================================================================
    if method == "POST" and path == "/api/tools/node-arena":
        payload = _parse_json_dict(body)
        raw_uris = payload.get("uris")
        if not isinstance(raw_uris, list) or len(raw_uris) < 2:
            await server._send_json(writer, {"ok": False, "error": "حداقل ۲ لینک پراکسی برای رقابت وارد یا انتخاب کنید"}, status=400)
            return True
        uris = [str(u).strip() for u in raw_uris if str(u).strip()][:4]
        run_bench = bool(payload.get("benchmark", True))
        sites_raw = str(payload.get("sites") or "openai,claude,youtube").strip()
        sites = tuple(s.strip() for s in sites_raw.split(",") if s.strip()) if sites_raw else ()

        results: list[dict[str, Any]] = []
        for idx, u in enumerate(uris, start=1):
            r = await _probe_single_uri_live(
                server, u, settings=settings, timeout_sec=7.0, run_benchmark=run_bench, site_targets=sites
            )
            r["slot"] = idx
            # امتیاز کل ترکیبی برای انتخاب قهرمان
            score = 0.0
            if r.get("alive"):
                p = float(r.get("ping_ms") or 999)
                score += max(0.0, 40.0 - (p / 15.0))
                score += min(30.0, float(r.get("speed_kbps") or 0) / 40.0)
                score += (float(r.get("stability_score") or 50) * 0.2)
                score += min(10.0, len(r.get("unlocks") or []) * 3.5)
            r["arena_score"] = round(score, 1)
            results.append(r)

        alive_res = [r for r in results if r.get("alive")]
        champion = max(alive_res, key=lambda x: x["arena_score"]) if alive_res else None
        fastest_ping = min((r for r in alive_res if r.get("ping_ms") is not None), key=lambda x: x["ping_ms"], default=None)
        fastest_dl = max((r for r in alive_res if r.get("speed_kbps") is not None), key=lambda x: x["speed_kbps"], default=None)
        await server._send_json(
            writer,
            {
                "ok": True,
                "results": results,
                "champion_slot": champion["slot"] if champion else 0,
                "best_ping_slot": fastest_ping["slot"] if fastest_ping else 0,
                "best_speed_slot": fastest_dl["slot"] if fastest_dl else 0,
            },
        )
        return True

    # =========================================================================
    # E. Route Simulator + Visual Hop Flow & Live Client Connections
    # =========================================================================
    if method == "POST" and path == "/api/client/simulate-route":
        payload = _parse_json_dict(body)
        target = str(payload.get("target") or "").strip()
        cl_st = server._vpn_client.status() if hasattr(server, "_vpn_client") else {}
        eff_settings = dict(settings)
        if isinstance(payload.get("settings"), dict):
            eff_settings.update(payload["settings"])
        res = await asyncio.to_thread(
            simulate_client_route, target, settings=eff_settings, output_dir=out_dir, client_status=cl_st
        )
        await server._send_json(writer, res, status=200 if res.get("ok") else 400)
        return True

    if method == "GET" and path == "/api/client/connections":
        cl_st = server._vpn_client.status() if hasattr(server, "_vpn_client") else {}
        gw_st = server._gateway.status() if hasattr(server, "_gateway") and server._gateway is not None else {}
        hw_snap = {}
        try:
            if hasattr(server, "_hw_monitor"):
                hw_snap = server._hw_monitor.latest_snapshot()
        except Exception:
            pass
        await server._send_json(
            writer,
            {
                "ok": True,
                "client": cl_st,
                "gateway": {
                    "running": bool(gw_st.get("running", False)),
                    "total_requests": int(gw_st.get("total_requests", 0) or 0),
                    "direct_requests": int(gw_st.get("direct_requests", 0) or 0),
                    "ai_requests": int(gw_st.get("ai_requests", 0) or 0),
                    "kyc_requests": int(gw_st.get("kyc_requests", 0) or 0),
                    "active_node": gw_st.get("active_node") or "",
                },
                "net_rx_kbps": hw_snap.get("net_rx_kbps", 0),
                "net_tx_kbps": hw_snap.get("net_tx_kbps", 0),
                "session_rx_mb": hw_snap.get("net_session_rx_mb", 0),
                "session_tx_mb": hw_snap.get("net_session_tx_mb", 0),
            },
        )
        return True

    # =========================================================================
    # F. Cache & Storage Maintenance Manager
    # =========================================================================
    if method == "GET" and path == "/api/storage/stats":
        res = await asyncio.to_thread(get_storage_stats, out_dir, db_path)
        await server._send_json(writer, res)
        return True

    if method == "POST" and path == "/api/storage/maintain":
        payload = _parse_json_dict(body)
        action = str(payload.get("action") or "").strip()
        res = await asyncio.to_thread(run_storage_maintenance, out_dir, db_path, action)
        if res.get("ok"):
            server._bus.emit("log", level="ok", message=f"🧹 نگهداری حافظه/دیتابیس: {res.get('detail')}")
        await server._send_json(writer, res, status=200 if res.get("ok") else 400)
        return True

    # =========================================================================
    # G. Output Explorer & Full ZIP Download
    # =========================================================================
    if method == "GET" and path == "/api/files/explorer":
        res = await asyncio.to_thread(list_output_files, out_dir)
        await server._send_json(writer, res)
        return True

    if method == "GET" and path == "/api/files/preview":
        rel = (query.get("path") or [""])[0]
        fp = resolve_safe_output_file(out_dir, rel)
        if fp is None:
            await server._send_json(writer, {"ok": False, "error": "فایل یافت نشد یا مسیر نامعتبر است"}, status=404)
            return True
        raw_b = await asyncio.to_thread(lambda: fp.read_bytes()[:65536])
        await server._send_json(
            writer,
            {
                "ok": True,
                "path": rel,
                "name": fp.name,
                "size_bytes": fp.stat().st_size,
                "truncated": fp.stat().st_size > 65536,
                "content": raw_b.decode("utf-8", errors="replace"),
            },
        )
        return True

    if method == "GET" and path == "/api/files/raw":
        rel = (query.get("path") or [""])[0]
        fp = resolve_safe_output_file(out_dir, rel)
        if fp is None:
            await server._send_json(writer, {"ok": False, "error": "فایل یافت نشد"}, status=404)
            return True
        raw_b = await asyncio.to_thread(fp.read_bytes)
        await server._send_response(
            writer,
            200,
            "OK",
            raw_b,
            content_type="application/octet-stream",
            extra_headers={"Content-Disposition": f'attachment; filename="{fp.name}"'},
        )
        return True

    if method == "GET" and path == "/api/files/export-zip":
        zbytes = await asyncio.to_thread(build_all_outputs_zip_bytes, out_dir)
        await server._send_response(
            writer,
            200,
            "OK",
            zbytes,
            content_type="application/zip",
            extra_headers={"Content-Disposition": 'attachment; filename="xray_engine_outputs_all.zip"'},
        )
        return True

    # =========================================================================
    # H. Settings Backup, Restore & Diff vs Defaults
    # =========================================================================
    if method == "GET" and path == "/api/backup/export":
        bk = await asyncio.to_thread(
            build_full_backup_payload,
            settings_store=server._store,
            output_dir=out_dir,
            secret_keys=set(SECRET_SETTING_KEYS),
        )
        if (query.get("download") or ["0"])[0] == "1":
            raw_b = orjson.dumps(bk, option=orjson.OPT_INDENT_2)
            await server._send_response(
                writer,
                200,
                "OK",
                raw_b,
                content_type="application/json; charset=utf-8",
                extra_headers={"Content-Disposition": 'attachment; filename="xray_engine_backup.json"'},
            )
            return True
        await server._send_json(writer, {"ok": True, "backup": bk})
        return True

    if method == "POST" and path == "/api/backup/import":
        payload = _parse_json_dict(body)
        bk_obj = payload.get("backup") if isinstance(payload.get("backup"), dict) else payload
        res = await asyncio.to_thread(
            restore_full_backup_payload,
            bk_obj,
            settings_store=server._store,
            output_dir=out_dir,
            secret_keys=set(SECRET_SETTING_KEYS),
        )
        if res.get("ok"):
            server._bus.emit("log", level="ok", message=f"♻️ بازیابی بکاپ انجام شد: {', '.join(res.get('restored', []))}")
        await server._send_json(writer, res, status=200 if res.get("ok") else 400)
        return True

    if method == "GET" and path == "/api/backup/diff":
        cur = await server._load_settings()
        defs = server._store.default_settings()
        diffs = diff_settings_vs_defaults(cur, defs, set(SECRET_SETTING_KEYS))
        await server._send_json(writer, {"ok": True, "count": len(diffs), "diffs": diffs})
        return True

    return False
