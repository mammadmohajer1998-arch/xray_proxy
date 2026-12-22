"""Local Gateway, Autopilot Daemon, Custom Sub Hub & Ecosystem Studios routes.

Extracted from web_server.py with zero production asserts.
"""
from __future__ import annotations

import asyncio
from typing import Any

from utils.autopilot import AutoPilotConfig
from utils.notifier import build_summary_from_output_dir, publish_all_channels
from utils.sub_composer import CustomSubProfile, render_custom_subscription
from utils.upstream import parse_upstream_url
from utils.web_security import prepare_web_settings_update, sanitize_settings_for_browser
from web_routes.http_helpers import (
    _parse_json_dict,
    _safe_float,
    _safe_int,
    _settings_to_cli_namespace,
)


async def handle_gateway_and_tools_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if method == "GET" and path == "/api/gateway/status":
        st_gw = srv._gateway.status() if srv._gateway is not None else {"running": False, "listen": "", "port": 10888, "node_count": 0, "active_node": None, "total_requests": 0, "total_failovers": 0}
        await srv._send_json(writer, {"ok": True, "gateway": st_gw})
        return True

    if method == "POST" and path == "/api/gateway/start":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        gw_port = _safe_int(payload.get("port") or settings.get("gateway_port"), 10888, min_val=1024, max_val=65535, name="port")
        gw_strategy = str(payload.get("strategy") or settings.get("gateway_strategy") or "lowest-ping").strip().lower()
        cfg_gw, _ = srv._build_app_config(settings)
        from storage.sqlite_manager import SQLiteManager
        from utils.local_gateway import LocalRotatingGateway
        recs_gw = []
        if cfg_gw.db_path.is_file():
            db_gw = SQLiteManager(cfg_gw)
            await db_gw.initialize()
            try:
                if db_gw._conn is not None:
                    row_r = await (await db_gw._conn.execute("SELECT MAX(run_id) FROM healthy_proxies")).fetchone()
                    if row_r and row_r[0]:
                        recs_gw = await db_gw.load_healthy_records_for_run(int(row_r[0]))
            finally:
                await db_gw.close()
        if not recs_gw:
            await srv._send_json(writer, {"ok": False, "error": "هیچ پراکسی سالمی در دیتابیس یافت نشد؛ ابتدا یک اسکن انجام دهید."}, status=400, reason="Bad Request")
            return True
        if srv._gateway is not None:
            await srv._gateway.stop()
        srv._gateway = LocalRotatingGateway(cfg_gw, host="127.0.0.1", port=gw_port, strategy=gw_strategy, routing=srv._build_gateway_routing(settings))
        try:
            st_gw = await srv._gateway.start_from_healthy_records(recs_gw, max_nodes=_safe_int(payload.get("max_nodes"), 20, min_val=1, max_val=200, name="max_nodes"), strategy=gw_strategy)
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True
        await srv._send_json(writer, {"ok": True, "gateway": st_gw})
        return True

    if method == "POST" and path == "/api/gateway/stop":
        if srv._gateway is not None:
            await srv._gateway.stop()
        await srv._send_json(writer, {"ok": True, "gateway": {"running": False, "node_count": 0}})
        return True

    if method == "POST" and path == "/api/gateway/rotate":
        if srv._gateway is None or not srv._gateway.running:
            await srv._send_json(writer, {"ok": False, "error": "درگاه محلی فعال نیست"}, status=400, reason="Bad Request")
            return True
        await srv._send_json(writer, {"ok": True, "gateway": srv._gateway.rotate_now()})
        return True

    if method == "POST" and path == "/api/gateway/pin":
        payload = _parse_json_dict(body)
        pin_uri = str(payload.get("uri") or "").strip()
        pin_tag = str(payload.get("tag") or "").strip()
        if not pin_uri and not pin_tag:
            await srv._send_json(writer, {"ok": False, "error": "uri یا tag نود برای پین کردن الزامی است"}, status=400, reason="Bad Request")
            return True
        if srv._gateway is not None and srv._gateway.running:
            ok_pin, st_gw = srv._gateway.pin_node(uri=pin_uri, tag=pin_tag)
            if ok_pin:
                await srv._send_json(writer, {"ok": True, "gateway": st_gw})
                return True
        # اگر درگاه خاموش بود یا نود انتخابی داخل استخر فعلی نبود، برای همان URI یک درگاه تک‌نود پین‌شده بالا می‌آورد
        if pin_uri:
            settings = await srv._load_settings()
            gw_port = _safe_int(payload.get("port") or settings.get("gateway_port"), 10888, min_val=1024, max_val=65535, name="port")
            cfg_gw, _ = srv._build_app_config(settings)
            from models.schemas import HealthyProxyRecord
            from parsers.registry import parse_uri
            from utils.local_gateway import LocalRotatingGateway
            try:
                rec_p, _ = parse_uri(pin_uri, json_filename="pin", enable_dual_core=cfg_gw.enable_dual_core)
            except Exception as exc:
                await srv._send_json(writer, {"ok": False, "error": f"لینک نامعتبر برای پین: {exc}"}, status=400, reason="Bad Request")
                return True
            if srv._gateway is not None:
                await srv._gateway.stop()
            srv._gateway = LocalRotatingGateway(cfg_gw, host="127.0.0.1", port=gw_port, strategy="lowest-ping", routing=srv._build_gateway_routing(settings))
            pin_rec = HealthyProxyRecord(
                canonical_hash=rec_p.canonical_hash,
                raw_uri=pin_uri,
                working_uri=pin_uri,
                protocol=rec_p.protocol,
                remark=rec_p.remark,
                server_host=rec_p.server_host,
                resolved_ip=rec_p.server_host,
                server_port=rec_p.server_port,
                transport=rec_p.transport,
                security=rec_p.security,
                allow_insecure=rec_p.allow_insecure,
                core_engine=rec_p.core_engine.value,
                json_filename="pin",
                outbound_tag=rec_p.outbound_tag,
                exit_ipv4=str(payload.get("exit_ipv4") or ""),
                country_code=str(payload.get("country_code") or ""),
                colo="",
                tcp_ms=None,
                ping_ms=_safe_float(payload.get("ping_ms"), 0.0, min_val=0.0, name="ping_ms"),
                warm_ping_ms=None,
                probe_source="pin",
                rescue_pass=0,
                clean_score=payload.get("clean_score"),
            )
            try:
                await srv._gateway.start_from_healthy_records([pin_rec], max_nodes=1, strategy="lowest-ping")
                _, st_gw = srv._gateway.pin_node(uri=pin_uri)
            except Exception as exc:
                await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
                return True
            await srv._send_json(writer, {"ok": True, "gateway": st_gw})
            return True
        await srv._send_json(writer, {"ok": False, "error": "نود مورد نظر در درگاه یافت نشد"}, status=404, reason="Not Found")
        return True

    if method == "POST" and path == "/api/gateway/unpin":
        if srv._gateway is None or not srv._gateway.running:
            await srv._send_json(writer, {"ok": True, "gateway": {"running": False, "pinned_node": None}})
            return True
        await srv._send_json(writer, {"ok": True, "gateway": srv._gateway.unpin_node()})
        return True

    if method == "POST" and path == "/api/mtproto/check":
        payload = _parse_json_dict(body)
        raw_txt = str(payload.get("text") or "")
        from utils.mtproto_checker import check_mtproto_batch
        res_list = await check_mtproto_batch(raw_txt, concurrency=30, timeout_sec=_safe_float(payload.get("timeout"), 4.0, min_val=1.0, max_val=20.0, name="timeout"))
        await srv._send_json(
            writer,
            {
                "ok": True,
                "total": len(res_list),
                "alive": sum(1 for r in res_list if r.alive),
                "items": [r.to_dict() for r in res_list],
            },
        )
        return True

    if method == "POST" and path == "/api/gateway/strategy":
        payload = _parse_json_dict(body)
        strat = str(payload.get("strategy") or "lowest-ping").strip().lower()
        from utils.local_gateway import VALID_GATEWAY_STRATEGIES
        if strat not in VALID_GATEWAY_STRATEGIES:
            await srv._send_json(writer, {"ok": False, "error": f"استراتژی نامعتبر: {strat}"}, status=400, reason="Bad Request")
            return True
        await asyncio.to_thread(srv._store.save, {"gateway_strategy": strat}, sync_dotenv=False)
        if srv._gateway is not None and srv._gateway.running:
            st_gw = srv._gateway.set_strategy(strat)
        else:
            st_gw = {"running": False, "strategy": strat, "node_count": 0}
        await srv._send_json(writer, {"ok": True, "gateway": st_gw})
        return True

    if method == "POST" and path == "/api/dpi-grid-scan":
        if srv._scan_task is not None and not srv._scan_task.done():
            await srv._send_json(writer, {"ok": False, "error": "امکان اسکن گرید حین اجرای اسکن اصلی نیست"}, status=409, reason="Conflict")
            return True
        payload = _parse_json_dict(body)
        force_ref = bool(payload.get("force_refresh", False))
        isp_key = str(payload.get("isp_key") or "default_isp").strip() or "default_isp"
        settings = await srv._load_settings()
        cfg_g, _ = srv._build_app_config(settings)
        from storage.sqlite_manager import SQLiteManager
        from utils.isp_tuner import run_fragment_grid_scan
        from utils.port_pool import PortPool
        db_g = SQLiteManager(cfg_g)
        await db_g.initialize()
        try:
            pp = PortPool(cfg_g.core_port_range_start, cfg_g.core_port_range_end)
            rep = await run_fragment_grid_scan(cfg_g, pp, db=db_g, isp_key=isp_key, force_refresh=force_ref)
        finally:
            await db_g.close()
        await srv._send_json(writer, {"ok": True, "grid": rep.to_dict()})
        return True

    if method == "POST" and path == "/api/quick-test":
        payload = _parse_json_dict(body)
        raw_uri = str(payload.get("uri") or "").strip()
        if not raw_uri:
            await srv._send_json(writer, {"ok": False, "error": "لینک پراکسی خالی است"}, status=400, reason="Bad Request")
            return True
        settings = await srv._load_settings()
        cfg_q, up_q = srv._build_app_config(settings)
        from parsers.extra_protocols import is_record_strict_secure
        from parsers.registry import parse_uri
        from parsers.validators import ValidationError
        try:
            rec, ob = parse_uri(raw_uri, json_filename="quick", enable_dual_core=cfg_q.enable_dual_core)
        except ValidationError as exc:
            await srv._send_json(writer, {"ok": False, "parsed": False, "error_category": exc.category, "error": exc.message}, status=400, reason="Bad Request")
            return True
        sec_ok, sec_reason = is_record_strict_secure(rec)
        result: dict[str, Any] = {
            "ok": True,
            "parsed": True,
            "protocol": rec.protocol,
            "server": f"{rec.server_host}:{rec.server_port}",
            "transport": rec.transport,
            "security": rec.security,
            "core_engine": rec.core_engine.value,
            "strict_secure": sec_ok,
            "strict_security_reason": sec_reason,
            "live_tested": False,
            "alive": None,
            "ping_ms": None,
            "exit_ipv4": "",
            "country_code": "",
            "udp_ok": None,
            "nat_type": "",
            "site_unlocks": [],
            "error": "",
        }
        if bool(payload.get("live", True)):
            from cores.singbox_runner import SingBoxRunner
            from cores.xray_runner import XrayRunner
            from models.schemas import CoreEngine, TriageClass
            from scanner.ip_prober import IpProber
            from utils.port_pool import PortPool
            import secrets as _sec

            runner = SingBoxRunner(cfg_q) if rec.core_engine == CoreEngine.SINGBOX else XrayRunner(cfg_q)
            if runner.is_available():
                pp = PortPool(cfg_q.core_port_range_start, cfg_q.core_port_range_end)
                do_udp = bool(payload.get("udp_nat", False))
                sites_raw = str(payload.get("site_check") or "").strip()
                site_targets = tuple(s.strip() for s in sites_raw.split(",") if s.strip())
                h_cm = pp.lease()
                h_lease = await h_cm.__aenter__()
                s_cm = pp.lease() if do_udp else None
                s_lease = await s_cm.__aenter__() if s_cm is not None else None
                handle = None
                try:
                    pw = _sec.token_hex(6)
                    use_up = up_q if bool(payload.get("use_upstream", False)) else None
                    handle = await runner.start_batch(
                        [(rec, ob)], h_lease.port, pw, True, upstream=use_up,
                        socks_port=(s_lease.port if s_lease is not None else None),
                    )
                    prober = IpProber(cfg_q)
                    out = await prober.probe_proxy(
                        port=handle.port, username=rec.outbound_tag, password=pw,
                        record=rec, timeout_sec=6.0, is_chained=(use_up is not None),
                    )
                    result["live_tested"] = True
                    if out.triage == TriageClass.ALIVE:
                        result["alive"] = True
                        result["ping_ms"] = out.ping_ms
                        result["exit_ipv4"] = out.exit_ipv4
                        result["country_code"] = out.country_code
                        if site_targets:
                            result["site_unlocks"] = await prober.probe_site_unlocks(
                                port=handle.port, username=rec.outbound_tag, password=pw,
                                targets=site_targets, timeout_sec=5.0,
                            )
                        if do_udp and s_lease is not None:
                            u_ok, n_type = await prober.probe_udp_nat(
                                socks_port=s_lease.port, username=rec.outbound_tag, password=pw, timeout_sec=4.0
                            )
                            result["udp_ok"] = u_ok
                            result["nat_type"] = n_type
                        if bool(payload.get("kyc_audit", False)) and out.exit_ipv4:
                            from scanner.kyc_auditor import audit_ip_for_kyc_free, run_proxy_tunnel_kyc_checks
                            from storage.sqlite_manager import SQLiteManager
                            tun_res = await run_proxy_tunnel_kyc_checks(
                                prober,
                                port=handle.port,
                                username=rec.outbound_tag,
                                password=pw,
                                expected_ip=out.exit_ipv4,
                                timeout_sec=5.0,
                                sticky_rounds=3,
                                sticky_gap_sec=0.45,
                            )
                            db_qk = SQLiteManager(cfg_q)
                            await db_qk.initialize()
                            try:
                                k_rep = await audit_ip_for_kyc_free(
                                    out.exit_ipv4,
                                    config=cfg_q,
                                    cf_country=out.country_code,
                                    upstream=use_up,
                                    tunnel_result=tun_res,
                                    db=db_qk,
                                )
                            finally:
                                await db_qk.close()
                            result["kyc_audit"] = k_rep.to_dict()
                    else:
                        result["alive"] = False
                        result["error"] = out.error_message or out.triage.value
                except Exception as q_exc:
                    result["live_tested"] = True
                    result["alive"] = False
                    result["error"] = str(q_exc)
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
                        try:
                            if s_cm is not None:
                                await s_cm.__aexit__(None, None, None)
                        finally:
                            await h_cm.__aexit__(None, None, None)
            else:
                result["error"] = f"باینری هسته {rec.core_engine.value} یافت نشد (فقط اعتبارسنجی نحوی انجام شد)"
        await srv._send_json(writer, result)
        return True

    if method == "POST" and path == "/api/kyc-audit":
        payload = _parse_json_dict(body)
        target_ip = str(payload.get("ip") or "").strip()
        if not target_ip:
            await srv._send_json(writer, {"ok": False, "error": "آدرس IP خالی است"}, status=400, reason="Bad Request")
            return True
        from utils.net_socket import extract_valid_ipv4
        valid_ip = extract_valid_ipv4(target_ip)
        if not valid_ip:
            await srv._send_json(writer, {"ok": False, "error": f"IPv4 عمومی معتبر نیست: {target_ip}"}, status=400, reason="Bad Request")
            return True
        settings = await srv._load_settings()
        cfg_k, up_k = srv._build_app_config(settings)
        use_up = up_k if bool(payload.get("use_upstream", False)) else None
        from scanner.kyc_auditor import audit_ip_for_kyc_free
        from storage.sqlite_manager import SQLiteManager
        db_k = SQLiteManager(cfg_k)
        await db_k.initialize()
        try:
            rep = await audit_ip_for_kyc_free(
                valid_ip,
                config=cfg_k,
                cf_country=str(payload.get("cf_country") or "").strip(),
                upstream=use_up,
                db=db_k,
            )
        finally:
            await db_k.close()
        await srv._send_json(writer, {"ok": True, "audit": rep.to_dict()})
        return True

    return False


async def handle_autopilot_and_hub_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if method == "GET" and path == "/api/autopilot/status":
        await srv._send_json(writer, {"ok": True, "autopilot": srv._autopilot.status()})
        return True

    if method == "POST" and path == "/api/autopilot/start":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        clean_upd = prepare_web_settings_update(payload, cur_s)
        saved = await asyncio.to_thread(srv._store.save, clean_upd) if clean_upd else cur_s
        ap_cfg = AutoPilotConfig.from_settings(saved)
        run_now = bool(payload.get("run_immediately", False))
        st_ap = await srv._autopilot.start(ap_cfg, run_immediately=run_now)
        srv._bus.emit("log", level="ok", message=f"اتوپایلوت ۲۴/۷ فعال شد (حالت={ap_cfg.mode} | هر {ap_cfg.interval_minutes} دقیقه)")
        await srv._send_json(writer, {"ok": True, "autopilot": st_ap})
        return True

    if method == "POST" and path == "/api/autopilot/stop":
        st_ap = await srv._autopilot.stop()
        srv._bus.emit("log", level="info", message="اتوپایلوت ۲۴/۷ متوقف شد.")
        await srv._send_json(writer, {"ok": True, "autopilot": st_ap})
        return True

    if method == "POST" and path == "/api/autopilot/run-now":
        if srv._autopilot.running_cycle:
            await srv._send_json(writer, {"ok": False, "error": "یک چرخه اتوپایلوت هم‌اکنون در حال اجرا است"}, status=409, reason="Conflict")
            return True
        payload = _parse_json_dict(body)
        mode_ov = str(payload.get("mode") or "").strip().lower() or None if isinstance(payload, dict) else None
        if isinstance(payload, dict) and payload:
            cur_s = await srv._load_settings()
            clean_upd = prepare_web_settings_update(payload, cur_s)
            if clean_upd:
                saved = await asyncio.to_thread(srv._store.save, clean_upd)
                srv._autopilot._config = AutoPilotConfig.from_settings(saved)
        srv._spawn_bg_task(srv._autopilot.run_single_cycle(mode_override=mode_ov))
        await srv._send_json(writer, {"ok": True, "message": "cycle_started", "autopilot": srv._autopilot.status()})
        return True

    if method == "POST" and path == "/api/recheck-healthy":
        if srv._scan_task is not None and not srv._scan_task.done():
            await srv._send_json(writer, {"ok": False, "error": "امکان بازتست سریع حین اجرای اسکن اصلی نیست"}, status=409, reason="Conflict")
            return True
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        max_n = _safe_int((payload.get("max_nodes") if isinstance(payload, dict) else None) or settings.get("recheck_max_nodes"), 500, min_val=10, max_val=2000, name="max_nodes")
        ns = _settings_to_cli_namespace(settings, srv._root)
        import main as main_mod
        from utils.keepalive_recheck import run_keepalive_recheck
        cfg_r, up_r = main_mod._build_config(ns)
        try:
            rep = await run_keepalive_recheck(cfg_r, max_nodes=max(10, min(2000, max_n)), upstream=up_r)
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True
        srv._bus.emit(
            "log",
            level="ok",
            message=f"بازتست سریع Keep-Alive در {rep.elapsed_sec:.1f}s: زنده={rep.alive_count}/{rep.total_candidates} | تمیز={rep.clean_alive_count} | Bank-Ready={rep.kyc_alive_count}",
        )
        await srv._send_json(writer, {"ok": True, "recheck": rep.to_dict()})
        return True

    if method == "POST" and path == "/api/publish/test":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        if isinstance(payload, dict) and payload:
            clean_upd = prepare_web_settings_update(payload, cur_s)
            if clean_upd:
                cur_s = await asyncio.to_thread(srv._store.save, clean_upd)
        out_dir = srv._resolve_output_dir(cur_s)
        up_raw = str(cur_s.get("upstream") or "").strip()
        try:
            up_obj = parse_upstream_url(up_raw) if up_raw else None
        except ValueError:
            up_obj = None
        summary = build_summary_from_output_dir(out_dir, mode="test", extra_note="ارسال دستی / تست انتشار از داشبورد وب")
        pub_res = await publish_all_channels(settings=cur_s, output_dir=out_dir, summary=summary, upstream=up_obj)
        new_gid = str(pub_res.get("new_gist_id") or "").strip()
        if new_gid and new_gid != str(cur_s.get("github_gist_id") or "").strip():
            cur_s = await asyncio.to_thread(srv._store.save, {"github_gist_id": new_gid})
        _, secrets_meta = sanitize_settings_for_browser(cur_s)
        await srv._send_json(writer, {"ok": True, "publish": pub_res, "secrets_meta": secrets_meta})
        return True

    if method == "GET" and path == "/api/custom-subs":
        profs = await asyncio.to_thread(srv._custom_subs.list_profiles)
        await srv._send_json(writer, {"ok": True, "profiles": [p.to_dict() for p in profs]})
        return True

    if method == "POST" and path == "/api/custom-subs/save":
        payload = _parse_json_dict(body, strict_object=True)
        try:
            saved_p = await asyncio.to_thread(srv._custom_subs.upsert_profile, payload)
        except ValueError as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        all_p = await asyncio.to_thread(srv._custom_subs.list_profiles)
        await srv._send_json(writer, {"ok": True, "profile": saved_p.to_dict(), "profiles": [p.to_dict() for p in all_p]})
        return True

    if method == "POST" and path == "/api/custom-subs/delete":
        payload = _parse_json_dict(body)
        slug = str(payload.get("slug") or "").strip() if isinstance(payload, dict) else ""
        deleted = await asyncio.to_thread(srv._custom_subs.delete_profile, slug)
        all_p = await asyncio.to_thread(srv._custom_subs.list_profiles)
        await srv._send_json(writer, {"ok": True, "deleted": deleted, "profiles": [p.to_dict() for p in all_p]})
        return True

    if method == "POST" and path == "/api/custom-subs/preview":
        payload = _parse_json_dict(body, strict_object=True)
        try:
            tmp_prof = CustomSubProfile.from_dict(payload)
        except ValueError as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        settings = await srv._load_settings()
        pool_recs = await srv._load_healthy_pool_for_composer(settings)
        payload_b, c_mime, matched_cnt, preview_items = await asyncio.to_thread(render_custom_subscription, pool_recs, tmp_prof)
        await srv._send_json(
            writer,
            {
                "ok": True,
                "pool_total": len(pool_recs),
                "matched_count": matched_cnt,
                "content_type": c_mime,
                "size_bytes": len(payload_b),
                "preview_text": payload_b[:3500].decode("utf-8", errors="replace"),
                "items": preview_items,
            },
        )
        return True

    if method == "GET" and path == "/api/gateway/rules":
        settings = await srv._load_settings()
        rcfg = srv._gateway.routing if (srv._gateway is not None and srv._gateway.running) else srv._build_gateway_routing(settings)
        await srv._send_json(writer, {"ok": True, "routing": rcfg.to_dict()})
        return True

    if method == "POST" and path == "/api/gateway/rules":
        payload = _parse_json_dict(body)
        patch: dict[str, Any] = {}
        if "enable_split_routing" in payload:
            patch["gateway_split_routing"] = bool(payload["enable_split_routing"])
        if "bypass_iran_direct" in payload:
            patch["gateway_bypass_iran"] = bool(payload["bypass_iran_direct"])
        if "watchdog_interval_sec" in payload:
            patch["gateway_watchdog_sec"] = _safe_int(payload.get("watchdog_interval_sec"), 0, min_val=0, max_val=3600, name="watchdog_interval_sec")
        if "custom_rules" in payload:
            if isinstance(payload["custom_rules"], str):
                patch["gateway_custom_rules"] = payload["custom_rules"]
            elif isinstance(payload["custom_rules"], list):
                patch["gateway_custom_rules"] = "\n".join(
                    f"{r.get('domain')}={r.get('action')}" for r in payload["custom_rules"] if isinstance(r, dict) and r.get("domain") and r.get("action")
                )
        saved = await asyncio.to_thread(srv._store.save, patch, sync_dotenv=False) if patch else await srv._load_settings()
        rcfg = srv._build_gateway_routing(saved)
        gw_st = srv._gateway.set_routing(rcfg) if (srv._gateway is not None and srv._gateway.running) else {"running": False, "routing": rcfg.to_dict()}
        await srv._send_json(writer, {"ok": True, "routing": rcfg.to_dict(), "gateway": gw_st})
        return True

    if method == "POST" and path == "/api/gateway/watchdog-now":
        if srv._gateway is None or not srv._gateway.running:
            await srv._send_json(writer, {"ok": False, "error": "درگاه محلی فعال نیست"}, status=400, reason="Bad Request")
            return True
        wd_res = await srv._gateway.run_watchdog_probe_once()
        await srv._send_json(writer, {"ok": True, "watchdog": wd_res, "gateway": srv._gateway.status()})
        return True

    return False


async def handle_ecosystem_studios_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیرهای استودیوهای خلاقانه v71: اسکنر REALITY SNI، جراح کانفیگ + کلونر CDN، و امتیازدهی QoS / لودبالانسر خودترمیم."""
    if method == "POST" and path == "/api/tools/reality-scan":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        raw_targets = payload.get("targets")
        if isinstance(raw_targets, str) and not raw_targets.strip():
            raw_targets = None
        conc = _safe_int(payload.get("concurrency"), 16, min_val=1, max_val=32, name="concurrency")
        to_s = _safe_float(payload.get("timeout"), 4.0, min_val=1.0, max_val=12.0, name="timeout")
        from utils.reality_scanner import scan_reality_targets
        rep = await scan_reality_targets(raw_targets, concurrency=conc, timeout_sec=to_s, output_dir=out_dir)
        srv._bus.emit(
            "log",
            level="ok" if rep["suitable_count"] > 0 else "warn",
            message=f"اسکنر REALITY SNI ({rep['elapsed_sec']}s): مناسب={rep['suitable_count']}/{rep['tested']} (Ideal={rep['ideal_count']}) | بهترین={rep['best_sni'] or '-'} ({rep['best_latency_ms'] or '-'}ms)",
        )
        await srv._send_json(writer, {"ok": True, "reality": rep})
        return True

    if method == "POST" and path == "/api/tools/surgeon/inspect":
        payload = _parse_json_dict(body)
        raw_uri = str(payload.get("uri") or "").strip()
        from utils.config_surgeon import audit_proxy_uri
        rep = await asyncio.to_thread(audit_proxy_uri, raw_uri)
        if not rep.ok:
            await srv._send_json(writer, {"ok": False, "error": rep.error}, status=400, reason="Bad Request")
            return True
        await srv._send_json(writer, {"ok": True, "audit": rep.to_dict()})
        return True

    if method == "POST" and path == "/api/tools/surgeon/mutate":
        payload = _parse_json_dict(body)
        raw_uri = str(payload.get("uri") or "").strip()
        from utils.config_surgeon import mutate_proxy_uri
        p_ov = payload.get("port_override")
        port_i = int(p_ov) if (p_ov is not None and str(p_ov).strip().isdigit()) else None
        res = await asyncio.to_thread(
            mutate_proxy_uri,
            raw_uri,
            fingerprint=str(payload.get("fingerprint") or "").strip(),
            alpn=str(payload.get("alpn") or "").strip(),
            harden_tls=bool(payload.get("harden_tls", False)),
            sni_override=str(payload.get("sni_override") or "").strip(),
            host_override=str(payload.get("host_override") or "").strip(),
            address_override=str(payload.get("address_override") or "").strip(),
            port_override=port_i,
            remark_override=str(payload.get("remark_override") or "").strip(),
            enable_fragment_json=bool(payload.get("enable_fragment_json", False)),
            enable_mux_json=bool(payload.get("enable_mux_json", False)),
        )
        if not res.get("ok"):
            await srv._send_json(writer, {"ok": False, "error": res.get("error", "خطا در بهینه‌سازی لینک")}, status=400, reason="Bad Request")
            return True
        await srv._send_json(writer, res)
        return True

    if method == "POST" and path == "/api/tools/surgeon/clone-cdn":
        payload = _parse_json_dict(body)
        raw_uri = str(payload.get("uri") or "").strip()
        clean_ips = payload.get("clean_ips") or ""
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        if (isinstance(clean_ips, str) and not clean_ips.strip()) or (isinstance(clean_ips, list) and not clean_ips):
            for cand_f in (out_dir / "aether_clean_ips.txt", srv._root / str(settings.get("clean_cf_file") or "clean_cf_ips.txt")):
                if cand_f.is_file():
                    clean_ips = await asyncio.to_thread(cand_f.read_text, "utf-8", "replace")
                    if clean_ips.strip():
                        break
        from utils.config_surgeon import clone_with_clean_ips
        res = await asyncio.to_thread(
            clone_with_clean_ips,
            raw_uri,
            clean_ips,
            max_clones=_safe_int(payload.get("max_clones"), 20, min_val=1, max_val=100, name="max_clones"),
            remark_prefix=str(payload.get("remark_prefix") or "CF-Clean").strip() or "CF-Clean",
            fingerprint=str(payload.get("fingerprint") or "chrome").strip(),
            harden_tls=bool(payload.get("harden_tls", True)),
        )
        if not res.get("ok"):
            await srv._send_json(writer, {"ok": False, "error": res.get("error", "خطا در کلون CDN")}, status=400, reason="Bad Request")
            return True
        await srv._send_json(writer, res)
        return True

    if method == "GET" and path == "/api/tools/qos-matrix":
        settings = await srv._load_settings()
        pool_recs = await srv._load_healthy_pool_for_composer(settings)
        from utils.qos_balancer import rank_pool_by_qos
        ranked = await asyncio.to_thread(rank_pool_by_qos, pool_recs)
        persona_counts: dict[str, int] = {"Gaming": 0, "AI": 0, "Banking": 0, "Stream": 0, "Daily": 0}
        for _, q in ranked:
            for p in q.personas:
                if p in persona_counts:
                    persona_counts[p] += 1
        await srv._send_json(
            writer,
            {
                "ok": True,
                "total_ranked": len(ranked),
                "persona_counts": persona_counts,
                "items": [q.to_dict() for _, q in ranked[:100]],
            },
        )
        return True

    if method == "POST" and path == "/api/tools/balancer/build":
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        pool_recs = await srv._load_healthy_pool_for_composer(settings)
        from utils.qos_balancer import export_smart_balancer_suite
        res = await asyncio.to_thread(
            export_smart_balancer_suite,
            out_dir,
            pool_recs,
            routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
            block_ads=bool(settings.get("export_block_ads", True)),
        )
        srv._bus.emit(
            "log",
            level="ok",
            message=f"لودبالانسر خودترمیم ساخته شد: رتبه‌بندی={res['total_ranked']} نود | Xray Observatory={res['xray_nodes']} | sing-box={res['singbox_nodes']}",
        )
        await srv._send_json(writer, {"ok": True, "balancer": res})
        return True

    if method == "GET" and path == "/api/isp-profile":
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        from utils.isp_survival_profiler import build_isp_survival_profile, load_isp_survival_profile, save_isp_survival_profile
        prof = await asyncio.to_thread(load_isp_survival_profile, out_dir)
        force_refresh = (query.get("refresh", ["0"])[0] or "0").strip() in {"1", "true", "yes"}
        if prof is None or force_refresh:
            pool_recs = await srv._load_healthy_pool_for_composer(settings)
            fail_rows: list[dict[str, Any]] = []
            db_p = out_dir / "proxy_scanner.db"
            if db_p.is_file():
                try:
                    import sqlite3
                    def _read_latest_fails() -> list[dict[str, Any]]:
                        con = sqlite3.connect(str(db_p), timeout=5.0)
                        try:
                            r_row = con.execute("SELECT MAX(run_id) FROM scan_runs").fetchone()
                            rid = int(r_row[0] or 0) if r_row else 0
                            if rid <= 0:
                                return []
                            cur = con.execute(
                                "SELECT canonical_hash, failure_stage, protocol, transport, security, server_port, is_cloudflare FROM scan_failures WHERE run_id = ?",
                                (rid,),
                            )
                            return [
                                {"canonical_hash": r[0] or "", "failure_stage": r[1] or "", "protocol": r[2] or "other", "transport": r[3] or "tcp", "security": r[4] or "none", "server_port": int(r[5] or 0), "is_cloudflare": bool(r[6])}
                                for r in cur.fetchall()
                            ]
                        finally:
                            con.close()
                    fail_rows = await asyncio.to_thread(_read_latest_fails)
                except Exception:
                    fail_rows = []
            if pool_recs or fail_rows:
                prof = await asyncio.to_thread(build_isp_survival_profile, pool_recs, fail_rows)
                await asyncio.to_thread(save_isp_survival_profile, out_dir, prof)
        await srv._send_json(
            writer,
            {"ok": True, "has_profile": prof is not None, "profile": prof},
        )
        return True

    if method == "POST" and path == "/api/tools/cf-multi-edge/build":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        pool_recs = await srv._load_healthy_pool_for_composer(settings)
        from utils.cf_cleaner import CleanCfEndpoint, load_clean_cf_file
        from utils.multi_edge_failover import build_cf_multi_edge_bundle
        raw_ips = payload.get("clean_ips")
        edges: list[CleanCfEndpoint] = []
        if isinstance(raw_ips, list):
            for idx_e, item in enumerate(raw_ips):
                s_ip = str(item or "").strip()
                if not s_ip:
                    continue
                if ":" in s_ip:
                    h_p, _, prt = s_ip.rpartition(":")
                    edges.append(CleanCfEndpoint(ip=h_p.strip(), port=int(prt) if prt.isdigit() else 443, latency_ms=float(50 + idx_e)))
                else:
                    edges.append(CleanCfEndpoint(ip=s_ip, port=443, latency_ms=float(50 + idx_e)))
        if not edges:
            cf_file = srv._root / "clean_cf_ips.txt"
            if cf_file.is_file():
                edges = await asyncio.to_thread(load_clean_cf_file, cf_file)
        if not edges:
            await srv._send_json(
                writer,
                {"ok": False, "error": "آی‌پی تمیز کلودفلری پیدا نشد. لطفاً ابتدا اسکن انجام دهید یا چند آی‌پی تمیز در clean_cf_ips.txt / کادر ورودی وارد کنید."},
                status=400,
                reason="Bad Request",
            )
            return True
        max_nodes = _safe_int(payload.get("max_cf_nodes"), int(settings.get("cf_multi_edge_max_nodes") or 12), min_val=1, max_val=50, name="max_cf_nodes")
        edge_cnt = _safe_int(payload.get("edges_per_node"), int(settings.get("cf_multi_edge_count") or 4), min_val=2, max_val=8, name="edges_per_node")
        me_res = await asyncio.to_thread(
            build_cf_multi_edge_bundle,
            pool_recs,
            edges,
            output_dir=out_dir,
            max_cf_nodes=max_nodes,
            edges_per_node=edge_cnt,
            routing_mode=str(settings.get("export_routing_mode") or "iran-smart"),
            block_ads=bool(settings.get("export_block_ads", True)),
        )
        srv._bus.emit(
            "log",
            level="ok",
            message=f"بسته Multi-Edge CF Failover ساخته شد: {me_res.source_cf_nodes} نود CF × {me_res.edges_per_node} آی‌پی لبه /24 مجزا = {me_res.total_edge_variants} مسیر",
        )
        await srv._send_json(writer, {"ok": True, "result": me_res.to_dict()})
        return True

    return False
