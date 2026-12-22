"""WARP/Security Audit, Aether Core & Device VPN Client routes.

Extracted from web_server.py.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, TypeVar

from utils import json_compat as orjson
from utils.aether_core import AetherConfig, export_aether_launch_bundle, scan_aether_clean_endpoints
from utils.upstream import parse_upstream_url
from utils.vpn_client import VALID_CLIENT_SETTING_KEYS, VpnClientConfig
from utils.web_security import prepare_web_settings_update, sanitize_settings_for_browser
from web_routes.http_helpers import (
    _parse_json_dict,
    _safe_float,
    _safe_int,
    _settings_to_cli_namespace,
)

_T = TypeVar("_T")


def _resolve_ws_override(attr_name: str, default_obj: _T) -> _T:
    """پشتیبانی از Monkeypatch تست‌ها روی ماژول web_server."""
    mod = sys.modules.get("web_server")
    if mod is not None and hasattr(mod, attr_name):
        return getattr(mod, attr_name)
    return default_obj


async def handle_warp_and_security_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیرهای WARP/AmneziaWG، Anti-Detect، زنجیره هوشمند، ممیزی امنیتی، گارد پیش‌ورود و تاریخچه."""
    if method == "POST" and path == "/api/warp/register":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        up_raw = str(payload.get("upstream") if (isinstance(payload, dict) and payload.get("upstream") is not None) else (settings.get("upstream") or "")).strip()
        try:
            up_obj = parse_upstream_url(up_raw) if up_raw else None
        except ValueError:
            up_obj = None
        from utils.warp_toolkit import (
            build_amneziawg_uri,
            build_warp_in_warp_singbox,
            generate_amneziawg_params,
            register_warp_account,
            render_amneziawg_conf,
        )
        from utils.io_helpers import atomic_write_bytes
        try:
            acct = await register_warp_account(upstream=up_obj, save_path=out_dir / "warp_account.json")
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=502, reason="Bad Gateway")
            return True
        res_csv = ",".join(str(x) for x in acct.reserved[:3])
        saved = await asyncio.to_thread(
            srv._store.save,
            {"warp_private_key": acct.private_key, "warp_endpoint": acct.endpoint, "warp_reserved": res_csv},
            sync_dotenv=False,
        )
        awg_p = generate_amneziawg_params(for_cloudflare_warp=True)
        conf_txt = render_amneziawg_conf(acct, awg_p)
        awg_uri = build_amneziawg_uri(acct, awg_p)
        wow_cfg = build_warp_in_warp_singbox(acct)
        await asyncio.to_thread(atomic_write_bytes, out_dir / "warp_amneziawg.conf", conf_txt.encode("utf-8"), fsync=True)
        await asyncio.to_thread(atomic_write_bytes, out_dir / "warp_in_warp_singbox.json", orjson.dumps(wow_cfg, option=orjson.OPT_INDENT_2), fsync=True)
        _, secrets_meta = sanitize_settings_for_browser(saved)
        srv._bus.emit("log", level="ok", message=f"حساب رایگان Cloudflare WARP ثبت شد: IPv4={acct.local_v4} | reserved={res_csv}")
        await srv._send_json(
            writer,
            {
                "ok": True,
                "account": {
                    "device_id": acct.device_id,
                    "local_v4": acct.local_v4,
                    "local_v6": acct.local_v6,
                    "endpoint": acct.endpoint,
                    "reserved": acct.reserved,
                    "peer_public_key": acct.peer_public_key,
                    "created_at": acct.created_at,
                },
                "amneziawg_params": awg_p.to_dict(),
                "amneziawg_conf": conf_txt,
                "amneziawg_uri": awg_uri,
                "secrets_meta": secrets_meta,
            },
        )
        return True

    if method == "POST" and path == "/api/warp/scan-endpoints":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        sample_sz = _safe_int(payload.get("sample_size") if isinstance(payload, dict) else None, 60, min_val=10, max_val=200, name="sample_size")
        proto = str(payload.get("protocol") or "wg").strip().lower()
        sni_m = str(payload.get("sni") or settings.get("warp_masque_sni") or "consumer-masque.cloudflareclient.com").strip()
        use_bin = bool(payload.get("use_binary", settings.get("warp_aether_use_binary", True))) if isinstance(payload, dict) else bool(settings.get("warp_aether_use_binary", True))
        _, _, ae_exp = srv._resolve_core_paths(settings)
        from utils.warp_toolkit import get_warp_credentials_status, scan_warp_endpoints
        sc_res = await scan_warp_endpoints(
            protocol=proto,
            sni=sni_m,
            sample_size=sample_sz,
            top_n=12,
            output_dir=out_dir,
            use_binary=use_bin,
            project_root=srv._root,
            aether_cfg=AetherConfig.from_settings(settings),
            explicit_aether_bin=ae_exp,
        )
        if sc_res.get("best_endpoint"):
            save_key = "warp_masque_endpoint" if sc_res.get("protocol") == "masque" else "warp_endpoint"
            settings = await asyncio.to_thread(srv._store.save, {save_key: sc_res["best_endpoint"]}, sync_dotenv=False)
        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)
        srv._bus.emit("log", level="ok", message=f"اسکن Endpointهای WARP با موتور Aether ({sc_res.get('aether_mode', sc_res.get('protocol','wg'))}, {sc_res.get('source','aether')}): {sc_res['reachable']}/{sc_res['tested']} سالم | بهترین: {sc_res['best_endpoint'] or '-'}")
        await srv._send_json(writer, {"ok": True, "scan": sc_res, "warp_status": st_w})
        return True

    if method == "POST" and path == "/api/warp/amneziawg":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        from utils.io_helpers import atomic_write_bytes
        from utils.warp_toolkit import (
            WarpAccount,
            build_amneziawg_uri,
            build_warp_in_warp_singbox,
            generate_amneziawg_params,
            load_warp_account,
            render_amneziawg_conf,
        )
        acct = await asyncio.to_thread(load_warp_account, out_dir / "warp_account.json")
        if acct is None:
            res_list = [int(x.strip()) for x in str(settings.get("warp_reserved") or "").split(",") if x.strip().isdigit()][:3]
            acct = WarpAccount(
                private_key=str(settings.get("warp_private_key") or "").strip(),
                endpoint=str(settings.get("warp_endpoint") or "162.159.192.1:2408").strip(),
                reserved=res_list,
            )
        for_cf = bool(payload.get("for_cloudflare_warp", True)) if isinstance(payload, dict) else True
        ep_ov = str(payload.get("endpoint") or settings.get("warp_endpoint") or acct.endpoint).strip() if isinstance(payload, dict) else acct.endpoint
        awg_p = generate_amneziawg_params(for_cloudflare_warp=for_cf)
        conf_txt = render_amneziawg_conf(acct, awg_p, endpoint_override=ep_ov)
        awg_uri = build_amneziawg_uri(acct, awg_p, endpoint_override=ep_ov)
        wow_cfg = build_warp_in_warp_singbox(acct, entry_endpoint=ep_ov)
        await asyncio.to_thread(atomic_write_bytes, out_dir / "warp_amneziawg.conf", conf_txt.encode("utf-8"), fsync=True)
        await asyncio.to_thread(atomic_write_bytes, out_dir / "warp_in_warp_singbox.json", orjson.dumps(wow_cfg, option=orjson.OPT_INDENT_2), fsync=True)
        await srv._send_json(
            writer,
            {
                "ok": True,
                "endpoint": ep_ov,
                "params": awg_p.to_dict(),
                "conf": conf_txt,
                "uri": awg_uri,
                "has_private_key": bool(acct.private_key),
            },
        )
        return True

    if method == "POST" and path == "/api/antidetect/export":
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        gw_port = srv._gateway.bound_port if (srv._gateway is not None and srv._gateway.running) else int(settings.get("gateway_port") or 10888)
        pool_recs = await srv._load_healthy_pool_for_composer(settings)
        from utils.antidetect_exporter import export_antidetect_bundle
        res = await asyncio.to_thread(export_antidetect_bundle, out_dir, pool_recs, gateway_port=gw_port)
        await srv._send_json(writer, {"ok": True, "antidetect": res})
        return True

    if method == "POST" and path == "/api/smart-chain/build":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        pool_recs = await srv._load_healthy_pool_for_composer(settings)
        from utils.smart_chainer import SmartChainExporter
        sc_res = await asyncio.to_thread(
            SmartChainExporter(out_dir).export,
            pool_recs,
            min_clean_score=int(settings.get("min_clean_score") or 70),
            max_entries=_safe_int(payload.get("max_entries") if isinstance(payload, dict) else None, 6, min_val=1, max_val=15, name="max_entries"),
            max_exits=_safe_int(payload.get("max_exits") if isinstance(payload, dict) else None, 12, min_val=1, max_val=40, name="max_exits"),
            include_direct_clean_exits=bool((payload.get("include_direct_clean_exits") if isinstance(payload, dict) else False)),
            block_ads=bool(settings.get("export_block_ads", True)),
        )
        srv._bus.emit(
            "log",
            level="ok" if sc_res.pairs_built > 0 else "warn",
            message=f"زنجیره‌سازی دوپرشی (ایران←خانگی): pairs={sc_res.pairs_built} | xray={sc_res.xray_chains} | sing-box={sc_res.singbox_chains} | clash={sc_res.clash_chains}",
        )
        await srv._send_json(writer, {"ok": True, "smart_chain": sc_res.to_dict()})
        return True

    if method == "POST" and path == "/api/rules/sync":
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        up_raw = str(settings.get("upstream") or "").strip()
        try:
            up_obj = parse_upstream_url(up_raw) if up_raw else None
        except ValueError:
            up_obj = None
        from utils.rule_sets import sync_community_iran_rules
        r_info = await sync_community_iran_rules(out_dir, upstream=up_obj)
        srv._bus.emit("log", level="ok", message=f"Rule-Set محلی ایران آماده شد: {r_info['iran_domains_count']} دامنه ایران | {r_info['ad_domains_count']} دامنه تبلیغات")
        await srv._send_json(writer, {"ok": True, "rules": r_info})
        return True

    if method == "POST" and path == "/api/security-audit":
        payload = _parse_json_dict(body)
        from scanner.security_auditor import run_proxy_security_audit
        if payload.get("use_gateway") and srv._gateway is not None and srv._gateway.running:
            rep = await run_proxy_security_audit(
                "127.0.0.1",
                srv._gateway.bound_port,
                exit_country=str(payload.get("exit_country") or ""),
                timeout_sec=_safe_float(payload.get("timeout"), 5.0, min_val=1.0, max_val=20.0, name="timeout"),
            )
            await srv._send_json(writer, {"ok": True, "security": rep.to_dict()})
            return True

        raw_uri = str(payload.get("uri") or "").strip()
        if not raw_uri:
            await srv._send_json(writer, {"ok": False, "error": "uri یا use_gateway=true الزامی است"}, status=400, reason="Bad Request")
            return True
        settings = await srv._load_settings()
        cfg_s, up_s = srv._build_app_config(settings)
        from cores.singbox_runner import SingBoxRunner
        from cores.xray_runner import XrayRunner
        from models.schemas import CoreEngine
        from parsers.registry import parse_uri
        from utils.port_pool import PortPool
        import secrets as _sec
        try:
            rec_s, ob_s = parse_uri(raw_uri, json_filename="sec", enable_dual_core=cfg_s.enable_dual_core)
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": f"لینک نامعتبر: {exc}"}, status=400, reason="Bad Request")
            return True
        runner = SingBoxRunner(cfg_s) if rec_s.core_engine == CoreEngine.SINGBOX else XrayRunner(cfg_s)
        if not runner.is_available():
            await srv._send_json(writer, {"ok": False, "error": f"باینری هسته {rec_s.core_engine.value} یافت نشد"}, status=400, reason="Bad Request")
            return True
        pp = PortPool(cfg_s.core_port_range_start, cfg_s.core_port_range_end)
        h_cm = pp.lease()
        h_lease = await h_cm.__aenter__()
        handle = None
        try:
            pw = _sec.token_hex(6)
            use_up = up_s if bool(payload.get("use_upstream", False)) else None
            handle = await runner.start_batch([(rec_s, ob_s)], h_lease.port, pw, False, upstream=use_up)
            rep = await run_proxy_security_audit(
                "127.0.0.1",
                handle.port,
                username=rec_s.outbound_tag,
                password=pw,
                exit_country=str(payload.get("exit_country") or ""),
                timeout_sec=_safe_float(payload.get("timeout"), 5.0, min_val=1.0, max_val=20.0, name="timeout"),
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
        if cfg_s.db_path.is_file():
            async with srv._open_db(cfg_s) as db_sec:
                await db_sec.update_security_status_bulk([(rep.status, rec_s.canonical_hash)])
        await srv._send_json(writer, {"ok": True, "security": rep.to_dict()})
        return True

    if method == "POST" and path == "/api/gateway/prelogin-guard":
        if srv._gateway is None or not srv._gateway.running:
            await srv._send_json(writer, {"ok": False, "error": "درگاه محلی فعال نیست؛ ابتدا درگاه را روشن و نود بانکی را پین کنید."}, status=400, reason="Bad Request")
            return True
        payload = _parse_json_dict(body)
        exp_cc = str(payload.get("expected_country") or "").strip() if isinstance(payload, dict) else ""
        from scanner.security_auditor import run_prelogin_kyc_guard
        g_rep = await run_prelogin_kyc_guard(
            "127.0.0.1",
            srv._gateway.bound_port,
            expected_country=exp_cc,
            timeout_sec=_safe_float(payload.get("timeout") if isinstance(payload, dict) else None, 5.0, min_val=1.0, max_val=20.0, name="timeout"),
        )
        srv._bus.emit("log", level="ok" if g_rep.ready else "warn", message=f"گارد پیش از ورود بانکی: {g_rep.verdict} | IP={g_rep.exit_ip_round1} | TZ={g_rep.timezone}")
        await srv._send_json(writer, {"ok": True, "guard": g_rep.to_dict()})
        return True

    if method == "GET" and path == "/api/node-reliability":
        settings = await srv._load_settings()
        ns = _settings_to_cli_namespace(settings, srv._root)
        db_p = ns.db or (ns.output_dir / "proxy_scanner.db")
        limit_n = _safe_int(query.get("limit", ["100"])[0], 100, min_val=1, max_val=500, name="limit")
        min_chk = _safe_int(query.get("min_checks", ["1"])[0], 1, min_val=1, name="min_checks")
        items_rel: list[dict[str, Any]] = []
        if db_p.is_file():
            async with srv._open_db(db_p) as db_rel:
                items_rel = await db_rel.get_reliability_leaderboard(limit=limit_n, min_checks=min_chk)  # type: ignore[assignment]
        await srv._send_json(writer, {"ok": True, "items": items_rel})
        return True

    if method == "GET" and path == "/api/runs-history":
        settings = await srv._load_settings()
        ns = _settings_to_cli_namespace(settings, srv._root)
        db_p = ns.db or (ns.output_dir / "proxy_scanner.db")
        runs: list[dict[str, Any]] = []
        if db_p.is_file():
            import sqlite3
            def _read_runs() -> list[dict[str, Any]]:
                conn = sqlite3.connect(f"file:{db_p}?mode=ro", uri=True, timeout=5.0)
                try:
                    cur = conn.execute(
                        """
                        SELECT run_id, started_at, finished_at, unique_after_dedup, healthy_count,
                               iran_healthy_count, clean_cf_rescued_count, finalmask_rescued_count,
                               proxy_healthy_count, failed_count
                        FROM scan_runs
                        ORDER BY run_id DESC
                        LIMIT 20
                        """
                    )
                    out_r = []
                    for r in cur.fetchall():
                        out_r.append({
                            "run_id": r[0], "started_at": r[1], "finished_at": r[2],
                            "unique_valid": r[3] or 0, "healthy": r[4] or 0,
                            "iran": r[5] or 0, "cleancf": r[6] or 0,
                            "finalmask": r[7] or 0, "proxy": r[8] or 0, "failed": r[9] or 0,
                        })
                    return list(reversed(out_r))
                finally:
                    conn.close()
            try:
                runs = await asyncio.to_thread(_read_runs)
            except Exception:
                runs = []
        await srv._send_json(writer, {"ok": True, "runs": runs})
        return True


    return False


async def handle_aether_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if method == "GET" and path == "/api/aether/status":
        settings = await srv._load_settings()
        ae_cfg = AetherConfig.from_settings(settings)
        _, _, ae_exp = srv._resolve_core_paths(settings)
        st_ae = await asyncio.to_thread(srv._aether.status, cfg=ae_cfg, explicit_bin=ae_exp)
        await srv._send_json(writer, {"ok": True, "aether": st_ae})
        return True

    if method == "POST" and path == "/api/aether/start":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        if isinstance(payload, dict) and payload:
            clean_upd = prepare_web_settings_update(payload, cur_s)
            if clean_upd:
                cur_s = await asyncio.to_thread(srv._store.save, clean_upd, sync_dotenv=False)
        ae_cfg = AetherConfig.from_settings(cur_s)
        _, _, ae_exp = srv._resolve_core_paths(cur_s)
        try:
            st_ae = await srv._aether.start(ae_cfg, explicit_bin=ae_exp)
        except (ValueError, FileNotFoundError) as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True
        srv._bus.emit("log", level="ok", message=f"هسته کلادفلر Aether روشن شد ({ae_cfg.protocol}/{ae_cfg.masque_carrier}) -> {ae_cfg.upstream_proxy_url()}")
        await srv._send_json(writer, {"ok": True, "aether": st_ae})
        return True

    if method == "POST" and path == "/api/aether/stop":
        st_ae = await srv._aether.stop()
        srv._bus.emit("log", level="info", message="هسته کلادفلر Aether متوقف شد.")
        await srv._send_json(writer, {"ok": True, "aether": st_ae})
        return True

    if method == "POST" and path == "/api/aether/register":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        if isinstance(payload, dict) and payload:
            clean_upd = prepare_web_settings_update({k: v for k, v in payload.items() if k != "target"}, cur_s)
            if clean_upd:
                cur_s = await asyncio.to_thread(srv._store.save, clean_upd, sync_dotenv=False)
        ae_cfg = AetherConfig.from_settings(cur_s)
        _, _, ae_exp = srv._resolve_core_paths(cur_s)
        tgt = str((payload.get("target") if isinstance(payload, dict) else None) or "all").strip().lower()
        try:
            reg_res = await srv._aether.register_identity(ae_cfg, target=tgt, explicit_bin=ae_exp)
        except (ValueError, FileNotFoundError) as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=502, reason="Bad Gateway")
            return True
        srv._bus.emit("log", level="ok", message=f"هویت رایگان کلادفلر Aether ثبت شد ({tgt}): {', '.join(reg_res.get('identity_files') or [])}")
        await srv._send_json(writer, {"ok": True, "register": reg_res, "aether": srv._aether.status(cfg=ae_cfg)})
        return True

    if method == "POST" and path == "/api/aether/test":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        ae_cfg = AetherConfig.from_settings(cur_s)
        to_s = _safe_float(payload.get("timeout") if isinstance(payload, dict) else None, 8.0, min_val=2.0, max_val=20.0, name="timeout")
        res_t = await srv._aether.test_tunnel(ae_cfg, timeout=to_s)
        srv._bus.emit(
            "log",
            level="ok" if res_t.get("ok") else "error",
            message=(
                f"تست تونل Aether ({res_t.get('upstream_url')}): "
                + (
                    f"متصل ✅ | IP={res_t.get('exit_ip')} | {res_t.get('country_flag','')} {res_t.get('country_name') or res_t.get('country_code')} | {res_t.get('ping_ms')}ms"
                    if res_t.get("ok")
                    else f"ناموفق ❌ ({res_t.get('error')})"
                )
            ),
        )
        await srv._send_json(writer, {"ok": True, "result": res_t})
        return True

    if method == "POST" and path == "/api/aether/scan-ips":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        ae_cfg = AetherConfig.from_settings(settings)
        out_dir = srv._resolve_output_dir(settings)
        scan_mode = str(payload.get("mode") or ("wg" if ae_cfg.protocol in {"wg", "gool-classic"} else ("masque_h2" if ae_cfg.masque_carrier == "h2" else "masque_h3"))).strip().lower()
        sample_sz = _safe_int(payload.get("sample_size"), 80, min_val=10, max_val=400, name="sample_size")
        top_n = _safe_int(payload.get("top_n"), 20, min_val=1, max_val=100, name="top_n")
        sni_v = str(payload.get("sni") or ae_cfg.masque_sni or "www.cloudflare.com").strip()
        quic_v2_v = bool(payload.get("quic_v2", ae_cfg.quic_v2))
        raw_ports = payload.get("ports")
        parsed_ports: list[int] | None = None
        if isinstance(raw_ports, str) and raw_ports.strip():
            parsed_ports = [int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit() and 1 <= int(p.strip()) <= 65535]
        elif isinstance(raw_ports, list):
            parsed_ports = [int(p) for p in raw_ports if str(p).isdigit() and 1 <= int(p) <= 65535]

        def _on_ae_scan_prog(d: int, tot: int, ok_n: int) -> None:
            if d == tot or d % 8 == 0:
                srv._bus.emit("aether_scan_progress", done=d, total=tot, reachable=ok_n, mode=scan_mode)

        sc_res = await _resolve_ws_override("scan_aether_clean_endpoints", scan_aether_clean_endpoints)(
            mode=scan_mode,
            sample_size=sample_sz,
            top_n=top_n,
            sni=sni_v,
            quic_v2_opener=quic_v2_v,
            ports=parsed_ports or None,
            output_dir=out_dir,
            progress_callback=_on_ae_scan_prog,
        )
        srv._aether.set_last_scan(sc_res)
        save_patch: dict[str, Any] = {}
        if sc_res.get("best_endpoint"):
            if bool(payload.get("auto_select_best", False)):
                save_patch["aether_peer"] = sc_res["best_endpoint"]
            if bool(payload.get("sync_warp", settings.get("warp_use_aether_clean_ip", True))):
                if scan_mode == "wg":
                    save_patch["warp_endpoint"] = sc_res["best_endpoint"]
                else:
                    save_patch["warp_masque_endpoint"] = sc_res["best_endpoint"]
        if save_patch:
            settings = await asyncio.to_thread(srv._store.save, save_patch, sync_dotenv=False)
        from utils.warp_toolkit import get_warp_credentials_status
        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)
        srv._bus.emit(
            "log",
            level="ok" if sc_res["reachable"] > 0 else "warn",
            message=f"اسکنر آی‌پی تمیز Aether ({scan_mode}): سالم={sc_res['reachable']}/{sc_res['tested']} | بهترین={sc_res['best_endpoint'] or '-'} ({sc_res['best_latency_ms'] or '-'}ms)",
        )
        await srv._send_json(writer, {"ok": True, "scan": sc_res, "warp_status": st_w})
        return True

    if method == "POST" and path == "/api/aether/use-as-upstream":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        if isinstance(payload, dict) and payload:
            clean_upd = prepare_web_settings_update(payload, cur_s)
            if clean_upd:
                cur_s = await asyncio.to_thread(srv._store.save, clean_upd, sync_dotenv=False)
        ae_cfg = AetherConfig.from_settings(cur_s)
        up_url = ae_cfg.upstream_proxy_url()
        up_mode = str((payload.get("upstream_mode") if isinstance(payload, dict) else None) or cur_s.get("upstream_mode") or "dual").strip().lower()
        if up_mode not in {"dual", "only"}:
            up_mode = "dual"
        saved = await asyncio.to_thread(
            srv._store.save,
            {"upstream": up_url, "upstream_mode": up_mode},
            sync_dotenv=False,
        )
        srv._bus.emit("log", level="ok", message=f"هسته کلادفلر Aether به‌عنوان پراکسی بالادستی اسکنر انتخاب شد: {up_url} (حالت={up_mode})")
        await srv._send_json(
            writer,
            {"ok": True, "upstream": up_url, "upstream_mode": up_mode, "aether": srv._aether.status(cfg=ae_cfg)},
        )
        return True

    if method == "POST" and path == "/api/aether/export-config":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        if isinstance(payload, dict) and payload:
            clean_upd = prepare_web_settings_update(payload, cur_s)
            if clean_upd:
                cur_s = await asyncio.to_thread(srv._store.save, clean_upd, sync_dotenv=False)
        ae_cfg = AetherConfig.from_settings(cur_s)
        out_dir = srv._resolve_output_dir(cur_s)
        exported = await asyncio.to_thread(
            export_aether_launch_bundle,
            ae_cfg,
            output_dir=out_dir,
            project_root=srv._root,
        )
        await srv._send_json(
            writer,
            {
                "ok": True,
                "exported": exported,
                "cli_command": ae_cfg.format_cli_command(project_root=srv._root),
                "env_vars": ae_cfg.build_env_map(project_root=srv._root),
            },
        )
        return True


    return False


async def resolve_client_warp_context(
    srv: Any,
    cur_s: dict[str, Any],
    c_cfg: VpnClientConfig,
    out_dir: Path,
    *,
    auto_start_aether: bool = True,
) -> tuple[Any | None, str, str]:
    """تامین خودکار کلیدهای WARP یا روشن‌سازی هسته Aether برای اتصال کلاینت VPN / خروجی TUN. خروجی: (warp_cfg, aether_socks, error_msg)."""
    ae_socks = str(cur_s.get("aether_bind_socks") or "127.0.0.1:1819").strip() or "127.0.0.1:1819"
    if c_cfg.warp_before:
        if c_cfg.warp_before_mode == "aether":
            ae_cfg = AetherConfig.from_settings(cur_s)
            ae_socks = ae_cfg.bind_socks or "127.0.0.1:1819"
            if auto_start_aether and not srv._aether.running:
                _, _, ae_exp = srv._resolve_core_paths(cur_s)
                try:
                    await srv._aether.start(ae_cfg, explicit_bin=ae_exp)
                except Exception as ae_exc:
                    return None, ae_socks, (
                        f"برای اتصال با روش ۲ (هسته Aether قبل از پراکسی)، ابتدا باینری Aether را در تب «🌌 کلادفلر Aether» نصب یا روشن کنید: {ae_exc}"
                    )
            return None, ae_socks, ""
        from utils.warp_toolkit import ensure_warp_credentials

        _, _, ae_exp = srv._resolve_core_paths(cur_s)
        is_wg_before = c_cfg.warp_before_mode in {"wg", "wireguard"}
        w_cfg, w_meta = await ensure_warp_credentials(
            out_dir,
            settings=cur_s,
            upstream=srv._resolve_upstream(cur_s),
            need_wireguard=is_wg_before,
            need_masque=not is_wg_before,
            timeout=12.0,
            use_aether_clean_ip=bool(cur_s.get("warp_use_aether_clean_ip", True)),
            aether_auto_scan=True,
            aether_use_binary=bool(cur_s.get("warp_aether_use_binary", True)),
            project_root=srv._root,
            aether_manager=srv._aether,
            explicit_aether_bin=ae_exp,
        )
        if is_wg_before and str(w_meta.get("wireguard_endpoint_source") or "").startswith("aether"):
            await asyncio.to_thread(srv._store.save, {"warp_endpoint": w_cfg.endpoint}, sync_dotenv=False)
        elif (not is_wg_before) and str(w_meta.get("masque_endpoint_source") or "").startswith("aether"):
            await asyncio.to_thread(srv._store.save, {"warp_masque_endpoint": w_cfg.masque_endpoint}, sync_dotenv=False)
        return w_cfg, ae_socks, ""
    if c_cfg.warp_after:
        from utils.warp_toolkit import ensure_warp_credentials

        w_cfg, _ = await ensure_warp_credentials(
            out_dir,
            settings=cur_s,
            upstream=srv._resolve_upstream(cur_s),
            need_wireguard=(c_cfg.warp_mode in {"auto", "wg", "wireguard"}),
            need_masque=(c_cfg.warp_mode in {"auto", "masque", "masque-h2", "h2", "tcp"}),
            timeout=12.0,
        )
        return w_cfg, ae_socks, ""
    return None, ae_socks, ""


async def handle_vpn_client_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if method == "GET" and path == "/api/client/status":
        settings = await srv._load_settings()
        st_cl = srv._vpn_client.status(cfg=VpnClientConfig.from_settings(settings))
        await srv._send_json(writer, {"ok": True, "client": st_cl})
        return True

    if method == "GET" and path == "/api/client/nodes":
        settings = await srv._load_settings()
        nodes_list, src_lbl = await srv._collect_client_nodes(settings)
        await srv._send_json(
            writer,
            {"ok": True, "count": len(nodes_list), "source": src_lbl, "nodes": nodes_list},
        )
        return True

    if method == "POST" and path == "/api/client/connect":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        cfg_patch = {k: v for k, v in payload.items() if k in VALID_CLIENT_SETTING_KEYS}
        if cfg_patch:
            cur_s = await asyncio.to_thread(srv._store.save, cfg_patch, sync_dotenv=False)
        c_cfg = VpnClientConfig.from_settings(cur_s)
        if payload.get("mode") in {"proxy", "system_proxy", "tun"}:
            c_cfg.mode = str(payload["mode"])
        uri = str(payload.get("uri") or "").strip()
        node_meta = payload.get("node") if isinstance(payload.get("node"), dict) else None
        if not uri and isinstance(node_meta, dict):
            uri = str(node_meta.get("uri") or "").strip()
        if not uri:
            await srv._send_json(writer, {"ok": False, "error": "هیچ پراکسی‌ای برای اتصال انتخاب نشده است."}, status=400, reason="Bad Request")
            return True
        xr_exp, sb_exp, _ = srv._resolve_core_paths(cur_s)
        out_dir = srv._resolve_output_dir(cur_s)
        if c_cfg.auto_failover:
            try:
                fb_nodes, _ = await srv._collect_client_nodes(cur_s)
                srv._vpn_client.set_fallback_pool(fb_nodes)
            except Exception:
                pass
        warp_cfg_cl, ae_socks_cl, w_err = await srv._resolve_client_warp_context(
            cur_s, c_cfg, out_dir, auto_start_aether=True
        )
        if w_err:
            await srv._send_json(writer, {"ok": False, "error": w_err}, status=400, reason="Bad Request")
            return True
        try:
            st_cl = await srv._vpn_client.connect(
                uri,
                c_cfg,
                output_dir=out_dir,
                node_meta=node_meta,
                xray_path=xr_exp,
                singbox_path=sb_exp,
                warp_config=warp_cfg_cl,
                aether_socks=ae_socks_cl,
            )
        except PermissionError as exc:
            await srv._send_json(
                writer,
                {"ok": False, "needs_elevation": True, "error": str(exc), "client": srv._vpn_client.status(cfg=c_cfg)},
                status=403,
                reason="Forbidden",
            )
            return True
        except (ValueError, FileNotFoundError) as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True
        srv._bus.emit(
            "log",
            level="ok",
            message=f"کلاینت VPN متصل شد ({c_cfg.mode} / {st_cl.get('engine')}) -> SOCKS5:{c_cfg.socks_port} HTTP:{c_cfg.http_port}",
        )
        await srv._send_json(writer, {"ok": True, "client": st_cl})
        return True

    if method == "POST" and path == "/api/client/disconnect":
        st_cl = await srv._vpn_client.disconnect()
        srv._bus.emit("log", level="info", message="اتصال کلاینت VPN قطع و پراکسی سیستم بازیابی شد.")
        await srv._send_json(writer, {"ok": True, "client": st_cl})
        return True

    if method == "POST" and path == "/api/client/test":
        payload = _parse_json_dict(body)
        to_s = _safe_float(payload.get("timeout") if isinstance(payload, dict) else None, 8.0, min_val=2.0, max_val=20.0, name="timeout")
        res_t = await srv._vpn_client.test_active_connection(timeout=to_s)
        srv._bus.emit(
            "log",
            level="ok" if res_t.get("ok") else "error",
            message=(
                f"تست کلاینت VPN: "
                + (
                    f"متصل ✅ | IP={res_t.get('exit_ip')} | {res_t.get('country_flag','')} {res_t.get('country_name') or res_t.get('country_code')} | {res_t.get('ping_ms')}ms"
                    if res_t.get("ok")
                    else f"ناموفق ❌ ({res_t.get('error')})"
                )
            ),
        )
        await srv._send_json(writer, {"ok": True, "result": res_t, "client": srv._vpn_client.status()})
        return True

    if method == "POST" and path == "/api/client/export-tun":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        c_cfg = VpnClientConfig.from_settings(cur_s)
        uri = str(payload.get("uri") or "").strip()
        if not uri:
            await srv._send_json(writer, {"ok": False, "error": "لینک پراکسی انتخاب نشده است."}, status=400, reason="Bad Request")
            return True
        xr_exp, sb_exp, _ = srv._resolve_core_paths(cur_s)
        out_dir = srv._resolve_output_dir(cur_s)
        warp_cfg_tun, ae_socks_tun, _ = await srv._resolve_client_warp_context(
            cur_s, c_cfg, out_dir, auto_start_aether=False
        )
        try:
            exp = await asyncio.to_thread(
                srv._vpn_client.export_tun_bundle,
                uri,
                c_cfg,
                output_dir=out_dir,
                xray_path=xr_exp,
                singbox_path=sb_exp,
                warp_config=warp_cfg_tun,
                aether_socks=ae_socks_tun,
            )
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        await srv._send_json(writer, {"ok": True, "exported": exp, "client": srv._vpn_client.status(cfg=c_cfg)})
        return True

    if method == "POST" and path == "/api/client/banking-audit":
        if not srv._vpn_client.connected:
            await srv._send_json(
                writer,
                {"ok": False, "error": "کلاینت VPN متصل نیست؛ ابتدا یک پراکسی سالم را در تب کلاینت VPN وصل کنید."},
                status=400,
                reason="Bad Request",
            )
            return True
        payload = _parse_json_dict(body)
        st_cl = srv._vpn_client.status()
        from utils.banking_shield import run_banking_shield_audit
        rep = await run_banking_shield_audit(
            http_port=int(st_cl.get("http_port") or 10819),
            socks_port=int(st_cl.get("socks_port") or 10818),
            banking_shield_enabled=bool(st_cl.get("banking_shield", False)),
            block_ipv6_enabled=bool(st_cl.get("block_ipv6", False)),
            kill_switch_enabled=bool(st_cl.get("kill_switch", False)),
            routing_mode=str(st_cl.get("routing_mode") or "global"),
            origin_country_hint=str(payload.get("origin_country") or "IR").strip().upper(),
            expected_country=str(payload.get("expected_country") or "").strip().upper(),
            run_kyc_reputation=bool(payload.get("run_kyc", True)),
            timeout_sec=_safe_float(payload.get("timeout"), 6.0, min_val=2.0, max_val=15.0, name="timeout"),
        )
        srv._bus.emit(
            "log",
            level="ok" if rep.get("ready") else ("warn" if rep.get("verdict") == "CAUTION" else "error"),
            message=f"ممیزی سپر بانکی/مخفی‌سازی مبدأ: {rep.get('verdict')} ({rep.get('score')}/100) | IP={rep.get('exit_ip','-')} | {rep.get('country_flag','')} {rep.get('country_name','')}",
        )
        await srv._send_json(writer, {"ok": True, "audit": rep, "client": st_cl})
        return True

    if method == "POST" and path == "/api/client/banking-browser":
        payload = _parse_json_dict(body)
        cur_s = await srv._load_settings()
        st_cl = srv._vpn_client.status(cfg=VpnClientConfig.from_settings(cur_s))
        active_nd = st_cl.get("active_node") or {}
        cc = str(payload.get("country_code") or active_nd.get("country_code") or "DE").strip().upper()
        if not cc or cc in {"--", "XX"}:
            cc = "DE"
        exit_ip = str(payload.get("exit_ip") or active_nd.get("exit_ipv4") or "").strip()
        city = str(payload.get("city") or "").strip()
        tz_ov = str(payload.get("timezone") or "").strip()
        prof_name = str(payload.get("profile_name") or "default").strip() or "default"
        pref_eng = str(payload.get("preferred_engine") or "auto").strip().lower()
        use_cdp = bool(payload.get("use_cdp_geotime_ext", True))
        raw_url = str(payload.get("start_url") or "").strip()
        local_check_url = f"http://127.0.0.1:{srv._bound_port}/banking-check?cc={cc}"
        start_url = local_check_url if (not raw_url or raw_url.lower() == "local") else raw_url
        do_launch = bool(payload.get("launch", False))
        out_dir = srv._resolve_output_dir(cur_s)
        from utils.banking_shield import export_banking_browser_bundle, launch_isolated_banking_browser
        bundle = await asyncio.to_thread(
            export_banking_browser_bundle,
            output_dir=out_dir,
            country_code=cc,
            socks_port=int(st_cl.get("socks_port") or 10818),
            exit_ip=exit_ip,
            city=city,
            timezone_override=tz_ov,
            profile_name=prof_name,
            preferred_engine=pref_eng,
            use_cdp_geotime_ext=use_cdp,
            start_url=start_url,
            project_root=srv._root,
        )
        bundle["local_check_url"] = local_check_url
        if do_launch:
            launched, note = await asyncio.to_thread(launch_isolated_banking_browser, bundle, start_url=start_url)
            bundle["launched"] = launched
            bundle["launch_note"] = note
        srv._bus.emit(
            "log",
            level="ok",
            message=f"پروفایل ضدشناسایی بانکی ساخته شد ({cc} | {bundle.get('selected_engine')} | TZ={bundle['blueprint']['iana_timezone']} | Seed={bundle['blueprint']['fingerprint_seed']})" + (f" | {bundle['launch_note']}" if bundle.get("launch_note") else ""),
        )
        await srv._send_json(writer, {"ok": True, "bundle": bundle})
        return True

    if method == "POST" and path == "/api/client/firewall-jail":
        payload = _parse_json_dict(body)
        enable_flag = bool(payload.get("enable", True))
        cur_s = await srv._load_settings()
        out_dir = srv._resolve_output_dir(cur_s)
        from utils.banking_shield import (
            apply_windows_firewall_jail,
            build_windows_firewall_jail_scripts,
            detect_anti_detect_browsers,
        )
        br_exe = str(payload.get("browser_exe") or "").strip()
        if not br_exe:
            detected = await asyncio.to_thread(detect_anti_detect_browsers, project_root=srv._root)
            if detected:
                br_exe = str(detected[0]["path"])
        scripts = await asyncio.to_thread(
            build_windows_firewall_jail_scripts,
            shield_dir=out_dir / "banking_shield",
            browser_exe=br_exe,
        )
        applied, msg = await asyncio.to_thread(apply_windows_firewall_jail, enable=enable_flag, browser_exe=br_exe)
        srv._bus.emit("log", level="ok" if applied else "warn", message=f"قفس فایروال ویندوز: {msg}")
        await srv._send_json(
            writer,
            {"ok": True, "applied": applied, "message": msg, "scripts": scripts},
        )
        return True

    return False
