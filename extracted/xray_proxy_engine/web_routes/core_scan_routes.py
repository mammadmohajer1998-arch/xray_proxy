"""Core dashboard, scan lifecycle, subscription feeds, sub discovery & core binary routes.

Extracted from web_server.py.
"""
from __future__ import annotations

import asyncio
import base64
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from config import ENGINE_VERSION
from utils import json_compat as orjson
from utils.aether_core import AetherConfig
from utils.doctor import run_doctor
from utils.io_helpers import get_logger
from utils.local_gateway import generate_pac_script
from utils.platform_env import detect_platform, probe_network_and_compute_defaults
from utils.sub_composer import render_custom_subscription
from utils.upstream import parse_upstream_url
from utils.vpn_client import VpnClientConfig
from utils.web_security import prepare_web_settings_update, sanitize_settings_for_browser
from web_routes.http_helpers import (
    _BadRequestError,
    _get_web_advanced_config_schema,
    _parse_json_dict,
    _safe_float,
    _safe_int,
    _settings_to_cli_namespace,
)

_LOG = get_logger("web_routes.core_scan")


async def handle_core_and_scan_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if method == "GET" and path in {"/", "/index.html"}:
        idx_path = srv._web_dir / "index.html"
        prep = await asyncio.to_thread(
            srv._assets.prepare_response,
            idx_path,
            accept_encoding=headers.get("accept-encoding", ""),
            if_none_match=headers.get("if-none-match", ""),
        )
        if prep is None:
            await srv._send_response(writer, 404, "Not Found", b"web/index.html not found", content_type="text/plain; charset=utf-8")
            return True
        st_c, rsn_c, b_c, ct_c, hdr_c = prep
        await srv._send_response(writer, st_c, rsn_c, b_c, content_type=ct_c, extra_headers=hdr_c)
        return True

    if method == "GET" and path.startswith("/assets/"):
        rel_a = path[len("/assets/"):]
        asset_p = srv._assets.resolve_safe_path(rel_a)
        if asset_p is None:
            await srv._send_json(writer, {"ok": False, "error": "Asset not found"}, status=404, reason="Not Found")
            return True
        prep = await asyncio.to_thread(
            srv._assets.prepare_response,
            asset_p,
            accept_encoding=headers.get("accept-encoding", ""),
            if_none_match=headers.get("if-none-match", ""),
        )
        if prep is None:
            await srv._send_json(writer, {"ok": False, "error": "Asset unreadable"}, status=404, reason="Not Found")
            return True
        st_c, rsn_c, b_c, ct_c, hdr_c = prep
        await srv._send_response(writer, st_c, rsn_c, b_c, content_type=ct_c, extra_headers=hdr_c)
        return True

    if method == "GET" and path == "/banking-check":
        settings = await srv._load_settings()
        st_cl = srv._vpn_client.status(cfg=VpnClientConfig.from_settings(settings))
        act = st_cl.get("active_node") or {}
        q_cc = (query.get("cc", [""])[0] or "").strip().upper()
        eff_cc = q_cc or str(act.get("country_code") or "DE").strip().upper()
        if not eff_cc or eff_cc in {"--", "XX"}:
            eff_cc = "DE"
        from utils.banking_shield import build_country_identity_blueprint, render_local_banking_check_html
        bp = build_country_identity_blueprint(
            eff_cc,
            exit_ip=str(act.get("exit_ipv4") or ""),
            socks_port=int(st_cl.get("socks_port") or 10818),
        )
        page_html = render_local_banking_check_html(expected_bp=bp, observed_headers=headers)
        await srv._send_response(
            writer,
            200,
            "OK",
            page_html.encode("utf-8"),
            content_type="text/html; charset=utf-8",
        )
        return True

    if method == "GET" and path == "/proxy.pac":
        settings = await srv._load_settings()
        gw_port = srv._gateway.bound_port if (srv._gateway is not None and srv._gateway.running) else int(settings.get("gateway_port") or 10888)
        routing_cfg = srv._gateway.routing if (srv._gateway is not None and srv._gateway.running) else srv._build_gateway_routing(settings)
        pac_js = generate_pac_script("127.0.0.1", gw_port, routing_cfg)
        await srv._send_response(
            writer,
            200,
            "OK",
            pac_js.encode("utf-8"),
            content_type="application/x-ns-proxy-autoconfig; charset=utf-8",
        )
        return True

    if method == "GET" and path.startswith("/rules/"):
        fname = re.sub(r"[^A-Za-z0-9_.-]", "", path[7:].strip("/"))
        if not fname or ".." in fname or not fname.endswith((".yaml", ".json")):
            await srv._send_json(writer, {"ok": False, "error": "Invalid rule-set filename"}, status=400, reason="Bad Request")
            return True
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        r_path = out_dir / "rules" / fname
        if not r_path.is_file():
            from utils.rule_sets import ensure_local_rule_sets
            await asyncio.to_thread(ensure_local_rule_sets, out_dir)
        if not r_path.is_file():
            await srv._send_json(writer, {"ok": False, "error": f"Rule-set not found: {fname}"}, status=404, reason="Not Found")
            return True
        r_mime = "application/json; charset=utf-8" if fname.endswith(".json") else "text/yaml; charset=utf-8"
        await srv._send_response(
            writer,
            200,
            "OK",
            await asyncio.to_thread(r_path.read_bytes),
            content_type=r_mime,
        )
        return True

    if method == "GET" and path == "/api/bootstrap":
        settings = await srv._load_settings()
        files, files_meta = await asyncio.to_thread(srv._store.read_input_files_with_meta, settings)
        info = detect_platform("auto")
        rec = await probe_network_and_compute_defaults(info, probe_doh=False)
        bins = await asyncio.to_thread(srv._store.get_binaries_status, settings)
        safe_settings, secrets_meta = sanitize_settings_for_browser(settings)
        await srv._send_json(
            writer,
            {
                "ok": True,
                "engine_version": ENGINE_VERSION,
                "advanced_config_schema": _get_web_advanced_config_schema(),
                "auth_required": bool(srv._auth_token),
                "platform": {
                    "os_family": info.os_family,
                    "is_android": info.is_android,
                    "is_windows": info.is_windows,
                    "arch": info.arch,
                    "cpu_cores": info.cpu_cores,
                    "total_ram_mb": info.total_ram_mb,
                    "nofile_soft": info.nofile_soft,
                    "label": info.display_label,
                },
                "recommended_defaults": rec.to_dict(),
                "scan_modes": __import__("utils.scan_speed_modes", fromlist=["get_scan_modes_catalog"]).get_scan_modes_catalog(info),
                "settings": safe_settings,
                "secrets_meta": secrets_meta,
                "files": files,
                "files_meta": files_meta,
                "binaries": bins,
                "hardware": (await asyncio.to_thread(srv._hw_monitor.sample_sync)).to_dict(),
                "snapshot": srv._bus.get_snapshot(),
                "sub_discover": srv._discover_state,
                "autopilot": srv._autopilot.status(),
                "custom_subs": [p.to_dict() for p in await asyncio.to_thread(srv._custom_subs.list_profiles)],
                "gateway_routing": srv._build_gateway_routing(settings).to_dict(),
                "aether": srv._aether.status(cfg=AetherConfig.from_settings(settings), bin_info=bins.get("aether")),
                "aether_pool": srv._aether_pool.status(),
                "aether_reverse": srv._reverse_aether.status(),
                "obfs_lab": srv._obfs_lab.status(settings=settings),
                "warp_status": await asyncio.to_thread(
                    __import__("utils.warp_toolkit", fromlist=["get_warp_credentials_status"]).get_warp_credentials_status,
                    srv._resolve_output_dir(settings),
                    settings=settings,
                ),
                "vpn_client": srv._vpn_client.status(cfg=VpnClientConfig.from_settings(settings)),
                "client_nodes": (await srv._collect_client_nodes(settings))[0],
                "last_run_pool": await srv._get_last_run_rescan_pool(settings),
            },
        )
        return True

    if method == "GET" and path == "/api/defaults":
        plat_ov = (query.get("platform", ["auto"])[0] or "auto").strip().lower()
        probe_net = (query.get("probe_network", ["0"])[0] or "0").strip().lower() in {"1", "true", "yes"}
        info = detect_platform(plat_ov)
        if probe_net:
            cur_s = await srv._load_settings()
            up_raw = str(query.get("upstream", [cur_s.get("upstream") or ""])[0] or "").strip()
            try:
                up_obj = parse_upstream_url(up_raw) if up_raw else None
            except ValueError:
                up_obj = None
            rec = await probe_network_and_compute_defaults(info, upstream=up_obj, probe_doh=True, timeout_sec=2.5)
        else:
            rec = await probe_network_and_compute_defaults(info, probe_doh=False)
        await srv._send_json(writer, {"ok": True, "recommended_defaults": rec.to_dict()})
        return True

    if method == "GET" and path == "/api/state":
        await srv._send_json(writer, {"ok": True, "snapshot": srv._bus.get_snapshot()})
        return True

    if method == "GET" and path == "/api/hardware/live":
        hw_snap = (await asyncio.to_thread(srv._hw_monitor.sample_sync)).to_dict()
        await srv._send_json(writer, {"ok": True, "hardware": hw_snap})
        return True

    if method == "POST" and path == "/api/settings":
        payload = _parse_json_dict(body, strict_object=True)
        cur_settings = await srv._load_settings()
        clean_updates = prepare_web_settings_update(payload, cur_settings)
        saved = await asyncio.to_thread(srv._store.save, clean_updates)
        bins = await asyncio.to_thread(srv._store.get_binaries_status, saved)
        safe_saved, secrets_meta = sanitize_settings_for_browser(saved)
        await srv._send_json(
            writer,
            {"ok": True, "settings": safe_saved, "secrets_meta": secrets_meta, "binaries": bins},
        )
        return True

    if method == "POST" and path == "/api/settings/reset":
        payload = _parse_json_dict(body)
        preserve_sec = bool(payload.get("preserve_secrets", True))
        reset_data = await asyncio.to_thread(srv._store.reset_to_defaults, preserve_secrets=preserve_sec)
        bins = await asyncio.to_thread(srv._store.get_binaries_status, reset_data)
        safe_reset, secrets_meta = sanitize_settings_for_browser(reset_data)
        await srv._send_json(
            writer,
            {"ok": True, "settings": safe_reset, "secrets_meta": secrets_meta, "binaries": bins},
        )
        return True

    if method == "POST" and path == "/api/import-binary":
        if srv._scan_task is not None and not srv._scan_task.done():
            await srv._send_json(
                writer,
                {"ok": False, "error": "امکان جایگزینی باینری حین اجرای اسکن وجود ندارد؛ ابتدا اسکن را متوقف کنید."},
                status=409,
                reason="Conflict",
            )
            return True
        ctype = headers.get("content-type", "").lower()
        if "application/json" in ctype:
            payload = _parse_json_dict(body)
            core_kind = str(payload.get("core") or "")
            filename = str(payload.get("filename") or "")
            b64_data = str(payload.get("content_base64") or "")
            try:
                raw_bin = base64.b64decode(b64_data, validate=True) if b64_data else b""
            except Exception as b64_exc:
                raise _BadRequestError(f"داده Base64 نامعتبر است: {b64_exc}") from b64_exc
        else:
            core_kind = (query.get("core", [""])[0] or "").strip().lower()
            filename = unquote(query.get("filename", [headers.get("x-filename", "")])[0] or "")
            raw_bin = body
        try:
            res = await asyncio.to_thread(srv._store.import_binary, core_kind, filename, raw_bin)
        except ValueError as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        bins = await asyncio.to_thread(srv._store.get_binaries_status)
        await srv._send_json(writer, {"ok": True, "imported": res, "binaries": bins})
        return True

    if method == "POST" and path == "/api/upstream/test":
        payload = _parse_json_dict(body)
        settings = await srv._load_settings()
        raw_up = str(
            payload.get("upstream") if payload.get("upstream") is not None else (settings.get("upstream") or "")
        ).strip()
        if not raw_up:
            await srv._send_json(
                writer,
                {"ok": False, "error": "آدرس پراکسی بالادستی خالی است (مثلاً socks5://127.0.0.1:10808 وارد کنید)."},
                status=400,
                reason="Bad Request",
            )
            return True
        try:
            up_obj = parse_upstream_url(raw_up)
        except ValueError as exc:
            await srv._send_json(
                writer,
                {"ok": False, "error": f"فرمت پراکسی بالادستی نامعتبر است: {exc}"},
                status=400,
                reason="Bad Request",
            )
            return True
        if up_obj is None:
            raise _BadRequestError("آدرس پراکسی بالادستی نامعتبر است.")
        from utils.upstream import probe_upstream_proxy

        to_sec = _safe_float(payload.get("timeout"), 8.0, min_val=2.0, max_val=20.0, name="timeout")
        res_up = await probe_upstream_proxy(up_obj, timeout=to_sec)
        srv._bus.emit(
            "log",
            level="ok" if res_up.ok else "error",
            message=(
                f"تست پراکسی بالادستی ({res_up.upstream_label}): "
                + (
                    f"متصل ✅ | IP={res_up.exit_ip} | کشور={res_up.country_flag} {res_up.country_name or res_up.country_code} | پینگ={res_up.ping_ms}ms"
                    if res_up.ok
                    else f"ناموفق ❌ ({res_up.error})"
                )
            ),
        )
        await srv._send_json(
            writer,
            {"ok": True, "result": res_up.to_dict()},
        )
        return True

    if method == "POST" and path == "/api/keys/test":
        from utils.api_key_tester import SERVICE_META, VALID_KEY_TEST_TARGETS, test_api_keys_live

        payload = _parse_json_dict(body)
        settings = await srv._load_settings()

        # ساخت نقشه کلیدها: ابتدا مقادیر ذخیره‌شده، سپس در صورت ارسال مقدار غیرخالی از فرم، بازنویسی موقت برای تست پیش از ذخیره
        merged_keys: dict[str, str] = {}
        ov_keys = payload.get("keys") if isinstance(payload.get("keys"), dict) else {}
        for svc, meta in SERVICE_META.items():
            skey = meta["setting_key"]
            typed_v = str(ov_keys.get(skey) or ov_keys.get(svc) or "").strip()
            saved_v = str(settings.get(skey) or "").strip()
            merged_keys[skey] = typed_v if typed_v else saved_v

        raw_targets = payload.get("targets")
        targets: list[str] | None = None
        if isinstance(raw_targets, list):
            targets = [str(x).strip() for x in raw_targets if str(x).strip() in VALID_KEY_TEST_TARGETS]
        elif isinstance(raw_targets, str) and raw_targets.strip():
            scope = raw_targets.strip().lower()
            if scope == "ip":
                targets = ["ip2location", "proxycheck", "ipapi_is", "abuseipdb"]
            elif scope in {"services", "service", "tokens"}:
                targets = ["github", "telegram"]

        use_up = bool(payload.get("use_upstream", True))
        raw_up = str(
            payload.get("upstream") if payload.get("upstream") is not None else (settings.get("upstream") or "")
        ).strip()
        up_obj = None
        if use_up and raw_up:
            try:
                up_obj = parse_upstream_url(raw_up)
            except ValueError:
                up_obj = None

        to_sec = _safe_float(payload.get("timeout"), 8.0, min_val=2.0, max_val=20.0, name="timeout")
        report = await test_api_keys_live(
            merged_keys,
            targets=targets,
            upstream=up_obj,
            timeout_sec=to_sec,
        )
        srv._bus.emit(
            "log",
            level="ok" if report["failed_count"] == 0 and report["valid_count"] > 0 else ("warn" if report["configured_count"] == 0 else "error"),
            message=(
                f"🔑 تست زنده کلیدهای API: {report['valid_count']} معتبر / "
                f"{report['failed_count']} ناموفق / {report['configured_count']} تنظیم‌شده از {report['tested_total']} سرویس"
                + (f" (از طریق {report['used_upstream']})" if report.get("used_upstream") else "")
            ),
        )
        await srv._send_json(writer, report)
        return True

    if method == "POST" and path == "/api/doctor":
        payload = _parse_json_dict(body)
        check_net = bool(payload.get("network", False)) if isinstance(payload, dict) else False
        settings = await srv._load_settings()
        ns = _settings_to_cli_namespace(settings, srv._root)
        rep = await run_doctor(
            platform_override=ns.platform,
            xray_path=ns.xray,
            singbox_path=ns.singbox,
            output_dir=ns.output_dir,
            input_file=ns.input,
            sub_file=ns.sub,
            upstream_url=ns.upstream,
            check_network=check_net,
        )
        await srv._send_json(writer, {"ok": True, "doctor": rep.to_dict()})
        return True

    if method == "GET" and path == "/api/scan/last-run-pool":
        settings = await srv._load_settings()
        req_rid = _safe_int(query.get("run_id", ["0"])[0], 0, min_val=0, max_val=1000000, name="run_id")
        pool = await srv._get_last_run_rescan_pool(settings, run_id=req_rid)
        await srv._send_json(writer, {"ok": True, "pool": pool})
        return True

    if method == "POST" and path == "/api/scan/rescan-last":
        payload = _parse_json_dict(body)
        scope = str(payload.get("scope") or payload.get("rescan_last_run") or "both").strip().lower()
        if scope not in {"healthy", "failed", "both"}:
            await srv._send_json(
                writer,
                {"ok": False, "error": "مقدار scope نامعتبر است (فقط healthy، failed یا both مجاز است)."},
                status=400,
                reason="Bad Request",
            )
            return True
        run_id = _safe_int(payload.get("run_id") or payload.get("rescan_run_id"), 0, min_val=0, max_val=1000000, name="run_id")
        raw_stgs = payload.get("failure_stages")
        if isinstance(raw_stgs, list):
            stgs_list = [str(x).strip() for x in raw_stgs if str(x).strip()]
        else:
            stgs_list = [x.strip() for x in str(raw_stgs or "").replace(";", ",").split(",") if x.strip()]
        stages_csv = ",".join(dict.fromkeys(stgs_list))

        cur_s = await srv._load_settings()
        form_settings = payload.get("settings") if isinstance(payload.get("settings"), dict) else {}
        merged_preview = {**cur_s, **{k: v for k, v in form_settings.items() if k in {"output_dir", "db_path"}}}
        pool = await srv._get_last_run_rescan_pool(merged_preview, run_id=run_id)
        avail = (
            int(pool.get("healthy_count") or 0)
            if scope == "healthy"
            else (int(pool.get("failed_count") or 0) if scope == "failed" else int(pool.get("both_count") or 0))
        )
        if stgs_list and scope in {"failed", "both"}:
            stg_map = pool.get("failure_stages") or {}
            filt_fail = sum(int(stg_map.get(s) or 0) for s in stgs_list)
            avail = filt_fail if scope == "failed" else (int(pool.get("healthy_count") or 0) + filt_fail)
        if avail <= 0:
            await srv._send_json(
                writer,
                {
                    "ok": False,
                    "error": f"هیچ پراکسی‌ای در آخرین تست برای حالت «{scope}» یافت نشد؛ ابتدا یک اسکن انجام دهید.",
                    "pool": pool,
                },
                status=400,
                reason="Bad Request",
            )
            return True

        ok, msg = await srv._start_scan_task(
            form_settings,
            ephemeral_overrides={
                "rescan_last_run": scope,
                "rescan_run_id": run_id,
                "rescan_failure_stages": stages_csv,
                "resume": False,
            },
        )
        await srv._send_json(
            writer,
            {
                "ok": ok,
                "message": msg,
                "scope": scope,
                "run_id": int(pool.get("run_id") or 0),
                "target_count": avail,
                "pool": pool,
            },
            status=200 if ok else 409,
            reason="OK" if ok else "Conflict",
        )
        return True

    if method == "POST" and path == "/api/scan/start":
        payload = _parse_json_dict(body)
        ok, msg = await srv._start_scan_task(payload)
        await srv._send_json(writer, {"ok": ok, "message": msg}, status=200 if ok else 409, reason="OK" if ok else "Conflict")
        return True

    if method == "POST" and path == "/api/scan/stop":
        stopped = await srv._stop_scan_task()
        cur_s = await srv._load_settings()
        c_nodes, c_src = await srv._collect_client_nodes(cur_s)
        srv._bus.emit("client_nodes_updated", count=len(c_nodes), source=c_src, reason="stopped")
        srv._bus.emit(
            "log",
            level="ok",
            message=f"اسکن متوقف شد — {len(c_nodes)} پراکسی سالم یافت‌شده تا این لحظه به تب کلاینت VPN اضافه شد.",
        )
        await srv._send_json(
            writer,
            {
                "ok": True,
                "stopped": stopped,
                "client_nodes_count": len(c_nodes),
                "client_nodes": c_nodes,
                "source": c_src,
            },
        )
        return True

    if method == "GET" and path == "/api/download":
        fkey = (query.get("file", ["verified"])[0] or "verified").strip().lower()
        fname = srv._DOWNLOAD_MAP.get(fkey)
        if fname is None:
            await srv._send_json(writer, {"ok": False, "error": "Unknown file key"}, status=400, reason="Bad Request")
            return True
        settings = await srv._load_settings()
        out_dir = srv._resolve_output_dir(settings)
        target = out_dir / fname
        if not target.is_file():
            await srv._send_json(writer, {"ok": False, "error": f"{fname} not generated yet"}, status=404, reason="Not Found")
            return True
        mime = "application/json; charset=utf-8" if fname.endswith(".json") else "text/plain; charset=utf-8"
        await srv._send_response(
            writer,
            200,
            "OK",
            await asyncio.to_thread(target.read_bytes),
            content_type=mime,
            extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )
        return True

    return False


async def handle_subs_and_discover_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if method == "GET" and path.startswith("/sub/"):
        profile = path[5:].strip("/")
        settings = await srv._load_settings()
        if profile.lower().startswith("antidetect/"):
            ad_fmt = profile.split("/", 1)[1].strip("/").lower()
            from utils.antidetect_exporter import (
                build_antidetect_profile_items,
                render_adspower_csv,
                render_dolphin_csv,
                render_gologin_json,
            )
            pool_recs = await srv._load_healthy_pool_for_composer(settings)
            gw_port = srv._gateway.bound_port if (srv._gateway is not None and srv._gateway.running) else int(settings.get("gateway_port") or 10888)
            items = await asyncio.to_thread(build_antidetect_profile_items, pool_recs, gateway_port=gw_port)
            if ad_fmt == "dolphin":
                await srv._send_response(writer, 200, "OK", render_dolphin_csv(items).encode("utf-8"), content_type="text/csv; charset=utf-8", extra_headers={"Content-Disposition": 'attachment; filename="antidetect_dolphin.csv"'})
                return True
            if ad_fmt == "adspower":
                await srv._send_response(writer, 200, "OK", render_adspower_csv(items).encode("utf-8"), content_type="text/csv; charset=utf-8", extra_headers={"Content-Disposition": 'attachment; filename="antidetect_adspower.csv"'})
                return True
            if ad_fmt == "gologin":
                await srv._send_response(writer, 200, "OK", render_gologin_json(items), content_type="application/json; charset=utf-8", extra_headers={"Content-Disposition": 'attachment; filename="antidetect_gologin.json"'})
                return True
            await srv._send_response(writer, 200, "OK", orjson.dumps(items, option=orjson.OPT_INDENT_2), content_type="application/json; charset=utf-8", extra_headers={"Content-Disposition": 'attachment; filename="antidetect_profiles.json"'})
            return True
        if profile.lower().startswith("custom/"):
            slug_raw = profile.split("/", 1)[1].strip("/")
            c_prof = await asyncio.to_thread(srv._custom_subs.get_profile, slug_raw)
            if c_prof is None:
                await srv._send_json(writer, {"ok": False, "error": f"Custom profile not found: {slug_raw}"}, status=404, reason="Not Found")
                return True
            from utils.rule_sets import build_subscription_headers, ensure_local_rule_sets
            out_d_cs = srv._resolve_output_dir(settings)
            await asyncio.to_thread(ensure_local_rule_sets, out_d_cs)
            req_host = headers.get("host") or f"127.0.0.1:{srv._bound_port}"
            use_rs = (query.get("rules", ["1"])[0] or "1").lower() not in {"0", "false", "no"}
            rules_url = f"http://{req_host}/rules" if use_rs else ""
            pool_recs = await srv._load_healthy_pool_for_composer(settings)
            payload_b, c_mime, matched_cnt, _ = await asyncio.to_thread(
                render_custom_subscription, pool_recs, c_prof, rules_base_url=rules_url
            )
            sub_hdrs = build_subscription_headers(
                f"XrayEngine-{c_prof.name}",
                matched_nodes=matched_cnt,
                total_nodes=len(pool_recs),
            )
            await srv._send_response(
                writer,
                200,
                "OK",
                payload_b,
                content_type=c_mime,
                extra_headers=sub_hdrs,
            )
            return True
        out_dir = srv._resolve_output_dir(settings)
        exp_dir = out_dir / "exports"

        from web_routes.v89_routes import handle_warp_subscription
        if await handle_warp_subscription(srv, profile, query, settings, writer):
            return True
        sub_files: dict[str, tuple[Path, str]] = {
            "verified": (out_dir / "verified.txt", "text/plain; charset=utf-8"),
            "clean": (out_dir / "clean_residential.txt", "text/plain; charset=utf-8"),
            "verified-b64": (exp_dir / "verified_base64.txt", "text/plain; charset=utf-8"),
            "clean-b64": (exp_dir / "clean_base64.txt", "text/plain; charset=utf-8"),
            "clash": (exp_dir / "clash_verified.yaml", "text/yaml; charset=utf-8"),
            "clash.yaml": (exp_dir / "clash_verified.yaml", "text/yaml; charset=utf-8"),
            "clash-clean": (exp_dir / "clash_clean.yaml", "text/yaml; charset=utf-8"),
            "singbox": (exp_dir / "singbox_verified.json", "application/json; charset=utf-8"),
            "singbox-clean": (exp_dir / "singbox_clean.json", "application/json; charset=utf-8"),
            "xray": (exp_dir / "xray_balanced.json", "application/json; charset=utf-8"),
            "xray-chocolate4u": (exp_dir / "xray_balanced_chocolate4u.json", "application/json; charset=utf-8"),
            "warp-xray": (exp_dir / "warp_chained_xray.json", "application/json; charset=utf-8"),
            "warp-chocolate4u": (exp_dir / "warp_chained_xray_chocolate4u.json", "application/json; charset=utf-8"),
            "warp-singbox": (exp_dir / "warp_chained_singbox.json", "application/json; charset=utf-8"),
            "kyc": (out_dir / "kyc_bank_ready.txt", "text/plain; charset=utf-8"),
            "smart-chain-xray": (exp_dir / "smart_chain_xray.json", "application/json; charset=utf-8"),
            "smart-chain-chocolate4u": (exp_dir / "smart_chain_xray_chocolate4u.json", "application/json; charset=utf-8"),
            "smart-chain-singbox": (exp_dir / "smart_chain_singbox.json", "application/json; charset=utf-8"),
            "smart-chain-clash": (exp_dir / "smart_chain_clash.yaml", "text/yaml; charset=utf-8"),
            "shadowrocket": (exp_dir / "shadowrocket.txt", "text/plain; charset=utf-8"),
            "surge": (exp_dir / "surge.conf", "text/plain; charset=utf-8"),
            "quanx": (exp_dir / "quanx.txt", "text/plain; charset=utf-8"),
            "xray-balancer": (exp_dir / "xray_observatory_balancer.json", "application/json; charset=utf-8"),
            "xray-balancer-chocolate4u": (exp_dir / "xray_observatory_chocolate4u.json", "application/json; charset=utf-8"),
            "mihomo-balancer": (exp_dir / "mihomo_smart_balancer.yaml", "text/yaml; charset=utf-8"),
            "singbox-balancer": (exp_dir / "singbox_urltest_balancer.json", "application/json; charset=utf-8"),
            "cf-multi-edge": (exp_dir / "cf_multi_edge_uris.txt", "text/plain; charset=utf-8"),
            "cf-multi-edge-xray": (exp_dir / "cf_multi_edge_xray.json", "application/json; charset=utf-8"),
            "cf-multi-edge-chocolate4u": (exp_dir / "cf_multi_edge_xray_chocolate4u.json", "application/json; charset=utf-8"),
            "cf-multi-edge-singbox": (exp_dir / "cf_multi_edge_singbox.json", "application/json; charset=utf-8"),
            "cf-multi-edge-clash": (exp_dir / "cf_multi_edge_clash.yaml", "text/yaml; charset=utf-8"),
            "multi-cdn-xray": (exp_dir / "multi_cdn_failover_xray.json", "application/json; charset=utf-8"),
            "multi-cdn-chocolate4u": (exp_dir / "multi_cdn_failover_xray_chocolate4u.json", "application/json; charset=utf-8"),
            "multi-cdn-singbox": (exp_dir / "multi_cdn_failover_singbox.json", "application/json; charset=utf-8"),
            "multi-cdn-clash": (exp_dir / "multi_cdn_failover_clash.yaml", "text/yaml; charset=utf-8"),
            "fragment-v2rayng": (exp_dir / "fragment_v2rayng.json", "application/json; charset=utf-8"),
            "fragment-chocolate4u": (exp_dir / "fragment_v2rayng_chocolate4u.json", "application/json; charset=utf-8"),
            "fragment-singbox": (exp_dir / "fragment_singbox.json", "application/json; charset=utf-8"),
            "elastic-xray": (exp_dir / "elastic_frozen_xray.json", "application/json; charset=utf-8"),
            "elastic-singbox": (exp_dir / "elastic_frozen_singbox.json", "application/json; charset=utf-8"),
            "region-batch-xray": (exp_dir / "region_batch_xray.json", "application/json; charset=utf-8"),
            "region-batch-chocolate4u": (exp_dir / "region_batch_xray_chocolate4u.json", "application/json; charset=utf-8"),
            "region-batch-singbox": (exp_dir / "region_batch_singbox.json", "application/json; charset=utf-8"),
            "region-batch-clash": (exp_dir / "region_batch_clash.yaml", "text/yaml; charset=utf-8"),
            "region-batch-uris": (exp_dir / "region_batch_uris.txt", "text/plain; charset=utf-8"),
            "region-batch-base64": (exp_dir / "region_batch_base64.txt", "text/plain; charset=utf-8"),
            "best-iran-direct-chocolate4u": (exp_dir / "best_proxy_iran_direct_chocolate4u.json", "application/json; charset=utf-8"),
            "best-iran-direct-xray": (exp_dir / "best_proxy_iran_direct_xray.json", "application/json; charset=utf-8"),
            "best-iran-direct-singbox": (exp_dir / "best_proxy_iran_direct_singbox.json", "application/json; charset=utf-8"),
            "best-iran-direct-clash": (exp_dir / "best_proxy_iran_direct_clash.yaml", "text/yaml; charset=utf-8"),
        }
        target_pair = sub_files.get(profile.lower())
        if target_pair is None and profile.lower().startswith("country/"):
            cc_safe = re.sub(r"[^A-Za-z0-9_-]", "", profile.split("/", 1)[1]).upper()
            if cc_safe:
                target_pair = (exp_dir / "by_country" / f"{cc_safe}.txt", "text/plain; charset=utf-8")
        elif target_pair is None and profile.lower().startswith("protocol/"):
            pr_safe = re.sub(r"[^A-Za-z0-9_-]", "", profile.split("/", 1)[1]).lower()
            if pr_safe:
                target_pair = (exp_dir / "by_protocol" / f"{pr_safe}.txt", "text/plain; charset=utf-8")
        elif target_pair is None and profile.lower().startswith("region-batch/"):
            parts_rb = profile.split("/")
            if len(parts_rb) >= 3:
                bid_safe = re.sub(r"[^A-Za-z0-9_-]", "", parts_rb[1])
                fmt_safe = parts_rb[2].lower()
                rb_map = {
                    "xray": ("xray_batch.json", "application/json; charset=utf-8"),
                    "chocolate4u": ("xray_chocolate4u_batch.json", "application/json; charset=utf-8"),
                    "singbox": ("singbox_batch.json", "application/json; charset=utf-8"),
                    "clash": ("clash_batch.yaml", "text/yaml; charset=utf-8"),
                    "uris": ("batch_uris.txt", "text/plain; charset=utf-8"),
                    "base64": ("batch_base64.txt", "text/plain; charset=utf-8"),
                }
                if bid_safe and fmt_safe in rb_map:
                    fn_rb, ct_rb = rb_map[fmt_safe]
                    target_pair = (exp_dir / "region_batches" / bid_safe / fn_rb, ct_rb)
        elif target_pair is None and profile.lower().startswith("cdn/"):
            cdn_safe = re.sub(r"[^A-Za-z0-9_-]", "", profile.split("/", 1)[1])
            if cdn_safe:
                target_pair = (exp_dir / "by_cdn" / f"{cdn_safe}.txt", "text/plain; charset=utf-8")

        if target_pair is None:
            await srv._send_json(writer, {"ok": False, "error": f"Unknown subscription profile: {profile}"}, status=404, reason="Not Found")
            return True
        t_path, t_mime = target_pair
        if not t_path.is_file():
            await srv._send_json(writer, {"ok": False, "error": f"Profile '{profile}' not generated yet (run a scan first)"}, status=404, reason="Not Found")
            return True
        raw_sub = await asyncio.to_thread(t_path.read_bytes)
        from utils.rule_sets import build_subscription_headers
        n_lines = max(1, raw_sub.count(b"\n"))
        await srv._send_response(
            writer,
            200,
            "OK",
            raw_sub,
            content_type=t_mime,
            extra_headers=build_subscription_headers(f"XrayEngine-{profile}", matched_nodes=n_lines, total_nodes=n_lines),
        )
        return True

    if method == "GET" and path == "/api/qr":
        txt = (query.get("text", [""])[0] or "").strip()
        if not txt:
            await srv._send_json(writer, {"ok": False, "error": "Missing text parameter"}, status=400, reason="Bad Request")
            return True
        from utils.qr_svg import generate_qr_svg
        try:
            svg = generate_qr_svg(txt, scale=5, border=3)
        except ValueError as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        await srv._send_response(writer, 200, "OK", svg.encode("utf-8"), content_type="image/svg+xml; charset=utf-8")
        return True

    if method == "GET" and path == "/api/sub-leaderboard":
        settings = await srv._load_settings()
        ns = _settings_to_cli_namespace(settings, srv._root)
        db_p = ns.db or (ns.output_dir / "proxy_scanner.db")
        items: list[dict[str, Any]] = []
        if db_p.is_file():
            async with srv._open_db(db_p) as db_lb:
                items = await db_lb.get_sub_leaderboard(limit=200)  # type: ignore[assignment]
        await srv._send_json(writer, {"ok": True, "items": items})
        return True

    return False


async def handle_sub_discovery_and_cores_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    """مسیرهای کشف خودکار ساب (GitHub/Web)، هرس ساب‌های مرده و نصب خودکار هسته‌ها."""
    if method == "GET" and path == "/api/sub-discover/status":
        await srv._send_json(writer, {"ok": True, "discover": srv._discover_state})
        return True

    if method == "POST" and path == "/api/sub-discover/start":
        if srv._discover_task is not None and not srv._discover_task.done():
            await srv._send_json(writer, {"ok": False, "error": "کشف خودکار ساب در حال اجرا است؛ ابتدا آن را متوقف کنید."}, status=409, reason="Conflict")
            return True
        payload = _parse_json_dict(body)

        settings = await srv._load_settings()
        # ذخیره ماندگار تنظیمات کشف ساب در web_settings.json و .env
        save_patch: dict[str, Any] = {}
        for sk in (
            "discover_use_github_search", "discover_use_curated", "discover_keywords",
            "discover_custom_sources", "discover_max_repos", "discover_max_files_per_repo",
            "discover_pushed_days", "discover_min_proxies", "discover_max_valid_subs",
            "discover_concurrency", "discover_dedup_content", "discover_auto_save",
            "discover_save_mode", "discover_use_upstream", "github_token",
        ):
            if sk in payload:
                save_patch[sk] = payload[sk]
        if save_patch:
            clean_patch = prepare_web_settings_update(save_patch, settings)
            if clean_patch:
                settings = await asyncio.to_thread(srv._store.save, clean_patch)

        from utils.sub_discoverer import DEFAULT_GITHUB_KEYWORDS, DiscoverOptions, run_sub_discovery

        kw_raw = str(settings.get("discover_keywords") or "").strip()
        keywords = [k.strip() for k in re.split(r"[,\r\n]+", kw_raw) if k.strip()] if kw_raw else list(DEFAULT_GITHUB_KEYWORDS)
        custom_raw = str(settings.get("discover_custom_sources") or "")
        custom_sources = [ln.strip() for ln in custom_raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]

        use_up_flag = bool(settings.get("discover_use_upstream", True))
        up_raw = str(payload.get("upstream") if payload.get("upstream") is not None else (settings.get("upstream") or "")).strip()
        try:
            up_obj = parse_upstream_url(up_raw) if (use_up_flag and up_raw) else None
        except ValueError as exc:
            await srv._send_json(writer, {"ok": False, "error": f"پراکسی بالادستی نامعتبر: {exc}"}, status=400, reason="Bad Request")
            return True

        sub_p = Path(str(settings.get("sub_file") or "sub.txt"))
        if not sub_p.is_absolute():
            sub_p = srv._root / sub_p
        out_dir = srv._resolve_output_dir(settings)

        opts = DiscoverOptions(
            use_github_search=bool(settings.get("discover_use_github_search", True)),
            use_curated_repos=bool(settings.get("discover_use_curated", True)),
            keywords=keywords,
            custom_sources=custom_sources,
            github_token=str(settings.get("github_token") or "").strip(),
            max_repos=max(1, min(60, int(settings.get("discover_max_repos") or 15))),
            max_files_per_repo=max(1, min(25, int(settings.get("discover_max_files_per_repo") or 6))),
            max_candidates=_safe_int(payload.get("max_candidates"), 180, min_val=10, max_val=500, name="max_candidates"),
            max_valid_subs=max(1, min(300, int(settings.get("discover_max_valid_subs") or 100))),
            min_proxies_per_sub=max(1, min(500, int(settings.get("discover_min_proxies") or 3))),
            pushed_within_days=max(1, min(1000, int(settings.get("discover_pushed_days") or 60))),
            concurrency=max(2, min(24, int(settings.get("discover_concurrency") or 10))),
            dedup_by_content=bool(settings.get("discover_dedup_content", True)),
            auto_save_sub=bool(settings.get("discover_auto_save", True)),
            save_mode="replace" if str(settings.get("discover_save_mode") or "merge") == "replace" else "merge",
        )

        srv._discover_state = {
            "running": True,
            "phase": "starting",
            "message": "شروع کشف خودکار سابسکریپشن از گیت‌هاب و منابع وب...",
            "done": 0,
            "total": 0,
            "repos_scanned": 0,
            "pages_scanned": 0,
            "candidates_found": 0,
            "verified_count": 0,
            "total_proxies_discovered": 0,
            "result": None,
            "error": "",
        }
        srv._bus.emit("sub_discover_progress", **srv._discover_state)

        async def _run_discover_job() -> None:
            def _on_prog(ev_d: dict[str, Any]) -> None:
                srv._discover_state.update(ev_d)
                srv._discover_state["running"] = True
                srv._bus.emit("sub_discover_progress", **ev_d)

            try:
                d_res = await run_sub_discovery(
                    opts,
                    sub_file_path=sub_p,
                    output_dir=out_dir,
                    upstream=up_obj,
                    progress_callback=_on_prog,
                )
                res_dict = d_res.to_dict()
                sub_txt_after = await asyncio.to_thread(sub_p.read_text, "utf-8", "replace") if sub_p.is_file() else ""
                srv._discover_state.update(
                    {
                        "running": False,
                        "phase": "done",
                        "message": f"کشف تکمیل شد: {d_res.verified_count} فایل ساب سالم ({d_res.total_proxies_discovered:,} پراکسی)",
                        "repos_scanned": d_res.repos_scanned,
                        "pages_scanned": d_res.pages_scanned,
                        "candidates_found": d_res.candidates_found,
                        "verified_count": d_res.verified_count,
                        "total_proxies_discovered": d_res.total_proxies_discovered,
                        "result": res_dict,
                        "error": "",
                    }
                )
                srv._bus.emit("sub_discover_done", result=res_dict, sub_content=sub_txt_after)
                srv._bus.emit(
                    "log",
                    level="ok",
                    message=(
                        f"کشف خودکار ساب کامل شد: {d_res.verified_count} لینک سالم از {d_res.repos_scanned} مخزن "
                        f"({d_res.total_proxies_discovered:,} پراکسی)"
                        + (f" | ذخیره خودکار در {sub_p.name} (کل={d_res.saved_total_urls}، جدید={d_res.saved_new_urls})" if d_res.saved_sub_path else "")
                    ),
                )
            except asyncio.CancelledError:
                srv._discover_state["running"] = False
                srv._discover_state["phase"] = "stopped"
                srv._discover_state["message"] = "کشف خودکار توسط کاربر متوقف شد"
                srv._bus.emit("sub_discover_progress", running=False, phase="stopped", message="کشف خودکار متوقف شد")
            except Exception as exc:
                _LOG.warning("Sub discovery failed: %s", exc)
                srv._discover_state["running"] = False
                srv._discover_state["phase"] = "error"
                srv._discover_state["error"] = str(exc)
                srv._discover_state["message"] = f"خطا: {exc}"
                srv._bus.emit("sub_discover_error", error=str(exc))

        srv._discover_task = asyncio.create_task(_run_discover_job())
        await srv._send_json(writer, {"ok": True, "message": "started"})
        return True

    if method == "POST" and path == "/api/sub-discover/stop":
        stopped = False
        if srv._discover_task is not None and not srv._discover_task.done():
            srv._discover_task.cancel()
            await asyncio.gather(srv._discover_task, return_exceptions=True)
            srv._discover_task = None
            stopped = True
        srv._discover_state["running"] = False
        await srv._send_json(writer, {"ok": True, "stopped": stopped})
        return True

    if method == "POST" and path == "/api/sub-discover/apply":
        payload = _parse_json_dict(body)
        raw_urls = payload.get("urls")
        if not isinstance(raw_urls, list) or not raw_urls:
            res_obj = srv._discover_state.get("result")
            if isinstance(res_obj, dict):
                raw_urls = [
                    it["url"]
                    for it in (res_obj.get("items") or [])
                    if it.get("ok") and not it.get("is_duplicate_content")
                ]
            else:
                raw_urls = []
        urls = [str(u).strip() for u in raw_urls if str(u).strip()]
        if not urls:
            await srv._send_json(writer, {"ok": False, "error": "هیچ لینک ساب سالمی برای ذخیره انتخاب نشده است"}, status=400, reason="Bad Request")
            return True
        mode = "replace" if str(payload.get("mode") or "merge").strip().lower() == "replace" else "merge"
        settings = await srv._load_settings()
        sub_p = Path(str(settings.get("sub_file") or "sub.txt"))
        if not sub_p.is_absolute():
            sub_p = srv._root / sub_p
        from utils.sub_discoverer import save_discovered_to_sub_file
        total_u, added_u = await asyncio.to_thread(save_discovered_to_sub_file, sub_p, urls, mode=mode)
        if bool(payload.get("enable_sub_mode", True)):
            await asyncio.to_thread(srv._store.save, {"use_sub_file": True}, sync_dotenv=False)
        sub_txt = await asyncio.to_thread(sub_p.read_text, "utf-8", "replace")
        await srv._send_json(
            writer,
            {
                "ok": True,
                "path": str(sub_p),
                "mode": mode,
                "total_urls": total_u,
                "added_urls": added_u,
                "sub_content": sub_txt,
            },
        )
        return True

    if method == "POST" and path == "/api/sub-prune":
        payload = _parse_json_dict(body)
        dead_urls = set(str(u).strip() for u in (payload.get("dead_urls") or []) if str(u).strip())
        if not dead_urls:
            await srv._send_json(writer, {"ok": True, "removed": 0})
            return True
        settings = await srv._load_settings()
        sub_p = Path(str(settings.get("sub_file") or "sub.txt"))
        if not sub_p.is_absolute():
            sub_p = srv._root / sub_p
        if not sub_p.is_file():
            await srv._send_json(writer, {"ok": True, "removed": 0})
            return True
        orig_lines = (await asyncio.to_thread(sub_p.read_text, "utf-8", "replace")).splitlines()
        kept = [ln for ln in orig_lines if ln.strip() not in dead_urls]
        removed = len(orig_lines) - len(kept)
        if removed > 0:
            from utils.io_helpers import atomic_write_lines
            await asyncio.to_thread(atomic_write_lines, sub_p, kept, preserve_nonempty_if_empty=False)
        await srv._send_json(writer, {"ok": True, "removed": removed, "remaining": len(kept)})
        return True

    if method == "POST" and path == "/api/install-core":
        if srv._scan_task is not None and not srv._scan_task.done():
            await srv._send_json(writer, {"ok": False, "error": "امکان نصب هسته حین اجرای اسکن وجود ندارد"}, status=409, reason="Conflict")
            return True
        payload = _parse_json_dict(body)
        core_kind = str(payload.get("core") or "xray").strip().lower()
        settings = await srv._load_settings()
        up_raw = str(payload.get("upstream") if payload.get("upstream") is not None else (settings.get("upstream") or "")).strip()
        try:
            up_obj = parse_upstream_url(up_raw) if up_raw else None
        except ValueError as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        from utils.core_installer import CoreBinaryInstaller
        inst = CoreBinaryInstaller(project_root=srv._root)
        try:
            res = await inst.install_core(core_kind, upstream=up_obj, platform_override=str(settings.get("platform") or "auto"))
        except Exception as exc:
            await srv._send_json(writer, {"ok": False, "error": str(exc)}, status=502, reason="Bad Gateway")
            return True
        bins = await asyncio.to_thread(srv._store.get_binaries_status)
        await srv._send_json(writer, {"ok": True, "installed": res, "binaries": bins})
        return True

    return False
