"""Modular v99 Web Routes — Native Obfuscation & Fragment Grid Lab (Unified AutoTuner Control)."""
from __future__ import annotations

import asyncio
import re
from typing import Any

from config import AppConfig
from parsers.validators import ValidationError
from utils import json_compat as orjson
from utils.obfs_benchmark_engine import (
    generate_obfs_permutations,
    get_obfs_catalog,
    resolve_obfs_core_control,
)

V99_EXACT_ROUTES: frozenset[str] = frozenset(
    {
        "/api/obfs-lab/catalog",
        "/api/obfs-lab/preview",
        "/api/obfs-lab/status",
        "/api/obfs-lab/start",
        "/api/obfs-lab/stop",
        "/api/obfs-lab/export-variant",
        "/api/scan-modes",
        "/api/scan-modes/apply",
    }
)


async def handle_v99_routes(
    server: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    from web_server import _parse_json_dict, _safe_float, _safe_int

    if path not in V99_EXACT_ROUTES:
        return False


    if method == "GET" and path == "/api/scan-modes":
        from utils.platform_env import detect_platform
        from utils.scan_speed_modes import get_scan_modes_catalog

        plat_ov = (query.get("platform", ["auto"])[0] or "auto").strip().lower()
        info = detect_platform(plat_ov)
        cat = get_scan_modes_catalog(info)
        await server._send_json(writer, {"ok": True, "scan_modes": cat})
        return True

    if method == "POST" and path == "/api/scan-modes/apply":
        from utils.platform_env import detect_platform
        from utils.scan_speed_modes import compute_scan_mode_values, normalize_scan_speed_mode
        from utils.web_security import sanitize_settings_for_browser

        payload = _parse_json_dict(body)
        mode = normalize_scan_speed_mode(str(payload.get("mode") or "balanced"))
        plat_ov = str(payload.get("platform") or "auto").strip().lower()
        persist = bool(payload.get("save", False))
        info = detect_platform(plat_ov)
        vals = compute_scan_mode_values(mode, platform_info=info)
        resp_obj: dict[str, Any] = {
            "ok": True,
            "mode": mode,
            "platform_label": info.display_label,
            "values": vals,
        }
        if persist:
            saved = await asyncio.to_thread(server._store.save, vals, sync_dotenv=False)
            safe_saved, secrets_meta = sanitize_settings_for_browser(saved)
            resp_obj["settings"] = safe_saved
            resp_obj["secrets_meta"] = secrets_meta
            resp_obj["core_control"] = resolve_obfs_core_control(saved)
            server._bus.emit("log", level="info", message=f"مُد سرعت اسکن روی «{mode}» تنظیم و ذخیره شد ({len(vals)} فاکتور سرعت).")
        await server._send_json(writer, resp_obj)
        return True

    if method == "GET" and path == "/api/obfs-lab/catalog":
        settings = await server._load_settings()
        cat = get_obfs_catalog(settings)
        await server._send_json(writer, {"ok": True, "catalog": cat, "status": server._obfs_lab.status(settings=settings)})
        return True

    if method == "GET" and path == "/api/obfs-lab/status":
        settings = await server._load_settings()
        await server._send_json(writer, {"ok": True, "obfs_lab": server._obfs_lab.status(settings=settings)})
        return True

    if method == "POST" and path == "/api/obfs-lab/preview":
        payload = _parse_json_dict(body)
        uri = str(payload.get("uri") or "").strip()
        if not uri:
            await server._send_json(
                writer, {"ok": False, "error": "لینک پراکسی سالم برای تحلیل وارد نشده است."}, status=400, reason="Bad Request"
            )
            return True
        settings = await server._load_settings()
        core_ctrl = resolve_obfs_core_control(settings)
        mode = str(payload.get("mode") or "smart_full").strip().lower()
        max_perms = _safe_int(payload.get("max_permutations"), 80, min_val=1, max_val=500, name="max_permutations")
        rounds = _safe_int(payload.get("rounds"), 3, min_val=1, max_val=10, name="rounds")
        sel_dims = payload.get("selected_dimensions") if isinstance(payload.get("selected_dimensions"), dict) else None
        try:
            caps, variants = await asyncio.to_thread(
                generate_obfs_permutations,
                uri,
                mode=mode,
                selected_dimensions=sel_dims,
                fragment_packets=payload.get("fragment_packets"),
                fragment_lengths=payload.get("fragment_lengths"),
                fragment_intervals=payload.get("fragment_intervals"),
                fragment_engine=str(payload.get("fragment_engine") or "finalmask"),
                max_permutations=max_perms,
            )
        except (ValidationError, ValueError) as exc:
            await server._send_json(writer, {"ok": False, "error": f"لینک پراکسی نامعتبر است: {exc}"}, status=400, reason="Bad Request")
            return True

        eff_conc = max(1, int(core_ctrl.get("resolved_instances") or 1))
        est_per_var_sec = round(1.8 + rounds * 0.65 + 1.4, 1)
        est_total_sec = round((len(variants) * est_per_var_sec) / eff_conc, 1)
        await server._send_json(
            writer,
            {
                "ok": True,
                "proxy": caps["proxy"],
                "applicable_dimensions": caps["applicable_dimensions"],
                "dimension_meta": caps["dimension_meta"],
                "fragment_grid_defaults": caps.get("fragment_grid_defaults"),
                "core_control": core_ctrl,
                "total_permutations": len(variants),
                "estimated_sec": est_total_sec,
                "variants": [v.to_dict() for v in variants],
            },
        )
        return True

    if method == "POST" and path == "/api/obfs-lab/start":
        payload = _parse_json_dict(body)
        uri = str(payload.get("uri") or "").strip()
        if not uri:
            await server._send_json(
                writer, {"ok": False, "error": "لطفاً ابتدا یک پراکسی سالم انتخاب یا لینک آن را وارد کنید."}, status=400, reason="Bad Request"
            )
            return True
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        app_cfg, _ = server._build_app_config(settings)

        mode = str(payload.get("mode") or "smart_full").strip().lower()
        sel_dims = payload.get("selected_dimensions") if isinstance(payload.get("selected_dimensions"), dict) else None
        max_perms = _safe_int(payload.get("max_permutations"), 80, min_val=1, max_val=500, name="max_permutations")
        rounds = _safe_int(payload.get("rounds"), 3, min_val=1, max_val=10, name="rounds")
        dl_bytes = _safe_int(payload.get("download_bytes"), 262_144, min_val=65_536, max_val=2_097_152, name="download_bytes")
        to_sec = _safe_float(payload.get("timeout_sec"), 6.0, min_val=2.0, max_val=25.0, name="timeout_sec")
        val_cfg = bool(payload.get("validate_configs", True))

        try:
            start_info = await server._obfs_lab.start(
                uri=uri,
                config=app_cfg,
                output_dir=out_dir,
                settings=settings,
                mode=mode,
                selected_dimensions=sel_dims,
                fragment_packets=payload.get("fragment_packets"),
                fragment_lengths=payload.get("fragment_lengths"),
                fragment_intervals=payload.get("fragment_intervals"),
                fragment_engine=str(payload.get("fragment_engine") or "finalmask"),
                max_permutations=max_perms,
                rounds=rounds,
                download_bytes=dl_bytes,
                timeout_sec=to_sec,
                validate_configs=val_cfg,
            )
        except (ValidationError, ValueError, RuntimeError) as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True

        cc = start_info.get("core_control") or {}
        server._bus.emit(
            "log",
            level="info",
            message=(
                f"آزمایشگاه جایگشت مخفی‌سازی آغاز شد: {start_info['total_planned']} حالت ({mode}) | "
                f"هر حالت یک هسته جداگانه | کنترل هسته‌ها: {cc.get('reason_fa', cc.get('mode', 'auto'))}"
            ),
        )
        await server._send_json(writer, {"ok": True, **start_info, "obfs_lab": server._obfs_lab.status(settings=settings)})
        return True

    if method == "POST" and path == "/api/obfs-lab/stop":
        settings = await server._load_settings()
        st = await server._obfs_lab.stop()
        st["core_control"] = resolve_obfs_core_control(settings)
        server._bus.emit("log", level="warn", message="آزمایشگاه مخفی‌سازی متوقف شد و گزارش نتایج تست‌شده ذخیره گردید.")
        await server._send_json(writer, {"ok": True, "obfs_lab": st})
        return True

    if method == "GET" and path == "/api/obfs-lab/export-variant":
        vid = (query.get("variant_id", [""])[0] or "").strip()
        iran_dir = (query.get("iran_direct", ["1"])[0] or "1").strip().lower() not in {"0", "false", "no"}
        dl_flag = (query.get("download", ["0"])[0] or "0").strip().lower() in {"1", "true", "yes"}
        cfg_obj = server._obfs_lab.export_variant_config(vid, iran_direct=iran_dir)
        if cfg_obj is None:
            await server._send_json(
                writer,
                {"ok": False, "error": "هنوز آزمایشی اجرا نشده یا شناسه جایگشت یافت نشد."},
                status=404,
                reason="Not Found",
            )
            return True
        if dl_flag:
            raw = orjson.dumps(cfg_obj, option=orjson.OPT_INDENT_2)
            safe_vid = re.sub(r"[^A-Za-z0-9_.-]+", "_", vid or "winner").strip("._-") or "winner"
            fname = f"obfs_{safe_vid[:48]}_config.json"
            await server._send_response(
                writer,
                200,
                "OK",
                raw,
                content_type="application/json; charset=utf-8",
                extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
            return True
        await server._send_json(writer, {"ok": True, "variant_id": vid or "winner", "config": cfg_obj})
        return True

    return False
