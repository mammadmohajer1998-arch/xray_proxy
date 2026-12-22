"""Modular v97 Web Routes — Aether Multi-Instance Pool, Reverse Proxy->Aether Cleaner & Standalone Aether Direct VPN Client."""
from __future__ import annotations

import asyncio
from typing import Any

from utils.aether_core import AetherConfig
from utils.aether_pool import AetherPoolConfig
from utils.vpn_client import VALID_CLIENT_SETTING_KEYS, VpnClientConfig
from utils.web_security import prepare_web_settings_update

V97_EXACT_ROUTES: frozenset[str] = frozenset(
    {
        "/api/aether/pool/status",
        "/api/aether/pool/start",
        "/api/aether/pool/stop",
        "/api/aether/pool/use-as-upstream",
        "/api/aether/reverse/status",
        "/api/aether/reverse/start",
        "/api/aether/reverse/stop",
        "/api/aether/reverse/test",
        "/api/client/connect-aether-direct",
        "/api/warp/register-via-aether",
        "/api/aether/ironclad-verify",
    }
)


async def handle_v97_routes(
    server: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    from web_server import _parse_json_dict, _safe_float, _safe_int

    if path not in V97_EXACT_ROUTES:
        return False

    # --- 1) Multi-Instance Aether Pool (حذف گلوگاه سرعت تک‌لوله در لایه ۵) ---
    if method == "GET" and path == "/api/aether/pool/status":
        await server._send_json(writer, {"ok": True, "pool": server._aether_pool.status()})
        return True

    if method == "POST" and path == "/api/aether/pool/start":
        payload = _parse_json_dict(body)
        cur_s = await server._load_settings()
        save_p: dict[str, Any] = {}
        for k_in, k_st in (
            ("instance_count", "aether_pool_count"),
            ("base_socks_port", "aether_pool_base_port"),
            ("balancer_port", "aether_pool_balancer_port"),
            ("exit_loc", "aether_exit_loc"),
        ):
            if k_in in payload and payload[k_in] is not None:
                save_p[k_st] = payload[k_in]
        if save_p:
            clean_upd = prepare_web_settings_update(save_p, cur_s)
            if clean_upd:
                cur_s = await asyncio.to_thread(server._store.save, clean_upd, sync_dotenv=False)

        pool_cfg = AetherPoolConfig.from_settings(cur_s, payload)
        ae_cfg = AetherConfig.from_settings(cur_s)
        _, _, ae_exp = server._resolve_core_paths(cur_s)
        out_dir = server._resolve_output_dir(cur_s)
        try:
            st_p = await server._aether_pool.start(
                pool_cfg,
                base_aether_cfg=ae_cfg,
                output_dir=out_dir,
                explicit_bin=ae_exp,
            )
        except (ValueError, FileNotFoundError) as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True

        up_applied = ""
        if bool(payload.get("use_as_upstream", True)):
            up_applied = st_p["upstream_url"]
            rec_dpi = int(st_p.get("recommended_upstream_dpi_concurrency") or 20)
            await asyncio.to_thread(
                server._store.save,
                {"upstream": up_applied, "upstream_dpi_concurrency": rec_dpi},
                sync_dotenv=False,
            )
        server._bus.emit(
            "log",
            level="ok",
            message=f"استخر چندنمونه‌ای Aether روشن شد ({st_p['active_instances']} نمونه مستقل /24) -> {st_p['upstream_url']}",
        )
        await server._send_json(writer, {"ok": True, "pool": st_p, "upstream": up_applied})
        return True

    if method == "POST" and path == "/api/aether/pool/stop":
        st_p = await server._aether_pool.stop()
        server._bus.emit("log", level="info", message="استخر چندنمونه‌ای Aether متوقف شد.")
        await server._send_json(writer, {"ok": True, "pool": st_p})
        return True

    if method == "POST" and path == "/api/aether/pool/use-as-upstream":
        payload = _parse_json_dict(body)
        st_p = server._aether_pool.status()
        up_url = st_p["upstream_url"]
        up_mode = str(payload.get("upstream_mode") or "dual").strip().lower()
        if up_mode not in {"dual", "only"}:
            up_mode = "dual"
        rec_dpi = int(st_p.get("recommended_upstream_dpi_concurrency") or 20)
        await asyncio.to_thread(
            server._store.save,
            {"upstream": up_url, "upstream_mode": up_mode, "upstream_dpi_concurrency": rec_dpi},
            sync_dotenv=False,
        )
        server._bus.emit(
            "log",
            level="ok",
            message=f"استخر چندنمونه‌ای Aether به‌عنوان Upstream اسکنر انتخاب شد: {up_url} (upstream_dpi_concurrency={rec_dpi})",
        )
        await server._send_json(
            writer,
            {"ok": True, "upstream": up_url, "upstream_mode": up_mode, "upstream_dpi_concurrency": rec_dpi, "pool": st_p},
        )
        return True

    # --- 2) Reverse Proxy -> Aether Datacenter Cleaner ---
    if method == "GET" and path == "/api/aether/reverse/status":
        await server._send_json(writer, {"ok": True, "reverse": server._reverse_aether.status()})
        return True

    if method == "POST" and path == "/api/aether/reverse/start":
        payload = _parse_json_dict(body)
        cur_s = await server._load_settings()
        uri = str(payload.get("uri") or "").strip()
        if not uri:
            await server._send_json(writer, {"ok": False, "error": "لینک پراکسی دیتاسنتر برای تمیزسازی معکوس وارد نشده است."}, status=400, reason="Bad Request")
            return True
        proto = str(payload.get("protocol") or cur_s.get("aether_reverse_protocol") or "masque").strip().lower()
        exit_loc = str(payload.get("exit_loc") if "exit_loc" in payload else cur_s.get("aether_reverse_exit_loc") or cur_s.get("aether_exit_loc") or "").strip()
        try:
            s_port = max(1024, min(65534, int(payload.get("socks_port") or cur_s.get("aether_reverse_socks_port") or 1842)))
        except (TypeError, ValueError):
            s_port = 1842
        try:
            h_port = max(1024, min(65535, int(payload.get("http_port") or cur_s.get("aether_reverse_http_port") or 1843)))
        except (TypeError, ValueError):
            h_port = 1843

        await asyncio.to_thread(
            server._store.save,
            {
                "aether_reverse_protocol": proto,
                "aether_reverse_socks_port": s_port,
                "aether_reverse_http_port": h_port,
                "aether_reverse_exit_loc": exit_loc,
            },
            sync_dotenv=False,
        )
        xr_exp, _, ae_exp = server._resolve_core_paths(cur_s)
        out_dir = server._resolve_output_dir(cur_s)
        ae_cfg = AetherConfig.from_settings(cur_s)
        try:
            st_r = await server._reverse_aether.start(
                uri,
                output_dir=out_dir,
                base_aether_cfg=ae_cfg,
                protocol=proto,
                exit_loc=exit_loc,
                out_socks_port=s_port,
                out_http_port=h_port,
                xray_path=xr_exp,
                explicit_aether_bin=ae_exp,
            )
        except (ValueError, FileNotFoundError) as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True

        server._bus.emit(
            "log",
            level="ok",
            message=f"تمیزسازی معکوس (Proxy -> Aether {st_r['protocol']}) فعال شد -> {st_r['socks5_url']} | {st_r['http_url']}",
        )
        await server._send_json(writer, {"ok": True, "reverse": st_r})
        return True

    if method == "POST" and path == "/api/aether/reverse/stop":
        st_r = await server._reverse_aether.stop()
        server._bus.emit("log", level="info", message="تونل تمیزسازی معکوس (Proxy -> Aether) متوقف شد.")
        await server._send_json(writer, {"ok": True, "reverse": st_r})
        return True

    if method == "POST" and path == "/api/aether/reverse/test":
        payload = _parse_json_dict(body)
        to_s = _safe_float(payload.get("timeout"), 10.0, min_val=2.0, max_val=25.0, name="timeout")
        res_t = await server._reverse_aether.test_cleaned_tunnel(timeout=to_s)
        await server._send_json(writer, {"ok": True, "result": res_t, "reverse": server._reverse_aether.status()})
        return True

    # --- 3) Standalone Aether Direct VPN Client (بدون نیاز به پراکسی + دایرکت ایران + آمار زنده) ---
    if method == "POST" and path == "/api/client/connect-aether-direct":
        payload = _parse_json_dict(body)
        cur_s = await server._load_settings()
        cfg_patch = {k: v for k, v in payload.items() if k in VALID_CLIENT_SETTING_KEYS}
        if "exit_loc" in payload and payload["exit_loc"] is not None:
            cfg_patch["aether_exit_loc"] = str(payload["exit_loc"]).strip()
        if "protocol" in payload and payload["protocol"] in {"masque", "wg", "gool", "gool-classic", "mim"}:
            cfg_patch["aether_protocol"] = str(payload["protocol"])
        if "masque_carrier" in payload and payload["masque_carrier"] in {"h2", "h3"}:
            cfg_patch["aether_masque_carrier"] = str(payload["masque_carrier"])
        if cfg_patch:
            cur_s = await asyncio.to_thread(server._store.save, cfg_patch, sync_dotenv=False)

        c_cfg = VpnClientConfig.from_settings(cur_s)
        if payload.get("mode") in {"proxy", "system_proxy", "tun"}:
            c_cfg.mode = str(payload["mode"])
        ae_cfg = AetherConfig.from_settings(cur_s)
        _, sb_exp, ae_exp = server._resolve_core_paths(cur_s)
        out_dir = server._resolve_output_dir(cur_s)
        try:
            st_cl = await server._vpn_client.connect_aether_direct(
                c_cfg,
                ae_cfg,
                output_dir=out_dir,
                aether_manager=server._aether,
                singbox_path=sb_exp,
                explicit_aether_bin=ae_exp,
            )
        except PermissionError as exc:
            await server._send_json(
                writer,
                {"ok": False, "needs_elevation": True, "error": str(exc), "client": server._vpn_client.status(cfg=c_cfg)},
                status=403,
                reason="Forbidden",
            )
            return True
        except (ValueError, FileNotFoundError) as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=400, reason="Bad Request")
            return True
        except Exception as exc:
            await server._send_json(writer, {"ok": False, "error": str(exc)}, status=500, reason="Internal Server Error")
            return True

        server._bus.emit(
            "log",
            level="ok",
            message=f"کلاینت VPN مستقل Aether متصل شد ({c_cfg.mode} | دایرکت ایران={c_cfg.routing_mode=='iran-smart'} | exit_loc={ae_cfg.exit_loc or 'auto'})",
        )
        await server._send_json(writer, {"ok": True, "client": st_cl, "aether": server._aether.status(cfg=ae_cfg)})
        return True

    # -------------------------------------------------------------------------
    # 4) ثبت خودکار/ضدفیلتر کلیدهای WARP و MASQUE از طریق Aether (--register --fragment) (v98)
    # -------------------------------------------------------------------------
    if method == "POST" and path == "/api/warp/register-via-aether":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        force_ref = bool(payload.get("force_refresh", False))
        need_wg = bool(payload.get("wireguard", True))
        need_msq = bool(payload.get("masque", True))
        _, _, ae_exp = server._resolve_core_paths(settings)

        from utils.aether_core import register_warp_via_aether_fallback
        from utils.warp_toolkit import get_warp_credentials_status

        ae_cfg = AetherConfig.from_settings(settings)
        fb_res = await register_warp_via_aether_fallback(
            out_dir,
            project_root=server._root,
            need_wireguard=need_wg,
            need_masque=need_msq,
            aether_cfg=ae_cfg,
            explicit_bin=ae_exp,
            force_refresh=force_ref,
            timeout_sec=35.0,
        )
        if not fb_res.get("ok"):
            await server._send_json(
                writer,
                {"ok": False, "error": str(fb_res.get("error") or "ثبت کلید از طریق Aether ناموفق بود")},
                status=400,
                reason="Bad Request",
            )
            return True

        save_patch: dict[str, Any] = {}
        wg_a = fb_res.get("wireguard")
        if wg_a is not None and getattr(wg_a, "private_key", ""):
            save_patch["warp_private_key"] = wg_a.private_key
            if getattr(wg_a, "endpoint", ""):
                save_patch["warp_endpoint"] = wg_a.endpoint
            if getattr(wg_a, "reserved", None):
                save_patch["warp_reserved"] = ",".join(str(x) for x in wg_a.reserved[:3])
        if save_patch:
            settings = await asyncio.to_thread(server._store.save, save_patch, sync_dotenv=False)
        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)
        server._bus.emit(
            "log",
            level="ok",
            message=(
                f"ثبت ضدفیلتر کلیدهای WARP/MASQUE از طریق Aether انجام شد ({fb_res.get('source')}) | "
                f"WG={'OK' if fb_res.get('wireguard_ready') else '-'} | MASQUE={'OK' if fb_res.get('masque_ready') else '-'}"
            ),
        )
        await server._send_json(
            writer,
            {
                "ok": True,
                "source": fb_res.get("source"),
                "wireguard_ready": bool(fb_res.get("wireguard_ready")),
                "masque_ready": bool(fb_res.get("masque_ready")),
                "warp_status": st_w,
                "aether": server._aether.status(cfg=ae_cfg),
            },
        )
        return True

    # -------------------------------------------------------------------------
    # 5) تایید عمیق Data-Plane (--scan ironclad) برای حذف IPهای نیمه‌تمیز (v98)
    # -------------------------------------------------------------------------
    if method == "POST" and path == "/api/aether/ironclad-verify":
        payload = server._parse_json_body(body)
        settings = await server._load_settings()
        out_dir = server._resolve_output_dir(settings)
        ae_cfg = AetherConfig.from_settings(settings)
        _, _, ae_exp = server._resolve_core_paths(settings)

        mode_v = str(payload.get("mode") or ("wg" if ae_cfg.protocol in {"wg", "gool-classic"} else ("masque_h2" if ae_cfg.masque_carrier == "h2" else "masque_h3"))).strip().lower()
        max_cands = _safe_int(payload.get("max_candidates"), 6, min_val=1, max_val=12, name="max_candidates")
        raw_cands = payload.get("candidates")
        cands_list = [str(x).strip() for x in raw_cands if str(x).strip()] if isinstance(raw_cands, list) else None
        use_bin = bool(payload.get("use_binary", settings.get("warp_aether_use_binary", True)))
        sni_v = str(payload.get("sni") or ae_cfg.masque_sni or "www.cloudflare.com").strip()

        from utils.aether_core import verify_aether_endpoints_ironclad
        from utils.warp_toolkit import get_warp_credentials_status

        def _on_ic_prog(done_i: int, tot_i: int, ok_i: int, rej_i: int) -> None:
            server._bus.emit("aether_scan_progress", done=done_i, total=tot_i, reachable=ok_i, rejected=rej_i, mode=f"{mode_v}:ironclad")

        ic_res = await verify_aether_endpoints_ironclad(
            out_dir,
            mode=mode_v,
            candidates=cands_list,
            max_candidates=max_cands,
            concurrency=2,
            timeout_sec=_safe_float(payload.get("timeout"), 12.0, min_val=4.0, max_val=25.0, name="timeout"),
            sni=sni_v,
            use_binary=use_bin,
            project_root=server._root,
            aether_cfg=ae_cfg,
            explicit_bin=ae_exp,
            progress_callback=_on_ic_prog,
        )
        server._aether.set_last_scan(ic_res)

        save_patch: dict[str, Any] = {}
        if ic_res.get("best_endpoint"):
            if bool(payload.get("auto_select_best", True)):
                save_patch["aether_peer"] = ic_res["best_endpoint"]
            if bool(payload.get("sync_warp", settings.get("warp_use_aether_clean_ip", True))):
                if ic_res.get("mode") == "wg":
                    save_patch["warp_endpoint"] = ic_res["best_endpoint"]
                else:
                    save_patch["warp_masque_endpoint"] = ic_res["best_endpoint"]
        if save_patch:
            settings = await asyncio.to_thread(server._store.save, save_patch, sync_dotenv=False)
        st_w = await asyncio.to_thread(get_warp_credentials_status, out_dir, settings=settings)

        server._bus.emit(
            "log",
            level="ok" if ic_res.get("verified_count", 0) > 0 else "warn",
            message=(
                f"تایید عمیق Data-Plane Ironclad ({ic_res.get('mode')} · {ic_res.get('method')}): "
                f"تاییدشده={ic_res.get('verified_count',0)}/{ic_res.get('tested',0)} | "
                f"نیمه‌تمیز حذف‌شده={ic_res.get('rejected_count',0)} | بهترین={ic_res.get('best_endpoint') or '-'}"
            ),
        )
        await server._send_json(writer, {"ok": True, "ironclad": ic_res, "scan": ic_res, "warp_status": st_w})
        return True

    return False

