"""Modular HTTP route handlers for v110/v111 Aether Exhaustive Multi-Core Permutation & Live Discovery Engine."""
from __future__ import annotations

import asyncio
from typing import Any

from utils.aether_matrix_engine import (
    discover_responsive_cloudflare_gateways,
    generate_aether_permutations,
    get_aether_matrix_catalog,
)
from utils.obfs_catalog import resolve_obfs_core_control
from web_routes.http_helpers import _parse_json_dict, _safe_float, _safe_int

V110_EXACT_ROUTES: tuple[str, ...] = (
    "/api/aether/matrix/catalog",
    "/api/aether/matrix/status",
    "/api/aether/matrix/preview",
    "/api/aether/matrix/discover-ips",
    "/api/aether/matrix/start",
    "/api/aether/matrix/stop",
    "/api/aether/matrix/apply",
)


def _extract_matrix_params(payload: dict[str, Any]) -> dict[str, Any]:
    def _opt_list(key: str) -> list[str] | None:
        v = payload.get(key)
        if isinstance(v, list):
            clean = [str(x).strip() for x in v if str(x).strip()]
            return clean if clean else None
        return None

    ka_raw = payload.get("keepalives")
    keepalives: list[int] | None = None
    if isinstance(ka_raw, list):
        ka_vals = []
        for x in ka_raw:
            try:
                ka_vals.append(max(1, min(300, int(x))))
            except (TypeError, ValueError):
                pass
        if ka_vals:
            keepalives = ka_vals

    snis_raw = payload.get("snis")
    snis: list[str] | str | None = None
    if isinstance(snis_raw, list):
        snis = [str(x).strip() for x in snis_raw if str(x).strip()] or None
    elif isinstance(snis_raw, str) and snis_raw.strip():
        snis = snis_raw

    return {
        "preset": str(payload.get("preset") or "omni_all").strip().lower(),
        "protocols": _opt_list("protocols"),
        "ip_families": _opt_list("ip_families"),
        "snis": snis,
        "sni_groups": _opt_list("sni_groups"),
        "wg_noizes": _opt_list("wg_noizes"),
        "masque_noizes": _opt_list("masque_noizes"),
        "openers": _opt_list("openers"),
        "fragments": _opt_list("fragments"),
        "tls_profiles": _opt_list("tls_profiles"),
        "keepalives": keepalives,
        "nat64_options": payload.get("nat64_options") if payload.get("nat64_options") not in (None, "") else None,
        "handshake_via": str(payload.get("handshake_via") or "").strip(),
        "include_handshake_migration": bool(payload.get("include_handshake_migration", True)),
        "include_psiphon_reverse": bool(payload.get("include_psiphon_reverse", False)),
        "include_tor_reverse": bool(payload.get("include_tor_reverse", False)),
        "tor_bridge": str(payload.get("tor_bridge") or "").strip(),
        "include_non443_ports": bool(payload.get("include_non443_ports", False)),
        "non443_ports": payload.get("non443_ports") if payload.get("non443_ports") not in (None, "") else None,
        "masque_ports": payload.get("masque_ports") if payload.get("masque_ports") not in (None, "") else None,
        "gateway_ips": payload.get("gateway_ips") if payload.get("gateway_ips") not in (None, "") else None,
        "h2_gateway_ips": payload.get("h2_gateway_ips") if payload.get("h2_gateway_ips") not in (None, "") else None,
        "port_probe_ip": str(payload.get("port_probe_ip") or "").strip(),
        "scan_mode": str(payload.get("scan_mode") or "turbo").strip().lower(),
        "max_variants": max(1, min(5000, _safe_int(payload.get("max_variants"), 240))),
    }


async def handle_v110_routes(
    srv: Any,
    method: str,
    path: str,
    query: dict[str, list[str]],
    headers: dict[str, str],
    body: bytes,
    writer: asyncio.StreamWriter,
) -> bool:
    if path not in V110_EXACT_ROUTES:
        return False

    if method == "GET" and path == "/api/aether/matrix/catalog":
        cur_s = await srv._load_settings()
        await srv._send_json(writer, {"ok": True, **get_aether_matrix_catalog(cur_s)})
        return True

    if method == "GET" and path == "/api/aether/matrix/status":
        cur_s = await srv._load_settings()
        await srv._send_json(writer, srv._aether_matrix.status(settings=cur_s))
        return True

    if method == "POST" and path == "/api/aether/matrix/preview":
        payload = _parse_json_dict(body, strict_object=True)
        cur_s = await srv._load_settings()
        params = _extract_matrix_params(payload)
        variants = generate_aether_permutations(**params)
        by_proto: dict[str, int] = {}
        by_wave: dict[str, int] = {}
        unique_snis: set[str] = set()
        unique_peers: set[str] = set()
        for v in variants:
            by_proto[v.protocol_group] = by_proto.get(v.protocol_group, 0) + 1
            wk = f"W{v.wave}"
            by_wave[wk] = by_wave.get(wk, 0) + 1
            if v.masque_sni:
                unique_snis.add(v.masque_sni)
            if v.peer:
                unique_peers.add(v.peer)
        await srv._send_json(
            writer,
            {
                "ok": True,
                "preset": params["preset"],
                "total_variants": len(variants),
                "by_protocol": by_proto,
                "by_wave": by_wave,
                "unique_sni_count": len(unique_snis),
                "unique_peer_count": len(unique_peers),
                "core_control": resolve_obfs_core_control(cur_s),
                "variants": [v.to_dict() for v in variants[:100]],
            },
        )
        return True

    if method == "POST" and path == "/api/aether/matrix/discover-ips":
        payload = _parse_json_dict(body, strict_object=True)
        cur_s = await srv._load_settings()
        out_dir = srv._resolve_output_dir(cur_s)
        sni_val = str(payload.get("sni") or cur_s.get("aether_masque_sni") or "www.cloudflare.com").split(",")[0].strip()
        full24 = bool(payload.get("full_slash24", False))
        per_v4 = max(4, min(254, _safe_int(payload.get("per_cidr_v4"), 40)))
        per_v6 = max(2, min(64, _safe_int(payload.get("per_cidr_v6"), 8)))
        res = await discover_responsive_cloudflare_gateways(
            sni=sni_val,
            include_h2=bool(payload.get("include_h2", True)),
            include_h3=bool(payload.get("include_h3", True)),
            include_wg=bool(payload.get("include_wg", True)),
            include_ipv6=bool(payload.get("include_ipv6", True)),
            per_cidr_v4=per_v4,
            per_cidr_v6=per_v6,
            full_slash24=full24,
            concurrency=max(8, min(128, _safe_int(payload.get("concurrency"), 48))),
            timeout_sec=max(0.8, min(6.0, _safe_float(payload.get("timeout_sec"), 1.8))),
            output_dir=out_dir,
        )
        await srv._send_json(writer, res)
        return True

    if method == "POST" and path == "/api/aether/matrix/start":
        payload = _parse_json_dict(body, strict_object=True)
        cur_s = await srv._load_settings()
        params = _extract_matrix_params(payload)
        out_dir = srv._resolve_output_dir(cur_s)
        raw_pc = payload.get("parallel_cores")
        parallel_cores = _safe_int(raw_pc, 0) if raw_pc not in (None, "") else 0
        stop_after = max(0, min(100, _safe_int(payload.get("stop_after_connected"), 0)))
        res = await srv._aether_matrix.start(
            settings=cur_s,
            **params,
            auto_discover_gateways=bool(payload.get("auto_discover_gateways", False)),
            discover_full_slash24=bool(payload.get("discover_full_slash24", False)),
            parallel_cores=(parallel_cores if parallel_cores > 0 else None),
            stop_after_connected=stop_after,
            startup_timeout_sec=max(4.0, min(60.0, _safe_float(payload.get("startup_timeout_sec"), 16.0))),
            probe_timeout_sec=max(2.0, min(25.0, _safe_float(payload.get("probe_timeout_sec"), 6.0))),
            rounds=max(1, min(6, _safe_int(payload.get("rounds"), 2))),
            peer_override=str(payload.get("peer_override") or "").strip(),
            exit_loc=str(payload.get("exit_loc") or "").strip(),
            output_dir=out_dir,
        )
        st = 200 if res.get("ok") else 400
        await srv._send_json(writer, res, status=st, reason="OK" if st == 200 else "Bad Request")
        return True

    if method == "POST" and path == "/api/aether/matrix/stop":
        res = await srv._aether_matrix.stop()
        await srv._send_json(writer, res)
        return True

    if method == "POST" and path == "/api/aether/matrix/apply":
        payload = _parse_json_dict(body, strict_object=True)
        vid = str(payload.get("variant_id") or "").strip()
        multi_sni_mode = str(payload.get("multi_sni_mode") or "").strip().lower()
        explicit_patch = payload.get("apply_settings") if isinstance(payload.get("apply_settings"), dict) else None

        patch: dict[str, Any] | None = None
        if explicit_patch:
            patch = {k: v for k, v in explicit_patch.items() if str(k).startswith("aether_")}
        elif vid:
            patch = srv._aether_matrix.get_variant_apply_settings(vid)
        elif multi_sni_mode in {"ipv4", "ipv6"}:
            st_now = srv._aether_matrix.status()
            ms = st_now.get("multi_sni_recommendation") or {}
            sni_csv = str(ms.get("ipv6_multi_sni" if multi_sni_mode == "ipv6" else "ipv4_multi_sni") or "").strip()
            if sni_csv:
                patch = {
                    "aether_protocol": "masque",
                    "aether_ip_family": "v6" if multi_sni_mode == "ipv6" else "v4",
                    "aether_masque_sni": sni_csv,
                }
        else:
            st_now = srv._aether_matrix.status()
            win = st_now.get("winner")
            if isinstance(win, dict) and isinstance(win.get("apply_settings"), dict):
                patch = dict(win["apply_settings"])

        if not patch:
            await srv._send_json(
                writer,
                {"ok": False, "error": "جایگشت برنده یا تنظیمات معتبری برای اعمال یافت نشد."},
                status=400,
                reason="Bad Request",
            )
            return True

        saved = await asyncio.to_thread(srv._store.save, patch)
        await srv._send_json(
            writer,
            {
                "ok": True,
                "applied": patch,
                "settings_updated_keys": sorted(patch.keys()),
                "aether_protocol": saved.get("aether_protocol"),
                "aether_ip_family": saved.get("aether_ip_family"),
                "aether_masque_sni": saved.get("aether_masque_sni"),
            },
        )
        return True

    return False
