"""Minimal Aether TOML identity parser & anti-censorship WARP/MASQUE registration fallback.

Extracted from utils/aether_core.py; all symbols are re-exported there for backward compatibility.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

from utils.io_helpers import utc_now_iso


def _parse_minimal_toml(text: str) -> dict[str, Any]:
    """پارسر سبک و صفر-وابستگی TOML برای سازگاری کامل روی Python 3.10+ (وقتی tomllib موجود نباشد)."""
    root: dict[str, Any] = {}
    cur: dict[str, Any] = root
    lines = text.splitlines()
    i = 0
    n = len(lines)
    triple_quotes = (chr(34) * 3, chr(39) * 3)
    while i < n:
        raw = lines[i].strip()
        i += 1
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith("[") and raw.endswith("]") and not raw.startswith("[["):
            sec_name = raw[1:-1].strip().strip('"').strip("'")
            target = root
            for part in sec_name.split("."):
                p_clean = part.strip()
                if not p_clean:
                    continue
                if p_clean not in target or not isinstance(target[p_clean], dict):
                    target[p_clean] = {}
                target = target[p_clean]
            cur = target
            continue
        if "=" not in raw:
            continue
        k_raw, v_raw = raw.split("=", 1)
        key = k_raw.strip().strip('"').strip("'")
        val_s = v_raw.strip()
        for q3 in triple_quotes:
            if val_s.startswith(q3):
                rest = val_s[3:]
                if q3 in rest:
                    val_s = rest.split(q3, 1)[0]
                else:
                    buf = [rest]
                    while i < n:
                        ln_m = lines[i]
                        i += 1
                        if q3 in ln_m:
                            buf.append(ln_m.split(q3, 1)[0])
                            break
                        buf.append(ln_m)
                    val_s = "\n".join(buf)
                cur[key] = val_s.strip()
                break
        else:
            if val_s.startswith('"'):
                # استخراج رشته دابل-کوتیشن با پشتیبانی از escape و نادیده گرفتن کامنت پس از کوتیشن پایانی
                chars: list[str] = []
                esc = False
                closed = False
                for ch in val_s[1:]:
                    if esc:
                        chars.append("\n" if ch == "n" else ("\t" if ch == "t" else ch))
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        closed = True
                        break
                    else:
                        chars.append(ch)
                cur[key] = "".join(chars) if closed else val_s[1:].rstrip('"').replace("\\n", "\n")
            elif val_s.startswith("'"):
                # رشته literal در TOML (بدون escape و با حذف کامنت پس از کوتیشن پایانی)
                end_sq = val_s.find("'", 1)
                cur[key] = val_s[1:end_sq] if end_sq != -1 else val_s[1:]
            else:
                val_s = val_s.split("#", 1)[0].strip()
            if val_s.startswith('"') or val_s.startswith("'"):
                pass
            elif val_s.startswith("[") and val_s.endswith("]"):
                inner = val_s[1:-1].strip()
                arr: list[Any] = []
                if inner:
                    for item in inner.split(","):
                        it = item.strip().strip('"').strip("'")
                        if not it:
                            continue
                        if it.lstrip("-").isdigit():
                            arr.append(int(it))
                        else:
                            arr.append(it)
                cur[key] = arr
            elif val_s.lower() in {"true", "false"}:
                cur[key] = val_s.lower() == "true"
            elif val_s.lstrip("-").isdigit():
                cur[key] = int(val_s)
            else:
                cur[key] = val_s
    return root


def parse_aether_toml_file(path: Path) -> dict[str, Any]:
    """خواندن امن فایل هویت `aether.toml` یا `aether-masque.toml` (با tomllib در Python 3.11+ و fallback در 3.10)."""
    if not path.is_file():
        return {}
    raw_bytes = path.read_bytes()
    try:
        import tomllib  # type: ignore[import-not-found]

        parsed = tomllib.loads(raw_bytes.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else {}
    except ImportError:
        return _parse_minimal_toml(raw_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return _parse_minimal_toml(raw_bytes.decode("utf-8", errors="replace"))


def _pick_nested_str(doc: dict[str, Any], keys: tuple[str, ...]) -> str:
    """جست‌وجوی انعطاف‌پذیر کلید در ریشه و زیربخش‌های متداول فایل TOML هویت Aether."""
    search_maps: list[dict[str, Any]] = [doc]
    for sub in ("account", "identity", "wireguard", "wg", "masque", "interface", "peer", "device", "config"):
        sub_obj = doc.get(sub)
        if isinstance(sub_obj, dict):
            search_maps.append(sub_obj)
    for mp in search_maps:
        for k in keys:
            v = mp.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return ""


def _pick_nested_raw(doc: dict[str, Any], keys: tuple[str, ...]) -> Any:
    search_maps: list[dict[str, Any]] = [doc]
    for sub in ("account", "identity", "wireguard", "wg", "masque", "interface", "peer", "device", "config"):
        sub_obj = doc.get(sub)
        if isinstance(sub_obj, dict):
            search_maps.append(sub_obj)
    for mp in search_maps:
        for k in keys:
            if k in mp and mp[k] is not None and mp[k] != "":
                return mp[k]
    return None


def extract_warp_accounts_from_aether_files(config_path: Path) -> tuple[Any | None, Any | None]:
    """
    استخراج کلیدهای WireGuard و MASQUE از فایل‌های هویت تولیدشده توسط هسته Aether:
    - `aether.toml` (هویت WireGuard)
    - `aether-masque.toml` (هویت MASQUE و کلید P-256 / Peer Public Key)
    خروجی: `(WarpAccount | None, WarpMasqueAccount | None)`
    """
    from utils.warp_chainer import DEFAULT_WARP_ENDPOINT, DEFAULT_WARP_MASQUE_ENDPOINT, DEFAULT_WARP_MASQUE_SNI
    from utils.warp_toolkit import (
        DEFAULT_WARP_PEER_PUBKEY,
        WarpAccount,
        WarpMasqueAccount,
        _strip_pem_key,
        decode_client_id_reserved,
        parse_warp_reserved,
    )

    stem = config_path.stem or "aether"
    parent = config_path.parent
    wg_toml_p = config_path
    msq_toml_p = parent / f"{stem}-masque.toml"

    wg_acct: WarpAccount | None = None
    msq_acct: WarpMasqueAccount | None = None

    if wg_toml_p.is_file():
        d_wg = parse_aether_toml_file(wg_toml_p)
        pk_wg = _strip_pem_key(_pick_nested_str(d_wg, ("private_key", "priv_key", "wg_private_key", "secret_key")))
        if pk_wg:
            cid_s = _pick_nested_str(d_wg, ("client_id", "client_id_b64"))
            res_raw = _pick_nested_raw(d_wg, ("reserved", "reserved_bytes"))
            res_list = list(parse_warp_reserved(res_raw)) if res_raw is not None else []
            if not res_list and cid_s:
                res_list = decode_client_id_reserved(cid_s)
            v4 = _pick_nested_str(d_wg, ("ipv4", "v4", "local_v4", "address_v4")) or "172.16.0.2"
            v6 = _pick_nested_str(d_wg, ("ipv6", "v6", "local_v6", "address_v6")) or "2606:4700:110::2"
            peer_pk = _pick_nested_str(d_wg, ("peer_public_key", "peer_pub_key", "endpoint_pub_key", "server_public_key")) or DEFAULT_WARP_PEER_PUBKEY
            ep = _pick_nested_str(d_wg, ("endpoint", "peer", "endpoint_v4")) or DEFAULT_WARP_ENDPOINT
            wg_acct = WarpAccount(
                device_id=_pick_nested_str(d_wg, ("device_id", "id")) or "aether-wg",
                token=_pick_nested_str(d_wg, ("access_token", "token")),
                private_key=pk_wg,
                public_key=_pick_nested_str(d_wg, ("public_key", "pub_key")),
                peer_public_key=peer_pk,
                local_v4=v4.split("/")[0],
                local_v6=v6.split("/")[0],
                endpoint=ep,
                client_id=cid_s,
                reserved=res_list[:3],
                created_at=utc_now_iso(),
            )

    if msq_toml_p.is_file():
        d_m = parse_aether_toml_file(msq_toml_p)
        pk_m = _strip_pem_key(_pick_nested_str(d_m, ("private_key", "masque_private_key", "priv_key", "ec_private_key", "key")))
        if pk_m:
            peer_m = _strip_pem_key(_pick_nested_str(d_m, ("peer_public_key", "endpoint_pub_key", "peer_pub_key", "server_public_key", "endpoint_public_key")))
            v4_m = _pick_nested_str(d_m, ("ipv4", "v4", "local_v4", "address_v4")) or "172.16.0.2"
            v6_m = _pick_nested_str(d_m, ("ipv6", "v6", "local_v6", "address_v6")) or "2606:4700:110::2"
            ep_m = _pick_nested_str(d_m, ("endpoint", "peer", "endpoint_v4")) or DEFAULT_WARP_MASQUE_ENDPOINT
            sni_m = _pick_nested_str(d_m, ("sni", "masque_sni")) or DEFAULT_WARP_MASQUE_SNI
            msq_acct = WarpMasqueAccount(
                device_id=_pick_nested_str(d_m, ("device_id", "id")) or "aether-masque",
                token=_pick_nested_str(d_m, ("access_token", "token")),
                private_key=pk_m,
                public_key=_strip_pem_key(_pick_nested_str(d_m, ("public_key", "pub_key"))),
                peer_public_key=peer_m,
                local_v4=v4_m.split("/")[0],
                local_v6=v6_m.split("/")[0],
                endpoint=ep_m,
                sni=sni_m,
                created_at=utc_now_iso(),
            )

    return wg_acct, msq_acct


async def register_warp_via_aether_fallback(
    output_dir: Path,
    *,
    project_root: Path,
    need_wireguard: bool = True,
    need_masque: bool = True,
    aether_cfg: AetherConfig | None = None,
    explicit_bin: Path | None = None,
    force_refresh: bool = False,
    timeout_sec: float = 35.0,
) -> dict[str, Any]:
    """
    ثبت خودکار و ضد‌فیلتر کلیدهای WARP (WireGuard) و MASQUE از طریق هسته Aether در زمان فیلتر بودن API کلودفلر:
    ۱) ابتدا در صورت وجود هویت آماده در `aether.toml` / `aether-masque.toml` (و `force_refresh=False`) همان را وارد می‌کند.
    ۲) در غیر این صورت `bin/aether --register <all|wg|masque> --fragment` (همراه با `--api-address` / `--ech` در صورت تنظیم)
       را اجرا کرده، فایل‌های هویت TOML را پارس و مستقیم در `warp_account.json` و `warp_masque_account.json` ذخیره می‌کند.
    """
    from utils.aether_core import AETHER_DEFAULT_API_IPS, AetherConfig, AetherProcessManager, detect_aether_binary
    from utils.warp_toolkit import save_warp_account, save_warp_masque_account

    base_ae = aether_cfg or AetherConfig()
    cfg_p = base_ae.resolve_config_path(project_root)
    cfg_p.parent.mkdir(parents=True, exist_ok=True)
    wg_dst = output_dir / "warp_account.json"
    msq_dst = output_dir / "warp_masque_account.json"

    wg_acct: Any | None = None
    msq_acct: Any | None = None
    source = "none"

    if not force_refresh:
        wg_ex, msq_ex = await asyncio.to_thread(extract_warp_accounts_from_aether_files, cfg_p)
        if need_wireguard and wg_ex is not None:
            wg_acct = wg_ex
        if need_masque and msq_ex is not None:
            msq_acct = msq_ex
        if (not need_wireguard or wg_acct is not None) and (not need_masque or msq_acct is not None):
            source = "aether_toml_cache"

    still_need_wg = need_wireguard and wg_acct is None
    still_need_msq = need_masque and msq_acct is None

    if still_need_wg or still_need_msq:
        b_info = await asyncio.to_thread(detect_aether_binary, project_root, explicit_bin)
        if not b_info.get("found"):
            return {
                "ok": False,
                "wireguard": wg_acct,
                "masque": msq_acct,
                "source": source,
                "error": "باینری هسته Aether یافت نشد؛ برای ثبت ضدفیلتر با --fragment، ابتدا Aether را نصب کنید.",
            }
        if force_refresh:
            stem = cfg_p.stem or "aether"
            to_unlink: list[Path] = []
            if need_wireguard:
                to_unlink.append(cfg_p)
            if need_masque:
                to_unlink.append(cfg_p.parent / f"{stem}-masque.toml")
            for old_f in to_unlink:
                try:
                    if old_f.is_file():
                        old_f.unlink()
                except OSError:
                    pass

        reg_target = "all" if (still_need_wg and still_need_msq) else ("wg" if still_need_wg else "masque")
        reg_cfg = AetherConfig(
            **{
                **base_ae.to_dict(),
                "fragment": True,
                "api_address": base_ae.api_address or AETHER_DEFAULT_API_IPS[0],
            }
        )
        mgr = AetherProcessManager(project_root=project_root)
        try:
            await mgr.register_identity(reg_cfg, target=reg_target, explicit_bin=explicit_bin, timeout_sec=timeout_sec)
        except Exception as exc:
            return {
                "ok": False,
                "wireguard": wg_acct,
                "masque": msq_acct,
                "source": source,
                "error": f"ثبت ضدفیلتر با Aether ناموفق بود: {exc}",
            }

        wg_new, msq_new = await asyncio.to_thread(extract_warp_accounts_from_aether_files, cfg_p)
        if need_wireguard and wg_new is not None:
            wg_acct = wg_new
        if need_masque and msq_new is not None:
            msq_acct = msq_new
        source = "aether_register_fragment"

    if wg_acct is not None:
        await asyncio.to_thread(save_warp_account, wg_acct, wg_dst)
    if msq_acct is not None:
        await asyncio.to_thread(save_warp_masque_account, msq_acct, msq_dst)

    ok_any = bool((need_wireguard and wg_acct is not None) or (need_masque and msq_acct is not None))
    return {
        "ok": ok_any,
        "wireguard": wg_acct,
        "masque": msq_acct,
        "wireguard_ready": wg_acct is not None,
        "masque_ready": msq_acct is not None,
        "source": source if ok_any else "none",
        "config_path": str(cfg_p),
        "error": "" if ok_any else "کلید معتبری از فایل‌های هویت Aether استخراج نشد.",
    }
