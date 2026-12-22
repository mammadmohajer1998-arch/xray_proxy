from __future__ import annotations

import queue
import re
import threading
from pathlib import Path

from utils import json_compat as orjson

from models.schemas import CoreEngine, HealthyProxyRecord
from parsers.registry import parse_uri
from utils.io_helpers import safe_os_replace
from utils.upstream import UPSTREAM_OUTBOUND_TAG

_SAFE_FNAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HASH_SUFFIX_LEN = 16
_HASH_SUFFIX_RE = re.compile(r"_([0-9a-fA-F]{10,16})\.json$")


def _sanitize_fname_part(text: str, fallback: str = "x") -> str:
    cleaned = _SAFE_FNAME_RE.sub("_", (text or "").strip()).strip("._-")
    return cleaned[:24] if cleaned else fallback


def build_proxy_json_filename(rec: HealthyProxyRecord) -> str:
    """نام فایل امن و خوانا برای هر پراکسی سالم در ویندوز (قابل مرتب‌سازی و یکتا با hash)."""
    route = _sanitize_fname_part(rec.scan_route or "Iran", "Iran")
    cc = _sanitize_fname_part((rec.country_code or "XX").upper(), "XX")
    ping_i = max(0, min(99999, int(round(rec.ping_ms or 0.0))))
    proto = _sanitize_fname_part((rec.protocol or "proxy").lower(), "proxy")
    core = _sanitize_fname_part((rec.core_engine or "xray").lower(), "xray")
    short_h = _sanitize_fname_part((rec.canonical_hash or "0" * _HASH_SUFFIX_LEN)[:_HASH_SUFFIX_LEN], "0" * _HASH_SUFFIX_LEN)
    return f"{route}_{cc}_{ping_i:04d}ms_{proto}_{core}_{short_h}.json"


def build_meta_json_path(config_json_path: Path) -> Path:
    """مسیر فایل متادیتای همراه برای کانفیگ‌های sing-box (<name>.meta.json)."""
    return config_json_path.with_name(config_json_path.stem + ".meta.json")


def _sanitize_standalone_outbound(outbound: dict, core_engine: str) -> dict:
    """
    پاک‌سازی Outbound برای ذخیره مستقل تک‌پراکسی:
    - کپی ایمن بدون تغییر روی دیکشنری اصلی
    - تنظیم tag به 'proxy'
    - حذف ارجاعات داخلی اسکنر (dialerProxy='__upstream__', detour='__upstream__', domain_resolver='doh-dns')
      تا فایل JSON مستقل هنگام Import در Xray / v2rayN / Hiddify / sing-box بدون خطا اجرا شود.
    """
    ob = orjson.loads(orjson.dumps(outbound))
    ob["tag"] = "proxy"

    if core_engine == "xray":
        stream = ob.get("streamSettings")
        if isinstance(stream, dict):
            sockopt = stream.get("sockopt")
            if isinstance(sockopt, dict):
                if sockopt.get("dialerProxy") == UPSTREAM_OUTBOUND_TAG:
                    sockopt.pop("dialerProxy", None)
                if not sockopt:
                    stream.pop("sockopt", None)
    else:
        if ob.get("detour") == UPSTREAM_OUTBOUND_TAG:
            ob.pop("detour", None)
        if ob.get("domain_resolver") == "doh-dns":
            ob.pop("domain_resolver", None)

    return ob


def _build_proxy_info(rec: HealthyProxyRecord, core: str) -> dict:
    return {
        "canonical_hash": rec.canonical_hash,
        "core": core,
        "protocol": rec.protocol,
        "scan_route": rec.scan_route,
        "exit_ipv4": rec.exit_ipv4,
        "country_code": rec.country_code,
        "country_name": rec.country_name,
        "colo": rec.colo,
        "ping_ms": rec.ping_ms,
        "tcp_ms": rec.tcp_ms,
        "dpi_profile": rec.dpi_profile,
        "is_cloudflare": rec.is_cloudflare,
        "is_cdn": rec.is_cdn,
        "cdn_type": rec.cdn_type or ("Cloudflare" if rec.is_cloudflare else "Direct"),
        "clean_score": rec.clean_score,
        "clean_grade": rec.clean_grade,
        "fraud_score": rec.fraud_score,
        "is_clean_residential": rec.is_clean_residential,
        "ip_isp": rec.ip_isp,
        "ip_usage_type": rec.ip_usage_type,
        "ip_risk_flags": rec.ip_risk_flags,
        "ip_providers_checked": rec.ip_providers_checked,
        "ip_consensus_summary": rec.ip_consensus_summary,
    }


def build_single_proxy_metadata_json(
    rec: HealthyProxyRecord,
    config_filename: str = "",
) -> dict:
    """فایل متادیتای همراه برای کانفیگ‌های sing-box شامل raw_proxy، working_proxy و مشخصات فنی."""
    core = (rec.core_engine or "singbox").lower()
    effective_uri = rec.working_uri or rec.revived_uri or rec.raw_uri
    return {
        "config_file": config_filename,
        "remarks": rec.remark or rec.outbound_tag,
        "raw_proxy": rec.raw_uri,
        "working_proxy": effective_uri,
        "proxy_info": _build_proxy_info(rec, core),
    }


def build_single_proxy_client_json(
    rec: HealthyProxyRecord,
    outbound: dict | None = None,
) -> dict:
    """
    تولید فایل JSON مستقل تک‌پراکسی آماده Import (رفع BUG-05):
    - برای Xray / v2rayN: شامل دقیقاً ۱ Outbound (tag='proxy') + فیلدهای raw_proxy، working_proxy، remarks و proxy_info.
    - برای sing-box (1.13–1.14+ سخت‌گیر بدون فیلد ناشناخته): کانفیگ ۱۰۰٪ استاندارد و قابل اجرای مستقیم با sing-box
      (فیلد raw_proxy و متادیتا در فایل همراه <name>.meta.json ذخیره می‌شوند).
    """
    core = (rec.core_engine or "xray").lower()
    effective_uri = rec.working_uri or rec.revived_uri or rec.raw_uri

    resolved_ob: dict | None = None
    if isinstance(outbound, dict) and outbound:
        resolved_ob = _sanitize_standalone_outbound(outbound, core)
    else:
        try:
            eng = CoreEngine.SINGBOX if core == "singbox" else CoreEngine.XRAY
            _, parsed_ob = parse_uri(
                rec.revived_uri or rec.raw_uri,
                json_filename=rec.json_filename or "single.json",
                enable_dual_core=(eng == CoreEngine.SINGBOX),
                force_core=eng,
            )
            resolved_ob = _sanitize_standalone_outbound(parsed_ob, core)
        except Exception:
            resolved_ob = {"tag": "proxy", "protocol": rec.protocol or "vless"}

    if core == "singbox":
        # کانفیگ کاملاً استاندارد sing-box (بدون هیچ فیلد غیراستاندارد در ریشه؛ raw_proxy در .meta.json)
        return {
            "log": {"level": "warn"},
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10808,
                }
            ],
            "outbounds": [resolved_ob],
            "route": {"final": "proxy"},
        }

    return {
        "remarks": rec.remark or rec.outbound_tag,
        "raw_proxy": rec.raw_uri,
        "working_proxy": effective_uri,
        "proxy_info": _build_proxy_info(rec, core),
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
            },
        ],
        "outbounds": [resolved_ob],
    }


def _unlink_proxy_pair(config_path: Path) -> bool:
    """حذف فایل کانفیگ تک‌پراکسی به‌همراه فایل متادیتای احتمالی (.meta.json)."""
    removed = False
    for p in (config_path, build_meta_json_path(config_path)):
        try:
            if p.exists():
                p.unlink(missing_ok=True)
                removed = True
        except OSError:
            pass
    return removed


class LiveExporter:
    """
    ذخیره جریانی غیرمسدودکننده (Non-Blocking) پراکسی‌های سالم روی دیسک (v30):
    - Xray/v2rayN: فایل تک‌پراکسی .json شامل raw_proxy + ۱ Outbound آماده Import.
    - sing-box: فایل تک‌پراکسی .json کاملاً استاندارد + فایل همراه .meta.json شامل raw_proxy.
    - در اجرای تازه (append=False)، پوشه زنده از فایل‌های کهنه پاک‌سازی می‌شود (رفع BUG-06).
    - در ادامه اسکن (append=True)، فایل‌های موجود روی دیسک ایندکس می‌شوند تا هنگام آپدیت پینگ/مسیر، فایل تکراری باقی نماند.
    """

    def __init__(
        self,
        txt_path: Path,
        jsonl_path: Path,
        flush_every: int = 50,
        *,
        append: bool = False,
        maxsize: int = 200_000,
        live_json_dir: Path | None = None,
    ) -> None:
        self._txt_path = txt_path
        self._jsonl_path = jsonl_path
        self._live_json_dir = live_json_dir
        self._flush_every = max(1, flush_every)
        self._append = bool(append)
        self._queue: queue.Queue[tuple[HealthyProxyRecord, dict | None] | HealthyProxyRecord | None] = queue.Queue(
            maxsize=max(1, int(maxsize))
        )
        self._stop_event = threading.Event()
        self._fatal_error = threading.Event()
        self._thread: threading.Thread | None = None
        self._opened = False
        self._write_errors = 0
        self._dropped = 0
        self._json_written_count = 0
        self._json_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        # کلید: canonical_hash کامل (جلوگیری از برخورد نام فایل در ۱۰۰K+ پراکسی) -> مسیر فایل .json فعال
        self._hash_to_json_path: dict[str, Path] = {}
        # ایندکس فایل‌های موجود روی دیسک هنگام --resume بر اساس پسوند ۱۶ یا ۱۰ کاراکتری
        self._disk_suffix_to_json_path: dict[str, Path] = {}

    def _inc_dropped(self, n: int = 1) -> None:
        if n > 0:
            with self._stats_lock:
                self._dropped += n

    def _inc_write_errors(self, n: int = 1) -> None:
        if n > 0:
            with self._stats_lock:
                self._write_errors += n

    @property
    def write_errors(self) -> int:
        with self._stats_lock:
            return self._write_errors

    @property
    def dropped(self) -> int:
        with self._stats_lock:
            return self._dropped

    @property
    def json_written_count(self) -> int:
        with self._stats_lock:
            return self._json_written_count

    @property
    def live_json_dir(self) -> Path | None:
        return self._live_json_dir

    def predict_json_path(self, record: HealthyProxyRecord) -> Path | None:
        if self._live_json_dir is None:
            return None
        return self._live_json_dir / build_proxy_json_filename(record)

    def predict_meta_path(self, record: HealthyProxyRecord) -> Path | None:
        jp = self.predict_json_path(record)
        if jp is None or (record.core_engine or "").lower() != "singbox":
            return None
        return build_meta_json_path(jp)

    def remove_proxy_json(self, canonical_hash: str) -> bool:
        """حذف فایل JSON زنده (و فایل .meta.json همراه آن) با کلید کامل هش جهت جلوگیری از برخورد."""
        if self._live_json_dir is None or not canonical_hash:
            return False
        short_16 = _sanitize_fname_part(canonical_hash[:_HASH_SUFFIX_LEN], "")
        removed = False
        with self._json_lock:
            p = self._hash_to_json_path.pop(canonical_hash, None)
            if p is None and short_16:
                p = self._disk_suffix_to_json_path.pop(short_16, None)
            elif short_16:
                self._disk_suffix_to_json_path.pop(short_16, None)
            if p is not None:
                removed = _unlink_proxy_pair(p) or removed
            if not removed and short_16 and self._live_json_dir.exists():
                for cand in self._live_json_dir.glob(f"*_{short_16}.json"):
                    if _unlink_proxy_pair(cand):
                        removed = True
                for m_cand in self._live_json_dir.glob(f"*_{short_16}.meta.json"):
                    try:
                        m_cand.unlink(missing_ok=True)
                        removed = True
                    except OSError:
                        pass
        return removed

    def remove_proxy_jsons(self, hashes: set[str] | list[str]) -> int:
        cnt = 0
        for h in hashes:
            if self.remove_proxy_json(h):
                cnt += 1
        return cnt

    def open(self) -> None:
        if self._opened:
            return
        self._stop_event.clear()
        self._fatal_error.clear()
        self._opened = True
        try:
            self._txt_path.parent.mkdir(parents=True, exist_ok=True)
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            if self._live_json_dir is not None:
                self._live_json_dir.mkdir(parents=True, exist_ok=True)
                # همیشه فایل‌های .tmp ناتمام پاک می‌شوند
                for tmp_f in self._live_json_dir.glob("*.tmp"):
                    try:
                        tmp_f.unlink(missing_ok=True)
                    except OSError:
                        pass
                if not self._append:
                    # رفع BUG-06: پاک‌سازی فایل‌های قدیمی اجراهای قبلی در اسکن تازه
                    for old_f in self._live_json_dir.glob("*.json"):
                        try:
                            old_f.unlink(missing_ok=True)
                        except OSError:
                            pass
                    with self._json_lock:
                        self._hash_to_json_path.clear()
                        self._disk_suffix_to_json_path.clear()
                else:
                    # رفع BUG-06: ایندکس فایل‌های موجود روی دیسک هنگام --resume جهت جلوگیری از فایل تکراری
                    indexed: dict[str, Path] = {}
                    for existing_f in self._live_json_dir.glob("*.json"):
                        if existing_f.name.endswith(".meta.json"):
                            continue
                        m = _HASH_SUFFIX_RE.search(existing_f.name)
                        if m:
                            indexed[m.group(1)] = existing_f
                    with self._json_lock:
                        self._disk_suffix_to_json_path.update(indexed)
        except Exception:
            self._inc_write_errors(1)
            self._fatal_error.set()
            return
        self._thread = threading.Thread(
            target=self._writer_loop,
            name="live-exporter-io",
            daemon=True,
        )
        self._thread.start()

    def _drain_pending_as_dropped(self) -> int:
        drained = 0
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                if item is not None:
                    drained += 1
            finally:
                self._queue.task_done()
        if drained:
            self._inc_dropped(drained)
        return drained

    def _write_single_proxy_json(self, rec: HealthyProxyRecord, outbound: dict | None) -> None:
        if self._live_json_dir is None:
            return
        target_path = self._live_json_dir / build_proxy_json_filename(rec)
        full_h = rec.canonical_hash or ""
        short_16 = _sanitize_fname_part((full_h or "0" * _HASH_SUFFIX_LEN)[:_HASH_SUFFIX_LEN], "0" * _HASH_SUFFIX_LEN)

        doc = build_single_proxy_client_json(rec, outbound)
        raw_bytes = orjson.dumps(doc, option=orjson.OPT_INDENT_2)
        is_sb = (rec.core_engine or "xray").lower() == "singbox"
        meta_bytes = (
            orjson.dumps(
                build_single_proxy_metadata_json(rec, config_filename=target_path.name),
                option=orjson.OPT_INDENT_2,
            )
            if is_sb
            else None
        )

        with self._json_lock:
            old_path = self._hash_to_json_path.get(full_h) if full_h else None
            if old_path is None:
                old_path = self._disk_suffix_to_json_path.pop(short_16, None)
            if old_path is not None and old_path != target_path:
                _unlink_proxy_pair(old_path)

            tmp_path = target_path.with_suffix(".json.tmp")
            try:
                tmp_path.write_bytes(raw_bytes)
                safe_os_replace(tmp_path, target_path)
            except BaseException:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

            if meta_bytes is not None:
                meta_path = build_meta_json_path(target_path)
                meta_tmp = meta_path.with_suffix(".json.tmp")
                try:
                    meta_tmp.write_bytes(meta_bytes)
                    safe_os_replace(meta_tmp, meta_path)
                except BaseException:
                    try:
                        meta_tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise

            if full_h:
                self._hash_to_json_path[full_h] = target_path
            self._disk_suffix_to_json_path[short_16] = target_path
        with self._stats_lock:
            self._json_written_count += 1

    def _writer_loop(self) -> None:
        written = 0
        try:
            txt_ctx = self._txt_path.open("a" if self._append else "w", encoding="utf-8", buffering=65536)
        except Exception:
            self._inc_write_errors(1)
            self._fatal_error.set()
            self._drain_pending_as_dropped()
            return

        try:
            jsonl_ctx = self._jsonl_path.open("ab" if self._append else "wb", buffering=65536)
        except Exception:
            try:
                txt_ctx.close()
            except Exception:
                pass
            self._inc_write_errors(1)
            self._fatal_error.set()
            self._drain_pending_as_dropped()
            return

        try:
            with txt_ctx as txt_f, jsonl_ctx as jsonl_f:
                while True:
                    try:
                        item = self._queue.get(timeout=0.5)
                    except queue.Empty:
                        if self._stop_event.is_set():
                            txt_f.flush()
                            jsonl_f.flush()
                            return
                        continue
                    if item is None:
                        txt_f.flush()
                        jsonl_f.flush()
                        self._queue.task_done()
                        return
                    try:
                        if isinstance(item, tuple) and len(item) == 2:
                            rec, outbound = item
                        else:
                            rec, outbound = item, None
                        effective_uri = rec.working_uri or rec.revived_uri or rec.raw_uri
                        txt_f.write(effective_uri + "\n")
                        payload = orjson.dumps(
                            {
                                "uri": effective_uri,
                                "raw_uri": rec.raw_uri,
                                "working_uri": rec.working_uri,
                                "revived_uri": rec.revived_uri,
                                "protocol": rec.protocol,
                                "remark": rec.remark,
                                "server_host": rec.server_host,
                                "resolved_ip": rec.resolved_ip,
                                "server_port": rec.server_port,
                                "transport": rec.transport,
                                "security": rec.security,
                                "sni": rec.sni,
                                "ipv4": rec.exit_ipv4,
                                "country": rec.country_code,
                                "country_name": rec.country_name,
                                "colo": rec.colo,
                                "ping_ms": rec.ping_ms,
                                "ping_type": rec.ping_type,
                                "tcp_ms": rec.tcp_ms,
                                "core": rec.core_engine,
                                "json_file": rec.json_filename,
                                "outbound_tag": rec.outbound_tag,
                                "rescue_pass": rec.rescue_pass,
                                "is_cloudflare": rec.is_cloudflare,
                                "is_cdn": rec.is_cdn,
                                "cdn_type": rec.cdn_type or ("Cloudflare" if rec.is_cloudflare else "Direct"),
                                "scan_route": rec.scan_route,
                                "dpi_profile": rec.dpi_profile,
                                "iran_failure_reason": rec.iran_failure_reason,
                                "clean_score": rec.clean_score,
                                "clean_grade": rec.clean_grade,
                                "fraud_score": rec.fraud_score,
                                "is_clean_residential": rec.is_clean_residential,
                                "ip_isp": rec.ip_isp,
                                "ip_usage_type": rec.ip_usage_type,
                                "ip_risk_flags": rec.ip_risk_flags,
                                "ip_providers_checked": rec.ip_providers_checked,
                                "ip_consensus_summary": rec.ip_consensus_summary,
                            }
                        )
                        jsonl_f.write(payload + b"\n")
                        if self._live_json_dir is not None:
                            self._write_single_proxy_json(rec, outbound)
                        written += 1
                        if written % self._flush_every == 0 or self._queue.empty():
                            txt_f.flush()
                            jsonl_f.flush()
                    except Exception:
                        self._inc_write_errors(1)
                    finally:
                        self._queue.task_done()
        except Exception:
            self._inc_write_errors(1)
            self._fatal_error.set()
            self._drain_pending_as_dropped()

    async def write(self, record: HealthyProxyRecord, *, outbound: dict | None = None) -> None:
        if not self._opened:
            return
        if self._fatal_error.is_set() or (self._thread is not None and not self._thread.is_alive()):
            self._inc_dropped(1)
            return
        payload = (record, outbound) if outbound is not None else record
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            self._inc_dropped(1)

    def close(self, *, join_timeout: float = 30.0) -> None:
        if not self._opened:
            return
        self._opened = False
        self._stop_event.set()
        sentinel_queued = False

        if self._thread is not None and self._thread.is_alive() and not self._fatal_error.is_set():
            # صبر متعادل برای خالی شدن صف بدون ریسک Deadlock روی دیسک قفل‌شده
            sentinel_wait = min(5.0, max(0.05, join_timeout / 2.0))
            try:
                self._queue.put(None, timeout=sentinel_wait)
                sentinel_queued = True
            except queue.Full:
                try:
                    item = self._queue.get_nowait()
                    self._queue.task_done()
                    if item is not None:
                        self._inc_dropped(1)
                except queue.Empty:
                    pass
                try:
                    self._queue.put_nowait(None)
                    sentinel_queued = True
                except queue.Full:
                    pass

        if self._thread is not None:
            self._thread.join(timeout=max(0.1, join_timeout))
            if self._thread.is_alive():
                remaining = self._queue.qsize() - (1 if sentinel_queued else 0)
                self._inc_dropped(max(0, remaining))
            else:
                self._drain_pending_as_dropped()
            self._thread = None
        else:
            self._drain_pending_as_dropped()
