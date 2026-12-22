from __future__ import annotations

import asyncio
import hashlib
import itertools
import os
import threading
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils import json_compat as orjson

from models.schemas import (
    CoreEngine,
    HealthyProxyRecord,
    ProxyRecord,
    ScanRoute,
    ScanFailureRecord,
    ScanRunStats,
    TransportLayer,
)
from utils.cf_cleaner import CleanCfEndpoint
from utils.io_helpers import atomic_write_bytes as _atomic_write_bytes, safe_os_replace as _safe_os_replace

CHECKPOINT_SCHEMA_VERSION = 1


def compute_file_sha256(path: Path | None) -> str:
    """محاسبه جریانی SHA-256 کل محتوای فایل (با بلوک ۱ مگابایتی) جهت تضمین تشخیص هر تغییر حتی در میانه فایل."""
    if path is None or not path.is_file():
        return ""
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _file_fingerprint(path: Path | None) -> str:
    """محاسبه اثرانگشت محتوایی کامل فایل ورودی (مسیر + اندازه + SHA-256 کامل محتوا) برای تشخیص تغییر میانه فایل."""
    if path is None or not path.exists():
        return "none"
    try:
        st = path.stat()
        digest = compute_file_sha256(path)
        if not digest:
            return "err"
        h = hashlib.sha256()
        h.update(f"{path.resolve()}|{st.st_size}|{digest}".encode("utf-8", errors="ignore"))
        return h.hexdigest()[:24]
    except OSError:
        return "err"


def compute_input_signature(
    *,
    input_file: Path | None,
    read_proxy_input_file: bool,
    sub_file: Path | None,
    stage: str,
    upstream_mode: str,
    has_upstream: bool,
    enable_dual_core: bool,
    enable_anti_dpi_cut_check: bool,
    enable_tcp_precheck: bool,
    enable_clean_cf_revival: bool,
    enable_finalmask_rescue: bool,
    speedtest_top_n: int,
    upstream_target: str = "",
    dns_mode: str = "",
    enable_warm_ping: bool | None = None,
    strict_anti_leak: bool | None = None,
    require_verified_exit_ip: bool | None = None,
    primary_probe_timeout_sec: float | None = None,
    upstream_probe_timeout_sec: float | None = None,
    xray_version: str = "",
    singbox_version: str = "",
) -> str:
    """امضای یکتای ترکیب ورودی و تمام تنظیمات مؤثر بر نتیجه اسکن (بدون ذخیره secretها)."""
    parts = [
        f"in={_file_fingerprint(input_file) if read_proxy_input_file else 'skip'}",
        f"sub={_file_fingerprint(sub_file)}",
        f"stage={stage}",
        f"up={int(has_upstream)}:{upstream_mode if has_upstream else 'direct'}:{upstream_target if has_upstream else ''}",
        f"dual={int(enable_dual_core)}",
        f"dpi={int(enable_anti_dpi_cut_check)}",
        f"tcp={int(enable_tcp_precheck)}",
        f"cf={int(enable_clean_cf_revival)}",
        f"fm={int(enable_finalmask_rescue)}",
        f"top={int(speedtest_top_n)}",
    ]
    if dns_mode:
        parts.append(f"dns={dns_mode.lower()}")
    if enable_warm_ping is not None:
        parts.append(f"wp={int(enable_warm_ping)}")
    if strict_anti_leak is not None:
        parts.append(f"sal={int(strict_anti_leak)}")
    if require_verified_exit_ip is not None:
        parts.append(f"rvip={int(require_verified_exit_ip)}")
    if primary_probe_timeout_sec is not None:
        parts.append(f"pt={round(float(primary_probe_timeout_sec), 2)}")
    if has_upstream and upstream_probe_timeout_sec is not None:
        parts.append(f"upt={round(float(upstream_probe_timeout_sec), 2)}")
    if xray_version:
        parts.append(f"xv={xray_version.strip()[:64]}")
    if enable_dual_core and singbox_version:
        parts.append(f"sv={singbox_version.strip()[:64]}")
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _serialize_proxy_record(rec: ProxyRecord) -> dict[str, Any]:
    return {
        "ch": rec.canonical_hash,
        "ru": rec.raw_uri,
        "pr": rec.protocol,
        "rm": rec.remark,
        "sh": rec.server_host,
        "sp": rec.server_port,
        "tr": rec.transport,
        "sc": rec.security,
        "tl": rec.transport_layer.value,
        "ai": rec.allow_insecure,
        "ce": rec.core_engine.value,
        "ot": rec.outbound_tag,
        "jf": rec.json_filename,
        "jo": rec.json_offset,
        "jl": rec.json_length,
        "ri": rec.resolved_ip,
        "ris": list(rec.resolved_ips),
        "tm": rec.tcp_ms,
        "cf": rec.is_cloudflare,
        "sni": rec.sni,
        "hh": rec.host_header,
        "hfm": rec.has_finalmask,
        "ifr": rec.iran_failure_reason,
        "rv": rec.revived_uri,
        "dp": rec.dpi_profile,
        "ht": rec.history_tier,
        "rao": list(rec.runtime_address_override) if rec.runtime_address_override is not None else None,
        "rfmt": rec.runtime_finalmask_tcp,
        "rfmu": rec.runtime_finalmask_udp,
        "rufp": rec.runtime_utls_fp,
        "rpc": rec.runtime_pinned_cert,
        "ts": rec.tcp_state,
        "dwp": rec.dns_was_poisoned,
    }


def _deserialize_proxy_record(d: dict[str, Any]) -> ProxyRecord:
    rao_raw = d.get("rao")
    rao: tuple[str, int | None] | None = None
    if isinstance(rao_raw, list) and len(rao_raw) == 2:
        rao = (str(rao_raw[0]), None if rao_raw[1] is None else int(rao_raw[1]))
    tl_val = str(d.get("tl") or "tcp")
    ce_val = str(d.get("ce") or "xray")
    return ProxyRecord(
        canonical_hash=str(d["ch"]),
        raw_uri=str(d["ru"]),
        protocol=str(d["pr"]),
        remark=str(d.get("rm") or ""),
        server_host=str(d["sh"]),
        server_port=int(d["sp"]),
        transport=str(d.get("tr") or "tcp"),
        security=str(d.get("sc") or "none"),
        transport_layer=TransportLayer.UDP if tl_val == "udp" else TransportLayer.TCP,
        allow_insecure=bool(d.get("ai", False)),
        core_engine=CoreEngine.SINGBOX if ce_val == "singbox" else CoreEngine.XRAY,
        outbound_tag=str(d["ot"]),
        json_filename=str(d["jf"]),
        json_offset=int(d.get("jo", 0)),
        json_length=int(d.get("jl", 0)),
        resolved_ip=str(d.get("ri") or ""),
        resolved_ips=tuple(str(x) for x in (d.get("ris") or ())),
        tcp_ms=None if d.get("tm") is None else float(d["tm"]),
        is_cloudflare=bool(d.get("cf", False)),
        sni=str(d.get("sni") or ""),
        host_header=str(d.get("hh") or ""),
        has_finalmask=bool(d.get("hfm", False)),
        iran_failure_reason=str(d.get("ifr") or ""),
        revived_uri=str(d.get("rv") or ""),
        dpi_profile=str(d.get("dp") or ""),
        history_tier=int(d.get("ht", 1)),
        runtime_address_override=rao,
        runtime_finalmask_tcp=d.get("rfmt"),
        runtime_finalmask_udp=d.get("rfmu"),
        runtime_utls_fp=str(d.get("rufp") or ""),
        runtime_pinned_cert=str(d.get("rpc") or ""),
        tcp_state=str(d.get("ts") or "untested"),
        dns_was_poisoned=bool(d.get("dwp", False)),
    )


def _serialize_failure_record(f: ScanFailureRecord) -> dict[str, Any]:
    return asdict(f)


def _deserialize_failure_record(d: dict[str, Any]) -> ScanFailureRecord:
    return ScanFailureRecord(
        canonical_hash=str(d["canonical_hash"]),
        raw_uri=str(d["raw_uri"]),
        protocol=str(d.get("protocol") or ""),
        json_filename=str(d.get("json_filename") or ""),
        failure_stage=str(d.get("failure_stage") or ""),
        triage_reason=str(d.get("triage_reason") or ""),
        attempts=int(d.get("attempts", 1)),
        last_error=str(d.get("last_error") or ""),
        failure_cause=str(d.get("failure_cause") or ""),
        scan_route=str(d.get("scan_route") or "Iran"),
        remark=str(d.get("remark") or ""),
        server_host=str(d.get("server_host") or ""),
        resolved_ip=str(d.get("resolved_ip") or ""),
        server_port=int(d.get("server_port", 0)),
        transport=str(d.get("transport") or ""),
        transport_layer=str(d.get("transport_layer") or "tcp"),
        security=str(d.get("security") or ""),
        sni=str(d.get("sni") or ""),
        host_header=str(d.get("host_header") or ""),
        allow_insecure=bool(d.get("allow_insecure", False)),
        has_finalmask=bool(d.get("has_finalmask", False)),
        core_engine=str(d.get("core_engine") or ""),
        outbound_tag=str(d.get("outbound_tag") or ""),
        tcp_ms=None if d.get("tcp_ms") is None else float(d["tcp_ms"]),
        is_cloudflare=bool(d.get("is_cloudflare", False)),
        iran_failure_reason=str(d.get("iran_failure_reason") or ""),
    )


@dataclass(slots=True)
class CheckpointState:
    version: int = CHECKPOINT_SCHEMA_VERSION
    run_id: int = 0
    input_signature: str = ""
    all_proxies_json_size: int = 0
    all_proxies_json_sha256: str = ""
    generation_id: int = 0
    records_sha256: str = ""
    failures_sha256: str = ""
    finished: bool = False
    updated_at: str = ""
    last_stage: str = "init"
    completed_stages: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    working_doh_endpoints: list[str] = field(default_factory=list)
    selected_dpi_profile_name: str = ""
    clean_cf_endpoints: list[dict[str, Any]] = field(default_factory=list)
    dns_passed_hashes: list[str] = field(default_factory=list)
    rescue_timeout_hashes: list[str] = field(default_factory=list)
    rescue_cert_hashes: list[str] = field(default_factory=list)
    direct_healthy_hashes: list[str] = field(default_factory=list)
    upstream_healthy_hashes: list[str] = field(default_factory=list)
    failed_source_hashes: list[str] = field(default_factory=list)
    l2_attempted_hashes: list[str] = field(default_factory=list)
    l3_attempted_hashes: list[str] = field(default_factory=list)
    l5_attempted_hashes: list[str] = field(default_factory=list)
    post_checked_hashes: list[str] = field(default_factory=list)
    cut_hashes: list[str] = field(default_factory=list)
    verified_hashes: list[str] = field(default_factory=list)
    slow_hashes: list[str] = field(default_factory=list)
    unconfirmed_cut_hashes: list[str] = field(default_factory=list)
    indeterminate_hashes: list[str] = field(default_factory=list)
    finalmask_ready_by_hash: dict[str, dict] = field(default_factory=dict)
    resumed_verified_uris: list[str] = field(default_factory=list)
    resumed_unverified_uris: list[str] = field(default_factory=list)
    resumed_dpi_cut_uris: list[str] = field(default_factory=list)

    def has_stage(self, stage_name: str) -> bool:
        return stage_name in self.completed_stages

    def mark_stage_done(self, stage_name: str) -> None:
        if stage_name not in self.completed_stages:
            self.completed_stages.append(stage_name)
        self.last_stage = stage_name

    def restore_clean_cf_endpoints(self) -> list[CleanCfEndpoint]:
        out: list[CleanCfEndpoint] = []
        for item in self.clean_cf_endpoints:
            try:
                out.append(
                    CleanCfEndpoint(
                        ip=str(item["ip"]),
                        port=int(item.get("port", 443)),
                        latency_ms=float(item.get("latency_ms", 0.0)),
                    )
                )
            except Exception:
                continue
        return out

    def set_clean_cf_endpoints(self, endpoints: list[CleanCfEndpoint]) -> None:
        self.clean_cf_endpoints = [
            {"ip": e.ip, "port": e.port, "latency_ms": e.latency_ms} for e in endpoints
        ]

    def apply_stats(self, stats: ScanRunStats) -> None:
        self.stats = {
            "total_lines": stats.total_lines,
            "parse_error_count": stats.parse_error_count,
            "duplicate_count": stats.duplicate_count,
            "unique_valid": stats.unique_valid,
            "resumed_skipped": stats.resumed_skipped,
            "dns_cache_hits": stats.dns_cache_hits,
            "dns_passed": stats.dns_passed,
            "udp_bypassed": stats.udp_bypassed,
            "subnet_quarantined_count": stats.subnet_quarantined_count,
            "tcp_passed": stats.tcp_passed,
            "healthy_pass1": stats.healthy_pass1,
            "rescued_count": stats.rescued_count,
            "clean_cf_rescued_count": stats.clean_cf_rescued_count,
            "finalmask_rescued_count": stats.finalmask_rescued_count,
            "iran_healthy_count": stats.iran_healthy_count,
            "proxy_healthy_count": stats.proxy_healthy_count,
            "stuck_batches_rescued": stats.stuck_batches_rescued,
            "final_failed_count": stats.final_failed_count,
            "leak_guard_active": stats.leak_guard_active,
        }

    def restore_into_stats(self, stats: ScanRunStats) -> None:
        s = self.stats or {}
        for k in (
            "total_lines", "parse_error_count", "duplicate_count", "unique_valid",
            "resumed_skipped", "dns_cache_hits", "dns_passed", "udp_bypassed",
            "subnet_quarantined_count", "tcp_passed", "healthy_pass1", "rescued_count",
            "clean_cf_rescued_count", "finalmask_rescued_count", "iran_healthy_count",
            "proxy_healthy_count", "stuck_batches_rescued", "final_failed_count",
        ):
            if k in s:
                setattr(stats, k, int(s[k]))
        if "leak_guard_active" in s:
            stats.leak_guard_active = bool(s["leak_guard_active"])


class CheckpointManager:
    """
    مدیریت اتمیک و مقاوم در برابر کرش Checkpoint مرحله‌به‌مرحله (v29):
    - ذخیره اتمیک متادیتای مراحل (.scan_checkpoint.json)، رکوردهای پارس/DNS/TCP (.scan_checkpoint_records.jsonl)
      و شکست‌های معوق (.scan_checkpoint_failures.jsonl) با .tmp -> os.replace.
    - در اجرای مجدد با --resume، در صورت تطابق امضای ورودی و سالم بودن all_proxies.json،
      اسکن دقیقاً از آخرین مرحله ناتمام (حتی وسط لایه‌های ۱/۲/۳/۵ یا پس‌آزمون) ادامه می‌یابد.
    """

    def __init__(self, checkpoint_path: Path) -> None:
        self._meta_path = checkpoint_path
        self._records_path = checkpoint_path.with_name(checkpoint_path.stem + "_records.jsonl")
        self._failures_path = checkpoint_path.with_name(checkpoint_path.stem + "_failures.jsonl")
        self._write_lock = threading.Lock()
        self._tmp_seq = itertools.count(1)

    @property
    def meta_path(self) -> Path:
        return self._meta_path

    def exists(self) -> bool:
        return self._meta_path.exists()

    def peek_unfinished_summary(self) -> tuple[int, str, list[str]] | None:
        """خواندن خلاصه سریع Checkpoint ناتمام برای نمایش راهنما به کاربر."""
        if not self._meta_path.exists():
            return None
        try:
            raw = orjson.loads(self._meta_path.read_bytes())
            if not isinstance(raw, dict) or raw.get("finished"):
                return None
            return (
                int(raw.get("run_id", 0)),
                str(raw.get("last_stage") or "init"),
                list(raw.get("completed_stages") or []),
            )
        except Exception:
            return None

    def try_load_matching(
        self,
        expected_signature: str,
        single_json_path: Path,
    ) -> tuple[CheckpointState, list[ProxyRecord], dict[str, ScanFailureRecord]] | None:
        """
        بارگذاری و اعتبارسنجی کامل Checkpoint ناتمام:
        - بررسی تطابق نسخه، unfinished بودن، تطابق input_signature و سالم بودن اندازه all_proxies.json
        - اگر هر یک از فایل‌های کمکی خراب یا ناسازگار باشد، None برمی‌گرداند تا اسکن ایمن از مسیر جایگزین برود.
        """
        if not self._meta_path.exists():
            return None
        try:
            raw = orjson.loads(self._meta_path.read_bytes())
            if not isinstance(raw, dict):
                return None
            if int(raw.get("version", 0)) != CHECKPOINT_SCHEMA_VERSION:
                return None
            if raw.get("finished", False):
                return None
            if str(raw.get("input_signature") or "") != expected_signature:
                return None
            run_id = int(raw.get("run_id", 0))
            if run_id <= 0:
                return None

            completed_stages = list(raw.get("completed_stages") or [])
            expected_json_size = int(raw.get("all_proxies_json_size", 0))
            expected_json_sha = str(raw.get("all_proxies_json_sha256") or "")
            expected_rec_sha = str(raw.get("records_sha256") or "")
            expected_fail_sha = str(raw.get("failures_sha256") or "")
            gen_id = int(raw.get("generation_id", 0))

            if "stage1_parsed" in completed_stages:
                if not single_json_path.exists() or single_json_path.stat().st_size != expected_json_size:
                    return None
                if expected_json_sha and compute_file_sha256(single_json_path) != expected_json_sha:
                    return None
                if not self._records_path.exists():
                    return None

            # بررسی یکپارچگی تراکنشی فایل‌های جانبی (جلوگیری از ترکیب دو نسل متفاوت پس از کرش میان نوشتن)
            if expected_rec_sha:
                if not self._records_path.exists() or compute_file_sha256(self._records_path) != expected_rec_sha:
                    return None
            if expected_fail_sha:
                if not self._failures_path.exists() or compute_file_sha256(self._failures_path) != expected_fail_sha:
                    return None

            state = CheckpointState(
                version=CHECKPOINT_SCHEMA_VERSION,
                run_id=run_id,
                input_signature=expected_signature,
                all_proxies_json_size=expected_json_size,
                all_proxies_json_sha256=expected_json_sha,
                generation_id=gen_id,
                records_sha256=expected_rec_sha,
                failures_sha256=expected_fail_sha,
                finished=False,
                updated_at=str(raw.get("updated_at") or ""),
                last_stage=str(raw.get("last_stage") or "init"),
                completed_stages=completed_stages,
                stats=dict(raw.get("stats") or {}),
                working_doh_endpoints=list(raw.get("working_doh_endpoints") or []),
                selected_dpi_profile_name=str(raw.get("selected_dpi_profile_name") or ""),
                clean_cf_endpoints=list(raw.get("clean_cf_endpoints") or []),
                dns_passed_hashes=list(raw.get("dns_passed_hashes") or []),
                rescue_timeout_hashes=list(raw.get("rescue_timeout_hashes") or []),
                rescue_cert_hashes=list(raw.get("rescue_cert_hashes") or []),
                direct_healthy_hashes=list(raw.get("direct_healthy_hashes") or []),
                upstream_healthy_hashes=list(raw.get("upstream_healthy_hashes") or []),
                failed_source_hashes=list(raw.get("failed_source_hashes") or []),
                l2_attempted_hashes=list(raw.get("l2_attempted_hashes") or []),
                l3_attempted_hashes=list(raw.get("l3_attempted_hashes") or []),
                l5_attempted_hashes=list(raw.get("l5_attempted_hashes") or []),
                post_checked_hashes=list(raw.get("post_checked_hashes") or []),
                cut_hashes=list(raw.get("cut_hashes") or []),
                verified_hashes=list(raw.get("verified_hashes") or []),
                slow_hashes=list(raw.get("slow_hashes") or []),
                unconfirmed_cut_hashes=list(raw.get("unconfirmed_cut_hashes") or []),
                indeterminate_hashes=list(raw.get("indeterminate_hashes") or []),
                finalmask_ready_by_hash=dict(raw.get("finalmask_ready_by_hash") or {}),
                resumed_verified_uris=list(raw.get("resumed_verified_uris") or []),
                resumed_unverified_uris=list(raw.get("resumed_unverified_uris") or []),
                resumed_dpi_cut_uris=list(raw.get("resumed_dpi_cut_uris") or []),
            )

            records: list[ProxyRecord] = []
            if self._records_path.exists():
                with self._records_path.open("rb") as rf:
                    for line in rf:
                        line = line.strip()
                        if not line:
                            continue
                        records.append(_deserialize_proxy_record(orjson.loads(line)))

            pending_failures: dict[str, ScanFailureRecord] = {}
            if self._failures_path.exists():
                with self._failures_path.open("rb") as ff:
                    for line in ff:
                        line = line.strip()
                        if not line:
                            continue
                        frec = _deserialize_failure_record(orjson.loads(line))
                        pending_failures[frec.canonical_hash] = frec

            return state, records, pending_failures
        except Exception:
            return None

    def save_records(self, records: list[ProxyRecord]) -> str:
        """ذخیره جریانی و اتمیک لیست رکوردهای فعال به فرمت JSONL و برگرداندن SHA-256 دقیق فایل نوشته‌شده."""
        self._records_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._records_path.with_suffix(f"{self._records_path.suffix}.tmp.{next(self._tmp_seq)}")
        hasher = hashlib.sha256()
        try:
            with tmp_path.open("wb", buffering=1024 * 1024) as fh:
                chunk = bytearray()
                for rec in records:
                    chunk.extend(orjson.dumps(_serialize_proxy_record(rec)))
                    chunk.extend(b"\n")
                    if len(chunk) >= 512 * 1024:
                        hasher.update(chunk)
                        fh.write(chunk)
                        chunk.clear()
                if chunk:
                    hasher.update(chunk)
                    fh.write(chunk)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            _safe_os_replace(tmp_path, self._records_path)
            return hasher.hexdigest()
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def save_pending_failures(self, pending_by_hash: dict[str, ScanFailureRecord]) -> str:
        """ذخیره جریانی و اتمیک شکست‌های معوق بین لایه‌ها و برگرداندن SHA-256 دقیق (یا '' در حالت خالی)."""
        if not pending_by_hash:
            self._failures_path.unlink(missing_ok=True)
            return ""
        self._failures_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._failures_path.with_suffix(f"{self._failures_path.suffix}.tmp.{next(self._tmp_seq)}")
        hasher = hashlib.sha256()
        try:
            with tmp_path.open("wb", buffering=512 * 1024) as fh:
                chunk = bytearray()
                for frec in pending_by_hash.values():
                    chunk.extend(orjson.dumps(_serialize_failure_record(frec)))
                    chunk.extend(b"\n")
                    if len(chunk) >= 512 * 1024:
                        hasher.update(chunk)
                        fh.write(chunk)
                        chunk.clear()
                if chunk:
                    hasher.update(chunk)
                    fh.write(chunk)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            _safe_os_replace(tmp_path, self._failures_path)
            return hasher.hexdigest()
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def save_snapshot_sync(
        self,
        state: CheckpointState,
        *,
        records: list[ProxyRecord] | None = None,
        pending_failures: dict[str, ScanFailureRecord] | None = None,
    ) -> None:
        """ثبت یکپارچه و ایمن در برابر هم‌زمانی snapshot چندفایلی با قفل تک‌نویسنده و generation_id."""
        with self._write_lock:
            snap_state = replace(
                state,
                completed_stages=list(state.completed_stages),
                stats=dict(state.stats),
                generation_id=state.generation_id + 1,
            )
            if records is not None:
                snap_state.records_sha256 = self.save_records(records)
            if pending_failures is not None:
                snap_state.failures_sha256 = self.save_pending_failures(pending_failures)
            self.save_state(snap_state)
            state.generation_id = snap_state.generation_id
            state.records_sha256 = snap_state.records_sha256
            state.failures_sha256 = snap_state.failures_sha256
            state.updated_at = snap_state.updated_at

    async def save_snapshot_async(
        self,
        state: CheckpointState,
        *,
        records: list[ProxyRecord] | None = None,
        pending_failures: dict[str, ScanFailureRecord] | None = None,
    ) -> None:
        """ذخیره غیرمسدودکننده کل Checkpoint در Thread پس‌زمینه جهت جلوگیری از فریز Event Loop (رفع RISK-01)."""
        recs_copy = list(records) if records is not None else None
        fails_copy = dict(pending_failures) if pending_failures is not None else None

        await asyncio.to_thread(
            self.save_snapshot_sync,
            state,
            records=recs_copy,
            pending_failures=fails_copy,
        )

    save_all_async = save_snapshot_async

    def save_state(self, state: CheckpointState) -> None:
        """ذخیره اتمیک فایل اصلی متادیتای Checkpoint."""
        state.updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        payload = {
            "version": state.version,
            "run_id": state.run_id,
            "input_signature": state.input_signature,
            "all_proxies_json_size": state.all_proxies_json_size,
            "all_proxies_json_sha256": state.all_proxies_json_sha256,
            "generation_id": state.generation_id,
            "records_sha256": state.records_sha256,
            "failures_sha256": state.failures_sha256,
            "finished": state.finished,
            "updated_at": state.updated_at,
            "last_stage": state.last_stage,
            "completed_stages": state.completed_stages,
            "stats": state.stats,
            "working_doh_endpoints": state.working_doh_endpoints,
            "selected_dpi_profile_name": state.selected_dpi_profile_name,
            "clean_cf_endpoints": state.clean_cf_endpoints,
            "dns_passed_hashes": state.dns_passed_hashes,
            "rescue_timeout_hashes": state.rescue_timeout_hashes,
            "rescue_cert_hashes": state.rescue_cert_hashes,
            "direct_healthy_hashes": state.direct_healthy_hashes,
            "upstream_healthy_hashes": state.upstream_healthy_hashes,
            "failed_source_hashes": state.failed_source_hashes,
            "l2_attempted_hashes": state.l2_attempted_hashes,
            "l3_attempted_hashes": state.l3_attempted_hashes,
            "l5_attempted_hashes": state.l5_attempted_hashes,
            "post_checked_hashes": state.post_checked_hashes,
            "cut_hashes": state.cut_hashes,
            "verified_hashes": state.verified_hashes,
            "slow_hashes": state.slow_hashes,
            "unconfirmed_cut_hashes": state.unconfirmed_cut_hashes,
            "indeterminate_hashes": state.indeterminate_hashes,
            "finalmask_ready_by_hash": state.finalmask_ready_by_hash,
            "resumed_verified_uris": state.resumed_verified_uris,
            "resumed_unverified_uris": state.resumed_unverified_uris,
            "resumed_dpi_cut_uris": state.resumed_dpi_cut_uris,
        }
        _atomic_write_bytes(self._meta_path, orjson.dumps(payload))

    def clear(self) -> None:
        """پاک‌سازی کامل فایل‌های Checkpoint پس از پایان موفق اسکن یا با --reset-checkpoint."""
        for p in (
            self._meta_path,
            self._meta_path.with_suffix(self._meta_path.suffix + ".tmp"),
            self._records_path,
            self._records_path.with_suffix(self._records_path.suffix + ".tmp"),
            self._failures_path,
            self._failures_path.with_suffix(self._failures_path.suffix + ".tmp"),
        ):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass


def restore_runtime_overrides_from_healthy(
    records_by_hash: dict[str, ProxyRecord],
    healthy_records: list[HealthyProxyRecord],
    dpi_profiles: tuple[Any, ...],
) -> int:
    """
    بازسازی فیلدهای runtime_* (CleanCF / FinalMask) از ردیف‌های SQLite هنگام Resume میان‌مرحله‌ای (رفع BUG-07):
    تا در صورت قطع اسکن وسط لایه ۲ یا ۳، پس‌آزمون Post-Check (--speedtest-top > 0) دقیقاً با تنظیمات
    احیاشده CleanCF/FinalMask اجرا شود.
    """
    prof_by_name = {getattr(p, "name", ""): p for p in dpi_profiles}
    restored = 0
    for h_rec in healthy_records:
        rec = records_by_hash.get(h_rec.canonical_hash)
        if rec is None:
            continue
        dp = (h_rec.dpi_profile or "").strip()
        if dp and not rec.dpi_profile:
            rec.dpi_profile = dp
        if h_rec.revived_uri and not rec.revived_uri:
            rec.revived_uri = h_rec.revived_uri

        if h_rec.scan_route == ScanRoute.IRAN_CLEAN_CF.value and rec.runtime_address_override is None and dp.startswith("clean_cf:"):
            # فرمت: clean_cf:<ip>:<port> (سازگار با IPv4 و IPv6)
            cf_body = dp[len("clean_cf:") :]
            if ":" in cf_body:
                ip_part, _, port_str = cf_body.rpartition(":")
                ip_part = ip_part.strip().strip("[]")
                try:
                    port_part = int(port_str.strip())
                except ValueError:
                    port_part = rec.server_port
                if ip_part:
                    rec.runtime_address_override = (ip_part, port_part if rec.security == "tls" else None)
                    restored += 1
        elif h_rec.scan_route == ScanRoute.IRAN_FRAGMENT.value and rec.runtime_finalmask_tcp is None and dp.startswith("tcp_frag:"):
            # فرمت: tcp_frag:<profile_name>:<utls_fp>
            parts = dp.split(":")
            if len(parts) >= 2:
                prof = prof_by_name.get(parts[1].strip())
                if prof is not None:
                    rec.runtime_finalmask_tcp = prof.tcp_finalmask
                    rec.runtime_utls_fp = parts[2].strip() if len(parts) >= 3 else prof.utls_fp
                    restored += 1
        elif h_rec.scan_route == ScanRoute.IRAN_NOISE.value and rec.runtime_finalmask_udp is None and dp.startswith("udp_noise:"):
            parts = dp.split(":")
            if len(parts) >= 2:
                prof = prof_by_name.get(parts[1].strip())
                if prof is not None:
                    rec.runtime_finalmask_udp = prof.udp_finalmask
                    restored += 1
    return restored
