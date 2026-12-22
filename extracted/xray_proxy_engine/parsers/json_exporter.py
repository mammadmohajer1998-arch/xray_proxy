from __future__ import annotations

from collections import deque
import base64
import codecs
from collections.abc import Callable, Iterable, Iterator
import sys
from concurrent.futures import Future, ProcessPoolExecutor, ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from utils import json_compat as orjson

from config import AppConfig
from models.schemas import ParseErrorRecord, ProxyRecord
from parsers.normalizer import clean_raw_line, clean_remark, detect_scheme
from parsers.registry import parse_uri
from utils.io_helpers import safe_os_replace
from parsers.validators import ValidationError
from utils.failure_explainer import explain_parse_error


@dataclass(slots=True)
class ParseBatchResult:
    records: list[ProxyRecord]
    errors: list[ParseErrorRecord]
    total_lines: int
    duplicate_count: int
    output_json_path: Path


def _parse_chunk_worker(
    args: tuple[int, list[str], str, bool, bool] | tuple[int, list[str], str, bool, bool, bool],
) -> tuple[list[tuple[ProxyRecord, bytes]], list[ParseErrorRecord], int]:
    """
    تابع Worker قابل اجرا در پروسه‌های موازی (سازگار با spawn ویندوز).
    خروجی: (valid_items, error_items, line_count)
    """
    if len(args) >= 6:
        start_line, lines, json_filename, enable_dual_core, skip_sub_urls, strict_security = args[:6]
    else:
        start_line, lines, json_filename, enable_dual_core, skip_sub_urls = args[:5]
        strict_security = False
    valid_items: list[tuple[ProxyRecord, bytes]] = []
    error_items: list[ParseErrorRecord] = []
    _is_sub_url = None
    if skip_sub_urls:
        from utils.sub_fetcher import is_likely_subscription_url as _is_sub_url
    _is_strict_sec = None
    if strict_security:
        from parsers.extra_protocols import is_record_strict_secure as _is_strict_sec

    for offset, raw_line in enumerate(lines):
        line_no = start_line + offset
        cleaned = clean_raw_line(raw_line)
        if not cleaned or cleaned.startswith("#") or cleaned.startswith("//"):
            continue
        if _is_sub_url is not None and (cleaned.lower().startswith("http://") or cleaned.lower().startswith("https://")):
            if _is_sub_url(cleaned):
                continue

        try:
            record, outbound = parse_uri(
                cleaned,
                json_filename=json_filename,
                enable_dual_core=enable_dual_core,
            )
            if _is_strict_sec is not None:
                sec_ok, sec_reason = _is_strict_sec(record)
                if not sec_ok:
                    raise ValidationError("strict_security_rejected", f"Rejected by --strict-security ({sec_reason})")
            outbound_bytes = orjson.dumps(outbound)
            valid_items.append((record, outbound_bytes))
        except ValidationError as ve:
            _, _, frag = cleaned.partition("#")
            error_items.append(
                ParseErrorRecord(
                    line_number=line_no,
                    raw_uri=cleaned,
                    detected_protocol=detect_scheme(cleaned),
                    error_category=ve.category,
                    error_message=ve.message,
                    remark=clean_remark(frag),
                    failure_cause=explain_parse_error(ve.category, ve.message),
                )
            )
        except Exception as exc:
            _, _, frag = cleaned.partition("#")
            err_msg = f"{type(exc).__name__}: {exc}"
            error_items.append(
                ParseErrorRecord(
                    line_number=line_no,
                    raw_uri=cleaned,
                    detected_protocol=detect_scheme(cleaned),
                    error_category="unexpected_parse_error",
                    error_message=err_msg,
                    remark=clean_remark(frag),
                    failure_cause=explain_parse_error("unexpected_parse_error", err_msg),
                )
            )

    return valid_items, error_items, len(lines)


def _is_base64_subscription_file(input_path: Path) -> bool:
    """بررسی سبک ۵۱۲ بایت اول فایل برای تشخیص Base64 بدون بارگذاری کل فایل در رم."""
    with input_path.open("rb") as fh:
        head = fh.read(512)
    if not head:
        return False
    text = head.decode("utf-8-sig", errors="replace").strip()
    if not text:
        return False
    first_line = text.splitlines()[0].strip()
    return "://" not in first_line and len(first_line) > 32


def _iter_base64_lines_streaming(input_path: Path, *, block_size: int = 262144) -> Iterator[str]:
    """
    دیکود جریانی و چانک‌به‌چانک فایل‌های ساب Base64 با مصرف RAM ثابت (v82):
    - به‌جای خواندن یکجای کل فایل به حافظه، در بلوک‌های ۲۵۶KB (مضرب ۴) دیکود UTF-8 و خط‌به‌خط yield می‌کند.
    """
    dec_utf8 = codecs.getincrementaldecoder("utf-8")(errors="replace")
    b64_rem = bytearray()
    line_buf = ""
    translate_table = bytes.maketrans(b"-_", b"+/")
    ws_bytes = b" \t\r\n"

    with input_path.open("rb") as fh:
        # رد کردن UTF-8 BOM در ابتدای فایل در صورت وجود
        first_chunk = fh.read(block_size)
        if first_chunk.startswith(b"\xef\xbb\xbf"):
            first_chunk = first_chunk[3:]
        raw_blk: bytes | None = first_chunk
        while raw_blk:
            cleaned = raw_blk.translate(translate_table, ws_bytes)
            if cleaned:
                b64_rem.extend(cleaned)
                aligned = (len(b64_rem) // 4) * 4
                if aligned > 0:
                    raw_dec = base64.b64decode(bytes(b64_rem[:aligned]), validate=False)
                    del b64_rem[:aligned]
                    text_part = dec_utf8.decode(raw_dec, final=False)
                    if text_part:
                        line_buf += text_part
                        if "\n" in line_buf or "\r" in line_buf:
                            parts = line_buf.splitlines(keepends=True)
                            if parts and not parts[-1].endswith(("\n", "\r")):
                                line_buf = parts.pop()
                            else:
                                line_buf = ""
                            for p in parts:
                                yield p.rstrip("\r\n")
            raw_blk = fh.read(block_size)

    if b64_rem:
        pad = (-len(b64_rem)) % 4
        if pad:
            b64_rem.extend(b"=" * pad)
        raw_dec = base64.b64decode(bytes(b64_rem), validate=False)
        line_buf += dec_utf8.decode(raw_dec, final=True)
    else:
        line_buf += dec_utf8.decode(b"", final=True)

    if line_buf:
        for tail_ln in line_buf.splitlines():
            yield tail_ln


def _iter_input_chunks(
    input_path: Path,
    chunk_size: int,
    json_filename: str,
    enable_dual_core: bool,
    skip_sub_urls: bool = False,
    *,
    is_base64: bool | None = None,
    strict_security: bool = False,
) -> Iterator[tuple[int, list[str], str, bool, bool, bool]]:
    """
    تولیدکننده جریانی (Streaming) دسته‌های خط از فایل ورودی (رفع H-06):
    - در فایل‌های متنی معمولی، خط‌به‌خط می‌خواند و فقط یک دسته در حافظه نگه می‌دارد.
    - تنها در صورتی که هدر فایل Base64 باشد، دیکود Base64 انجام می‌دهد.
    """
    is_b64 = _is_base64_subscription_file(input_path) if is_base64 is None else is_base64
    if is_b64:
        try:
            line_iter = _iter_base64_lines_streaming(input_path)
            probe_buf: list[str] = []
            saw_uri = False
            for _ in range(32):
                try:
                    ln = next(line_iter)
                except StopIteration:
                    break
                probe_buf.append(ln)
                if "://" in ln:
                    saw_uri = True
            if saw_uri:
                buf: list[str] = []
                start_line = 1
                for line in probe_buf:
                    buf.append(line)
                    if len(buf) >= chunk_size:
                        yield (start_line, buf, json_filename, enable_dual_core, skip_sub_urls, strict_security)
                        start_line += len(buf)
                        buf = []
                for line in line_iter:
                    buf.append(line)
                    if len(buf) >= chunk_size:
                        yield (start_line, buf, json_filename, enable_dual_core, skip_sub_urls, strict_security)
                        start_line += len(buf)
                        buf = []
                if buf:
                    yield (start_line, buf, json_filename, enable_dual_core, skip_sub_urls, strict_security)
                return
        except Exception:
            pass

    with input_path.open("r", encoding="utf-8-sig", errors="replace", buffering=1024 * 1024) as fh:
        buf = []
        start_line = 1
        for line in fh:
            buf.append(line.rstrip("\r\n"))
            if len(buf) >= chunk_size:
                yield (start_line, buf, json_filename, enable_dual_core, skip_sub_urls, strict_security)
                start_line += len(buf)
                buf = []
        if buf:
            yield (start_line, buf, json_filename, enable_dual_core, skip_sub_urls, strict_security)


def _estimate_line_count(input_path: Path, *, is_base64: bool | None = None) -> int:
    """شمارش فوق‌سریع خطوط با خواندن بلوک ۱ مگابایتی (صفر بارگذاری فایل در رم)."""
    is_b64 = _is_base64_subscription_file(input_path) if is_base64 is None else is_base64
    if is_b64:
        return 0
    count = 0
    last_byte = b""
    with input_path.open("rb") as fh:
        while True:
            blk = fh.read(1024 * 1024)
            if not blk:
                break
            count += blk.count(b"\n")
            last_byte = blk[-1:]
    if last_byte and last_byte != b"\n":
        count += 1
    return count



class StreamingSubParser:
    """
    پارسر پس‌زمینه هم‌زمان با دانلود لینک‌های ساب (Stage 1a -> Stage 1b Overlap):
    - به محض دانلود هر لینک ساب سالم، خطوط آن را در ThreadPool پس‌زمینه با _parse_chunk_worker پارس و سریال‌سازی می‌کند.
    - ترتیب قطعی URLها (sub_idx) و شماره خطوط خطاها (ParseErrorRecord) را ۱۰۰٪ مشابه حالت ترتیبی حفظ می‌کند.
    """

    def __init__(
        self,
        *,
        json_filename: str,
        enable_dual_core: bool,
        strict_security: bool = False,
        chunk_size: int = 5000,
        max_workers: int = 4,
    ) -> None:
        self._json_filename = json_filename
        self._enable_dual_core = enable_dual_core
        self._strict_security = strict_security
        self._chunk_size = max(500, int(chunk_size))
        self._pool = ThreadPoolExecutor(max_workers=max(1, min(4, int(max_workers))))
        self._futures_by_sub: dict[int, list[Future]] = {}
        self._closed = False

    def submit_sub_lines(self, sub_idx: int, lines: list[str]) -> None:
        """ارسال غیرمسدودکننده خطوط یک ساب دانلودشده به ThreadPool برای پارس موازی."""
        if self._closed or not lines:
            return
        futs: list[Future] = []
        for off in range(0, len(lines), self._chunk_size):
            chunk_lines = lines[off : off + self._chunk_size]
            # شماره خط نسبی (۰-مبنا) ثبت شده و در مرحله ادغام قطعی با آفست واقعی فایل اصلاح می‌شود
            arg = (off, chunk_lines, self._json_filename, self._enable_dual_core, False, self._strict_security)
            futs.append(self._pool.submit(_parse_chunk_worker, arg))
        self._futures_by_sub[sub_idx] = futs

    @property
    def has_submitted(self) -> bool:
        return bool(self._futures_by_sub)

    def collect_ordered(self) -> list[tuple[list[tuple[ProxyRecord, bytes]], list[ParseErrorRecord], int]]:
        """جمع‌آوری نتایج پارس‌شده به ترتیب قطعی اندیس ساب‌ها و بستن ایمن استخر."""
        ordered: list[tuple[list[tuple[ProxyRecord, bytes]], list[ParseErrorRecord], int]] = []
        try:
            for idx in sorted(self._futures_by_sub.keys()):
                sub_valid: list[tuple[ProxyRecord, bytes]] = []
                sub_errs: list[ParseErrorRecord] = []
                sub_lines = 0
                for fut in self._futures_by_sub[idx]:
                    v_items, e_items, ln_cnt = fut.result()
                    sub_valid.extend(v_items)
                    sub_errs.extend(e_items)
                    sub_lines += ln_cnt
                ordered.append((sub_valid, sub_errs, sub_lines))
        finally:
            self.shutdown()
        return ordered

    def shutdown(self) -> None:
        if not self._closed:
            self._closed = True
            self._pool.shutdown(wait=False, cancel_futures=True)

def parse_and_export_single_json(
    config: AppConfig,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
    error_sink: Callable[[list[ParseErrorRecord]], None] | None = None,
    effective_dual_core: bool | None = None,
    extra_lines: Iterable[str] | None = None,
    skip_sub_urls: bool = False,
    read_input_file: bool = True,
    preparsed_extra_results: list[tuple[list[tuple[ProxyRecord, bytes]], list[ParseErrorRecord], int]] | None = None,
) -> ParseBatchResult:
    """
    فاز ۱ بهینه‌سازی‌شده (رفع H-06 و M-05):
    - خواندن جریانی Streaming بدون نگهداری هم‌زمان کل فایل + لیست خطوط + لیست کل Chunkها در RAM
    - فعال‌سازی هوشمند ProcessPoolExecutor فقط وقتی حداقل ۲ Chunk وجود دارد و سقف Worker متناسب با تعداد Chunkها
    - محدودسازی صف Futureهای در حال اجرا (max_pending = workers * 2) برای کنترل دقیق حافظه
    """
    config.ensure_dirs()
    output_path = config.single_json_path
    json_filename = output_path.name
    chunk_size = max(500, config.parse_chunk_size)

    has_input_file = bool(read_input_file and config.input_file.exists())
    input_is_b64 = _is_base64_subscription_file(config.input_file) if has_input_file else False
    est_lines = _estimate_line_count(config.input_file, is_base64=input_is_b64) if has_input_file else 0
    preparsed_line_total = sum(ln_c for _, _, ln_c in preparsed_extra_results) if preparsed_extra_results else 0
    use_preparsed_extra = bool(preparsed_extra_results)
    extra_len = len(extra_lines) if (extra_lines is not None and hasattr(extra_lines, '__len__')) else 0
    total_est = est_lines + (preparsed_line_total if use_preparsed_extra else extra_len)
    use_dual_core = config.enable_dual_core if effective_dual_core is None else effective_dual_core

    def _all_source_chunks() -> Iterator[tuple[int, list[str], str, bool, bool, bool]]:
        yielded_file_lines = 0
        if has_input_file:
            for chunk in _iter_input_chunks(
                config.input_file,
                chunk_size,
                json_filename,
                use_dual_core,
                skip_sub_urls,
                is_base64=input_is_b64,
                strict_security=bool(getattr(config, 'strict_security', False)),
            ):
                yielded_file_lines += len(chunk[1])
                yield chunk
        if extra_lines is not None and not use_preparsed_extra:
            start_no = (max(est_lines, yielded_file_lines) + 1) if read_input_file else 1
            strict_sec = bool(getattr(config, 'strict_security', False))
            if isinstance(extra_lines, list):
                for off in range(0, len(extra_lines), chunk_size):
                    yield (start_no + off, extra_lines[off : off + chunk_size], json_filename, use_dual_core, False, strict_sec)
            else:
                e_buf: list[str] = []
                cur_no = start_no
                for ln in extra_lines:
                    e_buf.append(ln)
                    if len(e_buf) >= chunk_size:
                        yield (cur_no, e_buf, json_filename, use_dual_core, False, strict_sec)
                        cur_no += len(e_buf)
                        e_buf = []
                if e_buf:
                    yield (cur_no, e_buf, json_filename, use_dual_core, False, strict_sec)

    source_iter = _all_source_chunks()

    # پیش‌خوانی حداکثر ۲ Chunk از کل منابع (فایل + ساب‌های دانلودشده) برای تصمیم دقیق ProcessPool
    prefetched: list[tuple[int, list[str], str, bool, bool, bool]] = []
    for _ in range(2):
        try:
            prefetched.append(next(source_iter))
        except StopIteration:
            break

    seen_hashes: set[str] = set()
    unique_records: list[ProxyRecord] = []
    all_errors: list[ParseErrorRecord] = []
    duplicate_count = 0
    processed_lines = 0

    def _consume_result(
        jf: BinaryIO,
        first_flag: list[bool],
        valid_items: list[tuple[ProxyRecord, bytes]],
        error_items: list[ParseErrorRecord],
        chunk_line_count: int,
    ) -> None:
        nonlocal duplicate_count, processed_lines
        processed_lines += chunk_line_count
        if error_items:
            if error_sink is not None:
                error_sink(error_items)
                if len(all_errors) < 50_000:
                    all_errors.extend(error_items[: max(0, 50_000 - len(all_errors))])
            else:
                all_errors.extend(error_items)

        for record, raw_bytes in valid_items:
            if record.canonical_hash in seen_hashes:
                duplicate_count += 1
                continue
            seen_hashes.add(record.canonical_hash)

            if first_flag[0]:
                jf.write(b",\n")
            else:
                first_flag[0] = True

            offset = jf.tell()
            jf.write(raw_bytes)
            record.json_offset = offset
            record.json_length = len(raw_bytes)
            unique_records.append(record)

        if progress_callback is not None:
            total_display = max(total_est, processed_lines)
            progress_callback(processed_lines, total_display, len(unique_records), len(all_errors))

    def _combined_chunks() -> Iterator[tuple[int, list[str], str, bool, bool, bool]]:
        yield from prefetched
        yield from source_iter

    # نوشتن اتمیک روی فایل موقت .tmp و جایگزینی نهایی با os.replace جهت جلوگیری از خراب شدن all_proxies.json هنگام کرش
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    try:
        with tmp_path.open("wb", buffering=1024 * 1024) as jf:
            jf.write(b'{\n  "outbounds": [\n')
            first_written = [False]

            # فقط وقتی حداقل ۲ دسته واقعی داریم ProcessPool بساز و تعداد Worker را با کل دسته‌ها محدود کن
            use_mp = (
                len(prefetched) >= 2
                and config.parse_workers > 1
                and (total_est == 0 or total_est >= config.parse_mp_min_lines)
            )
            if use_mp:
                est_chunks = max(2, (total_est + chunk_size - 1) // chunk_size) if total_est > 0 else config.parse_workers
                actual_workers = max(2, min(config.parse_workers, est_chunks))
                max_inflight = actual_workers * 2
                pending: deque[Future] = deque()
                chunks_it = _combined_chunks()
                # در پایتون ۳.۱۴t بدون GIL (PEP 703/779)، ThreadPoolExecutor موازی‌سازی واقعی بدون سربار spawn/pickle می‌دهد
                is_free_threaded = not bool(getattr(sys, "_is_gil_enabled", lambda: True)())
                if is_free_threaded:
                    with ThreadPoolExecutor(max_workers=actual_workers) as tpool:
                        for chunk in chunks_it:
                            pending.append(tpool.submit(_parse_chunk_worker, chunk))
                            if len(pending) >= max_inflight:
                                v_items, e_items, ln_cnt = pending.popleft().result()
                                _consume_result(jf, first_written, v_items, e_items, ln_cnt)
                        while pending:
                            v_items, e_items, ln_cnt = pending.popleft().result()
                            _consume_result(jf, first_written, v_items, e_items, ln_cnt)
                else:
                    # در پایتون ۳.۱۴ لینوکس (forkserver) و ویندوز (spawn)، ساخت ProcessPoolExecutor تنبل است و
                    # خطای PermissionError/OSError ممکن است در اولین submit رخ دهد؛ بنابراین fallback قبل از مصرف اول ایمن است
                    first_chunk = next(chunks_it, None)
                    mp_pool = None
                    first_fut: Future | None = None
                    if first_chunk is not None:
                        try:
                            mp_pool = ProcessPoolExecutor(max_workers=actual_workers)
                            first_fut = mp_pool.submit(_parse_chunk_worker, first_chunk)
                            # تایید زنده بودن worker اول (در forkserver/spawn) پیش از ارسال بقیه
                            v_items, e_items, ln_cnt = first_fut.result()
                        except (PermissionError, OSError, BrokenProcessPool):
                            if mp_pool is not None:
                                try:
                                    mp_pool.shutdown(wait=False, cancel_futures=True)
                                except Exception:
                                    pass
                            mp_pool = None
                            first_fut = None
                            v_items, e_items, ln_cnt = _parse_chunk_worker(first_chunk)
                        except BaseException:
                            if mp_pool is not None:
                                try:
                                    mp_pool.shutdown(wait=False, cancel_futures=True)
                                except Exception:
                                    pass
                            raise
                        try:
                            _consume_result(jf, first_written, v_items, e_items, ln_cnt)
                        except BaseException:
                            if mp_pool is not None:
                                try:
                                    mp_pool.shutdown(wait=False, cancel_futures=True)
                                except Exception:
                                    pass
                            raise

                    if mp_pool is not None:
                        with mp_pool as pool:
                            for chunk in chunks_it:
                                pending.append(pool.submit(_parse_chunk_worker, chunk))
                                if len(pending) >= max_inflight:
                                    v_items, e_items, ln_cnt = pending.popleft().result()
                                    _consume_result(jf, first_written, v_items, e_items, ln_cnt)

                            while pending:
                                v_items, e_items, ln_cnt = pending.popleft().result()
                                _consume_result(jf, first_written, v_items, e_items, ln_cnt)
                    else:
                        for chunk in chunks_it:
                            v_items, e_items, ln_cnt = _parse_chunk_worker(chunk)
                            _consume_result(jf, first_written, v_items, e_items, ln_cnt)
            else:
                for chunk in _combined_chunks():
                    v_items, e_items, ln_cnt = _parse_chunk_worker(chunk)
                    _consume_result(jf, first_written, v_items, e_items, ln_cnt)

            if use_preparsed_extra and preparsed_extra_results:
                base_line_offset = (max(est_lines, processed_lines) + 1) if read_input_file else 1
                running_off = base_line_offset
                for v_items, e_items, ln_cnt in preparsed_extra_results:
                    for err_rec in e_items:
                        err_rec.line_number = running_off + err_rec.line_number
                    _consume_result(jf, first_written, v_items, e_items, ln_cnt)
                    running_off += ln_cnt

            jf.write(b"\n  ]\n}\n")
        safe_os_replace(tmp_path, output_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return ParseBatchResult(
        records=unique_records,
        errors=all_errors,
        total_lines=processed_lines,
        duplicate_count=duplicate_count,
        output_json_path=output_path,
    )

