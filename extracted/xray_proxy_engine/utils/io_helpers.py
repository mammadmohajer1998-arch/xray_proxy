from __future__ import annotations

from datetime import datetime, timezone
import logging
import os
import sys
import time
from pathlib import Path

_LOG_CONFIGURED = False


def get_logger(name: str = "xray_proxy_engine") -> logging.Logger:
    """دریافت لاگر استاندارد پروژه با فرمت فشرده و خوانا روی stderr."""
    global _LOG_CONFIGURED
    root_logger = logging.getLogger("xray_proxy_engine")
    if not _LOG_CONFIGURED and not root_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        root_logger.addHandler(handler)
        root_logger.setLevel(logging.WARNING)
        root_logger.propagate = False
        _LOG_CONFIGURED = True
    if name == "xray_proxy_engine" or name.startswith("xray_proxy_engine."):
        return logging.getLogger(name)
    return logging.getLogger(f"xray_proxy_engine.{name}")


def load_dotenv_file(env_path: Path | None = None, *, override: bool = False) -> dict[str, str]:
    """
    خواندن سبک و بدون وابستگی فایل محلی .env (فرمت KEY=VALUE با پشتیبانی از کوتیشن و کامنت).
    به‌طور پیش‌فرض متغیرهای محیطی موجود سیستم‌عامل را بازنویسی نمی‌کند (override=False).
    """
    candidates = [env_path] if env_path is not None else [Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"]
    loaded: dict[str, str] = {}
    seen_paths: set[Path] = set()
    for p in candidates:
        if p is None:
            continue
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp in seen_paths or not rp.is_file():
            continue
        seen_paths.add(rp)
        try:
            text = rp.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if not key or not all(ch.isalnum() or ch == "_" for ch in key):
                continue
            if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
                val = val[1:-1]
            else:
                # حذف کامنت انتهای خط در مقادیر بدون کوتیشن
                if " #" in val:
                    val = val.split(" #", 1)[0].strip()
            loaded[key] = val
            if override or key not in os.environ:
                os.environ[key] = val
    return loaded


def _safe_fsync(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError:
        pass


_WIN_RETRYABLE_REPLACE_ERRORS = frozenset({5, 32, 33})  # ACCESS_DENIED / SHARING_VIOLATION / LOCK_VIOLATION


def safe_os_replace(src: Path, dst: Path, *, max_retries: int = 5) -> None:
    """
    جایگزینی اتمیک فایل با بازتلاش کوتاه روی ویندوز ۱۱ هنگام قفل موقت Windows Defender / Search Indexer:
    - روی اندروید/لینوکس/مک بدون تأخیر مستقیماً os.replace اجرا می‌شود.
    - روی ویندوز ۱۱ در صورت PermissionError یا WinError 5/32/33 تا ۵ بار با تاخیر تصاعدی کوتاه بازتلاش می‌کند.
    """
    if os.name != "nt":
        os.replace(src, dst)
        return
    delay = 0.02
    attempts = max(1, int(max_retries))
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            win_err = getattr(exc, "winerror", None)
            retryable = isinstance(exc, PermissionError) or (win_err in _WIN_RETRYABLE_REPLACE_ERRORS)
            if not retryable or attempt + 1 >= attempts:
                raise
            time.sleep(delay)
            delay *= 2.0


def atomic_write_bytes(path: Path, data: bytes, *, fsync: bool = True) -> None:
    """
    نوشتن اتمیک و مقاوم در برابر قطعی برق (.tmp -> flush + fsync -> safe_os_replace).
    در صورت خطا یا لغو، فایل موقت .tmp پاک می‌شود.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    try:
        with tmp_path.open("wb") as fh:
            fh.write(data)
            if fsync:
                fh.flush()
                _safe_fsync(fh.fileno())
        safe_os_replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_lines(
    path: Path,
    lines: list[str],
    *,
    preserve_nonempty_if_empty: bool = False,
    fsync: bool = True,
) -> None:
    """نوشتن اتمیک فایل متنی خط‌به‌خط با امکان حفظ خروجی غیرخالی قبلی در صورت صفر بودن نتیجه."""
    if not lines and preserve_nonempty_if_empty and path.exists() and path.stat().st_size > 0:
        return
    payload = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    atomic_write_bytes(path, payload, fsync=fsync)


def ensure_utf8_console() -> None:
    """پیکربندی کامل UTF-8 (CP65001 ویندوز ۱۱ + stream.reconfigure) برای نمایش بی‌نقص ایموجی و فارسی."""
    if os.name == "nt":
        try:
            import ctypes

            k32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
            k32.SetConsoleOutputCP.argtypes = [ctypes.c_uint]
            k32.SetConsoleOutputCP.restype = ctypes.c_int
            k32.SetConsoleCP.argtypes = [ctypes.c_uint]
            k32.SetConsoleCP.restype = ctypes.c_int
            k32.SetConsoleOutputCP(65001)
            k32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def utc_now_iso() -> str:
    """برچسب زمانی استاندارد UTC به فرمت ISO-8601 (منبع واحد در کل پروژه)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
