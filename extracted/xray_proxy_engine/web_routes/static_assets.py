"""Compressed Static Asset Server with ETag, 304 Not Modified & Gzip Cache (v86).

Reduces Web Dashboard transfer size by ~75% on Android 16 Termux & Windows 11 browsers
using mtime-validated in-memory gzip & strong ETag caching with strict path-traversal guard.
"""
from __future__ import annotations

import gzip
import hashlib
from dataclasses import dataclass
from pathlib import Path

_MIME_BY_EXT: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".yaml": "text/yaml; charset=utf-8",
    ".png": "image/png",
    ".ico": "image/x-icon",
}

_COMPRESSIBLE_PREFIXES: tuple[str, ...] = (
    "text/",
    "application/json",
    "application/javascript",
    "application/x-ns-proxy-autoconfig",
    "image/svg+xml",
)


def accepts_gzip(accept_encoding: str) -> bool:
    return "gzip" in (accept_encoding or "").lower()


def maybe_gzip_payload(
    body: bytes,
    *,
    content_type: str,
    accept_encoding: str,
    min_bytes: int = 1024,
) -> tuple[bytes, bool]:
    """فشرده‌سازی خودکار gzip برای پاسخ‌های متنی/JSON بزرگ‌تر از ۱KB در صورت پشتیبانی مرورگر."""
    if not body or len(body) < min_bytes or not accepts_gzip(accept_encoding):
        return body, False
    ct_low = (content_type or "").lower()
    if not any(ct_low.startswith(p) for p in _COMPRESSIBLE_PREFIXES):
        return body, False
    comp = gzip.compress(body, compresslevel=6)
    if len(comp) < len(body):
        return comp, True
    return body, False


@dataclass(slots=True)
class _CachedAsset:
    mtime_ns: int
    size: int
    raw: bytes
    gz: bytes
    etag: str
    content_type: str


class StaticAssetServer:
    """سرویس‌دهنده فایل‌های استاتیک وب با کش mtime، ETag، 304 Not Modified و gzip."""

    def __init__(self, web_dir: Path) -> None:
        self._web_dir = web_dir.resolve()
        self._cache: dict[Path, _CachedAsset] = {}

    def resolve_safe_path(self, rel_path: str) -> Path | None:
        cleaned = (rel_path or "").strip().lstrip("/")
        if not cleaned or ".." in Path(cleaned).parts:
            return None
        candidate = (self._web_dir / cleaned).resolve()
        try:
            candidate.relative_to(self._web_dir)
        except ValueError:
            return None
        if not candidate.is_file():
            return None
        return candidate

    def load_asset(self, file_path: Path) -> _CachedAsset | None:
        try:
            st = file_path.stat()
        except OSError:
            return None
        cached = self._cache.get(file_path)
        if cached is not None and cached.mtime_ns == st.st_mtime_ns and cached.size == st.st_size:
            return cached
        try:
            raw = file_path.read_bytes()
        except OSError:
            return None
        digest = hashlib.sha256(raw).hexdigest()[:20]
        etag = f'"{digest}"'
        ct = _MIME_BY_EXT.get(file_path.suffix.lower(), "application/octet-stream")
        gz = gzip.compress(raw, compresslevel=6) if (len(raw) >= 512 and any(ct.startswith(p) for p in _COMPRESSIBLE_PREFIXES)) else b""
        entry = _CachedAsset(
            mtime_ns=st.st_mtime_ns,
            size=st.st_size,
            raw=raw,
            gz=gz,
            etag=etag,
            content_type=ct,
        )
        self._cache[file_path] = entry
        return entry

    def prepare_response(
        self,
        file_path: Path,
        *,
        accept_encoding: str = "",
        if_none_match: str = "",
    ) -> tuple[int, str, bytes, str, dict[str, str]] | None:
        """
        آماده‌سازی پاسخ HTTP با ETag و gzip:
        خروجی: (status, reason, body, content_type, extra_headers) یا None در صورت نبود فایل.
        """
        asset = self.load_asset(file_path)
        if asset is None:
            return None
        inm = (if_none_match or "").strip()
        base_headers: dict[str, str] = {
            "ETag": asset.etag,
            "Vary": "Accept-Encoding",
            "Cache-Control": "public, max-age=60, must-revalidate",
        }
        if inm and (inm == asset.etag or inm == "*" or asset.etag in [x.strip() for x in inm.split(",")]):
            return 304, "Not Modified", b"", asset.content_type, base_headers

        if asset.gz and accepts_gzip(accept_encoding) and len(asset.gz) < len(asset.raw):
            base_headers["Content-Encoding"] = "gzip"
            return 200, "OK", asset.gz, asset.content_type, base_headers
        return 200, "OK", asset.raw, asset.content_type, base_headers
