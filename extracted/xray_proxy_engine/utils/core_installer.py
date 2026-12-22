from __future__ import annotations

import asyncio
import io
import os
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from config import ENGINE_USER_AGENT
from cores.base_runner import detect_core_versions
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes
from utils.net_socket import decode_chunked_body, decompress_body_safely, fast_close_writer, get_shared_ssl_context
from utils.platform_env import PlatformInfo, detect_platform, prepare_executable_binary
from utils.upstream import UpstreamProxy, open_stream_via_upstream

_GITHUB_RELEASES = {
    "xray": "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
    "singbox": "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
    "aether": "https://api.github.com/repos/CluvexStudio/Aether/releases/latest",
}


def select_release_asset(core_kind: str, assets: list[dict[str, Any]], info: PlatformInfo) -> tuple[str, str] | None:
    """انتخاب دقیق‌ترین فایل باینری از لیست Release GitHub بر اساس سیستم‌عامل و معماری (Windows 11 / Android 16 ARM64)."""
    kind = core_kind.lower().strip()
    arch = info.arch.lower()
    is_arm64 = arch in {"arm64", "aarch64"}
    is_x64 = arch in {"amd64", "x86_64", "x64"}

    if kind == "xray":
        if info.is_windows:
            patterns = ("windows-64.zip",) if is_x64 else ("windows-arm64-v8a.zip", "windows-32.zip")
        elif info.is_android:
            patterns = ("android-arm64-v8a.zip",) if is_arm64 else ("android-amd64.zip", "android-arm32-v7a.zip")
        else:
            patterns = ("linux-64.zip",) if is_x64 else ("linux-arm64-v8a.zip",)
    elif kind == "aether":
        if info.is_windows:
            patterns = ("windows-x86_64.zip",)
        elif info.is_android:
            patterns = ("android-arm64.tar.gz",) if is_arm64 else ("android-x86_64.tar.gz", "android-armv7.tar.gz")
        elif info.os_family == "macos":
            patterns = ("macos-arm64.tar.gz",) if is_arm64 else ("macos-x86_64.tar.gz",)
        else:
            patterns = ("linux-x86_64.tar.gz", "linux-x86_64-musl.tar.gz") if is_x64 else ("linux-arm64.tar.gz", "linux-aarch64-musl.tar.gz")
    else:
        if info.is_windows:
            patterns = ("windows-amd64.zip",) if is_x64 else ("windows-arm64.zip",)
        elif info.is_android:
            patterns = ("android-arm64.tar.gz", "linux-arm64.tar.gz") if is_arm64 else ("android-amd64.tar.gz", "linux-amd64.tar.gz")
        else:
            patterns = ("linux-amd64.tar.gz",) if is_x64 else ("linux-arm64.tar.gz",)

    for pat in patterns:
        for a in assets:
            nm = str(a.get("name") or "")
            dl = str(a.get("browser_download_url") or "")
            if nm.lower().endswith(pat) and dl and not nm.lower().endswith(".dgst"):
                return nm, dl
    return None


async def _http_download_bytes(
    url: str,
    *,
    upstream: UpstreamProxy | None = None,
    timeout: float = 45.0,
    max_bytes: int = 128 * 1024 * 1024,
    max_redirects: int = 6,
) -> tuple[int, bytes]:
    """دانلود خالص asyncio (با پشتیبانی از پراکسی بالادستی، ریدایرکت‌های کامل urljoin و فشرده‌سازی ایمن)."""
    ssl_ctx = get_shared_ssl_context()
    cur_url = url
    visited: set[str] = {url}
    deadline = time.monotonic() + max(2.0, float(timeout))

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError("Core download timed out")
        return r

    for _ in range(max_redirects + 1):
        parsed = urlsplit(cur_url)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"Unsupported download scheme: {scheme!r}")
        is_https = scheme == "https"
        host = (parsed.hostname or "").strip()
        if not host:
            raise ValueError(f"Invalid download URL: {cur_url!r}")
        port = parsed.port or (443 if is_https else 80)
        host_hdr = f"[{host}]" if ":" in host else host
        if (is_https and port != 443) or (not is_https and port != 80):
            host_hdr = f"{host_hdr}:{port}"
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        writer: asyncio.StreamWriter | None = None
        try:
            if upstream is not None:
                reader, writer = await open_stream_via_upstream(
                    upstream, host, port, use_tls=is_https, ssl_ctx=ssl_ctx, server_hostname=host, timeout=_rem()
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=(ssl_ctx if is_https else None), server_hostname=(host if is_https else None)),
                    timeout=_rem(),
                )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"User-Agent: {ENGINE_USER_AGENT}\r\n"
                f"Accept: application/vnd.github+json, */*\r\n"
                f"Accept-Encoding: identity\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=_rem())
            hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
            lines = hdr_raw[:-4].split(b"\r\n")
            st_parts = lines[0].decode("ascii", errors="ignore").split(" ")
            st = int(st_parts[1]) if len(st_parts) >= 2 and st_parts[1].isdigit() else 0
            hdrs: dict[str, str] = {}
            for hl in lines[1:]:
                k, sep, v = hl.partition(b":")
                if sep:
                    hdrs[k.strip().lower().decode("ascii", errors="ignore")] = v.strip().decode("latin-1", errors="ignore")
            if st in {301, 302, 303, 307, 308} and hdrs.get("location"):
                nxt = urljoin(cur_url, hdrs["location"].strip())
                if nxt in visited:
                    raise RuntimeError("Redirect loop detected while downloading core release")
                visited.add(nxt)
                cur_url = nxt
                continue
            buf = bytearray()
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=_rem())
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise ValueError("Download exceeds max_bytes safety cap")
            raw_body = bytes(buf)
            if "chunked" in hdrs.get("transfer-encoding", "").lower():
                raw_body, _ = decode_chunked_body(raw_body)
            c_enc = hdrs.get("content-encoding", "").strip().lower()
            if c_enc in {"gzip", "deflate"}:
                raw_body, dec_err = decompress_body_safely(raw_body, c_enc, max_bytes=max_bytes)
                if dec_err is not None:
                    raise RuntimeError(f"Core download decompression failed: {dec_err}")
            return st, raw_body
        finally:
            fast_close_writer(writer, linger_zero=True)
    raise RuntimeError("Too many redirects while downloading core release")


def extract_core_binary_from_archive(core_kind: str, archive_name: str, raw_bytes: bytes, *, is_windows: bool) -> bytes:
    """استخراج باینری اصلی xray، sing-box یا aether از آرشیو zip یا tar.gz در حافظه."""
    if core_kind == "xray":
        target_exe = "xray.exe" if is_windows else "xray"
    elif core_kind == "aether":
        target_exe = "aether.exe" if is_windows else "aether"
    else:
        target_exe = "sing-box.exe" if is_windows else "sing-box"
    low_arc = archive_name.lower()
    max_bin_bytes = 256 * 1024 * 1024
    if low_arc.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            for zi in zf.infolist():
                if zi.is_dir():
                    continue
                if Path(zi.filename).name.lower() == target_exe.lower():
                    if zi.file_size > max_bin_bytes:
                        raise ValueError(f"Archive entry {zi.filename} exceeds 256 MiB safety limit")
                    return zf.read(zi)
        raise FileNotFoundError(f"Binary {target_exe} not found inside {archive_name}")
    if low_arc.endswith(".tar.gz") or low_arc.endswith(".tgz"):
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            for m in tf.getmembers():
                if m.isfile() and Path(m.name).name.lower() == target_exe.lower():
                    if m.size > max_bin_bytes:
                        raise ValueError(f"Archive entry {m.name} exceeds 256 MiB safety limit")
                    fh = tf.extractfile(m)
                    if fh is not None:
                        return fh.read(max_bin_bytes + 1)
        raise FileNotFoundError(f"Binary {target_exe} not found inside {archive_name}")
    return raw_bytes


class CoreBinaryInstaller:
    """نصب‌کننده خودکار هسته‌های xray، sing-box و aether برای ویندوز ۱۱ و اندروید ۱۶ (با پشتیبانی از پراکسی 10808)."""

    def __init__(self, project_root: Path | None = None) -> None:
        self._root = (project_root or Path.cwd()).resolve()
        self._bin_dir = self._root / "bin"

    def _finalize_install_sync(
        self,
        kind: str,
        asset_name: str,
        arc_bytes: bytes,
        info: PlatformInfo,
        tag_name: str,
    ) -> dict[str, Any]:
        """استخراج آرشیو، نوشتن اتمیک، تنظیم مجوز اجرایی و تشخیص نسخه در ترد جداگانه (بدون قفل Event Loop)."""
        bin_bytes = extract_core_binary_from_archive(kind, asset_name, arc_bytes, is_windows=info.is_windows)
        self._bin_dir.mkdir(parents=True, exist_ok=True)
        out_name = (
            ("xray.exe" if info.is_windows else "xray")
            if kind == "xray"
            else (("aether.exe" if info.is_windows else "aether") if kind == "aether" else ("sing-box.exe" if info.is_windows else "sing-box"))
        )
        dst = self._bin_dir / out_name
        atomic_write_bytes(dst, bin_bytes, fsync=True)
        if not info.is_windows:
            try:
                os.chmod(dst, 0o755)
            except OSError:
                pass
        prepared = prepare_executable_binary(dst, platform_info=info)

        if kind == "aether":
            from utils.aether_core import detect_aether_binary
            ver_out = detect_aether_binary(self._root, prepared, platform_info=info).get("version", tag_name or "installed")
        else:
            from config import AppConfig
            tmp_cfg = AppConfig()
            if kind == "xray":
                tmp_cfg.xray_bin = prepared
            else:
                tmp_cfg.singbox_bin = prepared
            xr_v, sb_v = detect_core_versions(tmp_cfg)
            ver_out = xr_v if kind == "xray" else sb_v
        return {
            "core": kind,
            "tag": tag_name,
            "asset": asset_name,
            "saved_path": str(dst),
            "prepared_path": str(prepared),
            "size_bytes": len(bin_bytes),
            "version": ver_out,
        }

    async def install_core(
        self,
        core_kind: str,
        *,
        upstream: UpstreamProxy | None = None,
        platform_override: str = "auto",
        timeout_sec: float = 45.0,
    ) -> dict[str, Any]:
        kind = (core_kind or "").strip().lower()
        if kind not in _GITHUB_RELEASES:
            raise ValueError(f"Unsupported core: {core_kind!r} (expected 'xray', 'singbox', or 'aether')")
        info = detect_platform(platform_override)
        st, meta_raw = await _http_download_bytes(_GITHUB_RELEASES[kind], upstream=upstream, timeout=min(20.0, timeout_sec))
        if st != 200:
            raise RuntimeError(f"GitHub release API returned HTTP {st}")
        rel_json = orjson.loads(meta_raw)
        tag_name = str(rel_json.get("tag_name") or "")
        assets = rel_json.get("assets") if isinstance(rel_json.get("assets"), list) else []
        picked = select_release_asset(kind, assets, info)
        if picked is None:
            raise RuntimeError(f"No matching release asset found for {kind} on {info.os_family}/{info.arch}")
        asset_name, dl_url = picked

        st_dl, arc_bytes = await _http_download_bytes(dl_url, upstream=upstream, timeout=timeout_sec)
        if st_dl != 200 or not arc_bytes:
            raise RuntimeError(f"Failed downloading {asset_name} (HTTP {st_dl})")

        res = await asyncio.to_thread(self._finalize_install_sync, kind, asset_name, arc_bytes, info, tag_name)
        res["via_upstream"] = upstream is not None
        return res
