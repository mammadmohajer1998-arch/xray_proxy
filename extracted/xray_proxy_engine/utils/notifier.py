from __future__ import annotations

import asyncio
import secrets
import ssl
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from utils import json_compat as orjson
from utils.net_socket import http_fetch_raw
from utils.upstream import UpstreamProxy

_MAX_UPLOAD_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB cap for Telegram/Gist file uploads

GIST_EXPORT_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("verified.txt", "verified.txt"),
    ("verified_base64.txt", "exports/verified_base64.txt"),
    ("clean_residential.txt", "clean_residential.txt"),
    ("clash_verified.yaml", "exports/clash_verified.yaml"),
    ("singbox_verified.json", "exports/singbox_verified.json"),
    ("kyc_bank_ready.txt", "kyc_bank_ready.txt"),
)

TELEGRAM_FILE_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("verified.txt", "verified.txt"),
    ("clean_residential.txt", "clean_residential.txt"),
    ("clash_verified.yaml", "exports/clash_verified.yaml"),
    ("kyc_bank_ready.txt", "kyc_bank_ready.txt"),
)


@dataclass(slots=True)
class PublishSummary:
    """خلاصه ساختاریافته نتایج اسکن/بازتست برای انتشار در تلگرام، GitHub Gist و Webhook."""

    mode: str = "scan"                  # scan | recheck | autopilot | test
    healthy_count: int = 0
    clean_count: int = 0
    kyc_ready_count: int = 0
    failed_count: int = 0
    elapsed_sec: float = 0.0
    discovered_subs: int = 0
    fastest_ms: float | None = None
    top_nodes: list[dict[str, Any]] = field(default_factory=list)
    extra_note: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ChannelPublishResult:
    channel: str                        # telegram | github_gist | webhook
    enabled: bool = False
    ok: bool = False
    detail: str = ""
    gist_id: str = ""
    gist_url: str = ""
    raw_urls: dict[str, str] = field(default_factory=dict)
    files_sent: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def format_summary_text(summary: PublishSummary) -> str:
    """تولید متن تمیز و خوانا برای اعلان تلگرام و Webhook."""
    mode_lbl = {
        "scan": "اسکن کامل",
        "recheck": "بازتست سریع Keep-Alive",
        "autopilot": "چرخه خودکار Auto-Pilot",
        "test": "تست اتصال انتشار",
    }.get(summary.mode, summary.mode)

    lines = [
        f"🚀 Xray Proxy Engine {ENGINE_VERSION} — {mode_lbl}",
        f"🕒 {summary.timestamp} | ⏱ {summary.elapsed_sec:.1f}s",
        f"✅ سالم: {summary.healthy_count:,} | 🧼 آی‌پی تمیز: {summary.clean_count:,} | 🏦 Bank-Ready: {summary.kyc_ready_count:,}",
    ]
    if summary.failed_count > 0:
        lines.append(f"❌ خراب/حذف‌شده: {summary.failed_count:,}")
    if summary.discovered_subs > 0:
        lines.append(f"🔎 ساب‌های کشف‌شده: {summary.discovered_subs:,}")
    if summary.fastest_ms is not None:
        lines.append(f"⚡ سریع‌ترین پینگ: {summary.fastest_ms:.0f}ms")
    if summary.top_nodes:
        lines.append("🏆 برترین نودها:")
        for idx, nd in enumerate(summary.top_nodes[:5], start=1):
            cc = nd.get("country") or "--"
            proto = nd.get("protocol") or "proxy"
            ping = int(round(float(nd.get("ping_ms") or 0)))
            sc = nd.get("clean_score")
            sc_s = f" | S{sc}" if sc is not None else ""
            lines.append(f"  {idx}. [{cc}] {proto} — {ping}ms{sc_s}")
    if summary.extra_note:
        lines.append(f"ℹ️ {summary.extra_note}")
    return "\n".join(lines)


def build_summary_from_output_dir(output_dir: Path, *, mode: str = "test", extra_note: str = "") -> PublishSummary:
    """ساخت PublishSummary از فایل‌های خروجی فعلی پوشه output (برای تست انتشار یا پایان اسکن)."""
    def _count_nonempty(p: Path) -> int:
        if not p.is_file():
            return 0
        try:
            return sum(
                1
                for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            )
        except OSError:
            return 0

    return PublishSummary(
        mode=mode,
        healthy_count=_count_nonempty(output_dir / "verified.txt"),
        clean_count=_count_nonempty(output_dir / "clean_residential.txt"),
        kyc_ready_count=_count_nonempty(output_dir / "kyc_bank_ready.txt"),
        extra_note=extra_note,
    )


def _build_multipart_body(
    fields: dict[str, str],
    file_field: str,
    filename: str,
    file_bytes: bytes,
    content_type: str = "text/plain; charset=utf-8",
) -> tuple[bytes, str]:
    """ساخت استاندارد بدنه multipart/form-data بدون هیچ وابستگی خارجی (برای Telegram sendDocument)."""
    boundary = f"----XrayEngineBoundary{secrets.token_hex(10)}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    safe_fn = filename.replace('"', "").replace("\r", "").replace("\n", "")
    chunks.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{file_field}"; filename="{safe_fn}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


async def _http_send_raw(
    method: str,
    url: str,
    *,
    body: bytes = b"",
    content_type: str = "application/json; charset=utf-8",
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    upstream: UpstreamProxy | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    """درخواست JSON pure-asyncio HTTP/HTTPS با تفویض کامل به `net_socket.http_fetch_raw`."""
    req_hdrs = {"User-Agent": f"{ENGINE_USER_AGENT}-Publisher", "Accept": "application/json, */*"}
    if headers:
        req_hdrs.update(headers)
    status, _, b_raw, err = await http_fetch_raw(
        method,
        url,
        body=body,
        content_type=content_type,
        headers=req_hdrs,
        timeout=timeout,
        max_bytes=2 * 1024 * 1024,
        upstream=upstream,
        ssl_ctx=ssl_ctx,
    )
    if err:
        return status, None, err
    try:
        parsed_j = orjson.loads(b_raw) if b_raw else None
        return status, (parsed_j if isinstance(parsed_j, dict) else None), ""
    except Exception:
        return status, None, b_raw[:200].decode("utf-8", errors="ignore")


async def send_telegram_notification(
    bot_token: str,
    chat_id: str,
    summary: PublishSummary,
    *,
    output_dir: Path | None = None,
    attach_files: bool = True,
    upstream: UpstreamProxy | None = None,
    timeout: float = 15.0,
    api_base: str = "https://api.telegram.org",
) -> ChannelPublishResult:
    """ارسال گزارش و فایل‌های خروجی به ربات/کانال تلگرام (پشتیبانی کامل از --upstream در ایران)."""
    tok = (bot_token or "").replace("\r", "").replace("\n", "").strip()
    cid = (chat_id or "").replace("\r", "").replace("\n", "").strip()
    if not tok or not cid:
        return ChannelPublishResult(channel="telegram", enabled=False, ok=False, detail="تنظیم نشده")

    msg_url = f"{api_base.rstrip('/')}/bot{tok}/sendMessage"
    msg_payload = orjson.dumps(
        {
            "chat_id": cid,
            "text": format_summary_text(summary),
            "disable_web_page_preview": True,
        }
    )
    st, data, err = await _http_send_raw("POST", msg_url, body=msg_payload, timeout=timeout, upstream=upstream)
    if st != 200 or not (isinstance(data, dict) and data.get("ok") is True):
        desc = (data.get("description") if isinstance(data, dict) else None) or err or f"http_{st}"
        return ChannelPublishResult(channel="telegram", enabled=True, ok=False, detail=f"خطا در ارسال پیام: {desc}")

    files_sent = 0
    if attach_files and output_dir is not None:
        doc_url = f"{api_base.rstrip('/')}/bot{tok}/sendDocument"
        for disp_name, rel_p in TELEGRAM_FILE_CANDIDATES:
            fp = output_dir / rel_p
            if not fp.is_file():
                continue
            raw_f = await asyncio.to_thread(fp.read_bytes)
            if not raw_f.strip() or len(raw_f) > _MAX_UPLOAD_FILE_BYTES:
                continue
            mp_body, mp_ct = _build_multipart_body(
                {"chat_id": cid, "caption": f"📦 {disp_name} ({summary.timestamp})"},
                "document",
                disp_name,
                raw_f,
            )
            st_f, data_f, _ = await _http_send_raw(
                "POST", doc_url, body=mp_body, content_type=mp_ct, timeout=timeout, upstream=upstream
            )
            if st_f == 200 and isinstance(data_f, dict) and data_f.get("ok") is True:
                files_sent += 1

    return ChannelPublishResult(
        channel="telegram",
        enabled=True,
        ok=True,
        files_sent=files_sent,
        detail=f"پیام تلگرام ارسال شد (فایل‌های ضمیمه: {files_sent})",
    )


async def publish_to_github_gist(
    github_token: str,
    output_dir: Path,
    summary: PublishSummary,
    *,
    gist_id: str = "",
    public: bool = False,
    upstream: UpstreamProxy | None = None,
    timeout: float = 18.0,
    api_base: str = "https://api.github.com",
) -> ChannelPublishResult:
    """
    انتشار یا به‌روزرسانی خودکار فایل‌های اشتراک در یک GitHub Gist خصوصی:
    - در اولین اجرا یک Gist خصوصی جدید می‌سازد و `gist_id` + لینک‌های خام (`raw_urls`) را برمی‌گرداند.
    - در اجراهای بعدی همان Gist را با `PATCH` آپدیت می‌کند تا لینک اشتراک روی گوشی شما ثابت بماند!
    """
    tok = (github_token or "").strip()
    if not tok:
        return ChannelPublishResult(channel="github_gist", enabled=False, ok=False, detail="GITHUB_TOKEN تنظیم نشده")

    files_payload: dict[str, dict[str, str]] = {}
    for gname, rel_p in GIST_EXPORT_CANDIDATES:
        fp = output_dir / rel_p
        if not fp.is_file():
            continue
        raw_b = await asyncio.to_thread(fp.read_bytes)
        if not raw_b.strip() or len(raw_b) > _MAX_UPLOAD_FILE_BYTES:
            continue
        files_payload[gname] = {"content": raw_b.decode("utf-8", errors="replace")}

    if not files_payload:
        files_payload["summary.txt"] = {"content": format_summary_text(summary) + "\n"}

    gid = (gist_id or "").strip()
    method = "PATCH" if gid else "POST"
    url = f"{api_base.rstrip('/')}/gists/{gid}" if gid else f"{api_base.rstrip('/')}/gists"
    body_obj: dict[str, Any] = {
        "description": f"Xray Proxy Engine {ENGINE_VERSION} Auto-Sub | healthy={summary.healthy_count} clean={summary.clean_count} ({summary.timestamp})",
        "files": files_payload,
    }
    if not gid:
        body_obj["public"] = bool(public)

    hdrs = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {tok}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    st, data, err = await _http_send_raw(
        method, url, body=orjson.dumps(body_obj), headers=hdrs, timeout=timeout, upstream=upstream
    )
    if st not in {200, 201} or not isinstance(data, dict):
        msg = (data.get("message") if isinstance(data, dict) else None) or err or f"http_{st}"
        return ChannelPublishResult(channel="github_gist", enabled=True, ok=False, detail=f"خطای GitHub Gist: {msg}")

    new_id = str(data.get("id") or gid)
    html_url = str(data.get("html_url") or "")
    raw_urls: dict[str, str] = {}
    resp_files = data.get("files") if isinstance(data.get("files"), dict) else {}
    for fname, fmeta in resp_files.items():
        if isinstance(fmeta, dict) and fmeta.get("raw_url"):
            raw_urls[str(fname)] = str(fmeta["raw_url"])

    return ChannelPublishResult(
        channel="github_gist",
        enabled=True,
        ok=True,
        gist_id=new_id,
        gist_url=html_url,
        raw_urls=raw_urls,
        files_sent=len(files_payload),
        detail=f"Gist خصوصی آپدیت شد ({len(files_payload)} فایل): {new_id}",
    )


async def send_webhook_notification(
    webhook_url: str,
    summary: PublishSummary,
    *,
    upstream: UpstreamProxy | None = None,
    timeout: float = 12.0,
) -> ChannelPublishResult:
    """ارسال اعلان به Discord / Slack / Webhook سفارشی (تشخیص خودکار فرمت Discord و Slack)."""
    w_url = (webhook_url or "").replace("\r", "").replace("\n", "").strip()
    if not w_url:
        return ChannelPublishResult(channel="webhook", enabled=False, ok=False, detail="تنظیم نشده")
    if not w_url.lower().startswith(("http://", "https://")):
        return ChannelPublishResult(channel="webhook", enabled=True, ok=False, detail="آدرس Webhook باید با http:// یا https:// شروع شود")

    text = format_summary_text(summary)
    low = w_url.lower()
    if "discord.com/api/webhooks" in low or "discordapp.com/api/webhooks" in low:
        payload: dict[str, Any] = {"content": text[:1950]}
    elif "hooks.slack.com" in low:
        payload = {"text": text}
    else:
        payload = {"event": "xray_proxy_engine_update", "text": text, "summary": summary.to_dict()}

    st, _, err = await _http_send_raw(
        "POST", w_url, body=orjson.dumps(payload), timeout=timeout, upstream=upstream
    )
    ok = 200 <= st < 300
    return ChannelPublishResult(
        channel="webhook",
        enabled=True,
        ok=ok,
        detail=(f"Webhook ارسال شد (HTTP {st})" if ok else f"خطای Webhook: {err or f'http_{st}'}"),
    )


async def publish_all_channels(
    *,
    settings: dict[str, Any],
    output_dir: Path,
    summary: PublishSummary,
    upstream: UpstreamProxy | None = None,
) -> dict[str, Any]:
    """اجرای موازی انتشار روی کانال‌های فعال (Telegram + Private GitHub Gist + Webhook)."""
    tasks = []
    tg_enabled = bool(settings.get("publish_telegram_enabled", False)) and bool(
        str(settings.get("telegram_bot_token") or "").strip() and str(settings.get("telegram_chat_id") or "").strip()
    )
    gist_enabled = bool(settings.get("publish_gist_enabled", False)) and bool(
        str(settings.get("github_token") or "").strip()
    )
    wh_enabled = bool(settings.get("publish_webhook_enabled", False)) and bool(
        str(settings.get("webhook_url") or "").strip()
    )

    if tg_enabled:
        tasks.append(
            send_telegram_notification(
                str(settings.get("telegram_bot_token") or ""),
                str(settings.get("telegram_chat_id") or ""),
                summary,
                output_dir=output_dir,
                attach_files=bool(settings.get("publish_telegram_files", True)),
                upstream=upstream,
            )
        )
    if gist_enabled:
        tasks.append(
            publish_to_github_gist(
                str(settings.get("github_token") or ""),
                output_dir,
                summary,
                gist_id=str(settings.get("github_gist_id") or ""),
                public=False,
                upstream=upstream,
            )
        )
    if wh_enabled:
        tasks.append(
            send_webhook_notification(
                str(settings.get("webhook_url") or ""),
                summary,
                upstream=upstream,
            )
        )

    results: list[ChannelPublishResult] = []
    if tasks:
        raw_res = await asyncio.gather(*tasks, return_exceptions=True)
        for r in raw_res:
            if isinstance(r, ChannelPublishResult):
                results.append(r)
            elif isinstance(r, BaseException):
                results.append(ChannelPublishResult(channel="unknown", enabled=True, ok=False, detail=str(r)))

    new_gist_id = ""
    gist_url = ""
    for r in results:
        if r.channel == "github_gist" and r.ok and r.gist_id:
            new_gist_id = r.gist_id
            gist_url = r.gist_url

    return {
        "any_enabled": bool(tasks),
        "all_ok": bool(results) and all(r.ok for r in results),
        "ok_count": sum(1 for r in results if r.ok),
        "total_channels": len(results),
        "new_gist_id": new_gist_id,
        "gist_url": gist_url,
        "channels": [r.to_dict() for r in results],
    }
