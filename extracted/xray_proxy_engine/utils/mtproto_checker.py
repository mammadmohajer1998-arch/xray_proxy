from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from parsers.validators import _HEX_RE
from utils.net_socket import fast_close_writer
_TG_PROXY_RE = re.compile(r"(?:tg://proxy\?[^\s<>\"']+|https?://t\.me/proxy\?[^\s<>\"']+)", re.IGNORECASE)


@dataclass(slots=True)
class MtprotoProxy:
    raw_uri: str
    server: str
    port: int
    secret: str
    secret_mode: str    # "standard" | "dd_padded" | "ee_faketls"
    fake_tls_sni: str = ""


@dataclass(slots=True)
class MtprotoCheckResult:
    raw_uri: str
    server: str
    port: int
    secret_mode: str
    fake_tls_sni: str
    alive: bool
    ping_ms: float
    status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_uri": self.raw_uri,
            "server": self.server,
            "port": self.port,
            "secret_mode": self.secret_mode,
            "fake_tls_sni": self.fake_tls_sni,
            "alive": self.alive,
            "ping_ms": self.ping_ms,
            "status": self.status,
        }


def parse_mtproto_uri(uri: str) -> MtprotoProxy | None:
    """پارس و اعتبارسنجی دقیق لینک‌های پروکسی تلگرام (`tg://proxy?...` و `https://t.me/proxy?...`)."""
    text = (uri or "").strip()
    if not text:
        return None
    parsed = urlsplit(text)
    if not (
        (parsed.scheme.lower() == "tg" and parsed.netloc.lower() == "proxy")
        or (parsed.scheme.lower() in {"http", "https"} and parsed.netloc.lower() in {"t.me", "telegram.me"} and parsed.path.rstrip("/").lower() == "/proxy")
    ):
        return None
    qs = parse_qs(parsed.query)
    server = (qs.get("server", [""])[0] or "").strip()
    port_raw = (qs.get("port", [""])[0] or "").strip()
    secret = (qs.get("secret", [""])[0] or "").strip()
    if not server or not port_raw.isdigit() or not secret:
        return None
    port = int(port_raw)
    if not (1 <= port <= 65535):
        return None

    low_s = secret.lower()
    mode = "standard"
    sni = ""
    if _HEX_RE.match(low_s):
        if len(low_s) == 32:
            mode = "standard"
        elif len(low_s) == 34 and low_s.startswith("dd"):
            mode = "dd_padded"
        elif len(low_s) > 34 and low_s.startswith("ee") and len(low_s) % 2 == 0:
            mode = "ee_faketls"
            try:
                sni = bytes.fromhex(low_s[34:]).decode("ascii", errors="ignore").strip()
            except ValueError:
                sni = ""
        else:
            return None
    else:
        # پشتیبانی از secret به فرمت Base64 (رایج در Fake-TLS مدرن تلگرام)
        import base64
        try:
            pad = "=" * ((-len(secret)) % 4)
            raw_b = base64.urlsafe_b64decode(secret + pad)
            if len(raw_b) >= 17 and raw_b[0] == 0xEE:
                mode = "ee_faketls"
                sni = raw_b[17:].decode("ascii", errors="ignore").strip()
            elif len(raw_b) == 17 and raw_b[0] == 0xDD:
                mode = "dd_padded"
            elif len(raw_b) == 16:
                mode = "standard"
            else:
                return None
        except Exception:
            return None

    return MtprotoProxy(
        raw_uri=text,
        server=server,
        port=port,
        secret=secret,
        secret_mode=mode,
        fake_tls_sni=sni,
    )


def extract_mtproto_uris(text: str) -> list[str]:
    """استخراج تمامی لینک‌های `tg://proxy` و `t.me/proxy` از متن ورودی."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _TG_PROXY_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;)]}")
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


async def check_mtproto_proxy(proxy: MtprotoProxy, *, timeout_sec: float = 4.0) -> MtprotoCheckResult:
    """تست واقعی اتصال TCP + پایداری ارسال اولیه Obfuscated2/FakeTLS روی سرور MTProto."""
    writer: asyncio.StreamWriter | None = None
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy.server, proxy.port),
            timeout=timeout_sec,
        )
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        # بررسی سریع عدم بسته شدن آنی اتصال پس از ارسال هدر اولیه (رد سرورهای TCP-accept-and-RST)
        probe_pkt = b"\x16\x03\x01\x00\x05" + os.urandom(5) if proxy.secret_mode == "ee_faketls" else os.urandom(64)
        writer.write(probe_pkt)
        await asyncio.wait_for(writer.drain(), timeout=max(0.5, float(timeout_sec)))
        try:
            data = await asyncio.wait_for(reader.read(64), timeout=0.35)
            if data == b"":
                return MtprotoCheckResult(
                    raw_uri=proxy.raw_uri, server=proxy.server, port=proxy.port,
                    secret_mode=proxy.secret_mode, fake_tls_sni=proxy.fake_tls_sni,
                    alive=False, ping_ms=rtt_ms, status="closed_immediately",
                )
        except asyncio.TimeoutError:
            # ماندگاری اتصال بدون RST یعنی سرور MTProto واقعاً در حال پذیرش تونل است
            pass
        return MtprotoCheckResult(
            raw_uri=proxy.raw_uri, server=proxy.server, port=proxy.port,
            secret_mode=proxy.secret_mode, fake_tls_sni=proxy.fake_tls_sni,
            alive=True, ping_ms=rtt_ms, status="ok",
        )
    except asyncio.TimeoutError:
        return MtprotoCheckResult(
            raw_uri=proxy.raw_uri, server=proxy.server, port=proxy.port,
            secret_mode=proxy.secret_mode, fake_tls_sni=proxy.fake_tls_sni,
            alive=False, ping_ms=0.0, status="timeout",
        )
    except Exception as exc:
        return MtprotoCheckResult(
            raw_uri=proxy.raw_uri, server=proxy.server, port=proxy.port,
            secret_mode=proxy.secret_mode, fake_tls_sni=proxy.fake_tls_sni,
            alive=False, ping_ms=0.0, status=type(exc).__name__,
        )
    finally:
        fast_close_writer(writer, linger_zero=True)


async def check_mtproto_batch(raw_text: str, *, concurrency: int = 30, timeout_sec: float = 4.0) -> list[MtprotoCheckResult]:
    """بررسی موازی مجموعه‌ای از لینک‌های MTProto و مرتب‌سازی بر اساس سالم بودن و کمترین پینگ."""
    uris = extract_mtproto_uris(raw_text)
    parsed_list = [p for u in uris if (p := parse_mtproto_uri(u)) is not None]
    if not parsed_list:
        return []
    sem = asyncio.Semaphore(max(1, min(64, concurrency)))

    async def _one(p: MtprotoProxy) -> MtprotoCheckResult:
        async with sem:
            return await check_mtproto_proxy(p, timeout_sec=timeout_sec)

    results = await asyncio.gather(*(_one(p) for p in parsed_list))
    results.sort(key=lambda r: (0 if r.alive else 1, r.ping_ms if r.alive else 99999.0))
    return list(results)
