from __future__ import annotations

import asyncio
import hashlib
import html as html_lib
import re
import ssl
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from parsers.sub_formats import extract_uris_from_messy_text
from config import ENGINE_USER_AGENT
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, atomic_write_lines
from utils.net_socket import (
    decode_chunked_body,
    decompress_body_safely,
    fast_close_writer,
    get_shared_ssl_context,
)
from utils.sub_fetcher import (
    fetch_subscriptions_detailed,
    load_subscription_urls_file,
)
from utils.upstream import UpstreamProxy, open_stream_via_upstream

# =============================================================================
# مخازن و کلیدواژه‌های پیشنهادی الهام‌گرفته از پروژه‌های محبوب گیت‌هاب
# =============================================================================
DEFAULT_GITHUB_KEYWORDS: tuple[str, ...] = (
    "v2ray-configs",
    "v2ray-subscription",
    "free-v2ray",
    "clash-subscription",
    "sing-box-config",
    "xray-config",
    "vless-reality",
)

# مخازن شناخته‌شده و فعال جامعه‌محور در گیت‌هاب (قابل ویرایش/غیرفعال‌سازی در پنل وب)
CURATED_GITHUB_REPOS: tuple[str, ...] = (
    "barry-far/V2ray-Config",
    "mahdibland/V2RayAggregator",
    "Epodonios/v2ray-configs",
    "yebekhe/TVC",
    "peasoft/NoMoreWalls",
    "SoliSpirit/v2ray-configs",
    "MatinGhanbari/v2ray-configs",
    "Surfboardv2ray/TGParse",
    "AvenCores/goida-vpn-configs",
    "NiREvil/vless",
)

_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'`\)\]\}]+", re.IGNORECASE)
_GH_REPO_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/(?:tree/([^/?#]+))?)?/?$",
    re.IGNORECASE,
)
_GH_BLOB_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(?:blob|raw)/([^/]+)/(.+)$",
    re.IGNORECASE,
)
_JSDELIVR_GH_RE = re.compile(
    r"^https?://(?:cdn|fastly|gcore)\.jsdelivr\.net/gh/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)@([^/]+)/(.+)$",
    re.IGNORECASE,
)
_GH_GIST_URL_RE = re.compile(
    r"^https?://gist\.github\.com/(?:([A-Za-z0-9_.-]+)/)?([0-9a-fA-F]{8,64})/?$",
    re.IGNORECASE,
)
_GH_SHORTHAND_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")

_BLOCKED_DOMAINS: frozenset[str] = frozenset(
    {
        "img.shields.io",
        "shields.io",
        "badgen.net",
        "avatars.githubusercontent.com",
        "user-images.githubusercontent.com",
        "camo.githubusercontent.com",
        "opengraph.githubassets.com",
        "githubassets.com",
        "youtube.com",
        "www.youtube.com",
        "youtu.be",
        "twitter.com",
        "x.com",
        "instagram.com",
        "facebook.com",
        "linkedin.com",
        "discord.gg",
        "discord.com",
        "reddit.com",
        "www.google.com",
        "google.com",
        "play.google.com",
        "apps.apple.com",
        "cloudflare.com",
        "www.cloudflare.com",
        "wikipedia.org",
        "en.wikipedia.org",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "w3.org",
        "www.w3.org",
        "schema.org",
        "creativecommons.org",
    }
)

_IGNORED_EXTENSIONS: tuple[str, ...] = (
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".c", ".cpp", ".h", ".hpp",
    ".java", ".kt", ".swift", ".rb", ".php", ".pl", ".sh", ".bash", ".zsh", ".bat",
    ".cmd", ".ps1", ".md", ".markdown", ".rst", ".html", ".htm", ".css", ".scss",
    ".less", ".xml", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".pdf", ".doc", ".docx", ".zip", ".tar", ".gz", ".xz", ".7z", ".rar", ".exe",
    ".dll", ".so", ".dylib", ".apk", ".ipa", ".dmg", ".deb", ".rpm", ".whl", ".lock",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".csv", ".tsv", ".sql", ".db", ".sqlite",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".webm", ".avi", ".mkv",
)

_IGNORED_BASENAMES: frozenset[str] = frozenset(
    {
        "license", "license.txt", "readme", "readme.txt", "changelog", "changelog.txt",
        "requirements.txt", "requirements-dev.txt", "requirements-android.txt",
        "package.json", "package-lock.json", "tsconfig.json", "composer.json",
        "manifest.json", "settings.json", "config.json", "docker-compose.yml",
        "docker-compose.yaml", ".gitignore", ".gitattributes", "dockerfile",
        "makefile", "cmakelists.txt", "robots.txt", "humans.txt", "security.txt",
        "cname", "funding.yml", "codeowners", "contributing.txt", "authors",
    }
)

_IGNORED_PATH_PARTS: frozenset[str] = frozenset(
    {
        ".github", ".git", ".vscode", ".idea", "node_modules", "venv", ".venv",
        "__pycache__", "tests", "test", "docs", "doc", "assets", "images", "img",
        "icons", "logo", "screenshots", "scripts", "src", "cmd", "pkg", "internal",
        "examples", "example", "templates", "workflows", "locale", "locales", "i18n",
    }
)

_HIGH_SIGNAL_TOKENS: dict[str, int] = {
    "sub": 26,
    "subs": 26,
    "subscribe": 26,
    "subscription": 26,
    "all": 24,
    "all_configs": 30,
    "mix": 22,
    "merged": 22,
    "combined": 20,
    "v2ray": 20,
    "xray": 18,
    "singbox": 20,
    "sing-box": 20,
    "clash": 18,
    "mihomo": 18,
    "meta": 12,
    "vless": 18,
    "vmess": 16,
    "trojan": 16,
    "shadowsocks": 14,
    "ss": 10,
    "hy2": 16,
    "hysteria2": 16,
    "hysteria": 14,
    "tuic": 14,
    "reality": 16,
    "base64": 18,
    "b64": 16,
    "normal": 14,
    "plain": 14,
    "nodes": 16,
    "node": 12,
    "configs": 18,
    "config": 12,
    "proxies": 18,
    "proxy": 14,
    "splitted": 16,
    "split": 12,
    "lite": 14,
    "full": 12,
    "free": 12,
    "clean": 12,
    "best": 12,
    "iran": 12,
    "warp": 10,
}

_URL_SUB_HINT_RE = re.compile(
    r"(?:sub|subs|subscribe|subscription|v2ray|xray|clash|mihomo|sing[-_]?box|vless|vmess|trojan|"
    r"hysteria|hy2|tuic|reality|proxies|proxy|nodes|configs|all_configs|splitted|base64|mix|merged|"
    r"\.(?:txt|yaml|yml|sub|list|conf)$)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DiscoverOptions:
    """تنظیمات کامل موتور کشف خودکار سابسکریپشن از گیت‌هاب و منابع اینترنتی."""

    use_github_search: bool = True
    use_curated_repos: bool = True
    keywords: list[str] = field(default_factory=lambda: list(DEFAULT_GITHUB_KEYWORDS))
    custom_sources: list[str] = field(default_factory=list)
    github_token: str = ""
    max_repos: int = 15
    max_files_per_repo: int = 6
    max_candidates: int = 180
    max_valid_subs: int = 100
    min_proxies_per_sub: int = 3
    pushed_within_days: int = 60
    concurrency: int = 10
    timeout_sec: float = 12.0
    dedup_by_content: bool = True
    crawl_linked_repos: bool = True
    auto_save_sub: bool = True
    save_mode: str = "merge"  # "merge" | "replace"


@dataclass(slots=True)
class CandidateSubSource:
    url: str
    origin: str          # e.g. "barry-far/V2ray-Config" or domain
    source_type: str     # github_tree | github_readme | gist | web_page | telegram | direct
    heuristic_score: int = 0


@dataclass(slots=True)
class DiscoveredSubItem:
    url: str
    final_url: str
    origin: str
    source_type: str
    ok: bool
    proxy_count: int
    status: str
    elapsed_ms: float
    content_hash: str = ""
    is_duplicate_content: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SubDiscoveryResult:
    repos_scanned: int = 0
    pages_scanned: int = 0
    candidates_found: int = 0
    verified_count: int = 0
    duplicate_content_skipped: int = 0
    failed_count: int = 0
    total_proxies_discovered: int = 0
    direct_inline_proxies: list[str] = field(default_factory=list)
    items: list[DiscoveredSubItem] = field(default_factory=list)
    rate_limit_note: str = ""
    elapsed_sec: float = 0.0
    saved_sub_path: str = ""
    saved_total_urls: int = 0
    saved_new_urls: int = 0

    def verified_urls(self) -> list[str]:
        return [it.url for it in self.items if it.ok and not it.is_duplicate_content]

    def to_dict(self) -> dict[str, Any]:
        return {
            "repos_scanned": self.repos_scanned,
            "pages_scanned": self.pages_scanned,
            "candidates_found": self.candidates_found,
            "verified_count": self.verified_count,
            "duplicate_content_skipped": self.duplicate_content_skipped,
            "failed_count": self.failed_count,
            "total_proxies_discovered": self.total_proxies_discovered,
            "direct_inline_proxies_count": len(self.direct_inline_proxies),
            "rate_limit_note": self.rate_limit_note,
            "elapsed_sec": round(self.elapsed_sec, 2),
            "saved_sub_path": self.saved_sub_path,
            "saved_total_urls": self.saved_total_urls,
            "saved_new_urls": self.saved_new_urls,
            "items": [it.to_dict() for it in self.items],
        }


# =============================================================================
# توابع خالص نرمال‌سازی URL، امتیازدهی مسیر فایل‌های مخزن و استخراج لینک از متن/HTML
# =============================================================================
def normalize_github_or_sub_url(raw_url: str) -> str:
    """
    تبدیل خودکار لینک‌های صفحه فایل گیت‌هاب و آینه‌های jsDelivr به لینک Raw استاندارد:
    - github.com/u/r/blob/branch/path -> raw.githubusercontent.com/u/r/branch/path
    - github.com/u/r/raw/branch/path  -> raw.githubusercontent.com/u/r/branch/path
    - cdn.jsdelivr.net/gh/u/r@br/path -> raw.githubusercontent.com/u/r/br/path
    """
    u = html_lib.unescape((raw_url or "").strip())
    u = u.rstrip(".,;:!?)\"'`>]}")
    if not u:
        return ""
    m_blob = _GH_BLOB_URL_RE.match(u)
    if m_blob:
        owner, repo, branch, fpath = m_blob.groups()
        clean_path = fpath.split("#", 1)[0].split("?", 1)[0].lstrip("/")
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{clean_path}"
    m_jsd = _JSDELIVR_GH_RE.match(u)
    if m_jsd:
        owner, repo, branch, fpath = m_jsd.groups()
        clean_path = fpath.split("#", 1)[0].split("?", 1)[0].lstrip("/")
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{clean_path}"
    return u


def parse_github_repo_ref(raw_input: str) -> tuple[str, str, str] | None:
    """تشخیص مرجع مخزن گیت‌هاب از فرمت `owner/repo` یا `https://github.com/owner/repo` -> (owner, repo, branch_or_empty)."""
    s = (raw_input or "").strip()
    if not s:
        return None
    m_short = _GH_SHORTHAND_RE.match(s)
    if m_short:
        owner, repo = m_short.groups()
        if "." not in owner:
            return owner, repo.removesuffix(".git"), ""
    m_url = _GH_REPO_URL_RE.match(s)
    if m_url:
        owner, repo, branch = m_url.groups()
        if owner.lower() not in {"topics", "search", "explore", "settings", "orgs", "marketplace", "features", "trending"}:
            return owner, repo.removesuffix(".git"), (branch or "")
    return None


def score_repo_file_path(path: str, *, size_bytes: int | None = None) -> int:
    """
    امتیازدهی هوشمند به یک فایل درون درخت مخزن گیت‌هاب برای تشخیص فایل‌های سابسکریپشن پراکسی:
    - خروجی <= 0 یعنی فایل غیرمرتبط (کد، عکس، README، LICENSE و ...) و باید رد شود.
    - خروجی > 0 هرچه بالاتر باشد یعنی احتمال سابسکریپشن اصلی/تجمیعی بیشتر است.
    """
    norm = (path or "").strip().lstrip("/")
    if not norm:
        return 0
    low = norm.lower()
    parts = [p for p in low.split("/") if p]
    if not parts:
        return 0
    base = parts[-1]

    if base in _IGNORED_BASENAMES:
        return 0
    if any(p in _IGNORED_PATH_PARTS for p in parts[:-1]):
        return 0
    if any(base.endswith(ext) for ext in _IGNORED_EXTENSIONS):
        return 0
    if size_bytes is not None:
        if size_bytes < 24 or size_bytes > 12 * 1024 * 1024:
            return 0

    score = 0
    has_sub_ext = base.endswith((".txt", ".yaml", ".yml", ".sub", ".list"))
    has_json_ext = base.endswith(".json")
    has_no_ext = "." not in base

    if has_sub_ext:
        score += 18
    elif has_json_ext:
        score += 8
    elif has_no_ext:
        score += 6
    else:
        return 0

    tokens = [t for t in re.split(r"[^a-z0-9-]+", low) if t]
    token_hits = 0
    for tok in set(tokens):
        if tok in _HIGH_SIGNAL_TOKENS:
            score += _HIGH_SIGNAL_TOKENS[tok]
            token_hits += 1

    # فایل‌های .json یا بدون پسوند حتماً باید حداقل یک کلمه کلیدی پراکسی/ساب در مسیر داشته باشند
    if (has_json_ext or has_no_ext) and token_hits == 0:
        return 0
    if has_sub_ext and token_hits == 0:
        # فایل .txt عمومی بدون هیچ سیگنال ساب/پراکسی در ریشه یا زیرپوشه را کم‌اولویت یا رد کن
        if len(parts) > 2:
            return 0
        score = 8

    # اولویت بالاتر برای فایل‌های سطح بالاتر (عمق کمتر) که معمولاً فایل تجمیعی All/Sub هستند
    if len(parts) <= 2:
        score += 8
    elif len(parts) >= 4:
        score -= 6

    # جریمه ملایم برای فایل‌های تکی تک‌کشور تا فایل‌های تجمیعی اول انتخاب شوند
    if any(p in {"country", "countries", "by_country", "geo"} for p in parts[:-1]):
        score -= 10

    return max(0, score)


def is_candidate_subscription_url(url: str) -> bool:
    """بررسی اینکه آیا یک URL استخراج‌شده از HTML/Markdown کاندیدای معتبر فایل سابسکریپشن است."""
    u = normalize_github_or_sub_url(url)
    if not u:
        return False
    low = u.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return False
    try:
        parsed = urlsplit(u)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    if not host or host in _BLOCKED_DOMAINS:
        return False
    if host == "t.me" or host.endswith(".t.me"):
        return False
    path_low = (parsed.path or "").lower()
    if any(path_low.endswith(ext) for ext in _IGNORED_EXTENSIONS):
        return False
    if host in {"github.com", "www.github.com"}:
        # لینک صفحه اصلی مخزن یا issues/releases خودش فایل ساب نیست (blob قبلاً به raw تبدیل شده)
        return False
    if host in {"raw.githubusercontent.com", "gist.githubusercontent.com"}:
        parts = [p for p in path_low.split("/") if p]
        if len(parts) < 3:
            return False
        base = parts[-1]
        if base in _IGNORED_BASENAMES:
            return False
        return True
    if _URL_SUB_HINT_RE.search(path_low + ("?" + parsed.query if parsed.query else "")):
        return True
    if any(host.endswith(suf) for suf in (".workers.dev", ".pages.dev", ".vercel.app", ".netlify.app")):
        return bool(path_low and path_low != "/")
    return False


def extract_candidates_from_text(
    text: str,
    *,
    origin: str,
    source_type: str,
) -> tuple[list[CandidateSubSource], list[str], list[str]]:
    """
    استخراج یکپارچه از متن، Markdown، HTML یا خروجی وب تلگرام (t.me/s/):
    خروجی: (candidate_sub_urls, linked_github_repos, direct_inline_proxy_uris)
    """
    unescaped = html_lib.unescape(text or "")
    candidates: list[CandidateSubSource] = []
    seen_urls: set[str] = set()
    linked_repos: list[str] = []
    seen_repos: set[str] = set()

    for m in _URL_EXTRACT_RE.finditer(unescaped):
        raw = m.group(0)
        norm = normalize_github_or_sub_url(raw)
        if not norm:
            continue

        repo_ref = parse_github_repo_ref(norm)
        if repo_ref is not None:
            slug = f"{repo_ref[0]}/{repo_ref[1]}"
            if slug.lower() not in seen_repos:
                seen_repos.add(slug.lower())
                linked_repos.append(slug)
            continue

        if is_candidate_subscription_url(norm):
            if norm not in seen_urls:
                seen_urls.add(norm)
                host = (urlsplit(norm).hostname or "").lower()
                base_score = 40 if host in {"raw.githubusercontent.com", "gist.githubusercontent.com"} else 25
                candidates.append(
                    CandidateSubSource(
                        url=norm,
                        origin=origin,
                        source_type=source_type,
                        heuristic_score=base_score,
                    )
                )

    inline_proxies = extract_uris_from_messy_text(unescaped)
    return candidates, linked_repos, inline_proxies


# =============================================================================
# کلاینت سبک HTTP/HTTPS Async (بدون وابستگی خارجی و با پشتیبانی --upstream)
# =============================================================================
async def _http_fetch_raw(
    url: str,
    *,
    timeout: float = 12.0,
    upstream: UpstreamProxy | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    headers: dict[str, str] | None = None,
    max_bytes: int = 4 * 1024 * 1024,
    max_redirects: int = 4,
) -> tuple[int, dict[str, str], bytes]:
    cur_url = url
    ctx = ssl_ctx or get_shared_ssl_context()
    visited: set[str] = {url}
    init_p = urlsplit(url)
    init_origin = (init_p.scheme.lower(), (init_p.hostname or "").lower(), init_p.port or (443 if init_p.scheme.lower() == "https" else 80))

    for _ in range(max_redirects + 1):
        parsed = urlsplit(cur_url)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return 0, {}, b""
        host = parsed.hostname or ""
        if not host:
            return 0, {}, b""
        is_https = scheme == "https"
        port = parsed.port or (443 if is_https else 80)
        cur_origin = (scheme, host.lower(), port)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        h_fmt = f"[{host}]" if ":" in host else host
        host_hdr = h_fmt if port in (80, 443) else f"{h_fmt}:{port}"

        req_hdrs = {
            "Host": host_hdr,
            "User-Agent": f"{ENGINE_USER_AGENT}-SubDiscoverer",
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate, identity",
            "Connection": "close",
        }
        if headers:
            same_origin = (cur_origin == init_origin)
            for hk, hv in headers.items():
                if not same_origin and hk.lower() in {"authorization", "cookie"}:
                    continue
                req_hdrs[hk] = hv
        req_lines = [f"GET {path} HTTP/1.1", *(f"{k}: {v}" for k, v in req_hdrs.items())]
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii", errors="ignore")

        writer: asyncio.StreamWriter | None = None
        try:
            deadline = time.monotonic() + max(1.0, timeout)
            if upstream is not None:
                reader, writer = await open_stream_via_upstream(
                    upstream, host, port, use_tls=is_https, ssl_ctx=ctx, server_hostname=host, timeout=timeout
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ctx if is_https else None),
                    timeout=timeout,
                )
            writer.write(req_bytes)
            await asyncio.wait_for(writer.drain(), timeout=max(0.5, deadline - time.monotonic()))

            hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=max(0.5, deadline - time.monotonic()))
            lines = hdr_raw[:-4].split(b"\r\n")
            status = 0
            if lines:
                parts = lines[0].decode("ascii", errors="ignore").split(" ", 2)
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            resp_hdrs: dict[str, str] = {}
            for hl in lines[1:]:
                k, sep, v = hl.partition(b":")
                if sep:
                    resp_hdrs[k.strip().lower().decode("ascii", errors="ignore")] = v.strip().decode("latin-1", errors="ignore")

            if status in {301, 302, 303, 307, 308} and resp_hdrs.get("location"):
                nxt = urljoin(cur_url, resp_hdrs["location"].strip())
                if urlsplit(nxt).scheme.lower() not in {"http", "https"} or nxt in visited:
                    return status, resp_hdrs, b""
                visited.add(nxt)
                cur_url = nxt
                continue

            buf = bytearray()
            cap = max_bytes + 65536
            while len(buf) < cap:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                chunk = await asyncio.wait_for(reader.read(32768), timeout=rem)
                if not chunk:
                    break
                buf.extend(chunk)
        except Exception:
            return 0, {}, b""
        finally:
            fast_close_writer(writer, linger_zero=True)

        body_b = bytes(buf)
        if "chunked" in resp_hdrs.get("transfer-encoding", "").lower():
            dec, _ = decode_chunked_body(body_b)
            body_b = dec or body_b
        body_b, dec_err = decompress_body_safely(body_b, resp_hdrs.get("content-encoding", ""), max_bytes)
        if dec_err is not None:
            return status, resp_hdrs, b""
        return status, resp_hdrs, body_b
    return 0, {}, b""


def _github_api_headers(token: str) -> dict[str, str]:
    hdrs = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    tok = (token or "").strip()
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"
    return hdrs


async def search_github_proxy_repos(
    keywords: list[str],
    *,
    max_repos: int = 15,
    pushed_within_days: int = 60,
    github_token: str = "",
    upstream: UpstreamProxy | None = None,
    timeout_sec: float = 12.0,
) -> tuple[list[tuple[str, str, str]], str]:
    """
    جست‌وجوی خودکار مخازن فعال و به‌روز پراکسی/ساب در GitHub API:
    خروجی: ([(owner, repo, default_branch), ...], rate_limit_note)
    """
    if not keywords or max_repos <= 0:
        return [], ""
    hdrs = _github_api_headers(github_token)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(pushed_within_days)))).strftime("%Y-%m-%d")
    found: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    rate_note = ""

    clean_kws = [kw.strip() for kw in keywords if kw and kw.strip()]
    if not clean_kws:
        return [], ""

    per_query = max(5, min(30, max_repos))
    # بهینه‌سازی v78: جست‌وجوی موازی کنترل‌شده کلیدواژه‌های گیت‌هاب (سقف ۳ با حفظ ترتیب و توقف فوری روی Rate-Limit)
    kw_sem = asyncio.Semaphore(3)
    rate_limited = False

    async def _search_one_kw(q_clean: str) -> tuple[int, dict[str, str], list[tuple[str, str, str]]]:
        nonlocal rate_limited
        if rate_limited:
            return 0, {}, []
        async with kw_sem:
            if rate_limited:
                return 0, {}, []
            query = f"{q_clean} pushed:>={cutoff}"
            url = f"https://api.github.com/search/repositories?q={quote(query)}&sort=updated&order=desc&per_page={per_query}"
            status, resp_hdrs, body = await _http_fetch_raw(
                url, timeout=timeout_sec, upstream=upstream, headers=hdrs, max_bytes=2 * 1024 * 1024
            )
            if status in {403, 429} or resp_hdrs.get("x-ratelimit-remaining") == "0":
                rate_limited = True
            if status != 200 or not body:
                return status, resp_hdrs, []
            try:
                data = orjson.loads(body)
            except Exception:
                return status, resp_hdrs, []
            parsed_repos: list[tuple[str, str, str]] = []
            for item in (data.get("items") or []):
                if not isinstance(item, dict) or item.get("archived") or item.get("disabled"):
                    continue
                full_name = str(item.get("full_name") or "").strip()
                if "/" not in full_name:
                    continue
                owner, repo = full_name.split("/", 1)
                branch = str(item.get("default_branch") or "main").strip() or "main"
                parsed_repos.append((owner, repo, branch))
            return status, resp_hdrs, parsed_repos

    kw_results = await asyncio.gather(*(_search_one_kw(kw) for kw in clean_kws))
    for status, resp_hdrs, repos_list in kw_results:
        if status in {403, 429} and not rate_note:
            rate_note = "GitHub Search API rate-limit reached (add optional GITHUB_TOKEN for 5,000 req/hr)"
        elif resp_hdrs.get("x-ratelimit-remaining") == "0" and not rate_note:
            rate_note = "GitHub API quota reached; continuing with discovered & curated sources"
        for owner, repo, branch in repos_list:
            if len(found) >= max_repos:
                break
            key = f"{owner}/{repo}".lower()
            if key in seen:
                continue
            seen.add(key)
            found.append((owner, repo, branch))
    return found, rate_note


async def discover_subs_in_github_repo(
    owner: str,
    repo: str,
    *,
    default_branch: str = "",
    max_files: int = 6,
    github_token: str = "",
    upstream: UpstreamProxy | None = None,
    timeout_sec: float = 12.0,
) -> tuple[list[CandidateSubSource], list[str], list[str], bool]:
    """
    بررسی عمیق یک مخزن گیت‌هاب:
    1) دریافت درخت فایل‌ها از Git Trees API (و استخراج بهترین فایل‌های ساب با امتیازدهی مسیر)
    2) خواندن README.md خام برای استخراج لینک‌های ساب خارجی (Workers / Pages / Raw / Gist)
    خروجی: (candidates, linked_repos, inline_proxies, rate_limited)
    """
    slug = f"{owner}/{repo}"
    hdrs = _github_api_headers(github_token)
    candidates: list[CandidateSubSource] = []
    seen_urls: set[str] = set()
    linked_repos: list[str] = []
    inline_proxies: list[str] = []
    rate_limited = False

    branches = [b for b in (default_branch, "main", "master") if b]
    branches = list(dict.fromkeys(branches))

    # 1) GitHub Git Trees API
    used_branch = branches[0]
    tree_entries: list[dict[str, Any]] = []
    for br in branches:
        t_url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}/git/trees/{quote(br)}?recursive=1"
        st, _, body = await _http_fetch_raw(
            t_url, timeout=timeout_sec, upstream=upstream, headers=hdrs, max_bytes=3 * 1024 * 1024
        )
        if st in {403, 429}:
            rate_limited = True
            break
        if st == 200 and body:
            try:
                j = orjson.loads(body)
                if isinstance(j, dict) and isinstance(j.get("tree"), list):
                    tree_entries = j["tree"]
                    used_branch = br
                    break
            except Exception:
                continue

    scored_files: list[tuple[int, str]] = []
    for node in tree_entries:
        if not isinstance(node, dict) or node.get("type") != "blob":
            continue
        fpath = str(node.get("path") or "").strip()
        fsize = node.get("size")
        sc = score_repo_file_path(fpath, size_bytes=int(fsize) if isinstance(fsize, int) else None)
        if sc > 0:
            scored_files.append((sc, fpath))

    scored_files.sort(key=lambda x: (-x[0], len(x[1]), x[1]))
    for sc, fpath in scored_files[: max(1, int(max_files))]:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{used_branch}/{quote(fpath, safe='/')}"
        if raw_url not in seen_urls:
            seen_urls.add(raw_url)
            candidates.append(
                CandidateSubSource(
                    url=raw_url,
                    origin=slug,
                    source_type="github_tree",
                    heuristic_score=sc,
                )
            )

    # 2) README.md Raw (بدون مصرف سهمیه GitHub API! همیشه روی raw.githubusercontent.com کار می‌کند)
    readme_text = ""
    for br in (used_branch, *[b for b in branches if b != used_branch]):
        for rname in ("README.md", "readme.md", "README.MD"):
            r_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{br}/{rname}"
            st_r, _, body_r = await _http_fetch_raw(
                r_url, timeout=min(8.0, timeout_sec), upstream=upstream, max_bytes=512 * 1024
            )
            if st_r == 200 and body_r:
                readme_text = body_r.decode("utf-8-sig", errors="replace")
                break
        if readme_text:
            break

    if readme_text:
        rm_cands, rm_repos, rm_inline = extract_candidates_from_text(
            readme_text, origin=slug, source_type="github_readme"
        )
        for c in rm_cands:
            if c.url not in seen_urls:
                seen_urls.add(c.url)
                candidates.append(c)
        linked_repos.extend(rm_repos)
        inline_proxies.extend(rm_inline[:500])

    return candidates, linked_repos, inline_proxies, rate_limited


async def discover_subs_from_web_or_gist(
    url: str,
    *,
    github_token: str = "",
    upstream: UpstreamProxy | None = None,
    timeout_sec: float = 12.0,
) -> tuple[list[CandidateSubSource], list[str], list[str]]:
    """استخراج لینک‌های ساب از GitHub Gist، صفحات وب/GitHub Pages یا کانال عمومی تلگرام (t.me/s/...)."""
    norm = normalize_github_or_sub_url(url)
    if not norm:
        return [], [], []

    # 1) GitHub Gist API
    m_gist = _GH_GIST_URL_RE.match(norm)
    if m_gist:
        gist_id = m_gist.group(2)
        st, _, body = await _http_fetch_raw(
            f"https://api.github.com/gists/{gist_id}",
            timeout=timeout_sec,
            upstream=upstream,
            headers=_github_api_headers(github_token),
            max_bytes=2 * 1024 * 1024,
        )
        if st == 200 and body:
            try:
                j = orjson.loads(body)
                files_map = j.get("files") if isinstance(j, dict) else None
                cands: list[CandidateSubSource] = []
                if isinstance(files_map, dict):
                    for fname, fmeta in files_map.items():
                        if isinstance(fmeta, dict) and fmeta.get("raw_url"):
                            cands.append(
                                CandidateSubSource(
                                    url=str(fmeta["raw_url"]),
                                    origin=f"gist:{gist_id}/{fname}",
                                    source_type="gist",
                                    heuristic_score=45,
                                )
                            )
                return cands, [], []
            except Exception:
                pass

    # 2) اگر خود لینک مستقیماً فایل raw/ساب است، هم خودش را کاندیدا کن هم اگر فایل index بود لینک‌های داخلش را بخوان
    host = (urlsplit(norm).hostname or "").lower()
    src_type = "telegram" if host in {"t.me", "telegram.me"} else "web_page"
    st, resp_hdrs, body = await _http_fetch_raw(
        norm, timeout=timeout_sec, upstream=upstream, max_bytes=2 * 1024 * 1024
    )
    if st != 200 or not body:
        if is_candidate_subscription_url(norm):
            return [CandidateSubSource(url=norm, origin=host or norm, source_type="direct", heuristic_score=30)], [], []
        return [], [], []

    text = body.decode("utf-8-sig", errors="replace")
    cands, linked_repos, inline_proxies = extract_candidates_from_text(
        text, origin=(host or norm), source_type=src_type
    )
    if is_candidate_subscription_url(norm) and not any(c.url == norm for c in cands):
        cands.insert(0, CandidateSubSource(url=norm, origin=host or norm, source_type="direct", heuristic_score=35))
    return cands, linked_repos, inline_proxies


def save_discovered_to_sub_file(
    sub_path: Path,
    verified_urls: list[str],
    *,
    mode: str = "merge",
) -> tuple[int, int]:
    """
    ذخیره خودکار و اتمیک لینک‌های ساب کشف‌شده در فایل `sub.txt`:
    - mode="merge": لینک‌های موجود در sub.txt حفظ شده و لینک‌های جدید یکتا به آن اضافه می‌شوند.
    - mode="replace": فایل sub.txt به‌طور کامل با لینک‌های تازه بازسازی می‌شود.
    خروجی: (total_urls_in_file, newly_added_count)
    """
    clean_new: list[str] = []
    seen_new: set[str] = set()
    for u in verified_urls:
        u_s = normalize_github_or_sub_url(u)
        if u_s and u_s not in seen_new:
            seen_new.add(u_s)
            clean_new.append(u_s)

    existing_urls: list[str] = []
    if mode != "replace" and sub_path.is_file():
        try:
            loaded = load_subscription_urls_file(sub_path)
            existing_urls = list(loaded.urls)
        except Exception:
            existing_urls = []

    if mode == "replace":
        final_urls = clean_new
        added_cnt = len(clean_new)
    else:
        existing_set = set(existing_urls)
        added = [u for u in clean_new if u not in existing_set]
        final_urls = [*existing_urls, *added]
        added_cnt = len(added)

    header = (
        f"# Auto-discovered subscriptions by Xray Proxy Engine v54 "
        f"({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}) — total={len(final_urls)}"
    )
    lines = [header, *final_urls] if final_urls else []
    atomic_write_lines(sub_path, lines, preserve_nonempty_if_empty=(mode != "replace"))
    return len(final_urls), added_cnt


async def run_sub_discovery(
    options: DiscoverOptions,
    *,
    sub_file_path: Path | None = None,
    output_dir: Path | None = None,
    upstream: UpstreamProxy | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> SubDiscoveryResult:
    """
    ارکستراتور کامل کشف خودکار سابسکریپشن از گیت‌هاب و منابع اینترنتی:
    1) جمع‌آوری مخازن هدف (جست‌وجوی GitHub API + مخازن برگزیده + مخازن/صفحات دلخواه کاربر)
    2) خزش درخت فایل‌ها + README مخازن + صفحات وب/Gist/تلگرام
    3) اعتبارسنجی زنده تمام کاندیداها با fetch_subscriptions_detailed (تایید وجود پراکسی واقعی)
    4) حذف آینه‌های محتوای تکراری با SHA-256 و مرتب‌سازی بر اساس بیشترین تعداد پراکسی و کمترین تأخیر
    5) ساخت/بروزرسانی خودکار فایل `sub.txt` و ذخیره گزارش `output/discovered_subs.json`.
    """
    t0 = time.perf_counter()
    res = SubDiscoveryResult()

    def _report(phase: str, message: str, done: int = 0, total: int = 0, **extra: Any) -> None:
        if progress_callback is not None:
            progress_callback(
                {
                    "phase": phase,
                    "message": message,
                    "done": done,
                    "total": total,
                    "repos_scanned": res.repos_scanned,
                    "pages_scanned": res.pages_scanned,
                    "candidates_found": res.candidates_found,
                    "verified_count": res.verified_count,
                    "total_proxies_discovered": res.total_proxies_discovered,
                    **extra,
                }
            )

    repo_targets: list[tuple[str, str, str]] = []
    seen_repos: set[str] = set()
    web_targets: list[str] = []
    direct_candidates: list[CandidateSubSource] = []

    def _add_repo(owner: str, repo: str, br: str = "") -> None:
        k = f"{owner}/{repo}".lower()
        if k not in seen_repos:
            seen_repos.add(k)
            repo_targets.append((owner, repo, br))

    # 1a) ورودی‌های دلخواه کاربر (مخزن گیت‌هاب، فایل raw، صفحه وب، Gist یا کانال t.me/s/...)
    for raw_src in options.custom_sources:
        s = raw_src.strip()
        if not s or s.startswith("#"):
            continue
        r_ref = parse_github_repo_ref(s)
        if r_ref is not None:
            _add_repo(r_ref[0], r_ref[1], r_ref[2])
        else:
            norm_s = normalize_github_or_sub_url(s)
            if norm_s.lower().startswith(("http://", "https://")):
                web_targets.append(norm_s)

    # 1b) مخازن برگزیده داخلی
    if options.use_curated_repos:
        for slug in CURATED_GITHUB_REPOS:
            r_ref = parse_github_repo_ref(slug)
            if r_ref is not None:
                _add_repo(r_ref[0], r_ref[1], r_ref[2])

    # 1c) جست‌وجوی خودکار گیت‌هاب بر اساس کلیدواژه‌ها
    if options.use_github_search and options.keywords:
        _report("github_search", f"جست‌وجوی مخازن فعال گیت‌هاب ({len(options.keywords)} کلیدواژه)...")
        searched_repos, rl_note = await search_github_proxy_repos(
            options.keywords,
            max_repos=max(1, int(options.max_repos)),
            pushed_within_days=max(1, int(options.pushed_within_days)),
            github_token=options.github_token,
            upstream=upstream,
            timeout_sec=options.timeout_sec,
        )
        if rl_note:
            res.rate_limit_note = rl_note
        for o, r, br in searched_repos:
            _add_repo(o, r, br)

    # محدودسازی سقف کل مخازن جهت سرعت بالا
    repo_cap = max(len(options.custom_sources) + (len(CURATED_GITHUB_REPOS) if options.use_curated_repos else 0), int(options.max_repos))
    repo_targets = repo_targets[: max(1, repo_cap)]

    # 2) خزش موازی صفحات وب / تلگرام / Gist و مخازن گیت‌هاب
    all_candidates: dict[str, CandidateSubSource] = {}
    inline_proxies_seen: set[str] = set()
    inline_proxies_list: list[str] = []
    extra_linked_repos: list[tuple[str, str, str]] = []

    def _merge_cands(cands: list[CandidateSubSource]) -> None:
        for c in cands:
            prev = all_candidates.get(c.url)
            if prev is None or c.heuristic_score > prev.heuristic_score:
                all_candidates[c.url] = c

    def _merge_inline(uris: list[str]) -> None:
        for u in uris:
            if u not in inline_proxies_seen and len(inline_proxies_list) < 5000:
                inline_proxies_seen.add(u)
                inline_proxies_list.append(u)

    _merge_cands(direct_candidates)

    crawl_sem = asyncio.Semaphore(max(2, min(8, int(options.concurrency))))
    total_crawl_jobs = len(repo_targets) + len(web_targets)
    crawl_done = 0

    async def _crawl_repo_job(o: str, r: str, br: str) -> None:
        nonlocal crawl_done
        async with crawl_sem:
            cands, linked, inl, rl = await discover_subs_in_github_repo(
                o,
                r,
                default_branch=br,
                max_files=max(1, int(options.max_files_per_repo)),
                github_token=options.github_token,
                upstream=upstream,
                timeout_sec=options.timeout_sec,
            )
            res.repos_scanned += 1
            if rl and not res.rate_limit_note:
                res.rate_limit_note = "GitHub Tree API rate-limited; README & direct raw extraction used"
            _merge_cands(cands)
            _merge_inline(inl)
            if options.crawl_linked_repos:
                for lr in linked[:5]:
                    lr_ref = parse_github_repo_ref(lr)
                    if lr_ref is not None and f"{lr_ref[0]}/{lr_ref[1]}".lower() not in seen_repos:
                        extra_linked_repos.append(lr_ref)
            crawl_done += 1
            res.candidates_found = len(all_candidates)
            _report("crawling", f"بررسی مخزن {o}/{r} ({len(cands)} کاندیدا)", crawl_done, max(1, total_crawl_jobs))

    async def _crawl_web_job(w_url: str) -> None:
        nonlocal crawl_done
        async with crawl_sem:
            cands, linked, inl = await discover_subs_from_web_or_gist(
                w_url,
                github_token=options.github_token,
                upstream=upstream,
                timeout_sec=options.timeout_sec,
            )
            res.pages_scanned += 1
            _merge_cands(cands)
            _merge_inline(inl)
            if options.crawl_linked_repos:
                for lr in linked[:10]:
                    lr_ref = parse_github_repo_ref(lr)
                    if lr_ref is not None and f"{lr_ref[0]}/{lr_ref[1]}".lower() not in seen_repos:
                        extra_linked_repos.append(lr_ref)
            crawl_done += 1
            res.candidates_found = len(all_candidates)
            _report("crawling", f"بررسی منبع وب ({len(cands)} کاندیدا)", crawl_done, max(1, total_crawl_jobs))

    _report("crawling", f"شروع خزش {len(repo_targets)} مخزن گیت‌هاب و {len(web_targets)} صفحه وب...", 0, max(1, total_crawl_jobs))
    crawl_tasks = [
        *(asyncio.create_task(_crawl_repo_job(o, r, br)) for o, r, br in repo_targets),
        *(asyncio.create_task(_crawl_web_job(wu)) for wu in web_targets),
    ]
    if crawl_tasks:
        await asyncio.gather(*crawl_tasks)

    # خزش سطح ۱ برای مخازن گیت‌هابی که داخل صفحات وب/Awesome پیدا شده‌اند (حداکثر ۸ مخزن اضافه)
    if extra_linked_repos and len(all_candidates) < int(options.max_candidates):
        dedup_extra: list[tuple[str, str, str]] = []
        for o, r, br in extra_linked_repos:
            k = f"{o}/{r}".lower()
            if k not in seen_repos:
                seen_repos.add(k)
                dedup_extra.append((o, r, br))
            if len(dedup_extra) >= 8:
                break
        if dedup_extra:
            total_crawl_jobs += len(dedup_extra)
            await asyncio.gather(*(asyncio.create_task(_crawl_repo_job(o, r, br)) for o, r, br in dedup_extra))

    # مرتب‌سازی و محدودسازی کاندیداها پیش از اعتبارسنجی زنده
    ranked_cands = sorted(all_candidates.values(), key=lambda c: (-c.heuristic_score, len(c.url), c.url))
    ranked_cands = ranked_cands[: max(1, int(options.max_candidates))]
    cand_by_url = {c.url: c for c in ranked_cands}
    res.candidates_found = len(ranked_cands)
    res.direct_inline_proxies = inline_proxies_list

    # 3) اعتبارسنجی زنده با fetch_subscriptions_detailed (استفاده مجدد از کل پارسر Base64/Clash/JSON/Text پروژه)
    if ranked_cands:
        _report("verifying", f"اعتبارسنجی زنده {len(ranked_cands)} فایل ساب کاندیدا...", 0, len(ranked_cands))

        def _on_verify(done_v: int, tot_v: int, ok_v: int, _fail_v: int, proxies_v: int) -> None:
            res.verified_count = ok_v
            res.total_proxies_discovered = proxies_v
            _report("verifying", f"تایید زنده ساب‌ها: {done_v}/{tot_v} (سالم={ok_v} | پراکسی={proxies_v:,})", done_v, tot_v)

        fetch_sum = await fetch_subscriptions_detailed(
            [c.url for c in ranked_cands],
            upstream=upstream,
            concurrency=max(2, min(24, int(options.concurrency))),
            timeout=max(4.0, float(options.timeout_sec)),
            retries=0,
            progress_callback=_on_verify,
        )

        min_px = max(1, int(options.min_proxies_per_sub))
        raw_items: list[DiscoveredSubItem] = []
        for f_it in fetch_sum.items:
            meta = cand_by_url.get(f_it.url)
            origin = meta.origin if meta else (urlsplit(f_it.url).hostname or "")
            stype = meta.source_type if meta else "direct"
            valid_enough = bool(f_it.ok and f_it.proxy_count >= min_px)
            chash = ""
            if valid_enough and f_it.extracted_uris:
                norm_sorted = "\n".join(sorted(set(f_it.extracted_uris)))
                chash = hashlib.sha256(norm_sorted.encode("utf-8", errors="ignore")).hexdigest()[:20]
            st_label = f_it.status if valid_enough else (f"too_few({f_it.proxy_count}<{min_px})" if f_it.ok else f_it.status)
            raw_items.append(
                DiscoveredSubItem(
                    url=f_it.url,
                    final_url=f_it.final_url,
                    origin=origin,
                    source_type=stype,
                    ok=valid_enough,
                    proxy_count=f_it.proxy_count,
                    status=st_label,
                    elapsed_ms=f_it.elapsed_ms,
                    content_hash=chash,
                )
            )

        # مرتب‌سازی: اول سالم‌ها با بیشترین پراکسی و کمترین زمان پاسخ
        raw_items.sort(key=lambda x: (0 if x.ok else 1, -x.proxy_count, x.elapsed_ms))

        # حذف آینه‌های دارای محتوای کاملاً یکسان
        seen_content_hashes: set[str] = set()
        kept_valid = 0
        max_valid = max(1, int(options.max_valid_subs))
        final_items: list[DiscoveredSubItem] = []
        for it in raw_items:
            if it.ok:
                if options.dedup_by_content and it.content_hash and it.content_hash in seen_content_hashes:
                    it.is_duplicate_content = True
                    it.status = "duplicate_content"
                    res.duplicate_content_skipped += 1
                    final_items.append(it)
                    continue
                if kept_valid >= max_valid:
                    continue
                if it.content_hash:
                    seen_content_hashes.add(it.content_hash)
                kept_valid += 1
            final_items.append(it)

        res.items = final_items
        res.verified_count = sum(1 for it in final_items if it.ok and not it.is_duplicate_content)
        res.failed_count = sum(1 for it in final_items if not it.ok)
        res.total_proxies_discovered = sum(it.proxy_count for it in final_items if it.ok and not it.is_duplicate_content)

    # 4) ذخیره خودکار در sub.txt و گزارش JSON
    verified_urls = res.verified_urls()
    if options.auto_save_sub and sub_file_path is not None and verified_urls:
        tot_u, new_u = save_discovered_to_sub_file(sub_file_path, verified_urls, mode=options.save_mode)
        res.saved_sub_path = str(sub_file_path)
        res.saved_total_urls = tot_u
        res.saved_new_urls = new_u

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(
            output_dir / "discovered_subs.json",
            orjson.dumps(res.to_dict(), option=orjson.OPT_INDENT_2),
            fsync=False,
        )
        if inline_proxies_list:
            atomic_write_lines(output_dir / "discovered_direct_proxies.txt", inline_proxies_list, fsync=False)

    res.elapsed_sec = round(time.perf_counter() - t0, 2)
    _report(
        "done",
        f"کشف خودکار پایان یافت: {res.verified_count} لینک ساب سالم ({res.total_proxies_discovered:,} پراکسی) در {res.elapsed_sec:.1f}s",
        res.candidates_found,
        max(1, res.candidates_found),
    )
    return res
