"""CluvexStudio/Aether Core Config, Binary Detection & Subprocess Manager.

Clean-IP scanning & Ironclad verification live in utils/aether_scanner.py;
TOML identity parsing & WARP registration fallback live in utils/aether_toml.py.
All symbols are re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import asyncio
import os
import re
import shlex
import subprocess
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.aether_scanner import (
    AETHER_DEFAULT_API_HOST,
    AETHER_DEFAULT_API_IPS,
    AETHER_DEFAULT_MASQUE_SNI,
    AETHER_LEGACY_MASQUE_SNI,
    AETHER_MASQUE_IPV4_CIDRS,
    AETHER_MASQUE_PORTS,
    AETHER_WG_IPV4_CIDRS,
    AETHER_WG_PORTS,
    _DOMAIN_RE,
    _EXIT_LOC_RE,
    AetherCleanIpResult,
    _UdpEchoProbeProto,
    _build_quic_initial_packet,
    _build_wg_handshake_probe,
    _pick_free_local_port,
    _probe_masque_h2_data_plane,
    _probe_masque_h2_endpoint,
    _probe_udp_aether_endpoint,
    _verify_single_endpoint_via_aether_binary,
    discover_aether_endpoint_via_binary,
    is_valid_aether_exit_loc,
    is_valid_domain_name,
    load_cached_aether_clean_endpoint,
    normalize_aether_exit_loc,
    normalize_aether_scan_mode,
    parse_host_port,
    resolve_aether_clean_endpoint,
    sample_aether_candidates,
    scan_aether_clean_endpoints,
    select_diverse_aether_endpoints,
    verify_aether_endpoints_ironclad,
)
from utils.aether_toml import (
    _parse_minimal_toml,
    _pick_nested_raw,
    _pick_nested_str,
    extract_warp_accounts_from_aether_files,
    parse_aether_toml_file,
    register_warp_via_aether_fallback,
)
from utils.io_helpers import atomic_write_bytes, atomic_write_lines, get_logger, utc_now_iso
from utils.net_socket import fast_close_writer
from utils.platform_env import (
    PlatformInfo,
    detect_platform,
    prepare_executable_binary,
    resolve_core_binary,
)
from utils.upstream import parse_upstream_url, probe_upstream_proxy
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

_LOG = get_logger("utils.aether_core")

# =============================================================================
# ثابت‌های مستند CluvexStudio/Aether (v2.4.0+) برای MASQUE (HTTP/3 & HTTP/2) و WireGuard
# =============================================================================
VALID_AETHER_PROTOCOLS: tuple[str, ...] = ("masque", "wg", "gool", "gool-classic", "mim")
VALID_MASQUE_CARRIERS: tuple[str, ...] = ("h3", "h2")
VALID_NOIZE_PROFILES: tuple[str, ...] = ("off", "light", "balanced", "aggressive", "firewall", "gfw")
VALID_SCAN_MODES: tuple[str, ...] = ("turbo", "balanced", "thorough", "stealth", "ironclad")
VALID_IP_FAMILIES: tuple[str, ...] = ("v4", "v6", "dual")
VALID_PERF_MODES: tuple[str, ...] = ("auto", "low", "high")
VALID_TLS_ALPS: tuple[str, ...] = ("", "new", "old")
VALID_ECH_MODES: tuple[str, ...] = ("off", "auto")
VALID_AETHER_OPENERS: tuple[str, ...] = ("auto", "stun", "quic-v2", "off")
VALID_PSIPHON_CHAINS: tuple[str, ...] = ("", "psiphon", "psiphon-reverse", "psiphon-only")
VALID_PSIPHON_MODES: tuple[str, ...] = ("", "cdn", "direct")
VALID_TOR_CHAINS: tuple[str, ...] = ("", "tor", "tor-reverse", "tor-only")
VALID_TOR_PTS: tuple[str, ...] = ("", "obfs4", "snowflake")
_HANDSHAKE_CC_RE = re.compile(r"^[A-Za-z]{2}$")

def is_valid_masque_sni_spec(raw: str) -> bool:
    """اعتبارسنجی تک‌دامنه یا چنددامنه جداشده با ویرگول برای --masque-sni (نسخه v2.4.0+)."""
    parts = [p.strip() for p in (raw or "").split(",") if p.strip()]
    return bool(parts) and all(is_valid_domain_name(p) for p in parts)
_FRAG_RANGE_RE = re.compile(r"^\d+(?:-\d+)?$")
VALID_REGISTER_TARGETS: tuple[str, ...] = ("all", "masque", "wg", "gool", "gool-classic")



@dataclass(slots=True)
class AetherConfig:
    """
    پیکربندی کامل هسته CluvexStudio/Aether (نسخه v2.4.0+):
    شامل MASQUE (HTTP/3 QUIC و HTTP/2 TLS)، WireGuard، Gool، Gool Classic، MIM،
    فرگمنت ClientHello، پروفایل‌های استتار (--noize)، ECH، اثرانگشت TLS، WARP API و قواعد مسیریابی.
    """

    protocol: str = "masque"                     # masque | wg | gool | gool-classic | mim
    masque_carrier: str = "h3"                   # h3 (QUIC UDP) | h2 (TLS TCP)
    masque_sni: str = AETHER_DEFAULT_MASQUE_SNI  # --masque-sni (default www.cloudflare.com)
    quic_v2: bool = True                         # False -> --no-quic-v2 (فقط در HTTP/3)
    opener: str = "auto"                         # --opener auto|stun|quic-v2|off (فقط HTTP/3)
    nat64: str = "auto"                          # --nat64 auto|off|<country/prefix> (برای --gool)
    fragment: bool = False                       # --fragment (MASQUE H2 + WARP API)
    fragment_size: int | str | None = None       # --fragment-size (n یا بازه a-b مثل 8-16)
    fragment_delay: int | str | None = None      # --fragment-delay (ms: n یا بازه a-b مثل 2-10)
    noize: str = "balanced"                      # off | light | balanced | aggressive | firewall | gfw
    scan_mode: str = "balanced"                  # turbo | balanced | thorough | stealth | ironclad
    ip_family: str = "v4"                        # v4 (-4) | v6 (-6) | dual (--dual)

    bind_socks: str = "127.0.0.1:1819"           # --bind
    http_proxy: str = "127.0.0.1:1820"           # --http-proxy (اختیاری)
    peer: str = ""                               # --peer <ip:port> (اسکن داخلی را دور می‌زند)
    h2_peer: str = ""                            # --h2-peer <ip:port> (مقصد اختصاصی HTTP/2)
    gool_peer: str = ""                          # --gool-peer <ip:port>
    wiw_outer: str = ""                          # --wiw-outer <ip:port>
    wiw_inner: str = ""                          # --wiw-inner <ip:port>

    keepalive: int = 5                           # --keepalive (ثانیه)
    perf: str = "auto"                           # auto | low | high
    quick_reconnect: bool = True                 # --quick-reconnect / --no-quick-reconnect
    no_data_check: bool = False                  # --no-data-check
    no_profile_retry: bool = False               # --no-profile-retry
    tls_verify: bool = False                     # --tls-verify

    # ECH و پارامترهای پیشرفته اثرانگشت TLS (BoringSSL در Aether v2.4.0+)
    ech_mode: str = "off"                        # off | auto (--ech auto)
    ech_dns: str = ""                            # --ech-dns (e.g. udp://1.1.1.1 or https://1.1.1.1/dns-query)
    ech_domain: str = ""                         # --ech-domain (e.g. cloudflare-ech.com)
    tls_groups: str = ""                         # --tls-groups (e.g. P-256:X25519:P-384)
    tls_key_shares: str = ""                     # --tls-key-shares
    tls_ciphers: str = ""                        # --tls-ciphers (e.g. ALL:!aPSK:!ECDSA+SHA1:!3DES)
    tls13_ciphers: str = ""                      # --tls13-ciphers
    tls_sigalgs: str = ""                        # --tls-sigalgs
    tls_cert_compression: str = ""               # --tls-cert-compression (brotli | zlib:brotli:zstd)
    tls_alps: str = ""                           # --tls-alps ("" | new | old)
    tls_server_padding: int | None = None        # --tls-server-padding (0..65535)
    disable_grease: bool = False                 # --disable-grease
    enable_grease_sigalgs: bool = False          # --enable-grease-sigalgs
    enable_ech_grease: bool = False              # --enable-ech-grease
    disable_extension_permutation: bool = False  # --disable-extension-permutation
    tls_trust_anchors: str = ""                  # --tls-trust-anchors (e.g. 11129.9.1)
    disable_ocsp_stapling: bool = False          # --disable-ocsp-stapling
    disable_sct: bool = False                    # --disable-sct
    disable_session_ticket: bool = False         # --disable-session-ticket

    # مهاجرت هندشیک، زمان‌بندی دیتاپلین و زنجیره‌های Psiphon / Tor
    handshake_via: str = ""                      # --handshake-via <CC | socks5:// | http://>
    psiphon_chain: str = ""                      # "" | psiphon | psiphon-reverse | psiphon-only
    psiphon_mode: str = ""                       # "" | cdn | direct
    psiphon_region: str = ""                     # --psiphon-region (e.g. DE, NL, US)
    tor_chain: str = ""                          # "" | tor | tor-reverse | tor-only
    tor_pt: str = ""                             # "" | obfs4 | snowflake
    tor_bridge: str = ""                         # --tor-bridge
    validate_secs: int | None = None             # --validate-secs
    startup_secs: int | None = None              # --startup-secs
    reconnect_secs: int | None = None            # --reconnect-secs
    wg_endpoint_cooldown_secs: int | None = None # AETHER_WG_ENDPOINT_COOLDOWN_SECS

    # تنظیمات API ثبت‌نام WARP، مسیریابی و پراکسی بالادستی برای خود Aether
    api_host: str = ""                           # --api-host (پیش‌فرض api.devices.cloudflare.com)
    api_sni: str = ""                            # --api-sni
    api_address: str = ""                        # --api-address (مثلاً 162.159.137.105)
    route_direct: str = ""                       # --route-direct (مثلاً private,bank.ir)
    route_block: str = ""                        # --route-block
    aether_upstream: str = ""                    # --upstream (اختیاری برای اتصال خود Aether از طریق پراکسی دیگر)
    config_path: str = "output/aether/aether.toml"  # --config (هویت ماندگار WARP/MASQUE)
    use_as_upstream_proto: str = "socks5"        # socks5 | http (هنگام انتخاب به‌عنوان پراکسی بالادستی اسکنر)
    exit_loc: str = ""                           # --exit-loc (مثلاً DE,SE یا !IR,AZ,RU — قفل کشور خروجی + پایش خودکار)
    enable_stats: bool = True                    # --stats (آمار زنده آپتایم، ترافیک و تعویض گیت‌وی)

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None) -> AetherConfig:
        s = settings or {}

        def _s(k: str, default: str = "") -> str:
            v = s.get(f"aether_{k}", s.get(k, default))
            return str(v if v is not None else default).strip()

        def _b(k: str, default: bool = False) -> bool:
            v = s.get(f"aether_{k}", s.get(k, default))
            return bool(v)

        def _opt_i(k: str) -> int | None:
            v = s.get(f"aether_{k}", s.get(k, None))
            if v is None or v == "":
                return None
            try:
                return int(v)
            except (TypeError, ValueError):
                return None

        def _opt_range(k: str) -> int | str | None:
            v = s.get(f"aether_{k}", s.get(k, None))
            if v is None or v == "":
                return None
            if isinstance(v, int) and not isinstance(v, bool):
                return v
            sv = str(v).strip()
            if not sv:
                return None
            if sv.isdigit():
                return int(sv)
            if _FRAG_RANGE_RE.match(sv):
                return sv
            return None

        proto = _s("protocol", "masque").lower()
        if proto not in VALID_AETHER_PROTOCOLS:
            proto = "masque"
        carrier = _s("masque_carrier", "h3").lower()
        if carrier not in VALID_MASQUE_CARRIERS:
            carrier = "h3"
        noize = _s("noize", "balanced").lower()
        if noize not in VALID_NOIZE_PROFILES:
            noize = "balanced"
        scan_m = _s("scan_mode", "balanced").lower()
        if scan_m not in VALID_SCAN_MODES:
            scan_m = "balanced"
        ip_fam = _s("ip_family", "v4").lower()
        if ip_fam not in VALID_IP_FAMILIES:
            ip_fam = "v4"
        perf = _s("perf", "auto").lower()
        if perf not in VALID_PERF_MODES:
            perf = "auto"
        ech_m = _s("ech_mode", "off").lower()
        if ech_m not in VALID_ECH_MODES:
            ech_m = "off"
        alps = _s("tls_alps", "").lower()
        if alps not in VALID_TLS_ALPS:
            alps = ""
        up_p = _s("use_as_upstream_proto", "socks5").lower()
        if up_p not in {"socks5", "http"}:
            up_p = "socks5"

        ka_val = _opt_i("keepalive")
        return cls(
            protocol=proto,
            masque_carrier=carrier,
            masque_sni=_s("masque_sni", AETHER_DEFAULT_MASQUE_SNI) or AETHER_DEFAULT_MASQUE_SNI,
            quic_v2=_b("quic_v2", True),
            opener=(_s("opener", "auto").lower() if _s("opener", "auto").lower() in VALID_AETHER_OPENERS else "auto"),
            nat64=_s("nat64", "auto") or "auto",
            fragment=_b("fragment", False),
            fragment_size=_opt_range("fragment_size"),
            fragment_delay=_opt_range("fragment_delay"),
            noize=noize,
            scan_mode=scan_m,
            ip_family=ip_fam,
            bind_socks=_s("bind_socks", "127.0.0.1:1819") or "127.0.0.1:1819",
            http_proxy=_s("http_proxy", "127.0.0.1:1820"),
            peer=_s("peer", ""),
            h2_peer=_s("h2_peer", ""),
            gool_peer=_s("gool_peer", ""),
            wiw_outer=_s("wiw_outer", ""),
            wiw_inner=_s("wiw_inner", ""),
            keepalive=max(1, min(300, ka_val if ka_val is not None else 5)),
            perf=perf,
            quick_reconnect=_b("quick_reconnect", True),
            no_data_check=_b("no_data_check", False),
            no_profile_retry=_b("no_profile_retry", False),
            tls_verify=_b("tls_verify", False),
            ech_mode=ech_m,
            ech_dns=_s("ech_dns", ""),
            ech_domain=_s("ech_domain", ""),
            tls_groups=_s("tls_groups", ""),
            tls_key_shares=_s("tls_key_shares", ""),
            tls_ciphers=_s("tls_ciphers", ""),
            tls13_ciphers=_s("tls13_ciphers", ""),
            tls_sigalgs=_s("tls_sigalgs", ""),
            tls_cert_compression=_s("tls_cert_compression", ""),
            tls_alps=alps,
            tls_server_padding=_opt_i("tls_server_padding"),
            disable_grease=_b("disable_grease", False),
            enable_grease_sigalgs=_b("enable_grease_sigalgs", False),
            enable_ech_grease=_b("enable_ech_grease", False),
            disable_extension_permutation=_b("disable_extension_permutation", False),
            tls_trust_anchors=_s("tls_trust_anchors", ""),
            disable_ocsp_stapling=_b("disable_ocsp_stapling", False),
            disable_sct=_b("disable_sct", False),
            disable_session_ticket=_b("disable_session_ticket", False),
            handshake_via=_s("handshake_via", ""),
            psiphon_chain=(_s("psiphon_chain", "").lower() if _s("psiphon_chain", "").lower() in VALID_PSIPHON_CHAINS else ""),
            psiphon_mode=(_s("psiphon_mode", "").lower() if _s("psiphon_mode", "").lower() in VALID_PSIPHON_MODES else ""),
            psiphon_region=_s("psiphon_region", "").upper(),
            tor_chain=(_s("tor_chain", "").lower() if _s("tor_chain", "").lower() in VALID_TOR_CHAINS else ""),
            tor_pt=(_s("tor_pt", "").lower() if _s("tor_pt", "").lower() in VALID_TOR_PTS else ""),
            tor_bridge=_s("tor_bridge", ""),
            validate_secs=_opt_i("validate_secs"),
            startup_secs=_opt_i("startup_secs"),
            reconnect_secs=_opt_i("reconnect_secs"),
            wg_endpoint_cooldown_secs=_opt_i("wg_endpoint_cooldown_secs"),
            api_host=_s("api_host", ""),
            api_sni=_s("api_sni", ""),
            api_address=_s("api_address", ""),
            route_direct=_s("route_direct", ""),
            route_block=_s("route_block", ""),
            aether_upstream=_s("aether_upstream", ""),
            config_path=_s("config_path", "output/aether/aether.toml") or "output/aether/aether.toml",
            use_as_upstream_proto=up_p,
            exit_loc=normalize_aether_exit_loc(_s("exit_loc", "")),
            enable_stats=_b("enable_stats", True),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def validate(self) -> list[str]:
        """اعتبارسنجی دقیق تمام پارامترها مطابق قوانین سخت‌گیرانه CluvexStudio/Aether v2.4.0+."""
        errors: list[str] = []
        if self.protocol not in VALID_AETHER_PROTOCOLS:
            errors.append(f"پروتکل نامعتبر: {self.protocol}")
        if self.masque_carrier not in VALID_MASQUE_CARRIERS:
            errors.append(f"حامل MASQUE نامعتبر: {self.masque_carrier}")
        if self.masque_sni and not is_valid_masque_sni_spec(self.masque_sni):
            errors.append(f"مقدار --masque-sni باید یک نام دامنه معتبر باشد (نه IP): {self.masque_sni}")
        if parse_host_port(self.bind_socks) is None:
            errors.append(f"آدرس SOCKS5 نامعتبر (--bind): {self.bind_socks}")
        if self.http_proxy and parse_host_port(self.http_proxy) is None:
            errors.append(f"آدرس HTTP Proxy نامعتبر (--http-proxy): {self.http_proxy}")
        for field_lbl, val in (
            ("--peer", self.peer),
            ("--h2-peer", self.h2_peer),
            ("--gool-peer", self.gool_peer),
            ("--wiw-outer", self.wiw_outer),
            ("--wiw-inner", self.wiw_inner),
        ):
            if val and parse_host_port(val) is None:
                errors.append(f"فرمت {field_lbl} باید ip:port باشد (پورت الزامی است): {val}")
        if self.tls_server_padding is not None and not (0 <= self.tls_server_padding <= 65535):
            errors.append(f"مقدار --tls-server-padding باید بین 0 تا 65535 باشد: {self.tls_server_padding}")
        def _valid_rng(val: int | str, lo: int, hi: int) -> bool:
            if isinstance(val, int):
                return lo <= val <= hi
            sv = str(val).strip()
            if not _FRAG_RANGE_RE.match(sv):
                return False
            parts = [int(p) for p in sv.split("-")]
            return all(lo <= p <= hi for p in parts) and (len(parts) == 1 or parts[0] <= parts[1])

        if self.opener not in VALID_AETHER_OPENERS:
            errors.append(f"مقدار --opener نامعتبر است: {self.opener}")
        if self.fragment_size is not None and not _valid_rng(self.fragment_size, 1, 16384):
            errors.append(f"مقدار --fragment-size نامعتبر است: {self.fragment_size}")
        if self.fragment_delay is not None and not _valid_rng(self.fragment_delay, 0, 5000):
            errors.append(f"مقدار --fragment-delay نامعتبر است: {self.fragment_delay}")
        if self.aether_upstream:
            try:
                parse_upstream_url(self.aether_upstream)
            except ValueError as exc:
                errors.append(f"پراکسی بالادستی Aether نامعتبر: {exc}")
        if self.exit_loc and not is_valid_aether_exit_loc(self.exit_loc):
            errors.append(f"فرمت قفل کشور خروجی (--exit-loc) نامعتبر است (مثال معتبر: DE,SE یا !IR,AZ,RU): {self.exit_loc}")
        if self.psiphon_chain not in VALID_PSIPHON_CHAINS:
            errors.append(f"مقدار زنجیره Psiphon نامعتبر است: {self.psiphon_chain}")
        if self.psiphon_mode not in VALID_PSIPHON_MODES:
            errors.append(f"مقدار --psiphon-mode نامعتبر است: {self.psiphon_mode}")
        if self.tor_chain not in VALID_TOR_CHAINS:
            errors.append(f"مقدار زنجیره Tor نامعتبر است: {self.tor_chain}")
        if self.tor_pt not in VALID_TOR_PTS:
            errors.append(f"مقدار --tor-pt نامعتبر است: {self.tor_pt}")
        if self.handshake_via:
            hv = self.handshake_via.strip()
            if not _HANDSHAKE_CC_RE.match(hv):
                try:
                    parse_upstream_url(hv)
                except ValueError as exc:
                    errors.append(f"مقدار --handshake-via نامعتبر است (کد کشور ۲حرفی یا URL پراکسی): {exc}")
        return errors

    def resolve_config_path(self, project_root: Path) -> Path:
        p = Path(self.config_path or "output/aether/aether.toml")
        return p if p.is_absolute() else (project_root / p)

    def upstream_proxy_url(self) -> str:
        """تولید URL آماده برای استفاده به‌عنوان `--upstream` در موتور اسکن اصلی."""
        if self.use_as_upstream_proto == "http" and self.http_proxy:
            hp = parse_host_port(self.http_proxy)
            if hp is not None:
                h, port = hp
                h_eff = "127.0.0.1" if h in {"0.0.0.0", "::", ""} else h
                return f"http://{h_eff}:{port}"
        hp_s = parse_host_port(self.bind_socks)
        if hp_s is not None:
            h, port = hp_s
            h_eff = "127.0.0.1" if h in {"0.0.0.0", "::", ""} else h
            return f"socks5://{h_eff}:{port}"
        return "socks5://127.0.0.1:1819"

    def build_cli_args(
        self,
        binary_path: str | Path,
        *,
        project_root: Path | None = None,
        register_target: str | None = None,
    ) -> list[str]:
        """ساخت دقیق آرگومان‌های خط فرمان مطابق مستندات رسمی CluvexStudio/Aether v2.4.0+."""
        args: list[str] = [str(binary_path)]
        cfg_p = self.resolve_config_path(project_root) if project_root is not None else Path(self.config_path)
        args.extend(["--config", str(cfg_p)])

        if register_target:
            tgt = register_target.strip().lower()
            if tgt not in VALID_REGISTER_TARGETS:
                tgt = "all"
            args.extend(["--register", tgt])
        else:
            # 1) پروتکل انتقال
            proto_flag = {
                "masque": "--masque",
                "wg": "--wg",
                "gool": "--gool",
                "gool-classic": "--gool-classic",
                "mim": "--mim",
            }.get(self.protocol, "--masque")
            args.append(proto_flag)

            # 2) حامل MASQUE (HTTP/3 پیش‌فرض یا HTTP/2 روی TCP)
            uses_masque = self.protocol in {"masque", "gool", "mim"}
            if uses_masque:
                if self.masque_carrier == "h2":
                    args.append("--h2")
                else:
                    if self.opener in {"stun", "quic-v2", "off"}:
                        args.extend(["--opener", self.opener])
                    if not self.quic_v2:
                        args.append("--no-quic-v2")
                if self.masque_sni and self.masque_sni != AETHER_DEFAULT_MASQUE_SNI:
                    args.extend(["--masque-sni", self.masque_sni])
                elif self.masque_sni:
                    args.extend(["--masque-sni", self.masque_sni])

            # 3) خانواده IP و حالت اسکن
            if self.ip_family == "v6":
                args.append("-6")
            elif self.ip_family == "dual":
                args.append("--dual")
            else:
                args.append("-4")

            args.extend(["--scan", self.scan_mode])
            args.extend(["--noize", self.noize])

            # 4) پورت‌های محلی SOCKS5 و HTTP Proxy
            args.extend(["--bind", self.bind_socks])
            if self.http_proxy:
                args.extend(["--http-proxy", self.http_proxy])

            # 5) پین کردن دستی/اسکن‌شده Endpointها
            if self.peer:
                args.extend(["--peer", self.peer])
            if self.h2_peer and self.protocol in {"masque", "gool", "mim"} and self.masque_carrier == "h2":
                args.extend(["--h2-peer", self.h2_peer])
            if self.protocol == "gool":
                if self.gool_peer:
                    args.extend(["--gool-peer", self.gool_peer])
                if self.nat64 and self.nat64.lower() != "auto":
                    args.extend(["--nat64", self.nat64])
            if self.protocol == "gool-classic":
                if self.wiw_outer:
                    args.extend(["--wiw-outer", self.wiw_outer])
                if self.wiw_inner:
                    args.extend(["--wiw-inner", self.wiw_inner])

            # 6) پارامترهای پایداری و کارایی
            if self.protocol in {"wg", "gool", "gool-classic"} and self.keepalive > 0:
                args.extend(["--keepalive", str(self.keepalive)])
            if self.perf in {"low", "high"}:
                args.extend(["--perf", self.perf])
            args.append("--quick-reconnect" if self.quick_reconnect else "--no-quick-reconnect")
            if self.no_data_check:
                args.append("--no-data-check")
            if self.no_profile_retry:
                args.append("--no-profile-retry")

        # 7) گزینه‌های مشترک فرگمنت، ECH، اثرانگشت TLS، WARP API و مسیریابی
        if self.fragment:
            args.append("--fragment")
            if self.fragment_size is not None:
                args.extend(["--fragment-size", str(self.fragment_size)])
            if self.fragment_delay is not None:
                args.extend(["--fragment-delay", str(self.fragment_delay)])
        if self.tls_verify:
            args.append("--tls-verify")
        if self.ech_mode == "auto":
            args.extend(["--ech", "auto"])
            if self.ech_dns:
                args.extend(["--ech-dns", self.ech_dns])
            if self.ech_domain:
                args.extend(["--ech-domain", self.ech_domain])
        if self.tls_groups:
            args.extend(["--tls-groups", self.tls_groups])
        if self.tls_key_shares:
            args.extend(["--tls-key-shares", self.tls_key_shares])
        if self.tls_ciphers:
            args.extend(["--tls-ciphers", self.tls_ciphers])
        if self.tls13_ciphers:
            args.extend(["--tls13-ciphers", self.tls13_ciphers])
        if self.tls_sigalgs:
            args.extend(["--tls-sigalgs", self.tls_sigalgs])
        if self.tls_cert_compression:
            args.extend(["--tls-cert-compression", self.tls_cert_compression])
        if self.tls_alps in {"new", "old"}:
            args.extend(["--tls-alps", self.tls_alps])
        if self.tls_server_padding is not None:
            args.extend(["--tls-server-padding", str(self.tls_server_padding)])
        if self.disable_grease:
            args.append("--disable-grease")
        if self.enable_grease_sigalgs:
            args.append("--enable-grease-sigalgs")
        if self.enable_ech_grease:
            args.append("--enable-ech-grease")
        if self.disable_extension_permutation:
            args.append("--disable-extension-permutation")
        if self.tls_trust_anchors:
            args.extend(["--tls-trust-anchors", self.tls_trust_anchors])
        if self.disable_ocsp_stapling:
            args.append("--disable-ocsp-stapling")
        if self.disable_sct:
            args.append("--disable-sct")
        if self.disable_session_ticket:
            args.append("--disable-session-ticket")

        if self.api_host:
            args.extend(["--api-host", self.api_host])
        if self.api_sni:
            args.extend(["--api-sni", self.api_sni])
        if self.api_address:
            args.extend(["--api-address", self.api_address])
        if not register_target:
            if self.route_direct:
                args.extend(["--route-direct", self.route_direct])
            if self.route_block:
                args.extend(["--route-block", self.route_block])
            norm_loc = normalize_aether_exit_loc(self.exit_loc)
            if norm_loc:
                args.extend(["--exit-loc", norm_loc])
            if self.enable_stats:
                args.append("--stats")
            if self.handshake_via:
                args.extend(["--handshake-via", self.handshake_via])
            if self.psiphon_chain in {"psiphon", "psiphon-reverse", "psiphon-only"}:
                args.append(f"--{self.psiphon_chain}")
                if self.psiphon_mode in {"cdn", "direct"}:
                    args.extend(["--psiphon-mode", self.psiphon_mode])
                if self.psiphon_region:
                    args.extend(["--psiphon-region", self.psiphon_region])
            if self.tor_chain in {"tor", "tor-reverse", "tor-only"}:
                args.append(f"--{self.tor_chain}")
                if self.tor_pt in {"obfs4", "snowflake"}:
                    args.extend(["--tor-pt", self.tor_pt])
                if self.tor_bridge:
                    args.extend(["--tor-bridge", self.tor_bridge])
            if self.validate_secs is not None and self.validate_secs > 0:
                args.extend(["--validate-secs", str(self.validate_secs)])
            if self.startup_secs is not None and self.startup_secs > 0:
                args.extend(["--startup-secs", str(self.startup_secs)])
            if self.reconnect_secs is not None and self.reconnect_secs > 0:
                args.extend(["--reconnect-secs", str(self.reconnect_secs)])
        if self.aether_upstream:
            args.extend(["--upstream", self.aether_upstream])

        return args

    def build_env_map(self, *, project_root: Path | None = None) -> dict[str, str]:
        """تولید نقشه متغیرهای محیطی `AETHER_*` معادل تنظیمات فعلی (برای سرویس/اسکریپت/داکر)."""
        cfg_p = self.resolve_config_path(project_root) if project_root is not None else Path(self.config_path)
        env: dict[str, str] = {
            "AETHER_PROTOCOL": "gool" if self.protocol == "gool-classic" else self.protocol,
            "AETHER_SOCKS": self.bind_socks,
            "AETHER_SCAN": self.scan_mode,
            "AETHER_NOIZE": self.noize,
            "AETHER_IP": self.ip_family,
            "AETHER_CONFIG": str(cfg_p),
            "AETHER_QUICK_RECONNECT": "1" if self.quick_reconnect else "0",
        }
        if self.protocol == "gool-classic":
            env["AETHER_GOOL_MODE"] = "classic"
        if self.protocol in {"masque", "gool", "mim"}:
            env["AETHER_MASQUE_HTTP2"] = "1" if self.masque_carrier == "h2" else "0"
            env["AETHER_MASQUE_SNI"] = self.masque_sni
            env["AETHER_QUIC_V2"] = "1" if self.quic_v2 else "0"
            if self.opener and self.opener != "auto":
                env["AETHER_OPENER"] = self.opener
        if self.protocol == "gool" and self.nat64 and self.nat64.lower() != "auto":
            env["AETHER_NAT64"] = self.nat64
        if self.ech_mode == "auto":
            env["AETHER_ECH"] = "auto"
        if self.peer:
            env["AETHER_PEER"] = self.peer
        if self.gool_peer:
            env["AETHER_GOOL_INNER"] = self.gool_peer
        if self.wiw_outer:
            env["AETHER_WIW_OUTER_PEER"] = self.wiw_outer
        if self.wiw_inner:
            env["AETHER_WIW_INNER_PEER"] = self.wiw_inner
        if self.api_address:
            env["AETHER_API_ADDRESS"] = self.api_address
        if self.aether_upstream:
            env["AETHER_UPSTREAM"] = self.aether_upstream
        norm_loc = normalize_aether_exit_loc(self.exit_loc)
        if norm_loc:
            env["AETHER_EXIT_LOC"] = norm_loc
        if self.enable_stats:
            env["AETHER_STATS"] = "1"
        if self.h2_peer:
            env["AETHER_MASQUE_H2_PEER"] = self.h2_peer
        if self.handshake_via:
            env["AETHER_HANDSHAKE_VIA"] = self.handshake_via
        if self.tls_groups:
            env["AETHER_TLS_GROUPS"] = self.tls_groups
        if self.fragment:
            env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
            if self.fragment_size is not None:
                env["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = str(self.fragment_size)
            if self.fragment_delay is not None:
                env["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = str(self.fragment_delay)
        if self.validate_secs is not None:
            env["AETHER_MASQUE_VALIDATE_SECS"] = str(self.validate_secs)
        if self.startup_secs is not None:
            env["AETHER_MASQUE_STARTUP_SECS"] = str(self.startup_secs)
        if self.reconnect_secs is not None:
            env["AETHER_MASQUE_RECONNECT_SECS"] = str(self.reconnect_secs)
        if self.wg_endpoint_cooldown_secs is not None:
            env["AETHER_WG_ENDPOINT_COOLDOWN_SECS"] = str(self.wg_endpoint_cooldown_secs)
        return env

    def format_cli_command(self, binary_path: str | Path = "bin/aether", *, project_root: Path | None = None) -> str:
        return " ".join(shlex.quote(a) for a in self.build_cli_args(binary_path, project_root=project_root))


def detect_aether_binary(
    project_root: Path,
    explicit_path: Path | None = None,
    *,
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    """یافتن باینری `aether` / `aether.exe`، آماده‌سازی مجوز اجرا و خواندن نسخه آن."""
    info = platform_info or detect_platform("auto")
    resolved = resolve_core_binary("aether", explicit_path, platform_info=info, project_root=project_root)
    prepared = prepare_executable_binary(resolved, platform_info=info)
    found = prepared.is_file()
    executable = True if info.is_windows else (found and os.access(prepared, os.X_OK))
    version = "not_found"
    if found and executable:
        try:
            proc = subprocess.run(
                [str(prepared), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                creationflags=build_subprocess_creationflags(False),
            )
            out_txt = (proc.stdout or proc.stderr or "").strip()
            version = out_txt.splitlines()[0].strip() if out_txt else "installed"
        except Exception:
            version = "installed"
    return {
        "found": found,
        "path": str(prepared),
        "version": version,
        "executable": executable,
    }


def export_aether_launch_bundle(
    cfg: AetherConfig,
    *,
    output_dir: Path,
    project_root: Path,
    binary_path: str = "bin/aether",
) -> dict[str, str]:
    """خروجی فایل‌های آماده اجرای مستقل Aether (`aether_profile.json`, `aether_run.bat`, `aether_run.sh`)."""
    aether_dir = output_dir / "aether"
    aether_dir.mkdir(parents=True, exist_ok=True)
    cli_args = cfg.build_cli_args(binary_path, project_root=project_root)
    env_map = cfg.build_env_map(project_root=project_root)

    prof_path = aether_dir / "aether_profile.json"
    atomic_write_bytes(
        prof_path,
        orjson.dumps(
            {
                "exported_at": utc_now_iso(),
                "config": cfg.to_dict(),
                "upstream_url": cfg.upstream_proxy_url(),
                "cli_args": cli_args,
                "cli_command": " ".join(shlex.quote(x) for x in cli_args),
                "env_vars": env_map,
            },
            option=orjson.OPT_INDENT_2,
        ),
        fsync=False,
    )

    bat_cmd = " ".join(f'"{a}"' if " " in a else a for a in cfg.build_cli_args("bin\\aether.exe", project_root=project_root))
    bat_lines = [
        "@echo off",
        "title Xray Proxy Engine - Aether Cloudflare MASQUE/WG Core",
        f"echo Starting Aether Core ({cfg.protocol.upper()} / {cfg.masque_carrier.upper()}) -> {cfg.upstream_proxy_url()}",
        bat_cmd,
        "pause",
    ]
    bat_path = aether_dir / "aether_run.bat"
    atomic_write_lines(bat_path, bat_lines, fsync=False)

    sh_cmd = " ".join(shlex.quote(a) for a in cfg.build_cli_args("./bin/aether", project_root=project_root))
    sh_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'echo "Starting Aether Core ({cfg.protocol.upper()} / {cfg.masque_carrier.upper()}) -> {cfg.upstream_proxy_url()}"',
        f"exec {sh_cmd}",
    ]
    sh_path = aether_dir / "aether_run.sh"
    atomic_write_lines(sh_path, sh_lines, fsync=False)
    try:
        os.chmod(sh_path, 0o755)
    except OSError:
        pass

    return {
        "profile_json": str(prof_path),
        "run_bat": str(bat_path),
        "run_sh": str(sh_path),
    }


def _build_aether_subprocess_env(project_root: Path) -> dict[str, str]:
    """آماده‌سازی متغیرهای محیطی ایمن برای اجرای هسته Aether روی ویندوز ۱۱ و اندروید ۱۶ بدون روت (تزریق TMPDIR)."""
    env = os.environ.copy()
    info = detect_platform("auto")
    if info.is_android and not env.get("TMPDIR"):
        cand_tmp = project_root / "output" / ".tmp"
        prefix = env.get("PREFIX", "").strip()
        if prefix and (Path(prefix) / "tmp").is_dir():
            env["TMPDIR"] = str(Path(prefix) / "tmp")
        else:
            try:
                cand_tmp.mkdir(parents=True, exist_ok=True)
                env["TMPDIR"] = str(cand_tmp)
            except OSError:
                pass
    return env


class AetherProcessManager:
    """
    مدیریت کامل و ایمن پروسه CluvexStudio/Aether در پس‌زمینه داشبورد وب و CLI:
    - پشتیبانی از Windows Job Object و پاک‌سازی PID در Android 16 Termux
    - استریم لحظه‌ای لاگ‌ها و تشخیص اتصال/گیت‌وی انتخاب‌شده
    - ثبت هویت رایگان (`--register all|masque|wg|gool`)
    - تست واقعی `warp=on` از طریق SOCKS5/HTTP محلی و تولید URL آماده برای `--upstream` اسکنر اصلی.
    """

    def __init__(
        self,
        *,
        project_root: Path,
        on_log: Callable[[str, str], None] | None = None,
        on_status: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._root = project_root.resolve()
        self._on_log = on_log
        self._on_status = on_status
        self._lock = asyncio.Lock()
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_tasks: list[asyncio.Task[None]] = []
        self._active_cfg: AetherConfig | None = None
        self._last_bin_info: dict[str, Any] | None = None
        self._started_at: float = 0.0
        self._last_exit_code: int | None = None
        self._connected_peer: str = ""
        self._logs: deque[dict[str, str]] = deque(maxlen=250)
        self._last_scan: dict[str, Any] | None = None
        self._last_test: dict[str, Any] | None = None
        self._live_stats: dict[str, Any] = {
            "rx_text": "",
            "tx_text": "",
            "exit_country": "",
            "exit_colo": "",
            "gateway_swaps": 0,
            "last_stats_line": "",
        }

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    @property
    def last_scan(self) -> dict[str, Any] | None:
        return self._last_scan

    def set_last_scan(self, scan_res: dict[str, Any]) -> None:
        self._last_scan = scan_res

    def _push_log(self, level: str, message: str) -> None:
        clean = (message or "").strip()
        if not clean:
            return
        self._logs.append({"ts": utc_now_iso(), "level": level, "message": clean})
        # استخراج هوشمند گیت‌وی انتخاب‌شده، کشور خروجی (--exit-loc) و آمار ترافیک (--stats) از خروجی Aether
        m_gw = re.search(r"(?:selected|best|connected|switched|gateway)[^0-9]*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+)", clean, re.IGNORECASE)
        if m_gw:
            new_peer = m_gw.group(1)
            if self._connected_peer and new_peer != self._connected_peer:
                self._live_stats["gateway_swaps"] = int(self._live_stats.get("gateway_swaps") or 0) + 1
            self._connected_peer = new_peer
        m_loc = re.search(r"(?:exit[\s_-]?loc|country|loc)\s*[=:]\s*([A-Z]{2})\b", clean, re.IGNORECASE)
        if m_loc:
            self._live_stats["exit_country"] = m_loc.group(1).upper()
        m_colo = re.search(r"\bcolo\s*[=:]\s*([A-Z]{3})\b", clean, re.IGNORECASE)
        if m_colo:
            self._live_stats["exit_colo"] = m_colo.group(1).upper()
        m_rx = re.search(r"(?:rx|down|recv|↓)\s*[=:]?\s*([0-9]+(?:\.[0-9]+)?\s*[KMGTP]?i?B(?:/s)?)", clean, re.IGNORECASE)
        m_tx = re.search(r"(?:tx|up|sent|↑)\s*[=:]?\s*([0-9]+(?:\.[0-9]+)?\s*[KMGTP]?i?B(?:/s)?)", clean, re.IGNORECASE)
        if m_rx or m_tx:
            if m_rx:
                self._live_stats["rx_text"] = m_rx.group(1).strip()
            if m_tx:
                self._live_stats["tx_text"] = m_tx.group(1).strip()
            self._live_stats["last_stats_line"] = clean[:160]
        if self._on_log is not None:
            try:
                self._on_log(level, clean)
            except Exception:
                pass

    def _emit_status(self, bin_info: dict[str, Any] | None = None) -> None:
        if self._on_status is not None:
            try:
                self._on_status(self.status(bin_info=bin_info))
            except Exception:
                pass

    def _list_identity_files(self, cfg: AetherConfig) -> list[str]:
        cfg_p = cfg.resolve_config_path(self._root)
        parent = cfg_p.parent
        if not parent.is_dir():
            return []
        return sorted(p.name for p in parent.glob("*.toml") if p.is_file())

    def status(
        self,
        *,
        cfg: AetherConfig | None = None,
        explicit_bin: Path | None = None,
        bin_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        eff_cfg = self._active_cfg or cfg or AetherConfig()
        if bin_info is not None:
            b_info = bin_info
            self._last_bin_info = bin_info
        else:
            b_info = detect_aether_binary(self._root, explicit_bin)
            self._last_bin_info = b_info
        is_run = self.running
        return {
            "running": is_run,
            "pid": self._proc.pid if (self._proc is not None and is_run) else None,
            "uptime_sec": round(time.time() - self._started_at, 1) if (is_run and self._started_at > 0) else 0.0,
            "last_exit_code": self._last_exit_code,
            "connected_peer": self._connected_peer,
            "protocol": eff_cfg.protocol,
            "masque_carrier": eff_cfg.masque_carrier,
            "exit_loc": eff_cfg.exit_loc,
            "enable_stats": bool(eff_cfg.enable_stats),
            "route_direct": eff_cfg.route_direct,
            "route_block": eff_cfg.route_block,
            "bind_socks": eff_cfg.bind_socks,
            "http_proxy": eff_cfg.http_proxy,
            "upstream_url": eff_cfg.upstream_proxy_url(),
            "live_stats": dict(self._live_stats),
            "cli_command": eff_cfg.format_cli_command(b_info["path"] if b_info.get("found") else "bin/aether", project_root=self._root),
            "binary": b_info,
            "identity_files": self._list_identity_files(eff_cfg),
            "last_scan": self._last_scan,
            "last_test": self._last_test,
            "logs": list(self._logs)[-80:],
        }

    async def register_identity(
        self,
        cfg: AetherConfig,
        *,
        target: str = "all",
        explicit_bin: Path | None = None,
        timeout_sec: float = 35.0,
    ) -> dict[str, Any]:
        """ثبت هویت رایگان Cloudflare WARP/MASQUE از طریق `aether --register <target>`."""
        b_info = await asyncio.to_thread(detect_aether_binary, self._root, explicit_bin)
        self._last_bin_info = b_info
        if not b_info["found"]:
            raise FileNotFoundError("باینری هسته Aether یافت نشد؛ ابتدا روی «دانلود خودکار Aether» بزنید یا فایل باینری را ایمپورت کنید.")
        cfg_p = cfg.resolve_config_path(self._root)
        cfg_p.parent.mkdir(parents=True, exist_ok=True)
        argv = cfg.build_cli_args(b_info["path"], project_root=self._root, register_target=target)
        self._push_log("info", f"ثبت هویت رایگان کلادفلر ({target}): {' '.join(argv)}")

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(self._root),
            env=_build_aether_subprocess_env(self._root),
            creationflags=build_subprocess_creationflags(False),
        )
        jg = get_windows_job_guard()
        jg.assign_pid(proc.pid)
        try:
            out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            raise RuntimeError(f"ثبت هویت پس از {timeout_sec:.0f} ثانیه تایم‌اوت خورد (در ایران فعال‌سازی --fragment یا --api-address 162.159.137.105 کمک می‌کند)")
        except BaseException:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await proc.wait()
                except Exception:
                    pass
            raise
        finally:
            jg.unassign_pid(proc.pid)
            tr = getattr(proc, "_transport", None)
            if tr is not None:
                try:
                    tr.close()
                except Exception:
                    pass

        out_txt = (out_b or b"").decode("utf-8", errors="replace").strip()
        for ln in out_txt.splitlines()[-15:]:
            self._push_log("ok" if proc.returncode == 0 else "error", ln)
        if proc.returncode != 0:
            raise RuntimeError(out_txt[-300:] or f"aether --register exited with code {proc.returncode}")
        return {
            "ok": True,
            "target": target,
            "config_dir": str(cfg_p.parent),
            "identity_files": self._list_identity_files(cfg),
            "output": out_txt[-800:],
        }

    async def _stop_unlocked(self) -> dict[str, Any]:
        proc = self._proc
        self._proc = None
        try:
            if proc is not None and proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    await proc.wait()
                except asyncio.CancelledError:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    raise
                except ProcessLookupError:
                    pass
        finally:
            if proc is not None:
                get_windows_job_guard().unassign_pid(proc.pid)
                self._last_exit_code = proc.returncode
                tr = getattr(proc, "_transport", None)
                if tr is not None:
                    try:
                        tr.close()
                    except Exception:
                        pass
            for t in self._reader_tasks:
                if not t.done():
                    t.cancel()
            if self._reader_tasks:
                await asyncio.gather(*self._reader_tasks, return_exceptions=True)
            self._reader_tasks.clear()
        self._push_log("info", "Aether core stopped cleanly.")
        st = self.status(bin_info=self._last_bin_info)
        self._emit_status(bin_info=self._last_bin_info)
        return st

    async def start(
        self,
        cfg: AetherConfig,
        *,
        explicit_bin: Path | None = None,
        wait_ready_sec: float = 3.0,
    ) -> dict[str, Any]:
        """راه‌اندازی ایمن و سریال‌شده پروسه هسته CluvexStudio/Aether با مانیتورینگ زنده و پاک‌سازی در خطای فوری."""
        async with self._lock:
            errs = cfg.validate()
            if errs:
                raise ValueError(" | ".join(errs))

            b_info = await asyncio.to_thread(detect_aether_binary, self._root, explicit_bin)
            self._last_bin_info = b_info
            if not b_info["found"]:
                raise FileNotFoundError("باینری هسته Aether یافت نشد؛ ابتدا آن را دانلود یا ایمپورت کنید.")

            if self._proc is not None:
                await self._stop_unlocked()

            cfg_p = cfg.resolve_config_path(self._root)
            cfg_p.parent.mkdir(parents=True, exist_ok=True)
            argv = cfg.build_cli_args(b_info["path"], project_root=self._root)
            self._active_cfg = cfg
            self._connected_peer = cfg.peer or ""
            self._last_exit_code = None
            self._live_stats = {
                "rx_text": "",
                "tx_text": "",
                "exit_country": "",
                "exit_colo": "",
                "gateway_swaps": 0,
                "last_stats_line": "",
            }
            self._push_log("info", f"Starting Aether Core: {' '.join(argv)}")

            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(self._root),
                env=_build_aether_subprocess_env(self._root),
                creationflags=build_subprocess_creationflags(True),
            )
            self._proc = proc
            self._started_at = time.time()
            get_windows_job_guard().assign_pid(proc.pid)

            async def _drain(stream: asyncio.StreamReader | None, is_err: bool) -> None:
                if stream is None:
                    return
                try:
                    while True:
                        line = await stream.readline()
                        if not line:
                            break
                        txt = line.decode("utf-8", errors="replace").rstrip()
                        if not txt:
                            continue
                        low = txt.lower()
                        lvl = (
                            "error"
                            if ("error" in low or "[-]" in txt or "fatal" in low)
                            else ("ok" if ("[+]" in txt or "listening" in low or "connected" in low) else ("warn" if is_err else "info"))
                        )
                        self._push_log(lvl, txt)
                except asyncio.CancelledError:
                    return

            async def _watch_exit() -> None:
                rc = await proc.wait()
                get_windows_job_guard().unassign_pid(proc.pid)
                if self._proc is proc:
                    self._last_exit_code = rc
                    self._push_log("warn" if rc != 0 else "info", f"Aether core exited (code={rc})")
                    self._emit_status(bin_info=b_info)

            self._reader_tasks = [
                asyncio.create_task(_drain(proc.stdout, False)),
                asyncio.create_task(_drain(proc.stderr, True)),
                asyncio.create_task(_watch_exit()),
            ]

            try:
                hp = parse_host_port(cfg.bind_socks)
                deadline = time.monotonic() + max(0.3, wait_ready_sec)
                while time.monotonic() < deadline:
                    if proc.returncode is not None:
                        tail = " | ".join(x["message"] for x in list(self._logs)[-4:])
                        raise RuntimeError(f"هسته Aether بلافاصله متوقف شد (code={proc.returncode}): {tail}")
                    if hp is not None:
                        try:
                            h_chk = "127.0.0.1" if hp[0] in {"0.0.0.0", "::"} else hp[0]
                            _, w_chk = await asyncio.wait_for(asyncio.open_connection(h_chk, hp[1]), timeout=0.25)
                            fast_close_writer(w_chk, linger_zero=True)
                            break
                        except Exception:
                            pass
                    await asyncio.sleep(0.15)
            except BaseException:
                await self._stop_unlocked()
                raise

            st = self.status(cfg=cfg, bin_info=b_info)
            self._emit_status(bin_info=b_info)
            return st

    async def stop(self) -> dict[str, Any]:
        """توقف ایمن و سریال‌شده پروسه Aether و پاک‌سازی کامل PID/تسک‌های خواندن لاگ."""
        async with self._lock:
            return await self._stop_unlocked()

    async def test_tunnel(self, cfg: AetherConfig | None = None, *, timeout: float = 8.0) -> dict[str, Any]:
        """تست واقعی تونل فعال Aether (بررسی `warp=on`، Exit IP، کشور، Colo و پینگ واقعی)."""
        eff_cfg = cfg or self._active_cfg or AetherConfig()
        up_url = eff_cfg.upstream_proxy_url()
        up_obj = parse_upstream_url(up_url)
        if up_obj is None:
            return {"ok": False, "upstream_url": up_url, "warp_active": False, "error": f"آدرس پراکسی نامعتبر: {up_url}"}
        probe = await probe_upstream_proxy(up_obj, timeout=timeout)
        res = probe.to_dict()
        res["upstream_url"] = up_url
        res["warp_active"] = bool(probe.ok)
        if probe.ok:
            if res.get("country_code"):
                self._live_stats["exit_country"] = str(res["country_code"]).upper()
            if res.get("colo"):
                self._live_stats["exit_colo"] = str(res["colo"]).upper()
        self._last_test = res
        return res
