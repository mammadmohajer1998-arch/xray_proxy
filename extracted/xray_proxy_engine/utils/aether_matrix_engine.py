"""CluvexStudio/Aether Exhaustive Multi-Core Permutation & Live Discovery Engine (v111).

Operator-agnostic, future-proof permutation engine designed for dynamic ISP firewalls
(where a loophole open today may close tomorrow). Tests ALL documented CluvexStudio/Aether
v2.4.0+ protocols, carriers, gateways, ports, openers, SNIs, BoringSSL TLS/ECH profiles,
country NAT64 gateways, handshake migration, and Psiphon/Tor chains in parallel across
multiple isolated Aether cores with real-time live scan telemetry:
- 7-Wave Interleaved Omni-Permutation (`omni_all`): probes every method early in Wave 1
  so ANY open loophole on ANY ISP is found quickly, then expands exhaustively across all axes.
- Protocols: MASQUE HTTP/3 (`--masque`), MASQUE HTTP/2 (`--masque --h2`), WireGuard (`--wg`),
  Gool (`--gool`), Gool Classic (`--gool-classic`), MASQUE-in-MASQUE (`--mim`).
- Gateways & Ports: Explicit WARP IPv4 (`162.159.198.2`, `162.159.199.1`, `162.159.198.1`,
  `162.159.199.2`) & IPv6 (`[2606:4700:103::1]`, `[2606:4700:103::2]`) across all 7 MASQUE
  ports (`443, 8095, 1701, 4500, 4443, 8443, 500`) + WireGuard alt ports.
- Openers & Stealth: `auto`/`stun`/`quic-v2`/`off`, `--no-quic-v2`, 6 `noize` profiles,
  5 HTTP/2 Fragment ranges, 11 BoringSSL TLS/ECH profiles (incl. ECH-DoH, tls-ciphers/sigalgs),
  130+ categorized low-risk SNIs (incl. `www.chess.com` & `chess.com`), country NAT64,
  H3 `--handshake-via`, Psiphon (`cdn`/`direct`/`only`), and Tor-Reverse (`snowflake`/`obfs4`).
"""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import os
import random
import socket
import statistics
import threading
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.aether_core import (
    AETHER_DEFAULT_MASQUE_SNI,
    AETHER_LEGACY_MASQUE_SNI,
    AetherConfig,
    _build_aether_subprocess_env,
    detect_aether_binary,
    is_valid_domain_name,
    is_valid_masque_sni_spec,
)
from utils.aether_scanner import (
    AETHER_MASQUE_IPV4_CIDRS,
    AETHER_MASQUE_IPV6_CIDRS,
    AETHER_WG_IPV4_CIDRS,
    AETHER_WG_IPV6_CIDRS,
    AetherCleanIpResult,
    _get_unverified_h2_ssl_ctx,
    _probe_masque_h2_endpoint,
    _probe_udp_aether_endpoint,
    parse_host_port,
)
from utils.concurrency_gate import DynamicConcurrencyGate
from utils.io_helpers import atomic_write_bytes, get_logger, utc_now_iso
from utils.obfs_catalog import resolve_obfs_core_control
from utils.platform_env import detect_platform
from utils.system_metrics import SystemMetricsSampler
from utils.upstream import parse_upstream_url, probe_upstream_proxy
from utils.win_job import build_subprocess_creationflags, get_windows_job_guard

_LOG = get_logger("utils.aether_matrix_engine")

# =============================================================================
# 1. کاتالوگ جامع پروتکل‌ها، گیت‌وی‌ها، پورت‌ها، ۱۱ پروفایل BoringSSL/ECH، NAT64 و ۱۳۰+ SNI
# =============================================================================

VALID_MATRIX_PRESETS: tuple[str, ...] = (
    "omni_all",
    "smart",
    "sni_ipv4_ipv6",
    "wg_deep",
    "tls_deep",
    "ports_and_chains",
    "full_cartesian",
)

DEFAULT_NAT64_OPTIONS: tuple[str, ...] = ("auto", "off", "NL", "GB", "FI", "US")
DEFAULT_MASQUE_ALL_PORTS: tuple[int, ...] = (443, 8095, 1701, 4500, 4443, 8443, 500)
DEFAULT_MASQUE_NON443_PORTS: tuple[int, ...] = (500, 1701, 4500, 4443, 8443, 8095)
DEFAULT_WG_ALT_PORTS: tuple[int, ...] = (2408, 500, 1701, 4500, 854, 859, 880, 908, 4443)

# گیت‌وی‌های رسمی .1/.2 در هر ۴ بلاک MASQUE کلادفلر (Consumer 198 · WARP+ 199 · ZeroTrust 197 · FedRAMP 239)
DEFAULT_MASQUE_GATEWAYS_V4: tuple[str, ...] = (
    "162.159.198.2",
    "162.159.199.1",
    "162.159.198.1",
    "162.159.199.2",
    "162.159.197.1",
    "162.159.197.2",
    "162.159.239.1",
    "162.159.239.2",
)
DEFAULT_MASQUE_GATEWAYS_V6: tuple[str, ...] = (
    "[2606:4700:103::1]",
    "[2606:4700:103::2]",
    "[2606:4700:104::1]",
    "[2606:4700:104::2]",
    "[2606:4700:102::1]",
    "[2606:4700:102::2]",
    "[2606:4700:105::1]",
    "[2606:4700:105::2]",
)
CLASSIC_MASQUE_GATEWAY_IPS: frozenset[str] = frozenset(
    {ip.strip("[]") for ip in (*DEFAULT_MASQUE_GATEWAYS_V4, *DEFAULT_MASQUE_GATEWAYS_V6)}
)
DEFAULT_MASQUE_H2_SCAN_CIDRS_V4: tuple[str, ...] = AETHER_MASQUE_IPV4_CIDRS
DEFAULT_MASQUE_H2_SCAN_CIDRS_V6: tuple[str, ...] = AETHER_MASQUE_IPV6_CIDRS
DEFAULT_WG_GATEWAYS_V4: tuple[str, ...] = (
    "162.159.192.1",
    "162.159.193.1",
    "188.114.96.1",
    "188.114.97.1",
)
DEFAULT_WG_GATEWAYS_V6: tuple[str, ...] = (
    "[2606:4700:d0::a29f:c001]",
    "[2606:4700:d0::a29f:c101]",
)

_DEFAULT_PORT_PROBE_IP: dict[tuple[str, str], str] = {
    ("masque", "v4"): "162.159.198.2",
    ("masque", "v6"): "[2606:4700:103::1]",
    ("wg", "v4"): "162.159.192.1",
    ("wg", "v6"): "[2606:4700:d0::a29f:c001]",
}

AETHER_PROTOCOL_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "masque_h3",
        "protocol": "masque",
        "carrier": "h3",
        "label_fa": "MASQUE HTTP/3 (QUIC UDP + Opener STUN/QUICv2 + ۷ پورت)",
        "noize_options": ["firewall", "gfw", "off"],
        "opener_options": ["stun", "auto", "quic-v2", "off"],
        "all_ports": list(DEFAULT_MASQUE_ALL_PORTS),
        "non443_ports": list(DEFAULT_MASQUE_NON443_PORTS),
        "supports_sni": True,
        "supports_fragment": False,
        "supports_keepalive": False,
    },
    {
        "id": "masque_h2",
        "protocol": "masque",
        "carrier": "h2",
        "label_fa": "MASQUE HTTP/2 (TLS TCP + Fragment + ۱۱ پروفایل BoringSSL/ECH)",
        "noize_options": ["firewall", "gfw", "off"],
        "fragment_options": [
            {"id": "off", "enabled": False, "size": None, "delay": None, "label": "No-Frag"},
            {"id": "8-16/2-10", "enabled": True, "size": "8-16", "delay": "2-10", "label": "Frag(8-16/2-10ms)"},
            {"id": "4-10/1-5", "enabled": True, "size": "4-10", "delay": "1-5", "label": "Frag(4-10/1-5ms)"},
            {"id": "8-24/5-15", "enabled": True, "size": "8-24", "delay": "5-15", "label": "Frag(8-24/5-15ms)"},
            {"id": "20-40/5-15", "enabled": True, "size": "20-40", "delay": "5-15", "label": "Frag(20-40/5-15ms)"},
        ],
        "tls_profiles": [
            "default", "chrome_modern", "ech_grease", "ech_auto", "ech_auto_doh",
            "firefox_fixed", "minimal_stealth", "alps_old_x25519",
            "tls13_chacha", "chrome_ciphers_sigalgs", "safari_ciphers_sigalgs",
        ],
        "all_ports": list(DEFAULT_MASQUE_ALL_PORTS),
        "non443_ports": list(DEFAULT_MASQUE_NON443_PORTS),
        "supports_sni": True,
        "supports_fragment": True,
        "supports_keepalive": False,
    },
    {
        "id": "wg",
        "protocol": "wg",
        "carrier": "",
        "label_fa": "WireGuard (UDP سریع + پورت‌های جایگزین)",
        "noize_options": ["balanced", "aggressive", "light", "off"],
        "keepalive_options": [5, 15, 25],
        "alt_ports": list(DEFAULT_WG_ALT_PORTS),
        "supports_sni": False,
        "supports_fragment": False,
        "supports_keepalive": True,
    },
    {
        "id": "gool",
        "protocol": "gool",
        "carrier": "h3",
        "label_fa": "Gool (WireGuard داخل MASQUE + NAT64 کشوری)",
        "noize_options": ["firewall", "gfw", "off"],
        "nat64_options": list(DEFAULT_NAT64_OPTIONS),
        "supports_sni": True,
        "supports_fragment": True,
        "supports_keepalive": True,
    },
    {
        "id": "gool-classic",
        "protocol": "gool-classic",
        "carrier": "",
        "label_fa": "Gool Classic (WireGuard در WireGuard)",
        "noize_options": ["balanced", "aggressive", "light", "off"],
        "keepalive_options": [5, 15, 25],
        "supports_sni": False,
        "supports_fragment": False,
        "supports_keepalive": True,
    },
    {
        "id": "mim",
        "protocol": "mim",
        "carrier": "h3",
        "label_fa": "MIM (MASQUE داخل MASQUE)",
        "noize_options": ["firewall", "gfw", "off"],
        "supports_sni": True,
        "supports_fragment": True,
        "supports_keepalive": False,
    },
)

SNI_GROUP_LABELS_FA: dict[str, str] = {
    "official": "رسمی کلادفلر / Aether",
    "ipv6_sensitive": "حساس به IPv6 (الگوی www.chess.com / chess.com)",
    "dev_infra": "مخازن کد و پکیج‌منیجرها (کم‌ریسک)",
    "cf_saas": "دامنه‌های فنی و SaaS کلادفلر",
    "academic_std": "علمی، دانشگاهی و استانداردها (پاک‌ترین)",
    "hardware_net": "سخت‌افزار، شبکه و سرور (کم‌حاشیه)",
    "cdn_general": "CDN و وب عمومی کم‌حاشیه",
}


def _build_sni_catalog() -> tuple[dict[str, str], ...]:
    raw_groups: tuple[tuple[str, str, tuple[str, ...]], ...] = (
        (
            "official",
            "دامنه رسمی کلادفلر / WARP",
            (
                AETHER_DEFAULT_MASQUE_SNI,
                AETHER_LEGACY_MASQUE_SNI,
                "speed.cloudflare.com",
                "one.one.one.one",
                "developers.cloudflare.com",
                "radar.cloudflare.com",
                "cdnjs.cloudflare.com",
            ),
        ),
        (
            "ipv6_sensitive",
            "دامنه حساس IPv4/IPv6 (برخی فقط با IPv6 وصل می‌شوند)",
            (
                "www.chess.com",
                "chess.com",
                "lichess.org",
                "www.windy.com",
                "www.timeanddate.com",
                "www.accuweather.com",
                "www.flightradar24.com",
                "www.xe.com",
                "www.goodreads.com",
                "www.wolframalpha.com",
                "www.overleaf.com",
                "www.deepl.com",
                "www.khanacademy.org",
                "www.brilliant.org",
                "www.edx.org",
                "www.duolingo.com",
            ),
        ),
        (
            "dev_infra",
            "زیرساخت توسعه‌دهندگان و مخزن پکیج (احتمال فیلتر بسیار کم)",
            (
                "crates.io",
                "docs.rs",
                "pypi.org",
                "files.pythonhosted.org",
                "pkg.go.dev",
                "rubygems.org",
                "packagist.org",
                "hex.pm",
                "www.nuget.org",
                "deno.land",
                "bun.sh",
                "ziglang.org",
                "www.rust-lang.org",
                "www.python.org",
                "cmake.org",
                "www.gnu.org",
                "www.kernel.org",
                "archlinux.org",
                "alpinelinux.org",
                "nixos.org",
                "fedoraproject.org",
                "www.debian.org",
                "www.ubuntu.com",
            ),
        ),
        (
            "cf_saas",
            "سرویس فنی/SaaS کمترشناخته‌شده روی لبه کلادفلر",
            (
                "www.hashicorp.com",
                "www.terraform.io",
                "www.elastic.co",
                "grafana.com",
                "www.mongodb.com",
                "supabase.com",
                "www.postman.com",
                "www.jetbrains.com",
                "www.atlassian.com",
                "bitbucket.org",
                "circleci.com",
                "www.sonarsource.com",
                "snyk.io",
                "newrelic.com",
                "www.pagerduty.com",
                "www.datadoghq.com",
                "sentry.io",
                "www.twilio.com",
                "postmarkapp.com",
                "auth0.com",
                "www.okta.com",
                "www.kaggle.com",
                "www.npmjs.com",
            ),
        ),
        (
            "academic_std",
            "دامنه علمی، دانشگاهی یا استاندارد اینترنتی (پاک‌ترین SNI)",
            (
                "arxiv.org",
                "www.ieee.org",
                "www.acm.org",
                "link.springer.com",
                "www.sciencedirect.com",
                "www.nature.com",
                "www.mit.edu",
                "www.stanford.edu",
                "ethz.ch",
                "home.cern",
                "www.w3.org",
                "www.ietf.org",
                "www.iana.org",
                "www.ripe.net",
                "www.unicode.org",
                "www.iso.org",
                "orcid.org",
                "www.zotero.org",
                "www.semanticscholar.org",
                "scholar.google.com",
            ),
        ),
        (
            "hardware_net",
            "دامنه سخت‌افزار، شبکه و سرور سازمانی (ریسک فیلتر ناچیز)",
            (
                "www.mikrotik.com",
                "www.ui.com",
                "www.synology.com",
                "www.cisco.com",
                "www.juniper.net",
                "www.intel.com",
                "www.amd.com",
                "www.nvidia.com",
                "www.qualcomm.com",
                "www.arm.com",
                "www.asus.com",
                "www.lenovo.com",
                "www.dell.com",
                "www.hp.com",
                "www.logitech.com",
                "www.redhat.com",
                "www.suse.com",
                "canonical.com",
                "www.siemens.com",
                "www.bosch.com",
                "www.sap.com",
                "www.hetzner.com",
                "www.ovhcloud.com",
            ),
        ),
        (
            "cdn_general",
            "CDN و سرویس وب کم‌حاشیه مناسب تست چند-SNI",
            (
                "cdn.jsdelivr.net",
                "unpkg.com",
                "www.shopify.com",
                "www.canva.com",
                "www.figma.com",
                "www.notion.so",
                "www.udemy.com",
                "www.coursera.org",
                "www.digitalocean.com",
                "www.linode.com",
                "www.vultr.com",
                "render.com",
                "fly.io",
                "www.netlify.com",
                "vercel.com",
                "www.zoho.com",
                "unsplash.com",
                "www.pexels.com",
            ),
        ),
    )
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for grp, hint, doms in raw_groups:
        for d in doms:
            dl = d.strip().lower()
            if dl and dl not in seen and is_valid_domain_name(dl):
                seen.add(dl)
                rows.append({"sni": dl, "group": grp, "hint_fa": hint})
    return tuple(rows)


DEFAULT_MASQUE_SNI_CATALOG: tuple[dict[str, str], ...] = _build_sni_catalog()

# ۱۱ پروفایل جامع اثرانگشت BoringSSL TLS و ECH (پوشش ۱۰۰٪ تمام ۱۶ فلگ TLS از جمله ECH-DoH، tls-ciphers و tls-sigalgs)
AETHER_TLS_PROFILES: dict[str, dict[str, Any]] = {
    "default": {"label": "TLS:Default", "fields": {}},
    "chrome_modern": {
        "label": "TLS:Chrome-Modern(ALPS+Brotli+Pad6000)",
        "fields": {
            "tls_alps": "new",
            "tls_cert_compression": "brotli",
            "enable_grease_sigalgs": True,
            "tls_trust_anchors": "11129.9.1",
            "tls_server_padding": 6000,
        },
    },
    "ech_grease": {
        "label": "TLS:ECH-GREASE+ALPS",
        "fields": {"enable_ech_grease": True, "tls_alps": "new", "tls_cert_compression": "brotli"},
    },
    "ech_auto": {
        "label": "TLS:ECH-Auto-UDP(1.1.1.1)",
        "fields": {"ech_mode": "auto", "ech_dns": "udp://1.1.1.1", "ech_domain": "cloudflare-ech.com"},
    },
    "ech_auto_doh": {
        "label": "TLS:ECH-Auto-DoH(https://1.1.1.1/dns-query)",
        "fields": {
            "ech_mode": "auto",
            "ech_dns": "https://1.1.1.1/dns-query",
            "ech_domain": "cloudflare-ech.com",
        },
    },
    "firefox_fixed": {
        "label": "TLS:Firefox-FixedOrder(X25519)",
        "fields": {
            "tls_groups": "X25519:P-256:P-384",
            "tls_cert_compression": "zlib:brotli:zstd",
            "disable_extension_permutation": True,
        },
    },
    "minimal_stealth": {
        "label": "TLS:Minimal-NoGREASE-NoOCSP-NoSCT",
        "fields": {
            "disable_grease": True,
            "disable_ocsp_stapling": True,
            "disable_sct": True,
            "disable_session_ticket": True,
        },
    },
    "alps_old_x25519": {
        "label": "TLS:ALPS-Old+KeyShare-X25519",
        "fields": {
            "tls_alps": "old",
            "tls_groups": "X25519:P-256",
            "tls_key_shares": "X25519",
        },
    },
    "tls13_chacha": {
        "label": "TLS:ChaCha20-Priority",
        "fields": {
            "tls13_ciphers": "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384",
            "tls_groups": "P-256:X25519:P-384",
            "tls_alps": "new",
        },
    },
    "chrome_ciphers_sigalgs": {
        "label": "TLS:Chrome-TLS12Ciphers+SigAlgs",
        "fields": {
            "tls_ciphers": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
            "tls_sigalgs": "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384",
            "tls_alps": "new",
            "tls_cert_compression": "brotli",
            "enable_grease_sigalgs": True,
        },
    },
    "safari_ciphers_sigalgs": {
        "label": "TLS:Safari-TLS12Ciphers+SigAlgs",
        "fields": {
            "tls_ciphers": "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
            "tls_sigalgs": "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ecdsa_secp384r1_sha384:rsa_pkcs1_sha256",
            "tls_groups": "X25519:P-256:P-384",
        },
    },
}

_FRAGMENT_PRESET_MAP: dict[str, tuple[bool, str | None, str | None, str]] = {
    "off": (False, None, None, "No-Frag"),
    "8-16/2-10": (True, "8-16", "2-10", "Frag(8-16/2-10ms)"),
    "4-10/1-5": (True, "4-10", "1-5", "Frag(4-10/1-5ms)"),
    "8-24/5-15": (True, "8-24", "5-15", "Frag(8-24/5-15ms)"),
    "20-40/5-15": (True, "20-40", "5-15", "Frag(20-40/5-15ms)"),
}


def get_aether_matrix_catalog(settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """برگرداندن کاتالوگ ۱۰۰٪ کامل پروتکل‌ها، گیت‌وی‌ها، ۷ پورت MASQUE، ابعاد ضد فیلترینگ و ۱۳۰+ دامنه SNI."""
    group_counts: dict[str, int] = defaultdict(int)
    for row in DEFAULT_MASQUE_SNI_CATALOG:
        group_counts[row["group"]] += 1
    return {
        "protocols": list(AETHER_PROTOCOL_CATALOG),
        "sni_catalog": list(DEFAULT_MASQUE_SNI_CATALOG),
        "sni_total": len(DEFAULT_MASQUE_SNI_CATALOG),
        "sni_groups": [
            {"id": gid, "label_fa": lbl, "count": group_counts.get(gid, 0)}
            for gid, lbl in SNI_GROUP_LABELS_FA.items()
        ],
        "tls_profiles": [{"id": k, "label": v["label"]} for k, v in AETHER_TLS_PROFILES.items()],
        "fragment_presets": [
            {"id": fid, "label": tup[3]} for fid, tup in _FRAGMENT_PRESET_MAP.items()
        ],
        "nat64_options": list(DEFAULT_NAT64_OPTIONS),
        "masque_gateways_v4": list(DEFAULT_MASQUE_GATEWAYS_V4),
        "masque_gateways_v6": list(DEFAULT_MASQUE_GATEWAYS_V6),
        "masque_h2_scan_cidrs_v4": list(DEFAULT_MASQUE_H2_SCAN_CIDRS_V4),
        "masque_h2_scan_cidrs_v6": list(DEFAULT_MASQUE_H2_SCAN_CIDRS_V6),
        "wg_gateways_v4": list(DEFAULT_WG_GATEWAYS_V4),
        "wg_gateways_v6": list(DEFAULT_WG_GATEWAYS_V6),
        "masque_all_ports": list(DEFAULT_MASQUE_ALL_PORTS),
        "masque_non443_ports": list(DEFAULT_MASQUE_NON443_PORTS),
        "wg_alt_ports": list(DEFAULT_WG_ALT_PORTS),
        "ip_families": [
            {"id": "v4", "label_fa": "IPv4 (-4)"},
            {"id": "v6", "label_fa": "IPv6 (-6)"},
            {"id": "dual", "label_fa": "دوپشته (--dual)"},
        ],
        "presets": [
            {
                "id": "omni_all",
                "label_fa": "🌐 جایگشت جامع همه‌جانبه ۷موجی (همه روش‌ها، گیت‌وی‌ها، پورت‌ها، Openerها، SNIها، TLS و زنجیره‌ها)",
                "desc_fa": "ضدتغییر فایروال اپراتورها: در موج ۱ همه روش‌ها را درهم‌آمیخته تست می‌کند تا سریع‌ترین راه باز هر اپراتور کشف شود، سپس در موج‌های ۲ تا ۷ تمام گیت‌وی‌های IPv4/IPv6 × ۷ پورت × ۴ Opener × ۱۳۰+ SNI × ۱۱ پروفایل TLS × NAT64 × Psiphon/Tor را می‌پیماید",
            },
            {
                "id": "smart",
                "label_fa": "هوشمند جامع (همه پروتکل‌ها + کشف MASQUE SNI در IPv4/IPv6)",
                "desc_fa": "تست WireGuard، MASQUE H3/H2 (+ Opener/Fragment/11 BoringSSL/ECH-DoH)، Gool (+ NAT64 کشوری)، Gool Classic، MIM + بررسی SNIهای کم‌ریسک و www.chess.com روی IPv4 و IPv6",
            },
            {
                "id": "sni_ipv4_ipv6",
                "label_fa": "کشف عمیق ۱۳۰+ دامنه MASQUE SNI (مقایسه IPv4 در برابر IPv6)",
                "desc_fa": "بررسی گسترده دامنه‌های کمترشناخته‌شده (علمی، مخازن کد، سخت‌افزار، SaaS، www.chess.com و...) روی -4 و -6 برای کشف دامنه‌های فقط-IPv6 یا دوپشته",
            },
            {
                "id": "wg_deep",
                "label_fa": "تست کامل WireGuard و Gool Classic (همه تنظیمات)",
                "desc_fa": "تمام جایگشت‌های WireGuard و Gool Classic شامل noize (off/light/balanced/aggressive) × IPv4/IPv6/Dual × keepalive (5/15/25) × پورت‌های جایگزین",
            },
            {
                "id": "tls_deep",
                "label_fa": "آزمایشگاه عمیق ۱۱ پروفایل BoringSSL، ECH-DoH، Fragment و Opener",
                "desc_fa": "تست تمام ۱۱ پروفایل اثرانگشت BoringSSL/ECH (از جمله ECH-DoH، tls-ciphers و tls-sigalgs) × ۵ بازه Fragment × همه Openerهای HTTP/3 و --no-quic-v2",
            },
            {
                "id": "ports_and_chains",
                "label_fa": "همه گیت‌وی‌ها و ۷ پورت MASQUE + NAT64 کشوری + زنجیره‌های Psiphon / Tor",
                "desc_fa": "آزمون اختصاصی همه گیت‌وی‌های IPv4/IPv6 × ۷ پورت (443/8095/1701/4500/4443/8443/500)، گیت‌وی‌های NAT64 کشوری (NL/GB/FI/US)، Psiphon-Reverse (cdn/direct) و Tor-Reverse (snowflake/obfs4)",
            },
            {
                "id": "full_cartesian",
                "label_fa": "جایگشت کامل دکارتی (Exhaustive All Permutations)",
                "desc_fa": "ضرب دکارتی کامل همه پروتکل‌ها، گیت‌وی‌ها، پورت‌ها، noize، Opener، Fragment، ۱۱ پروفایل TLS، NAT64 کشوری، IPv4/IPv6 و SNIهای انتخاب‌شده تا سقف max_variants (تا ۵۰۰۰)",
            },
        ],
        "core_control": resolve_obfs_core_control(settings),
    }


# =============================================================================
# 2. تخصیص‌دهنده پورت ضدتداخل برای هسته‌های موازی + مدل‌های داده و مولد جایگشت جامع
# =============================================================================

class _MatrixPortAllocator:
    """تخصیص‌دهنده امن پورت محلی بدون تداخل بین چندین هسته موازی Aether."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._in_use: set[int] = set()

    def acquire(self) -> int:
        with self._lock:
            for _ in range(64):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(("127.0.0.1", 0))
                    p = int(s.getsockname()[1])
                if p not in self._in_use:
                    self._in_use.add(p)
                    return p
            raise RuntimeError("No free local TCP port available for Aether worker")

    def release(self, port: int) -> None:
        with self._lock:
            self._in_use.discard(int(port))


@dataclass(slots=True)
class AetherMatrixVariant:
    variant_id: str
    protocol_group: str          # masque_h3 | masque_h2 | wg | gool | gool-classic | mim
    protocol: str                # masque | wg | gool | gool-classic | mim
    masque_carrier: str          # h3 | h2 | ""
    ip_family: str               # v4 | v6 | dual
    noize: str                   # firewall | gfw | balanced | aggressive | light | off
    masque_sni: str = ""
    opener: str = "auto"         # auto | stun | quic-v2 | off
    quic_v2: bool = True         # False -> --no-quic-v2
    fragment: bool = False
    fragment_size: str | None = None
    fragment_delay: str | None = None
    tls_profile: str = "default"
    keepalive: int = 5
    nat64: str = "auto"          # auto | off | NL | GB | FI | US | <prefix>
    handshake_via: str = ""      # --handshake-via (e.g. DE or socks5://...)
    psiphon_chain: str = ""      # "" | psiphon | psiphon-reverse | psiphon-only
    psiphon_mode: str = ""       # "" | cdn | direct
    tor_chain: str = ""          # "" | tor | tor-reverse | tor-only
    tor_pt: str = ""             # "" | obfs4 | snowflake
    tor_bridge: str = ""         # --tor-bridge
    peer: str = ""               # --peer ip:port (گیت‌وی و پورت مشخص)
    h2_peer: str = ""            # --h2-peer ip:port (گیت‌وی و پورت در HTTP/2)
    target_port: int | None = None
    no_profile_retry: bool = False
    no_data_check: bool = False
    perf: str = "auto"
    scan_mode: str = "turbo"
    wave: int = 1
    label: str = ""
    tags: list[str] = field(default_factory=list)

    def to_aether_config(
        self,
        *,
        bind_socks: str,
        config_path: str = "output/aether/aether.toml",
        peer_override: str = "",
        exit_loc: str = "",
    ) -> AetherConfig:
        tls_spec = AETHER_TLS_PROFILES.get(self.tls_profile, AETHER_TLS_PROFILES["default"])["fields"]
        eff_peer = self.peer or peer_override
        eff_h2_peer = self.h2_peer if (self.masque_carrier == "h2" and self.h2_peer) else ""
        kw: dict[str, Any] = {
            "protocol": self.protocol,
            "masque_carrier": self.masque_carrier or "h3",
            "masque_sni": self.masque_sni or AETHER_DEFAULT_MASQUE_SNI,
            "quic_v2": bool(self.quic_v2 and self.opener != "off"),
            "opener": self.opener if self.masque_carrier == "h3" else "auto",
            "nat64": self.nat64 if self.protocol == "gool" else "auto",
            "fragment": bool(self.fragment),
            "fragment_size": self.fragment_size,
            "fragment_delay": self.fragment_delay,
            "noize": self.noize,
            "scan_mode": self.scan_mode,
            "ip_family": self.ip_family,
            "bind_socks": bind_socks,
            "http_proxy": "",
            "peer": eff_peer,
            "h2_peer": eff_h2_peer,
            "keepalive": int(self.keepalive),
            "perf": self.perf,
            "quick_reconnect": False,
            "no_data_check": bool(self.no_data_check),
            "no_profile_retry": bool(self.no_profile_retry),
            "handshake_via": self.handshake_via,
            "psiphon_chain": self.psiphon_chain,
            "psiphon_mode": self.psiphon_mode,
            "tor_chain": self.tor_chain,
            "tor_pt": self.tor_pt,
            "tor_bridge": self.tor_bridge,
            "config_path": config_path,
            "exit_loc": exit_loc,
            "enable_stats": False,
        }
        kw.update(tls_spec)
        return AetherConfig(**kw)

    def to_apply_settings(self) -> dict[str, Any]:
        """دیکشنری کامل و آماده ذخیره در web_settings.json برای اعمال یک‌کلیکه جایگشت برنده روی Aether."""
        tls_spec = AETHER_TLS_PROFILES.get(self.tls_profile, AETHER_TLS_PROFILES["default"])["fields"]
        out: dict[str, Any] = {
            "aether_protocol": self.protocol,
            "aether_masque_carrier": self.masque_carrier or "h3",
            "aether_ip_family": self.ip_family,
            "aether_noize": self.noize,
            "aether_fragment": bool(self.fragment),
            "aether_fragment_size": self.fragment_size or "",
            "aether_fragment_delay": self.fragment_delay or "",
            "aether_opener": self.opener if self.masque_carrier == "h3" else "auto",
            "aether_quic_v2": bool(self.quic_v2 and self.opener != "off"),
            "aether_nat64": self.nat64 if self.protocol == "gool" else "auto",
            "aether_keepalive": int(self.keepalive),
            "aether_perf": self.perf,
            "aether_no_profile_retry": bool(self.no_profile_retry),
            "aether_no_data_check": bool(self.no_data_check),
            "aether_handshake_via": self.handshake_via,
            "aether_psiphon_chain": self.psiphon_chain,
            "aether_psiphon_mode": self.psiphon_mode,
            "aether_tor_chain": self.tor_chain,
            "aether_tor_pt": self.tor_pt,
            "aether_tor_bridge": self.tor_bridge,
            "aether_peer": self.peer,
            "aether_h2_peer": self.h2_peer,
            # ریست فیلدهای TLS پیش از اعمال پروفایل جدید
            "aether_ech_mode": "off",
            "aether_ech_dns": "",
            "aether_ech_domain": "",
            "aether_tls_groups": "",
            "aether_tls_key_shares": "",
            "aether_tls_ciphers": "",
            "aether_tls13_ciphers": "",
            "aether_tls_sigalgs": "",
            "aether_tls_alps": "",
            "aether_tls_cert_compression": "",
            "aether_tls_trust_anchors": "",
            "aether_tls_server_padding": "",
            "aether_disable_grease": False,
            "aether_enable_grease_sigalgs": False,
            "aether_enable_ech_grease": False,
            "aether_disable_extension_permutation": False,
            "aether_disable_ocsp_stapling": False,
            "aether_disable_sct": False,
            "aether_disable_session_ticket": False,
        }
        if self.masque_sni:
            out["aether_masque_sni"] = self.masque_sni
        for k, v in tls_spec.items():
            out[f"aether_{k}"] = v
        return out

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AetherMatrixResult:
    variant_id: str
    protocol_group: str
    protocol: str
    masque_carrier: str
    ip_family: str
    noize: str
    masque_sni: str
    opener: str
    quic_v2: bool
    fragment: bool
    fragment_size: str | None
    fragment_delay: str | None
    tls_profile: str
    keepalive: int
    nat64: str
    handshake_via: str
    psiphon_chain: str
    tor_chain: str = ""
    tor_pt: str = ""
    peer: str = ""
    target_port: int | None = None
    wave: int = 1
    label: str = ""
    tags: list[str] = field(default_factory=list)
    connected: bool = False
    status: str = "failed"       # connected | bind_only_no_data | startup_timeout | process_exited | error
    error: str = ""
    ping_median_ms: float | None = None
    ping_min_ms: float | None = None
    jitter_ms: float | None = None
    rounds_passed: int = 0
    rounds_total: int = 0
    stability_pct: float = 0.0
    startup_sec: float = 0.0
    elapsed_sec: float = 0.0
    exit_ip: str = ""
    country_code: str = ""
    colo: str = ""
    score: float = 0.0
    rank: int = 0
    badges: list[str] = field(default_factory=list)
    cli_command: str = ""
    apply_settings: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_sni_list(
    raw_snis: list[str] | tuple[str, ...] | str | None,
    *,
    sni_groups: list[str] | tuple[str, ...] | None = None,
    default_limit: int = 24,
) -> list[str]:
    """استخراج و اعتبارسنجی فهرست دامنه‌های MASQUE SNI با قابلیت فیلتر گروه و پشتیبانی از چند-SNI."""
    items: list[str] = []
    if raw_snis is not None and (not isinstance(raw_snis, str) or raw_snis.strip()):
        if isinstance(raw_snis, str):
            for ln in raw_snis.replace("،", ",").splitlines():
                for tok in ln.split(","):
                    s = tok.strip().lower()
                    if s and not s.startswith("#"):
                        items.append(s)
        else:
            for tok in raw_snis:
                s = str(tok or "").strip().lower()
                if s:
                    items.append(s)
    else:
        wanted_grps = {str(g).strip().lower() for g in (sni_groups or ()) if str(g).strip()}
        if wanted_grps:
            items = [x["sni"] for x in DEFAULT_MASQUE_SNI_CATALOG if x["group"] in wanted_grps]
        else:
            by_g: dict[str, list[str]] = defaultdict(list)
            for row in DEFAULT_MASQUE_SNI_CATALOG:
                by_g[row["group"]].append(row["sni"])
            g_order = ["official", "ipv6_sensitive", "dev_infra", "academic_std", "cf_saas", "hardware_net", "cdn_general"]
            idx = 0
            while len(items) < default_limit:
                added_any = False
                for g in g_order:
                    arr = by_g.get(g) or []
                    if idx < len(arr):
                        items.append(arr[idx])
                        added_any = True
                        if len(items) >= default_limit:
                            break
                if not added_any:
                    break
                idx += 1

    out: list[str] = []
    seen: set[str] = set()
    for d in items:
        if "://" in d:
            d = d.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        d = d.strip().strip(".")
        if d and is_valid_masque_sni_spec(d) and d not in seen:
            seen.add(d)
            out.append(d)
    if not out:
        return [AETHER_DEFAULT_MASQUE_SNI, "www.chess.com", "chess.com", "crates.io", "arxiv.org"]
    return out


def _normalize_gateway_hosts(
    raw_hosts: list[str] | str | None,
    *,
    default_v4: tuple[str, ...],
    default_v6: tuple[str, ...],
) -> tuple[list[str], list[str]]:
    """تفکیک و استانداردسازی لیست گیت‌وی‌های IPv4 و IPv6 (مثلاً `162.159.198.2`, `[2606:4700:103::1]`)."""
    if raw_hosts is None or (isinstance(raw_hosts, str) and not raw_hosts.strip()):
        return list(default_v4), list(default_v6)
    tokens: list[str] = []
    if isinstance(raw_hosts, str):
        for ln in raw_hosts.replace("،", ",").splitlines():
            for tok in ln.split(","):
                t = tok.strip()
                if t and not t.startswith("#"):
                    tokens.append(t)
    else:
        for tok in raw_hosts:
            t = str(tok or "").strip()
            if t:
                tokens.append(t)

    v4_out: list[str] = []
    v6_out: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        hp = parse_host_port(tok)
        host = hp[0] if hp is not None else tok.strip("[]")
        if not host:
            continue
        if ":" in host:
            fmt = f"[{host}]"
            if fmt not in seen:
                seen.add(fmt)
                v6_out.append(fmt)
        else:
            if host not in seen:
                seen.add(host)
                v4_out.append(host)
    return v4_out or list(default_v4), v6_out or list(default_v6)


def _resolve_port_probe_host(proto_kind: str, ip_family: str, raw_host: str = "") -> str:
    """استخراج IP پایه برای ساخت `--peer ip:port` در تست پورت‌های غیر ۴۴۳."""
    cleaned = (raw_host or "").strip()
    if cleaned:
        hp = parse_host_port(cleaned)
        host = hp[0] if hp is not None else cleaned.strip("[]")
        if ":" in host and not host.startswith("["):
            return f"[{host}]"
        return host
    fam = "v6" if ip_family == "v6" else "v4"
    return _DEFAULT_PORT_PROBE_IP.get((proto_kind, fam), "162.159.198.2")


def _make_variant(
    *,
    protocol_group: str,
    protocol: str,
    masque_carrier: str,
    ip_family: str,
    noize: str,
    masque_sni: str = "",
    opener: str = "auto",
    quic_v2: bool = True,
    frag_id: str = "off",
    tls_profile: str = "default",
    keepalive: int = 5,
    nat64: str = "auto",
    handshake_via: str = "",
    psiphon_chain: str = "",
    psiphon_mode: str = "",
    tor_chain: str = "",
    tor_pt: str = "",
    tor_bridge: str = "",
    peer: str = "",
    h2_peer: str = "",
    target_port: int | None = None,
    no_profile_retry: bool = False,
    scan_mode: str = "turbo",
    wave: int = 1,
) -> AetherMatrixVariant:
    f_en, f_sz, f_dl, f_lbl = _FRAGMENT_PRESET_MAP.get(frag_id, (False, None, None, "No-Frag"))
    ip_tag = {"v4": "IPv4", "v6": "IPv6", "dual": "Dual"}.get(ip_family, ip_family)
    tags: list[str] = [protocol_group.upper(), ip_tag, f"noize:{noize}"]
    if peer:
        tags.append(f"peer:{peer}")
    elif target_port is not None:
        tags.append(f"port:{target_port}")
    if masque_carrier == "h3":
        if opener != "auto":
            tags.append(f"opener:{opener}")
        if not quic_v2:
            tags.append("no-quic-v2")
    if f_en:
        tags.append(f_lbl)
    if tls_profile != "default":
        tags.append(AETHER_TLS_PROFILES.get(tls_profile, {}).get("label", tls_profile))
    if protocol in {"wg", "gool-classic"} and keepalive != 5:
        tags.append(f"ka:{keepalive}s")
    if protocol == "gool" and nat64 != "auto":
        tags.append(f"nat64:{nat64}")
    if handshake_via:
        tags.append(f"hs-via:{handshake_via}")
    if psiphon_chain:
        tags.append(f"{psiphon_chain}:{psiphon_mode or 'auto'}")
    if tor_chain:
        tags.append(f"{tor_chain}:{tor_pt or 'auto'}")
    if masque_sni:
        tags.append(f"sni:{masque_sni}")

    sni_slug = masque_sni.replace(".", "_").replace(",", "_") if masque_sni else "nosni"
    frag_slug = frag_id.replace("/", "_").replace("-", "t")
    hv_slug = handshake_via.replace(":", "_").replace("/", "_") if handshake_via else "none"
    ps_slug = f"{psiphon_chain}_{psiphon_mode}" if psiphon_chain else "none"
    tr_slug = f"{tor_chain}_{tor_pt}" if tor_chain else "none"
    pt_slug = f"p{target_port}" if target_port is not None else "pauto"
    peer_slug = (
        peer.replace(".", "_").replace(":", "_").replace("[", "").replace("]", "")
        if peer
        else "auto"
    )
    vid = (
        f"{protocol_group}__{ip_family}__{peer_slug}__{pt_slug}__nz_{noize}__op_{opener}_q{int(quic_v2)}__fg_{frag_slug}"
        f"__tl_{tls_profile}__ka_{keepalive}__n64_{nat64}__hv_{hv_slug}__ps_{ps_slug}__tr_{tr_slug}__{sni_slug}"
    )
    return AetherMatrixVariant(
        variant_id=vid,
        protocol_group=protocol_group,
        protocol=protocol,
        masque_carrier=masque_carrier,
        ip_family=ip_family,
        noize=noize,
        masque_sni=masque_sni,
        opener=opener,
        quic_v2=bool(quic_v2),
        fragment=f_en,
        fragment_size=f_sz,
        fragment_delay=f_dl,
        tls_profile=tls_profile,
        keepalive=keepalive,
        nat64=nat64,
        handshake_via=handshake_via,
        psiphon_chain=psiphon_chain,
        psiphon_mode=psiphon_mode,
        tor_chain=tor_chain,
        tor_pt=tor_pt,
        tor_bridge=tor_bridge,
        peer=peer,
        h2_peer=h2_peer,
        target_port=target_port,
        no_profile_retry=no_profile_retry,
        scan_mode=scan_mode,
        wave=wave,
        label=" · ".join(tags),
        tags=tags,
    )


def _normalize_nat64_list(raw: list[str] | str | None) -> list[str]:
    if raw is None:
        return list(DEFAULT_NAT64_OPTIONS)
    toks = [t.strip() for t in (raw.replace("،", ",").split(",") if isinstance(raw, str) else raw) if str(t).strip()]
    out: list[str] = []
    seen: set[str] = set()
    for t in toks:
        v = str(t).strip()
        v = v.lower() if v.lower() in {"auto", "off"} else v.upper()
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out or list(DEFAULT_NAT64_OPTIONS)


def _normalize_ports_list(raw: list[int] | str | None, default_ports: tuple[int, ...]) -> list[int]:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return list(default_ports)
    items = raw.replace("،", ",").split(",") if isinstance(raw, str) else raw
    out: list[int] = []
    seen: set[int] = set()
    for x in items:
        try:
            p = int(str(x).strip())
            if 1 <= p <= 65535 and p not in seen:
                seen.add(p)
                out.append(p)
        except (TypeError, ValueError):
            pass
    return out or list(default_ports)



def _classify_cf_ip_block(ip_str: str) -> str:
    """برچسب خوانای بلاک رسمی کلادفلر برای هر IP کشف‌شده."""
    clean = ip_str.strip("[]")
    if clean.startswith("162.159.198.") or clean.startswith("2606:4700:103:"):
        return "MASQUE-Consumer(198/103)"
    if clean.startswith("162.159.199.") or clean.startswith("2606:4700:104:"):
        return "MASQUE-WARP+(199/104)"
    if clean.startswith("162.159.197.") or clean.startswith("2606:4700:102:"):
        return "MASQUE-ZeroTrust(197/102)"
    if clean.startswith("162.159.196."):
        return "MASQUE-Edge(196)"
    if clean.startswith("162.159.239.") or clean.startswith("2606:4700:105:"):
        return "MASQUE-FedRAMP(239/105)"
    if clean.startswith(("162.159.192.", "162.159.193.", "162.159.195.", "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.")) or clean.startswith(("2606:4700:100:", "2606:4700:d0:", "2606:4700:d1:")):
        return "WireGuard-WARP"
    return "Cloudflare-Custom"


def sample_masque_subnet_candidates(
    *,
    cidrs_v4: tuple[str, ...] = DEFAULT_MASQUE_H2_SCAN_CIDRS_V4,
    cidrs_v6: tuple[str, ...] = DEFAULT_MASQUE_H2_SCAN_CIDRS_V6,
    per_cidr_v4: int = 40,
    per_cidr_v6: int = 8,
    full_slash24: bool = False,
    include_classic: bool = True,
    seed: int | None = None,
) -> tuple[list[str], list[str]]:
    """
    تولید کاندیداهای IP جدید در کل ساب‌نت‌های رسمی MASQUE کلادفلر (فراتر از .1 و .2):
    - در حالت `full_slash24=True`: کل آی‌پی‌های .1 تا .254 هر `/24` (۱۲۷۰ IP در ۵ بلاک 198/199/197/196/239) تولید می‌شود.
    - در حالت سریع: ابتدا .1/.2 و سپس نمونه متوازن از کل `.3..254` هر `/24` + آدرس‌های متنوع در `/48`های IPv6 (`103/104/102/105`).
    """
    rng = random.Random(seed) if seed is not None else random.Random()
    v4_out: list[str] = []
    seen_v4: set[str] = set()
    if include_classic:
        for ip_s in DEFAULT_MASQUE_GATEWAYS_V4:
            if ip_s not in seen_v4:
                seen_v4.add(ip_s)
                v4_out.append(ip_s)

    for cidr in cidrs_v4:
        try:
            net = ipaddress.IPv4Network(cidr.strip(), strict=False)
        except ValueError:
            continue
        max_host = min(254, net.num_addresses - 2)
        if max_host < 1:
            continue
        if full_slash24:
            host_ids = list(range(1, max_host + 1))
        else:
            pool_ids = list(range(3, max_host + 1))
            k = min(len(pool_ids), max(4, int(per_cidr_v4)))
            host_ids = ([1, 2] if include_classic else []) + rng.sample(pool_ids, k)
        for hid in host_ids:
            ip_s = str(net.network_address + hid)
            if ip_s not in seen_v4:
                seen_v4.add(ip_s)
                v4_out.append(ip_s)

    v6_out: list[str] = []
    seen_v6: set[str] = set()
    if include_classic:
        for ip_s in DEFAULT_MASQUE_GATEWAYS_V6:
            if ip_s not in seen_v6:
                seen_v6.add(ip_s)
                v6_out.append(ip_s)

    for cidr in cidrs_v6:
        try:
            net6 = ipaddress.IPv6Network(cidr.strip(), strict=False)
        except ValueError:
            continue
        base_int = int(net6.network_address)
        # آدرس‌های ::1, ::2 و سپس نمونه‌های متنوع جدید درون /48
        offsets: list[int] = [1, 2] if include_classic else []
        for _ in range(max(2, int(per_cidr_v6))):
            # تولید آدرس‌های واقعی درون همان /48 (مثل 2606:4700:103::a29f:c6xx یا ::3..::fffe)
            if rng.random() < 0.5:
                off = rng.randint(3, 65534)
            else:
                off = (rng.randint(1, 0xFFFF) << 16) | rng.randint(1, 0xFFFF)
            offsets.append(off)
        for off in offsets:
            ip6_s = f"[{ipaddress.IPv6Address(base_int + off)}]"
            if ip6_s not in seen_v6:
                seen_v6.add(ip6_s)
                v6_out.append(ip6_s)

    return v4_out, v6_out


async def discover_responsive_cloudflare_gateways(
    *,
    sni: str = AETHER_DEFAULT_MASQUE_SNI,
    include_h2: bool = True,
    include_h3: bool = True,
    include_wg: bool = True,
    include_ipv6: bool = True,
    h2_ports: list[int] | tuple[int, ...] = (443, 8443, 4443, 8095),
    h3_ports: list[int] | tuple[int, ...] = (443, 8095, 1701, 4500, 4443, 8443, 500),
    wg_ports: list[int] | tuple[int, ...] = (2408, 500, 1701, 4500),
    per_cidr_v4: int = 40,
    per_cidr_v6: int = 8,
    full_slash24: bool = False,
    concurrency: int = 48,
    timeout_sec: float = 1.8,
    max_keep_per_group: int = 40,
    output_dir: Path | None = None,
    probe_fn: Callable[[str, int, str], Awaitable[AetherCleanIpResult]] | None = None,
    progress_callback: Callable[[int, int, int], None] | None = None,
) -> dict[str, Any]:
    """
    کشف فعال و زنده آی‌پی‌های جدید پاسخ‌گو در کل رنج‌های رسمی کلادفلر (فقط آی‌پی‌های پاسخ‌گو را برمی‌گرداند!):
    - MASQUE HTTP/2 (TCP+TLS ALPN h2): جاروب آی‌پی‌های جدید `.3..254` در هر ۵ بلاک `/24` (`198/199/197/196/239`)
      و بلاک‌های IPv6 (`103/104/102/105`) برای یافتن آی‌پی‌های تازه و فیلترنشده.
    - MASQUE HTTP/3 (UDP STUN+QUICv2+QUICv1): بررسی کامل تمام `.1`/`.2`ها در هر ۴ بلاک IPv4 و IPv6 روی ۷ پورت رسمی.
    - WireGuard UDP: بررسی رنج‌های `162.159.192/193/195` و `188.114.96..99`.
    """
    t0 = time.perf_counter()
    eff_sni = (sni or AETHER_DEFAULT_MASQUE_SNI).strip() or AETHER_DEFAULT_MASQUE_SNI
    v4_cands, v6_cands = sample_masque_subnet_candidates(
        per_cidr_v4=per_cidr_v4,
        per_cidr_v6=per_cidr_v6,
        full_slash24=full_slash24,
        include_classic=True,
    )

    jobs: list[tuple[str, int, str, str]] = []  # (ip_raw, port, mode, ip_family)
    seen_jobs: set[tuple[str, int, str]] = set()

    def _q(ip_s: str, pt: int, mode: str, fam: str) -> None:
        raw_ip = ip_s.strip("[]")
        k = (raw_ip, int(pt), mode)
        if k not in seen_jobs:
            seen_jobs.add(k)
            jobs.append((raw_ip, int(pt), mode, fam))

    # 1) MASQUE H3: تمام .1/.2 های هر ۴ بلاک IPv4 و IPv6 روی پورت‌های انتخابی (با STUN+QUICv2)
    if include_h3:
        for gw in DEFAULT_MASQUE_GATEWAYS_V4:
            for pt in h3_ports:
                _q(gw, pt, "masque_h3", "v4")
        if include_ipv6:
            for gw6 in DEFAULT_MASQUE_GATEWAYS_V6:
                for pt in h3_ports[:4]:
                    _q(gw6, pt, "masque_h3", "v6")

    # 2) MASQUE H2: جاروب آی‌پی‌های جدید کل /24ها (پورت اول برای همه کاندیداها + پورت‌های غیر ۴۴۳ برای کاندیداهای کلیدی)
    if include_h2:
        p0 = int(h2_ports[0]) if h2_ports else 443
        for ip_s in v4_cands:
            _q(ip_s, p0, "masque_h2", "v4")
        for ip_s in v4_cands[:16]:
            for pt in h2_ports[1:]:
                _q(ip_s, pt, "masque_h2", "v4")
        if include_ipv6:
            for ip6_s in v6_cands:
                _q(ip6_s, p0, "masque_h2", "v6")

    # 3) WireGuard UDP: نمونه متنوع از 162.159.192/193/195 و 188.114.96..99
    if include_wg:
        rng_wg = random.Random()
        wg_p0 = int(wg_ports[0]) if wg_ports else 2408
        for cidr in AETHER_WG_IPV4_CIDRS:
            try:
                net = ipaddress.IPv4Network(cidr, strict=False)
            except ValueError:
                continue
            for hid in (1, 2, rng_wg.randint(3, 120), rng_wg.randint(121, 250)):
                _q(str(net.network_address + hid), wg_p0, "wg", "v4")
        for gw_w in DEFAULT_WG_GATEWAYS_V4[:2]:
            for pt in wg_ports[1:]:
                _q(gw_w, pt, "wg", "v4")

    total = len(jobs)
    sem = asyncio.Semaphore(max(4, min(128, int(concurrency))))
    ssl_ctx = _get_unverified_h2_ssl_ctx()
    done_cnt = 0
    alive_cnt = 0

    async def _run_job(raw_ip: str, pt: int, mode: str, fam: str) -> dict[str, Any] | None:
        nonlocal done_cnt, alive_cnt
        async with sem:
            try:
                if probe_fn is not None:
                    r = await probe_fn(raw_ip, pt, mode)
                elif mode == "masque_h2":
                    r = await _probe_masque_h2_endpoint(
                        raw_ip, pt, sni=eff_sni, timeout_sec=timeout_sec, rounds=1, ssl_ctx=ssl_ctx
                    )
                else:
                    r = await _probe_udp_aether_endpoint(
                        raw_ip, pt, mode=mode, quic_v2_opener=True, stun_opener=True, timeout_sec=min(1.5, timeout_sec), rounds=1
                    )
            except Exception:
                r = AetherCleanIpResult(
                    endpoint=f"{raw_ip}:{pt}", ip=raw_ip, port=pt, mode=mode,
                    reachable=False, latency_ms=9999.0, loss_pct=100.0, detail="probe_error",
                )
        done_cnt += 1
        if r.reachable:
            alive_cnt += 1
        if progress_callback is not None:
            try:
                progress_callback(done_cnt, total, alive_cnt)
            except Exception:
                pass
        if not r.reachable:
            return None
        host_fmt = f"[{raw_ip}]" if ":" in raw_ip else raw_ip
        return {
            "ip": raw_ip,
            "host": host_fmt,
            "port": int(pt),
            "endpoint": f"{host_fmt}:{pt}",
            "mode": mode,
            "ip_family": fam,
            "block": _classify_cf_ip_block(raw_ip),
            "is_new_ip": raw_ip not in CLASSIC_MASQUE_GATEWAY_IPS,
            "latency_ms": round(float(r.latency_ms), 1),
            "alpn": r.alpn or ("h2" if mode == "masque_h2" else ("h3" if mode == "masque_h3" else "wg")),
            "tls_ok": bool(r.tls_ok),
            "detail": r.detail,
        }

    raw_results = await asyncio.gather(*(_run_job(ip_r, p, m, f) for ip_r, p, m, f in jobs))
    responsive: list[dict[str, Any]] = [x for x in raw_results if x is not None]
    responsive.sort(key=lambda x: (0 if x["alpn"] == "h2" else 1, x["latency_ms"], x["ip"], x["port"]))

    def _unique_hosts(items: list[dict[str, Any]], cap_n: int) -> list[str]:
        out_h: list[str] = []
        seen_h: set[str] = set()
        for it in items:
            if it["host"] not in seen_h:
                seen_h.add(it["host"])
                out_h.append(it["host"])
                if len(out_h) >= cap_n:
                    break
        return out_h

    h2_v4_rows = [x for x in responsive if x["mode"] == "masque_h2" and x["ip_family"] == "v4"]
    h2_v6_rows = [x for x in responsive if x["mode"] == "masque_h2" and x["ip_family"] == "v6"]
    h3_v4_rows = [x for x in responsive if x["mode"] == "masque_h3" and x["ip_family"] == "v4"]
    h3_v6_rows = [x for x in responsive if x["mode"] == "masque_h3" and x["ip_family"] == "v6"]
    wg_v4_rows = [x for x in responsive if x["mode"] == "wg"]

    new_responsive = [x for x in responsive if x["is_new_ip"]]
    all_responsive_hosts = _unique_hosts(h3_v4_rows + h3_v6_rows + h2_v4_rows + h2_v6_rows, max_keep_per_group * 2)

    by_block: dict[str, int] = defaultdict(int)
    seen_ip_blk: set[str] = set()
    for it in responsive:
        if it["ip"] not in seen_ip_blk:
            seen_ip_blk.add(it["ip"])
            by_block[it["block"]] += 1

    summary: dict[str, Any] = {
        "ok": True,
        "scanned_at": utc_now_iso(),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "sni": eff_sni,
        "full_slash24": bool(full_slash24),
        "tested_probes": total,
        "responsive_count": len(responsive),
        "unique_responsive_ips": len(seen_ip_blk),
        "new_responsive_count": len({x["ip"] for x in new_responsive}),
        "by_block": dict(by_block),
        "h3_v4_hosts": _unique_hosts(h3_v4_rows, max_keep_per_group),
        "h3_v6_hosts": _unique_hosts(h3_v6_rows, max_keep_per_group),
        "h2_v4_hosts": _unique_hosts(h2_v4_rows, max_keep_per_group),
        "h2_v6_hosts": _unique_hosts(h2_v6_rows, max_keep_per_group),
        "wg_v4_hosts": _unique_hosts(wg_v4_rows, max_keep_per_group),
        "all_responsive_hosts": all_responsive_hosts,
        "responsive_endpoints": responsive[: max_keep_per_group * 4],
    }

    if output_dir is not None:
        try:
            m_dir = output_dir / "aether_matrix"
            m_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(m_dir / "discovered_cf_gateways.json", orjson.dumps(summary, option=orjson.OPT_INDENT_2), fsync=False)
            txt_lines = [
                f"{it['endpoint']}  # {it['mode']} | {it['block']} | {it['latency_ms']}ms | ALPN={it['alpn']}" + (" | NEW" if it["is_new_ip"] else "")
                for it in responsive
            ]
            atomic_write_bytes(m_dir / "discovered_cf_gateways.txt", ("\n".join(txt_lines) + ("\n" if txt_lines else "")).encode("utf-8"), fsync=False)
        except Exception as exp_exc:
            _LOG.warning("Failed saving discovered_cf_gateways: %s", exp_exc)

    return summary


def _interleave_buckets(buckets: list[list[AetherMatrixVariant]]) -> list[AetherMatrixVariant]:
    """درهم‌آمیزی نوبتی (Round-Robin) چند دسته جایگشت تا همه خانواده‌های پروتکل به سرعت و هم‌زمان تست شوند."""
    out: list[AetherMatrixVariant] = []
    idx = 0
    while True:
        added = False
        for b in buckets:
            if idx < len(b):
                out.append(b[idx])
                added = True
        if not added:
            break
        idx += 1
    return out


def generate_aether_permutations(
    *,
    preset: str = "omni_all",
    protocols: list[str] | tuple[str, ...] | None = None,
    ip_families: list[str] | tuple[str, ...] | None = None,
    snis: list[str] | tuple[str, ...] | str | None = None,
    sni_groups: list[str] | tuple[str, ...] | None = None,
    wg_noizes: list[str] | None = None,
    masque_noizes: list[str] | None = None,
    openers: list[str] | None = None,
    fragments: list[str] | None = None,
    tls_profiles: list[str] | None = None,
    keepalives: list[int] | None = None,
    nat64_options: list[str] | str | None = None,
    handshake_via: str = "",
    include_handshake_migration: bool = True,
    include_psiphon_reverse: bool = False,
    include_tor_reverse: bool = False,
    tor_bridge: str = "",
    include_non443_ports: bool = False,
    non443_ports: list[int] | str | None = None,
    masque_ports: list[int] | str | None = None,
    gateway_ips: list[str] | str | None = None,
    h2_gateway_ips: list[str] | str | None = None,
    port_probe_ip: str = "",
    scan_mode: str = "turbo",
    max_variants: int = 240,
) -> list[AetherMatrixVariant]:
    """
    مولد ۱۰۰٪ جامع و مستقل از اپراتور برای همه جایگشت‌های ضد فیلترینگ CluvexStudio/Aether:
    - پریست پیش‌فرض `omni_all`: ۷ موج درهم‌آمیخته که در موج اول تمام خانواده‌های روش‌ها (H3+STUN/Auto/QUICv2،
      H2+IPv6/IPv4+SNI/Fragment، WireGuard، Gool، Gool-Classic، MIM) را پوشش می‌دهد و سپس به‌صورت
      سیستماتیک همه گیت‌وی‌های IPv4/IPv6 × ۷ پورت × ۱۳۰+ SNI × ۱۱ پروفایل TLS/ECH-DoH × NAT64 ×
      Handshake-Migration × Psiphon/Tor-Reverse را می‌پیماید تا در صورت بسته شدن هر روش، روش جایگزین کشف شود.
    """
    eff_preset = (preset or "omni_all").strip().lower()
    if eff_preset not in VALID_MATRIX_PRESETS:
        eff_preset = "omni_all"
    cap = max(1, min(5000, int(max_variants or 240)))
    eff_scan = scan_mode if scan_mode in {"turbo", "balanced", "thorough", "stealth", "ironclad"} else "turbo"

    if protocols is None:
        if eff_preset in {"sni_ipv4_ipv6", "tls_deep"}:
            eff_protos = ["masque_h2", "masque_h3"]
        elif eff_preset == "wg_deep":
            eff_protos = ["wg", "gool-classic"]
        elif eff_preset == "ports_and_chains":
            eff_protos = ["masque_h3", "masque_h2", "wg", "gool", "mim"]
        else:
            eff_protos = ["masque_h3", "masque_h2", "wg", "gool", "gool-classic", "mim"]
    else:
        valid_p = {p["id"] for p in AETHER_PROTOCOL_CATALOG}
        eff_protos = [p for p in protocols if p in valid_p] or ["masque_h3", "masque_h2", "wg"]

    if ip_families is None:
        eff_ips = ["v4", "v6", "dual"] if eff_preset in {"wg_deep", "omni_all", "full_cartesian"} else ["v4", "v6"]
    else:
        eff_ips = [x for x in ip_families if x in {"v4", "v6", "dual"}] or ["v4", "v6"]

    def_sni_lim = (
        len(DEFAULT_MASQUE_SNI_CATALOG)
        if eff_preset in {"sni_ipv4_ipv6", "omni_all", "full_cartesian"}
        else (16 if eff_preset == "smart" else 12)
    )
    eff_snis = parse_sni_list(snis, sni_groups=sni_groups, default_limit=def_sni_lim)
    primary_sni = next((s for s in (AETHER_DEFAULT_MASQUE_SNI, AETHER_LEGACY_MASQUE_SNI) if s in eff_snis), eff_snis[0])
    chess_sni = next((s for s in eff_snis if s in {"www.chess.com", "chess.com"}), eff_snis[min(1, len(eff_snis) - 1)])

    eff_wg_nz = [x for x in (wg_noizes or ["balanced", "aggressive", "light", "off"]) if x in {"balanced", "aggressive", "light", "off"}] or ["balanced", "aggressive", "light", "off"]
    eff_mq_nz = [x for x in (masque_noizes or ["firewall", "gfw", "off"]) if x in {"firewall", "gfw", "off"}] or ["firewall", "gfw", "off"]
    eff_openers = [x for x in (openers or ["stun", "auto", "quic-v2", "off"]) if x in {"auto", "stun", "quic-v2", "off"}] or ["stun", "auto", "quic-v2", "off"]
    eff_frags = [x for x in (fragments or list(_FRAGMENT_PRESET_MAP.keys())) if x in _FRAGMENT_PRESET_MAP] or ["off", "8-16/2-10"]
    eff_tls = [x for x in (tls_profiles or list(AETHER_TLS_PROFILES.keys())) if x in AETHER_TLS_PROFILES] or ["default"]
    eff_kas = [max(1, min(300, int(k))) for k in (keepalives or ([5, 15, 25] if eff_preset in {"wg_deep", "full_cartesian", "omni_all"} else [5, 25]))] or [5]
    eff_nat64 = _normalize_nat64_list(nat64_options)
    eff_all_mq_ports = _normalize_ports_list(masque_ports or non443_ports, DEFAULT_MASQUE_ALL_PORTS)
    eff_non443_ports = _normalize_ports_list(non443_ports, DEFAULT_MASQUE_NON443_PORTS)
    eff_wg_ports = _normalize_ports_list(non443_ports, DEFAULT_WG_ALT_PORTS)

    gw_src = gateway_ips if (gateway_ips is not None and (not isinstance(gateway_ips, str) or gateway_ips.strip())) else (port_probe_ip or None)
    mq_gws_v4, mq_gws_v6 = _normalize_gateway_hosts(gw_src, default_v4=DEFAULT_MASQUE_GATEWAYS_V4, default_v6=DEFAULT_MASQUE_GATEWAYS_V6)
    if h2_gateway_ips is not None and (not isinstance(h2_gateway_ips, str) or h2_gateway_ips.strip()):
        h2_gws_v4, h2_gws_v6 = _normalize_gateway_hosts(h2_gateway_ips, default_v4=tuple(mq_gws_v4), default_v6=tuple(mq_gws_v6))
    else:
        h2_gws_v4, h2_gws_v6 = list(mq_gws_v4), list(mq_gws_v6)
    wg_gws_v4, wg_gws_v6 = _normalize_gateway_hosts(None, default_v4=DEFAULT_WG_GATEWAYS_V4, default_v6=DEFAULT_WG_GATEWAYS_V6)
    hv = (handshake_via or "").strip()
    tb = (tor_bridge or "").strip()

    variants: list[AetherMatrixVariant] = []
    seen: set[str] = set()

    def _add(v: AetherMatrixVariant) -> bool:
        if len(variants) >= cap:
            return False
        if v.variant_id in seen:
            return False
        seen.add(v.variant_id)
        variants.append(v)
        return True

    def _add_many(items: list[AetherMatrixVariant]) -> None:
        for v in items:
            if not _add(v) and len(variants) >= cap:
                break

    def _build_gateway_port_variants(wave_no: int, ports_to_use: list[int], *, all_openers: bool = False) -> list[AetherMatrixVariant]:
        buckets: list[list[AetherMatrixVariant]] = []
        op_list = eff_openers if all_openers else (["stun", "auto"] if "stun" in eff_openers else eff_openers[:2])
        if "masque_h3" in eff_protos:
            b_h3_v4: list[AetherMatrixVariant] = []
            b_h3_v6: list[AetherMatrixVariant] = []
            if "v4" in eff_ips or "dual" in eff_ips:
                for pt in ports_to_use:
                    for gw in mq_gws_v4:
                        for op in op_list:
                            b_h3_v4.append(_make_variant(
                                protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                                ip_family="v4", noize=eff_mq_nz[0], masque_sni=primary_sni,
                                opener=op, quic_v2=(op != "off"), peer=f"{gw}:{pt}", target_port=pt,
                                scan_mode=eff_scan, wave=wave_no,
                            ))
            if "v6" in eff_ips or "dual" in eff_ips:
                for pt in ports_to_use:
                    for gw in mq_gws_v6:
                        for op in op_list:
                            b_h3_v6.append(_make_variant(
                                protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                                ip_family="v6", noize=eff_mq_nz[0], masque_sni=primary_sni,
                                opener=op, quic_v2=(op != "off"), peer=f"{gw}:{pt}", target_port=pt,
                                scan_mode=eff_scan, wave=wave_no,
                            ))
            if b_h3_v4:
                buckets.append(b_h3_v4)
            if b_h3_v6:
                buckets.append(b_h3_v6)
        if "masque_h2" in eff_protos:
            b_h2_v6: list[AetherMatrixVariant] = []
            b_h2_v4: list[AetherMatrixVariant] = []
            if "v6" in eff_ips or "dual" in eff_ips:
                for pt in ports_to_use:
                    for gw in h2_gws_v6[:8]:
                        ep = f"{gw}:{pt}"
                        for s_use in dict.fromkeys((chess_sni, primary_sni)):
                            b_h2_v6.append(_make_variant(
                                protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                                ip_family="v6", noize=eff_mq_nz[0], masque_sni=s_use,
                                frag_id="8-16/2-10", peer=ep, h2_peer=ep, target_port=pt,
                                scan_mode=eff_scan, wave=wave_no,
                            ))
            if "v4" in eff_ips or "dual" in eff_ips:
                for pt in ports_to_use:
                    for gw in h2_gws_v4[:8]:
                        ep = f"{gw}:{pt}"
                        b_h2_v4.append(_make_variant(
                            protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                            ip_family="v4", noize=eff_mq_nz[0], masque_sni=primary_sni,
                            frag_id="8-16/2-10", peer=ep, h2_peer=ep, target_port=pt,
                            scan_mode=eff_scan, wave=wave_no,
                        ))
            if b_h2_v6:
                buckets.append(b_h2_v6)
            if b_h2_v4:
                buckets.append(b_h2_v4)
        if "wg" in eff_protos:
            b_wg: list[AetherMatrixVariant] = []
            if "v4" in eff_ips or "dual" in eff_ips:
                for pt in eff_wg_ports:
                    for gw in wg_gws_v4[:2]:
                        b_wg.append(_make_variant(
                            protocol_group="wg", protocol="wg", masque_carrier="",
                            ip_family="v4", noize=eff_wg_nz[0], keepalive=eff_kas[0],
                            peer=f"{gw}:{pt}", target_port=pt, no_profile_retry=True,
                            scan_mode=eff_scan, wave=wave_no,
                        ))
            if "v6" in eff_ips:
                for pt in eff_wg_ports[:4]:
                    b_wg.append(_make_variant(
                        protocol_group="wg", protocol="wg", masque_carrier="",
                        ip_family="v6", noize=eff_wg_nz[0], keepalive=eff_kas[0],
                        peer=f"{wg_gws_v6[0]}:{pt}", target_port=pt, no_profile_retry=True,
                        scan_mode=eff_scan, wave=wave_no,
                    ))
            if b_wg:
                buckets.append(b_wg)
        return _interleave_buckets(buckets)

    def _add_non443_variants(wave_no: int = 2) -> None:
        v4_or_first = "v4" if "v4" in eff_ips else eff_ips[0]
        if "masque_h3" in eff_protos:
            h_ip = _resolve_port_probe_host("masque", v4_or_first, port_probe_ip)
            for pt in eff_non443_ports:
                _add(_make_variant(
                    protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                    ip_family=v4_or_first, noize=eff_mq_nz[0], masque_sni=primary_sni,
                    opener="stun", quic_v2=True, peer=f"{h_ip}:{pt}", target_port=pt, scan_mode=eff_scan, wave=wave_no,
                ))
        if "masque_h2" in eff_protos:
            h_ip = _resolve_port_probe_host("masque", v4_or_first, port_probe_ip)
            for pt in eff_non443_ports:
                ep = f"{h_ip}:{pt}"
                _add(_make_variant(
                    protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                    ip_family=v4_or_first, noize=eff_mq_nz[0], masque_sni=primary_sni,
                    frag_id="8-16/2-10", peer=ep, h2_peer=ep, target_port=pt, scan_mode=eff_scan, wave=wave_no,
                ))
        if "wg" in eff_protos:
            w_ip = _resolve_port_probe_host("wg", v4_or_first, port_probe_ip)
            for pt in eff_wg_ports:
                _add(_make_variant(
                    protocol_group="wg", protocol="wg", masque_carrier="",
                    ip_family=v4_or_first, noize=eff_wg_nz[0], keepalive=eff_kas[0],
                    peer=f"{w_ip}:{pt}", target_port=pt, no_profile_retry=True, scan_mode=eff_scan, wave=wave_no,
                ))

    def _add_psiphon_variants(wave_no: int = 6) -> None:
        # مطابق مستندات Aether v2.4.0: --psiphon-reverse روی MASQUE/Gool/MIM کار می‌کند (WG/gool-classic رد می‌شود)
        for pmode in ("cdn", "direct"):
            _add(_make_variant(
                protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                ip_family="v4", noize="firewall", masque_sni=primary_sni, frag_id="8-16/2-10",
                psiphon_chain="psiphon-reverse", psiphon_mode=pmode, scan_mode=eff_scan, wave=wave_no,
            ))
            _add(_make_variant(
                protocol_group="gool", protocol="gool", masque_carrier="h2",
                ip_family="v4", noize="firewall", masque_sni=primary_sni, frag_id="8-16/2-10",
                psiphon_chain="psiphon-reverse", psiphon_mode=pmode, scan_mode=eff_scan, wave=wave_no,
            ))
            _add(_make_variant(
                protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                ip_family="v4", noize="off", masque_sni=primary_sni,
                psiphon_chain="psiphon-only", psiphon_mode=pmode, scan_mode=eff_scan, wave=wave_no,
            ))

    def _add_tor_variants(wave_no: int = 6) -> None:
        # مطابق مستندات Aether v2.4.0: --tor-reverse روی MASQUE و Gool over MASQUE کار می‌کند
        for pt_mode in ("snowflake", "obfs4"):
            _add(_make_variant(
                protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                ip_family="v4", noize="firewall", masque_sni=primary_sni, frag_id="8-16/2-10",
                tor_chain="tor-reverse", tor_pt=pt_mode, tor_bridge=tb, scan_mode=eff_scan, wave=wave_no,
            ))
            _add(_make_variant(
                protocol_group="gool", protocol="gool", masque_carrier="h2",
                ip_family="v4", noize="firewall", masque_sni=primary_sni, frag_id="8-16/2-10",
                tor_chain="tor-reverse", tor_pt=pt_mode, tor_bridge=tb, scan_mode=eff_scan, wave=wave_no,
            ))

    # =========================================================================
    # 0) پریست پرچم‌دار OMNI_ALL: جایگشت جامع ۷موجی درهم‌آمیخته (ضدتغییر فایروال اپراتورها)
    # =========================================================================
    if eff_preset == "omni_all":
        # --- Wave 1: برش متعامد و درهم‌آمیخته از تمام روش‌ها (در همان ثانیه‌های اول همه خانواده‌ها تست می‌شوند!) ---
        w1_buckets: list[list[AetherMatrixVariant]] = []

        if "masque_h3" in eff_protos:
            b_h3: list[AetherMatrixVariant] = []
            # اولویت موج ۱: STUN خودکار + سریع‌ترین گیت‌وی‌های صریح IPv4/IPv6 (--peer) + بقیه Openerها
            if "v4" in eff_ips:
                b_h3.append(_make_variant(
                    protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                    ip_family="v4", noize=eff_mq_nz[0], masque_sni=primary_sni,
                    opener=eff_openers[0], quic_v2=(eff_openers[0] != "off"), scan_mode=eff_scan, wave=1,
                ))
                for gw, pt in ((mq_gws_v4[0], 8095), (mq_gws_v4[0], 443), (mq_gws_v4[min(1, len(mq_gws_v4) - 1)], 8095), (mq_gws_v4[min(1, len(mq_gws_v4) - 1)], 1701)):
                    b_h3.append(_make_variant(
                        protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                        ip_family="v4", noize=eff_mq_nz[0], masque_sni=primary_sni,
                        opener="stun", quic_v2=True, peer=f"{gw}:{pt}", target_port=pt, scan_mode=eff_scan, wave=1,
                    ))
            if "v6" in eff_ips:
                b_h3.append(_make_variant(
                    protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                    ip_family="v6", noize=eff_mq_nz[0], masque_sni=primary_sni,
                    opener=eff_openers[0], quic_v2=(eff_openers[0] != "off"), scan_mode=eff_scan, wave=1,
                ))
                for gw in mq_gws_v6[:2]:
                    for pt in (443, 8095):
                        b_h3.append(_make_variant(
                            protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                            ip_family="v6", noize=eff_mq_nz[0], masque_sni=primary_sni,
                            opener="stun", quic_v2=True, peer=f"{gw}:{pt}", target_port=pt, scan_mode=eff_scan, wave=1,
                        ))
            for ipf in [x for x in ("v4", "v6", "dual") if x in eff_ips]:
                for op in eff_openers:
                    b_h3.append(_make_variant(
                        protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                        ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni,
                        opener=op, quic_v2=(op != "off"), scan_mode=eff_scan, wave=1,
                    ))
            w1_buckets.append(b_h3)

        if "masque_h2" in eff_protos:
            b_h2: list[AetherMatrixVariant] = []
            seed_snis = list(dict.fromkeys([chess_sni, primary_sni, *eff_snis[:6]]))[:6]
            for sni in seed_snis:
                for ipf in [x for x in ("v6", "v4") if x in eff_ips]:
                    b_h2.append(_make_variant(
                        protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                        ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni,
                        frag_id="8-16/2-10", scan_mode=eff_scan, wave=1,
                    ))
                    b_h2.append(_make_variant(
                        protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                        ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni,
                        frag_id="off", scan_mode=eff_scan, wave=1,
                    ))
            w1_buckets.append(b_h2)

        if "wg" in eff_protos:
            b_wg: list[AetherMatrixVariant] = []
            for ipf in eff_ips:
                for nz in eff_wg_nz:
                    b_wg.append(_make_variant(
                        protocol_group="wg", protocol="wg", masque_carrier="",
                        ip_family=ipf, noize=nz, keepalive=eff_kas[0], no_profile_retry=True,
                        scan_mode=eff_scan, wave=1,
                    ))
            w1_buckets.append(b_wg)

        if "gool" in eff_protos:
            b_gool: list[AetherMatrixVariant] = []
            for carrier in ("h3", "h2"):
                for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                    b_gool.append(_make_variant(
                        protocol_group="gool", protocol="gool", masque_carrier=carrier,
                        ip_family=ipf, noize="firewall", masque_sni=primary_sni,
                        opener=("stun" if carrier == "h3" else "auto"),
                        frag_id=("8-16/2-10" if carrier == "h2" else "off"),
                        nat64="auto", scan_mode=eff_scan, wave=1,
                    ))
            w1_buckets.append(b_gool)

        if "gool-classic" in eff_protos:
            b_gc: list[AetherMatrixVariant] = []
            for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                for nz in eff_wg_nz[:2]:
                    b_gc.append(_make_variant(
                        protocol_group="gool-classic", protocol="gool-classic", masque_carrier="",
                        ip_family=ipf, noize=nz, keepalive=eff_kas[0], no_profile_retry=True,
                        scan_mode=eff_scan, wave=1,
                    ))
            w1_buckets.append(b_gc)

        if "mim" in eff_protos:
            b_mim: list[AetherMatrixVariant] = []
            for carrier in ("h3", "h2"):
                for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                    b_mim.append(_make_variant(
                        protocol_group="mim", protocol="mim", masque_carrier=carrier,
                        ip_family=ipf, noize="firewall", masque_sni=primary_sni,
                        opener=("stun" if carrier == "h3" else "auto"),
                        frag_id=("8-16/2-10" if carrier == "h2" else "off"),
                        scan_mode=eff_scan, wave=1,
                    ))
            w1_buckets.append(b_mim)

        _add_many(_interleave_buckets(w1_buckets))

        # --- Wave 2..6 با بودجه‌بندی هوشمند (حتی در max_variants=240 همه ۶ موج روش‌ها پوشش داده می‌شوند، سپس موج ۷ کل باقی‌مانده را تکمیل می‌کند) ---
        w2_all = _build_gateway_port_variants(wave_no=2, ports_to_use=eff_all_mq_ports, all_openers=True)
        w2_budget = max(36, int(cap * 0.22))
        _add_many(w2_all[:w2_budget])
        w2_overflow = w2_all[w2_budget:]

        # --- Wave 3: کشف عمیق SNI (همه ۱۳۰+ دامنه روی IPv6 در برابر IPv4، H2 و H3) ---
        w3_overflow: list[AetherMatrixVariant] = []
        if len(variants) < cap and ("masque_h2" in eff_protos or "masque_h3" in eff_protos):
            w3_h2: list[AetherMatrixVariant] = []
            w3_h3: list[AetherMatrixVariant] = []
            for sni in eff_snis:
                for ipf in [x for x in ("v6", "v4") if x in eff_ips]:
                    if "masque_h2" in eff_protos:
                        w3_h2.append(_make_variant(
                            protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                            ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni,
                            frag_id="8-16/2-10", scan_mode=eff_scan, wave=3,
                        ))
                    if "masque_h3" in eff_protos:
                        w3_h3.append(_make_variant(
                            protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                            ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni,
                            opener="stun", quic_v2=True, scan_mode=eff_scan, wave=3,
                        ))
            w3_all = _interleave_buckets([b for b in (w3_h2, w3_h3) if b])
            w3_budget = max(32, int(cap * 0.18))
            _add_many(w3_all[:w3_budget])
            w3_overflow = w3_all[w3_budget:]

        # --- Wave 4: تمام ۱۱ پروفایل BoringSSL/ECH-DoH × ۵ بازه Fragment × noizeها × --no-quic-v2 ---
        w4_overflow: list[AetherMatrixVariant] = []
        if len(variants) < cap:
            w4_h2_tls: list[AetherMatrixVariant] = []
            w4_h2_fg: list[AetherMatrixVariant] = []
            w4_h3_adv: list[AetherMatrixVariant] = []
            if "masque_h2" in eff_protos:
                for tp in eff_tls:
                    for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                        w4_h2_tls.append(_make_variant(
                            protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                            ip_family=ipf, noize=eff_mq_nz[0], masque_sni=(chess_sni if ipf == "v6" else primary_sni),
                            frag_id="8-16/2-10", tls_profile=tp, scan_mode=eff_scan, wave=4,
                        ))
                for fg in eff_frags:
                    for tp in eff_tls:
                        for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                            w4_h2_fg.append(_make_variant(
                                protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                                ip_family=ipf, noize=eff_mq_nz[0], masque_sni=(chess_sni if ipf == "v6" else primary_sni),
                                frag_id=fg, tls_profile=tp, scan_mode=eff_scan, wave=4,
                            ))
                for nz in eff_mq_nz:
                    for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                        w4_h2_fg.append(_make_variant(
                            protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                            ip_family=ipf, noize=nz, masque_sni=primary_sni,
                            frag_id="8-16/2-10", scan_mode=eff_scan, wave=4,
                        ))
            if "masque_h3" in eff_protos:
                for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                    w4_h3_adv.append(_make_variant(
                        protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                        ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni,
                        opener="auto", quic_v2=False, scan_mode=eff_scan, wave=4,
                    ))
                for nz in eff_mq_nz:
                    for op in eff_openers:
                        for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                            w4_h3_adv.append(_make_variant(
                                protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                                ip_family=ipf, noize=nz, masque_sni=primary_sni,
                                opener=op, quic_v2=(op != "off"), scan_mode=eff_scan, wave=4,
                            ))
            w4_all = _interleave_buckets([b for b in (w4_h2_tls, w4_h3_adv, w4_h2_fg) if b])
            w4_budget = max(24, int(cap * 0.12))
            _add_many(w4_all[:w4_budget])
            w4_overflow = w4_all[w4_budget:]

        # --- Wave 5: مهاجرت هندشیک H3 (--handshake-via) + NAT64 کشوری روی Gool + Keepaliveهای WG ---
        w5_overflow: list[AetherMatrixVariant] = []
        if len(variants) < cap:
            eff_hv = hv or ("DE" if include_handshake_migration else "")
            w5_b1: list[AetherMatrixVariant] = []
            w5_b2: list[AetherMatrixVariant] = []
            w5_b3: list[AetherMatrixVariant] = []
            if eff_hv and "masque_h3" in eff_protos:
                for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                    for op in ("auto", "stun"):
                        w5_b1.append(_make_variant(
                            protocol_group="masque_h3", protocol="masque", masque_carrier="h3",
                            ip_family=ipf, noize="firewall", masque_sni=primary_sni,
                            opener=op, quic_v2=True, handshake_via=eff_hv, scan_mode=eff_scan, wave=5,
                        ))
            if "gool" in eff_protos:
                for n64 in eff_nat64:
                    for carrier in ("h2", "h3"):
                        for ipf in [x for x in ("v4", "v6") if x in eff_ips]:
                            w5_b2.append(_make_variant(
                                protocol_group="gool", protocol="gool", masque_carrier=carrier,
                                ip_family=ipf, noize="firewall", masque_sni=primary_sni,
                                opener=("stun" if carrier == "h3" else "auto"),
                                frag_id=("8-16/2-10" if carrier == "h2" else "off"),
                                nat64=n64, scan_mode=eff_scan, wave=5,
                            ))
            if "wg" in eff_protos:
                for ka in eff_kas:
                    for ipf in eff_ips:
                        for nz in eff_wg_nz:
                            w5_b3.append(_make_variant(
                                protocol_group="wg", protocol="wg", masque_carrier="",
                                ip_family=ipf, noize=nz, keepalive=ka, no_profile_retry=True,
                                scan_mode=eff_scan, wave=5,
                            ))
            w5_all = _interleave_buckets([b for b in (w5_b1, w5_b2, w5_b3) if b])
            w5_budget = max(20, int(cap * 0.10))
            _add_many(w5_all[:w5_budget])
            w5_overflow = w5_all[w5_budget:]

        # --- Wave 6: زنجیره‌های اضطراری Psiphon-Reverse (cdn/direct) و Tor-Reverse (snowflake/obfs4) ---
        if len(variants) < cap:
            _add_psiphon_variants(wave_no=6)
            _add_tor_variants(wave_no=6)

        # --- Wave 7: ادامه دکارتی کامل (باقیمانده گیت‌وی×پورت، کل ۱۳۰+ SNI، TLS×Frag و حالت‌های بدون فرگمنت) ---
        if len(variants) < cap:
            w7_tail: list[AetherMatrixVariant] = []
            if "masque_h2" in eff_protos:
                for sni in eff_snis:
                    for ipf in [x for x in ("v6", "v4") if x in eff_ips]:
                        w7_tail.append(_make_variant(
                            protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                            ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni,
                            frag_id="off", scan_mode=eff_scan, wave=7,
                        ))
                        for tp in eff_tls[1:5]:
                            w7_tail.append(_make_variant(
                                protocol_group="masque_h2", protocol="masque", masque_carrier="h2",
                                ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni,
                                frag_id="8-16/2-10", tls_profile=tp, scan_mode=eff_scan, wave=7,
                            ))
            _add_many(_interleave_buckets([b for b in (w2_overflow, w3_overflow, w4_overflow, w5_overflow, w7_tail) if b]))
        return variants

    # ---------------- A) حالت کشف عمیق SNI (IPv4 در برابر IPv6 روی ۱۳۰+ دامنه کم‌ریسک و www.chess.com) ----------------
    if eff_preset == "sni_ipv4_ipv6":
        for sni in eff_snis:
            for ipf in eff_ips:
                if "masque_h2" in eff_protos:
                    _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni, frag_id="off", scan_mode=eff_scan, wave=1))
                    if len(eff_frags) > 1:
                        _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni, frag_id=eff_frags[1], scan_mode=eff_scan, wave=2))
                if "masque_h3" in eff_protos:
                    _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni, opener="stun", scan_mode=eff_scan, wave=2))
        return variants

    # ---------------- B) آزمایشگاه عمیق ۱۱ پروفایل BoringSSL/ECH-DoH، Fragment و Opener ----------------
    if eff_preset == "tls_deep":
        for ipf in eff_ips:
            if "masque_h2" in eff_protos:
                for tp in eff_tls:
                    for fg in eff_frags:
                        _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, frag_id=fg, tls_profile=tp, scan_mode=eff_scan, wave=1))
            if "masque_h3" in eff_protos:
                for op in eff_openers:
                    for qv2 in ([True, False] if op == "auto" else [op != "off"]):
                        for tp in eff_tls[:5]:
                            _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, opener=op, quic_v2=qv2, tls_profile=tp, handshake_via=hv, scan_mode=eff_scan, wave=2))
        return variants

    # ---------------- C) حالت عمیق WireGuard + Gool Classic ----------------
    if eff_preset == "wg_deep":
        for p_id in eff_protos:
            if p_id in {"wg", "gool-classic"}:
                for ipf in eff_ips:
                    for nz in eff_wg_nz:
                        for ka in eff_kas:
                            _add(_make_variant(protocol_group=p_id, protocol=p_id, masque_carrier="", ip_family=ipf, noize=nz, keepalive=ka, no_profile_retry=True, scan_mode=eff_scan, wave=1))
        if include_non443_ports:
            _add_non443_variants(wave_no=2)
        return variants

    # ---------------- D) پریست تخصصی همه گیت‌وی‌ها و پورت‌های غیر ۴۴۳ + NAT64 کشوری + Psiphon/Tor ----------------
    if eff_preset == "ports_and_chains":
        _add_non443_variants(wave_no=1)
        if "gool" in eff_protos:
            for ipf in eff_ips:
                for n64 in eff_nat64:
                    _add(_make_variant(protocol_group="gool", protocol="gool", masque_carrier="h2", ip_family=ipf, noize="firewall", masque_sni=primary_sni, frag_id="8-16/2-10", nat64=n64, scan_mode=eff_scan, wave=2))
                    _add(_make_variant(protocol_group="gool", protocol="gool", masque_carrier="h3", ip_family=ipf, noize="firewall", masque_sni=primary_sni, opener="stun", nat64=n64, scan_mode=eff_scan, wave=2))
        _add_psiphon_variants(wave_no=3)
        _add_tor_variants(wave_no=3)
        if hv:
            for ipf in eff_ips:
                _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize="firewall", masque_sni=primary_sni, opener="auto", handshake_via=hv, scan_mode=eff_scan, wave=3))
        _add_many(_build_gateway_port_variants(wave_no=4, ports_to_use=eff_all_mq_ports, all_openers=True))
        return variants

    # ---------------- E) جایگشت کامل دکارتی ----------------
    if eff_preset == "full_cartesian":
        fc_buckets: list[list[AetherMatrixVariant]] = []
        for p_id in eff_protos:
            b: list[AetherMatrixVariant] = []
            if p_id == "wg":
                for ipf in eff_ips:
                    for nz in eff_wg_nz:
                        for ka in eff_kas:
                            b.append(_make_variant(protocol_group="wg", protocol="wg", masque_carrier="", ip_family=ipf, noize=nz, keepalive=ka, no_profile_retry=True, scan_mode=eff_scan, wave=1))
            elif p_id == "gool-classic":
                for ipf in eff_ips:
                    for nz in eff_wg_nz:
                        for ka in eff_kas[:2]:
                            b.append(_make_variant(protocol_group="gool-classic", protocol="gool-classic", masque_carrier="", ip_family=ipf, noize=nz, keepalive=ka, no_profile_retry=True, scan_mode=eff_scan, wave=1))
            elif p_id == "masque_h3":
                for sni in eff_snis:
                    for ipf in eff_ips:
                        for nz in eff_mq_nz:
                            for op in eff_openers:
                                b.append(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=nz, masque_sni=sni, opener=op, quic_v2=(op != "off"), handshake_via=hv, scan_mode=eff_scan, wave=1))
            elif p_id == "masque_h2":
                for sni in eff_snis:
                    for ipf in eff_ips:
                        for nz in eff_mq_nz:
                            for fg in eff_frags:
                                for tp in eff_tls:
                                    b.append(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=nz, masque_sni=sni, frag_id=fg, tls_profile=tp, scan_mode=eff_scan, wave=1))
            elif p_id == "gool":
                for carrier in ("h3", "h2"):
                    for ipf in eff_ips:
                        for nz in eff_mq_nz:
                            for n64 in eff_nat64:
                                fg_list = eff_frags[:2] if carrier == "h2" else ["off"]
                                for fg in fg_list:
                                    b.append(_make_variant(protocol_group="gool", protocol="gool", masque_carrier=carrier, ip_family=ipf, noize=nz, masque_sni=primary_sni, frag_id=fg, nat64=n64, scan_mode=eff_scan, wave=1))
            elif p_id == "mim":
                for carrier in ("h3", "h2"):
                    for ipf in eff_ips:
                        for nz in eff_mq_nz:
                            fg_list = eff_frags[:2] if carrier == "h2" else ["off"]
                            for fg in fg_list:
                                b.append(_make_variant(protocol_group="mim", protocol="mim", masque_carrier=carrier, ip_family=ipf, noize=nz, masque_sni=primary_sni, frag_id=fg, scan_mode=eff_scan, wave=1))
            if b:
                fc_buckets.append(b)
        if include_non443_ports:
            fc_buckets.append(_build_gateway_port_variants(wave_no=2, ports_to_use=eff_all_mq_ports, all_openers=True))
        _add_many(_interleave_buckets(fc_buckets))
        if include_psiphon_reverse:
            _add_psiphon_variants(wave_no=3)
        if include_tor_reverse:
            _add_tor_variants(wave_no=3)
        return variants

    # ---------------- F) حالت هوشمند جامع (Smart — سازگار کامل با نسخه قبلی) ----------------
    if "wg" in eff_protos:
        for ipf in eff_ips:
            for nz in eff_wg_nz:
                _add(_make_variant(protocol_group="wg", protocol="wg", masque_carrier="", ip_family=ipf, noize=nz, keepalive=eff_kas[0], no_profile_retry=True, scan_mode=eff_scan, wave=1))
        if len(eff_kas) > 1:
            _add(_make_variant(protocol_group="wg", protocol="wg", masque_carrier="", ip_family=eff_ips[0], noize="balanced", keepalive=eff_kas[1], no_profile_retry=True, scan_mode=eff_scan, wave=1))

    if "masque_h2" in eff_protos or "masque_h3" in eff_protos:
        for sni in eff_snis:
            for ipf in eff_ips:
                if "masque_h2" in eff_protos:
                    _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni, frag_id="8-16/2-10", scan_mode=eff_scan, wave=1))
                if "masque_h3" in eff_protos:
                    _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni, opener="auto", quic_v2=True, scan_mode=eff_scan, wave=1))

    if "masque_h3" in eff_protos:
        for ipf in eff_ips:
            for nz in eff_mq_nz:
                _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=nz, masque_sni=primary_sni, opener="auto", quic_v2=True, scan_mode=eff_scan, wave=2))
            for op in eff_openers:
                if op != "auto":
                    _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, opener=op, quic_v2=(op != "off"), scan_mode=eff_scan, wave=2))
            _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, opener="auto", quic_v2=False, scan_mode=eff_scan, wave=2))
            if hv:
                _add(_make_variant(protocol_group="masque_h3", protocol="masque", masque_carrier="h3", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, opener="auto", quic_v2=True, handshake_via=hv, scan_mode=eff_scan, wave=2))

    if "gool" in eff_protos:
        for ipf in eff_ips:
            for carrier in ("h3", "h2"):
                _add(_make_variant(protocol_group="gool", protocol="gool", masque_carrier=carrier, ip_family=ipf, noize="firewall", masque_sni=primary_sni, frag_id=("8-16/2-10" if carrier == "h2" else "off"), nat64="auto", scan_mode=eff_scan, wave=2))
        for n64 in eff_nat64:
            if n64 != "auto":
                _add(_make_variant(protocol_group="gool", protocol="gool", masque_carrier="h2", ip_family=eff_ips[0], noize="firewall", masque_sni=primary_sni, frag_id="8-16/2-10", nat64=n64, scan_mode=eff_scan, wave=3))

    if "gool-classic" in eff_protos:
        for ipf in eff_ips:
            for nz in eff_wg_nz[:3]:
                _add(_make_variant(protocol_group="gool-classic", protocol="gool-classic", masque_carrier="", ip_family=ipf, noize=nz, keepalive=eff_kas[0], no_profile_retry=True, scan_mode=eff_scan, wave=2))

    if "mim" in eff_protos:
        for ipf in eff_ips:
            for carrier in ("h3", "h2"):
                _add(_make_variant(protocol_group="mim", protocol="mim", masque_carrier=carrier, ip_family=ipf, noize="firewall", masque_sni=primary_sni, frag_id=("8-16/2-10" if carrier == "h2" else "off"), scan_mode=eff_scan, wave=2))

    if include_psiphon_reverse:
        _add_psiphon_variants(wave_no=3)
    if include_tor_reverse:
        _add_tor_variants(wave_no=3)
    if include_non443_ports:
        _add_non443_variants(wave_no=3)

    if "masque_h2" in eff_protos:
        for ipf in eff_ips:
            for nz in eff_mq_nz:
                _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=nz, masque_sni=primary_sni, frag_id="off", scan_mode=eff_scan, wave=4))
            for fg in eff_frags:
                if fg != "off":
                    _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, frag_id=fg, scan_mode=eff_scan, wave=4))
            for tp in eff_tls:
                if tp != "default":
                    _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=primary_sni, frag_id="8-16/2-10", tls_profile=tp, scan_mode=eff_scan, wave=4))
        for sni in eff_snis:
            for ipf in eff_ips:
                _add(_make_variant(protocol_group="masque_h2", protocol="masque", masque_carrier="h2", ip_family=ipf, noize=eff_mq_nz[0], masque_sni=sni, frag_id="off", scan_mode=eff_scan, wave=4))

    return variants


# =============================================================================
# 3. ارزیابی زنده هر جایگشت در یک نمونه کاملاً جداگانه Aether (با تایید Data-Plane)
# =============================================================================

async def _wait_tcp_listening(host: str, port: int, proc: asyncio.subprocess.Process, timeout_sec: float) -> tuple[bool, str]:
    deadline = time.perf_counter() + max(1.0, timeout_sec)
    while time.perf_counter() < deadline:
        if proc.returncode is not None:
            return False, f"process_exited({proc.returncode})"
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=0.35)
            w.close()
            return True, ""
        except Exception:
            await asyncio.sleep(0.2)
    return False, "startup_timeout"


async def evaluate_aether_variant_live(
    variant: AetherMatrixVariant,
    *,
    binary_path: Path,
    project_root: Path,
    config_path: str = "output/aether/aether.toml",
    peer_override: str = "",
    exit_loc: str = "",
    startup_timeout_sec: float = 16.0,
    probe_timeout_sec: float = 6.0,
    rounds: int = 2,
    active_procs: set[asyncio.subprocess.Process] | None = None,
    port_allocator: _MatrixPortAllocator | None = None,
    on_phase: Callable[[str, int, str], None] | None = None,
    probe_fn: Callable[[Any, float], Awaitable[dict[str, Any]]] | None = None,
) -> AetherMatrixResult:
    """اجرای واقعی یک جایگشت Aether روی پورت محلی اختصاصی و تایید واقعی عبور داده (Data-Plane)."""
    t0 = time.perf_counter()
    if port_allocator is not None:
        port = port_allocator.acquire()
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])

    bind_addr = f"127.0.0.1:{port}"
    ae_cfg = variant.to_aether_config(
        bind_socks=bind_addr,
        config_path=config_path,
        peer_override=peer_override,
        exit_loc=exit_loc,
    )
    argv = ae_cfg.build_cli_args(binary_path, project_root=project_root)
    cli_cmd = ae_cfg.format_cli_command(binary_path, project_root=project_root)

    res = AetherMatrixResult(
        variant_id=variant.variant_id,
        protocol_group=variant.protocol_group,
        protocol=variant.protocol,
        masque_carrier=variant.masque_carrier,
        ip_family=variant.ip_family,
        noize=variant.noize,
        masque_sni=variant.masque_sni,
        opener=variant.opener,
        quic_v2=variant.quic_v2,
        fragment=variant.fragment,
        fragment_size=variant.fragment_size,
        fragment_delay=variant.fragment_delay,
        tls_profile=variant.tls_profile,
        keepalive=variant.keepalive,
        nat64=variant.nat64,
        handshake_via=variant.handshake_via,
        psiphon_chain=variant.psiphon_chain,
        tor_chain=variant.tor_chain,
        tor_pt=variant.tor_pt,
        peer=variant.peer or peer_override,
        target_port=variant.target_port,
        wave=variant.wave,
        label=variant.label,
        tags=list(variant.tags),
        rounds_total=max(1, int(rounds)),
        cli_command=cli_cmd,
        apply_settings=variant.to_apply_settings(),
    )

    env = _build_aether_subprocess_env(project_root)
    env["AETHER_MASQUE_STARTUP_SECS"] = str(max(6, int(startup_timeout_sec)))
    env["AETHER_MASQUE_VALIDATE_SECS"] = str(max(4, int(probe_timeout_sec)))
    env["AETHER_QUICK_RECONNECT"] = "0"

    proc: asyncio.subprocess.Process | None = None
    jg = get_windows_job_guard()
    stderr_lines: list[str] = []
    drain_out: asyncio.Task[None] | None = None
    drain_err: asyncio.Task[None] | None = None
    try:
        if on_phase is not None:
            on_phase("starting_core", port, "")
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(project_root),
            env=env,
            creationflags=build_subprocess_creationflags(),
        )
        if active_procs is not None:
            active_procs.add(proc)
        jg.assign_pid(proc.pid)

        async def _drain_tail(stream: asyncio.StreamReader | None) -> None:
            if stream is None:
                return
            try:
                while True:
                    raw = await stream.readline()
                    if not raw:
                        break
                    s = raw.decode("utf-8", errors="replace").strip()
                    if s:
                        stderr_lines.append(s)
                        if len(stderr_lines) > 12:
                            stderr_lines.pop(0)
                        if on_phase is not None:
                            on_phase("starting_core", port, s[:100])
            except Exception:
                pass

        drain_out = asyncio.create_task(_drain_tail(proc.stdout))
        drain_err = asyncio.create_task(_drain_tail(proc.stderr))

        ready, wait_err = await _wait_tcp_listening("127.0.0.1", port, proc, startup_timeout_sec)
        res.startup_sec = round(time.perf_counter() - t0, 2)
        if not ready:
            tail = stderr_lines[-1][:140] if stderr_lines else ""
            res.status = "process_exited" if wait_err.startswith("process_exited") else "startup_timeout"
            res.error = f"{wait_err}" + (f" · {tail}" if tail else "")
            res.elapsed_sec = round(time.perf_counter() - t0, 2)
            return res

        if on_phase is not None:
            on_phase("probing_data_plane", port, f"SOCKS5 :{port} آماده — تست عبور داده")

        up = parse_upstream_url(f"socks5://127.0.0.1:{port}")
        prober = probe_fn or (lambda u, to: probe_upstream_proxy(u, timeout=to))
        pings: list[float] = []
        last_err = ""
        for r_idx in range(res.rounds_total):
            pr = await prober(up, probe_timeout_sec)
            if isinstance(pr, dict):
                pr_d = pr
            elif hasattr(pr, "to_dict"):
                pr_d = pr.to_dict()
            else:
                pr_d = {"ok": False, "error": "invalid_probe_result"}
            if pr_d.get("ok"):
                res.rounds_passed += 1
                if pr_d.get("latency_ms") is not None:
                    pings.append(float(pr_d["latency_ms"]))
                elif pr_d.get("ping_ms") is not None:
                    pings.append(float(pr_d["ping_ms"]))
                if pr_d.get("exit_ip") and not res.exit_ip:
                    res.exit_ip = str(pr_d["exit_ip"])
                cc_v = pr_d.get("country_code") or pr_d.get("country") or ""
                if cc_v and not res.country_code:
                    res.country_code = str(cc_v).upper()
                if pr_d.get("colo") and not res.colo:
                    res.colo = str(pr_d["colo"]).upper()
                if on_phase is not None:
                    on_phase("probing_data_plane", port, f"راند {r_idx + 1}/{res.rounds_total} ✅ {res.country_code or '--'}")
            else:
                last_err = str(pr_d.get("error") or "data_plane_failed")

        if res.rounds_passed > 0:
            res.connected = True
            res.status = "connected"
            res.stability_pct = round((res.rounds_passed / res.rounds_total) * 100.0, 1)
            if pings:
                res.ping_median_ms = round(statistics.median(pings), 1)
                res.ping_min_ms = round(min(pings), 1)
                res.jitter_ms = round(max(pings) - min(pings), 1) if len(pings) > 1 else 0.0
        else:
            res.connected = False
            res.status = "bind_only_no_data"
            res.error = last_err or "socks_opened_but_no_data"
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        res.status = "error"
        res.error = f"{type(exc).__name__}: {exc}"[:180]
    finally:
        for dt in (drain_out, drain_err):
            if dt is not None and not dt.done():
                dt.cancel()
        if proc is not None:
            if active_procs is not None:
                active_procs.discard(proc)
            try:
                if proc.returncode is None:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        try:
                            proc.kill()
                            await asyncio.wait_for(proc.wait(), timeout=1.5)
                        except Exception:
                            pass
            finally:
                jg.unassign_pid(proc.pid)
        if port_allocator is not None:
            port_allocator.release(port)
        res.elapsed_sec = round(time.perf_counter() - t0, 2)
    return res


# =============================================================================
# 4. تحلیلگر هوشمند نتایج (رتبه‌بندی + پروتکل‌ها + گیت‌وی/پورت + SNI IPv4 vs IPv6)
# =============================================================================

def score_and_analyze_aether_matrix(results: list[AetherMatrixResult]) -> dict[str, Any]:
    """رتبه‌بندی همه جایگشت‌ها + ماتریس گیت‌وی/پورت/Opener + کشف SNIهای IPv4/IPv6 + ترکیب چند-SNI."""
    ok_rows = [r for r in results if r.connected]
    pings = [r.ping_median_ms for r in ok_rows if r.ping_median_ms is not None and r.ping_median_ms > 0]
    min_p = min(pings) if pings else 100.0
    max_p = max(pings) if pings else 1200.0

    for r in results:
        r.badges = []
        if not r.connected:
            r.score = 0.0
            continue
        stab_s = (max(0.0, min(100.0, r.stability_pct)) / 100.0) * 45.0
        p_val = float(r.ping_median_ms or 1200.0)
        if max_p > min_p:
            p_norm = 1.0 - max(0.0, min(1.0, (p_val - min_p) / max(1.0, max_p - min_p)))
        else:
            p_norm = 1.0 if p_val < 500 else max(0.2, 1.0 - p_val / 2500.0)
        ping_s = (0.35 + 0.65 * p_norm) * 35.0
        jit = float(r.jitter_ms if r.jitter_ms is not None else 60.0)
        jit_s = max(0.0, 1.0 - min(jit, 250.0) / 250.0) * 10.0
        fast_start_s = max(0.0, 1.0 - min(r.startup_sec, 15.0) / 15.0) * 10.0
        r.score = round(min(100.0, stab_s + ping_s + jit_s + fast_start_s), 1)

    results.sort(
        key=lambda r: (
            0 if r.connected else 1,
            -r.score,
            -r.stability_pct,
            r.ping_median_ms if r.ping_median_ms is not None else 99999.0,
            r.startup_sec,
        )
    )
    for idx, r in enumerate(results, 1):
        r.rank = idx

    ok_sorted = [r for r in results if r.connected]
    if ok_sorted:
        ok_sorted[0].badges.append("🏆 بهترین حالت کلی")
        low_p = min(ok_sorted, key=lambda r: (r.ping_median_ms if r.ping_median_ms is not None else 99999.0))
        low_p.badges.append("⚡ کم‌پینگ‌ترین")
        fast_s = min(ok_sorted, key=lambda r: r.startup_sec)
        fast_s.badges.append("🚀 سریع‌ترین اتصال")

    # 1) خلاصه پروتکل‌ها
    proto_buckets: dict[str, list[AetherMatrixResult]] = defaultdict(list)
    for r in results:
        proto_buckets[r.protocol_group].append(r)
    proto_labels = {p["id"]: p["label_fa"] for p in AETHER_PROTOCOL_CATALOG}
    protocol_summary: list[dict[str, Any]] = []
    for pg, items in proto_buckets.items():
        oks = [x for x in items if x.connected]
        best = oks[0] if oks else None
        protocol_summary.append({
            "protocol_group": pg,
            "label_fa": proto_labels.get(pg, pg),
            "tested": len(items),
            "connected": len(oks),
            "pass_rate_pct": round((len(oks) / max(1, len(items))) * 100.0, 1),
            "works": len(oks) > 0,
            "best_variant_id": best.variant_id if best else "",
            "best_label": best.label if best else "",
            "best_ping_ms": best.ping_median_ms if best else None,
            "best_ip_family": best.ip_family if best else "",
            "best_noize": best.noize if best else "",
            "best_opener": best.opener if best else "",
            "best_peer": best.peer if best else "",
            "best_cli": best.cli_command if best else "",
        })
    protocol_summary.sort(key=lambda x: (0 if x["works"] else 1, -(x["pass_rate_pct"]), x["best_ping_ms"] or 99999.0))

    # 2) ماتریس گیت‌وی / پورت / Opener (کشف آی‌پی‌ها و پورت‌های باز مثل 162.159.198.2:8095 STUN ✅)
    ep_buckets: dict[tuple[str, str, str], list[AetherMatrixResult]] = defaultdict(list)
    for r in results:
        if r.peer or r.target_port is not None:
            ep_label = r.peer or f"auto:{r.target_port}"
            ep_buckets[(ep_label, r.protocol_group, r.opener if r.masque_carrier == "h3" else "-")].append(r)
    endpoint_matrix: list[dict[str, Any]] = []
    for (ep_lbl, pg, op), items in ep_buckets.items():
        oks = [x for x in items if x.connected]
        best = oks[0] if oks else None
        endpoint_matrix.append({
            "endpoint": ep_lbl,
            "protocol_group": pg,
            "opener": op,
            "ip_family": items[0].ip_family,
            "tested": len(items),
            "connected": len(oks),
            "works": len(oks) > 0,
            "best_ping_ms": best.ping_median_ms if best else None,
            "best_variant_id": best.variant_id if best else "",
            "best_sni": best.masque_sni if best else "",
        })
    endpoint_matrix.sort(key=lambda x: (0 if x["works"] else 1, x["best_ping_ms"] or 99999.0, x["endpoint"]))

    # 3) ماتریس کشف SNI (IPv4 در برابر IPv6)
    sni_group_lookup = {row["sni"]: row["group"] for row in DEFAULT_MASQUE_SNI_CATALOG}
    sni_buckets: dict[str, list[AetherMatrixResult]] = defaultdict(list)
    for r in results:
        if r.masque_sni:
            sni_buckets[r.masque_sni].append(r)

    sni_matrix: list[dict[str, Any]] = []
    for sni, items in sni_buckets.items():
        v4_items = [x for x in items if x.ip_family == "v4"]
        v6_items = [x for x in items if x.ip_family == "v6"]
        dual_items = [x for x in items if x.ip_family == "dual"]
        v4_ok = [x for x in v4_items if x.connected]
        v6_ok = [x for x in v6_items if x.connected]
        dual_ok = [x for x in dual_items if x.connected]
        h2_ok = [x for x in items if x.connected and x.masque_carrier == "h2"]
        h3_ok = [x for x in items if x.connected and x.masque_carrier == "h3"]
        all_ok = [x for x in items if x.connected]

        if v6_ok and not v4_ok:
            verdict = "ipv6_only"
            verdict_fa = "فقط IPv6 ✅ (IPv4 ناموفق)"
        elif v4_ok and not v6_ok:
            verdict = "ipv4_only"
            verdict_fa = "فقط IPv4 ✅ (IPv6 ناموفق)"
        elif v4_ok and v6_ok:
            verdict = "dual_stack"
            verdict_fa = "هر دو IPv4 + IPv6 ✅"
        elif dual_ok:
            verdict = "dual_only"
            verdict_fa = "Dual-Stack ✅"
        else:
            verdict = "blocked"
            verdict_fa = "ناموفق ❌"

        best = all_ok[0] if all_ok else None
        sni_matrix.append({
            "sni": sni,
            "group": sni_group_lookup.get(sni, "custom"),
            "tested": len(items),
            "connected": len(all_ok),
            "ipv4_tested": len(v4_items),
            "ipv4_ok": len(v4_ok) > 0,
            "ipv4_best_ms": min((x.ping_median_ms for x in v4_ok if x.ping_median_ms is not None), default=None),
            "ipv6_tested": len(v6_items),
            "ipv6_ok": len(v6_ok) > 0,
            "ipv6_best_ms": min((x.ping_median_ms for x in v6_ok if x.ping_median_ms is not None), default=None),
            "h2_ok": len(h2_ok) > 0,
            "h3_ok": len(h3_ok) > 0,
            "verdict": verdict,
            "verdict_fa": verdict_fa,
            "best_carrier": best.masque_carrier if best else "",
            "best_ip_family": best.ip_family if best else "",
            "best_ping_ms": best.ping_median_ms if best else None,
            "best_variant_id": best.variant_id if best else "",
            "best_cli": best.cli_command if best else "",
        })
    sni_matrix.sort(key=lambda x: (0 if x["connected"] > 0 else 1, -(1 if x["verdict"] == "ipv6_only" else 0), x["best_ping_ms"] or 99999.0))

    v4_winners = [x["sni"] for x in sni_matrix if x["ipv4_ok"]][:5]
    v6_winners = [x["sni"] for x in sni_matrix if x["ipv6_ok"]][:5]
    multi_sni_recommendation = {
        "ipv4_multi_sni": ",".join(v4_winners),
        "ipv6_multi_sni": ",".join(v6_winners),
        "ipv6_only_snis": [x["sni"] for x in sni_matrix if x["verdict"] == "ipv6_only"],
        "ipv4_only_snis": [x["sni"] for x in sni_matrix if x["verdict"] == "ipv4_only"],
        "dual_stack_snis": [x["sni"] for x in sni_matrix if x["verdict"] == "dual_stack"],
    }

    recs: list[str] = []
    if not ok_sorted:
        recs.append("هیچ‌یک از جایگشت‌های تست‌شده موفق به عبور داده نشدند؛ اتصال اینترنت/IPv6، فعال بودن باینری Aether و هویت WARP (--register) را بررسی کنید.")
    else:
        win = ok_sorted[0]
        recs.append(
            f"بهترین حالت کشف‌شده روی شبکه شما: «{win.label}» (امتیاز {win.score}/100 | پینگ {win.ping_median_ms or 0:.0f}ms | خروج {win.country_code or '--'} {win.exit_ip})."
        )
        working_ps = [p["label_fa"] for p in protocol_summary if p["works"]]
        dead_ps = [p["label_fa"] for p in protocol_summary if not p["works"]]
        if working_ps:
            recs.append("پروتکل‌های متصل‌شده روی این اپراتور: " + " ، ".join(working_ps))
        if dead_ps:
            recs.append("پروتکل‌های مسدود/ناموفق در این تست: " + " ، ".join(dead_ps))

        working_eps = [f"{e['endpoint']}({e['protocol_group']}/{e['opener']})" for e in endpoint_matrix if e["works"]]
        if working_eps:
            recs.append("گیت‌وی‌ها و پورت‌های باز کشف‌شده: " + " ، ".join(working_eps[:10]))

        v6_only_snis = multi_sni_recommendation["ipv6_only_snis"]
        v4_only_snis = multi_sni_recommendation["ipv4_only_snis"]
        both_snis = multi_sni_recommendation["dual_stack_snis"]
        if v6_only_snis:
            recs.append("🎯 کشف ویژه SNIهای فقط-IPv6 (روی IPv4 بسته ولی روی IPv6 باز): " + "، ".join(v6_only_snis))
        if v4_only_snis:
            recs.append("SNIهای فعال روی IPv4: " + "، ".join(v4_only_snis[:8]))
        if both_snis:
            recs.append("SNIهای پایدار روی هر دو IPv4 و IPv6: " + "، ".join(both_snis[:8]))
        alt_ports_ok = sorted({r.target_port for r in ok_sorted if r.target_port is not None and r.target_port != 443})
        if alt_ports_ok:
            recs.append("پورت‌های غیر ۴۴۳ متصل‌شده: " + "، ".join(str(p) for p in alt_ports_ok))
        if len(v6_winners) >= 2:
            recs.append(f"پیشنهاد چرخش چند-SNI روی IPv6 (-6): --masque-sni {multi_sni_recommendation['ipv6_multi_sni']}")
        if len(v4_winners) >= 2:
            recs.append(f"پیشنهاد چرخش چند-SNI روی IPv4 (-4): --masque-sni {multi_sni_recommendation['ipv4_multi_sni']}")

    return {
        "protocol_summary": protocol_summary,
        "endpoint_matrix": endpoint_matrix,
        "sni_matrix": sni_matrix,
        "multi_sni_recommendation": multi_sni_recommendation,
        "recommendations_fa": recs,
        "winner": ok_sorted[0].to_dict() if ok_sorted else None,
    }


def render_aether_matrix_markdown(report: dict[str, Any]) -> str:
    cc = report.get("core_control") or {}
    lines = [
        "# گزارش موتور تست جایگشت‌های جامع Aether و کشف MASQUE SNI (v111)",
        "",
        f"- **تاریخ:** {report.get('generated_at', '')}",
        f"- **پریست:** `{report.get('preset', '')}` | **تست‌شده:** {report.get('tested_count', 0)}/{report.get('total_planned', 0)} | **متصل‌شده:** {report.get('connected_count', 0)}",
        f"- **کنترل موازی AutoTuner:** `{cc.get('mode', 'auto')}` ({cc.get('reason_fa', '')}) | **زمان کل:** {report.get('elapsed_sec', 0)}s",
        "",
        "## توصیه‌ها و کشفیات هوشمند",
    ]
    for rec in (report.get("recommendations_fa") or []):
        lines.append(f"- {rec}")

    if report.get("endpoint_matrix"):
        lines.extend([
            "",
            "## ماتریس گیت‌وی‌ها، پورت‌ها و Openerها",
            "| گیت‌وی / پورت | پروتکل | Opener | وضعیت | پینگ (ms) |",
            "|---|---|---|:---:|---:|",
        ])
        for e in report["endpoint_matrix"][:80]:
            bp = f"{e['best_ping_ms']:.0f}" if e.get("best_ping_ms") is not None else "—"
            lines.append(
                f"| `{e['endpoint']}` | {e['protocol_group']} | {e['opener']} | {'✅ متصل' if e['works'] else '❌ مسدود'} | {bp} |"
            )

    if report.get("sni_matrix"):
        lines.extend([
            "",
            "## ماتریس کشف MASQUE SNI (مقایسه IPv4 در برابر IPv6)",
            "| دامنه SNI | دسته | IPv4 | IPv6 | H2 | H3 | نتیجه کشف | بهترین پینگ (ms) |",
            "|---|---|:---:|:---:|:---:|:---:|---|---:|",
        ])
        for row in report["sni_matrix"]:
            v4s = f"✅ {row['ipv4_best_ms']:.0f}ms" if row["ipv4_ok"] and row["ipv4_best_ms"] else ("✅" if row["ipv4_ok"] else "❌")
            v6s = f"✅ {row['ipv6_best_ms']:.0f}ms" if row["ipv6_ok"] and row["ipv6_best_ms"] else ("✅" if row["ipv6_ok"] else "❌")
            bp = f"{row['best_ping_ms']:.0f}" if row["best_ping_ms"] is not None else "—"
            lines.append(
                f"| `{row['sni']}` | {row.get('group', '')} | {v4s} | {v6s} | {'✅' if row['h2_ok'] else '❌'} | {'✅' if row['h3_ok'] else '❌'} | {row['verdict_fa']} | {bp} |"
            )

    lines.extend([
        "",
        "## جدول کامل همه جایگشت‌ها",
        "| رتبه | موج | حالت / جایگشت | وضعیت | امتیاز | پینگ (ms) | پایداری | کشور/IP | دستور CLI |",
        "|---:|---:|---|---|---:|---:|---:|---|---|",
    ])
    for r in (report.get("results") or []):
        pm = f"{r['ping_median_ms']:.0f}" if r.get("ping_median_ms") is not None else "—"
        lines.append(
            f"| {r['rank']} | W{r.get('wave', 1)} | {r['label']} | {'✅ متصل' if r['connected'] else r['status']} | {r['score']} | {pm} | {r['stability_pct']:.0f}% | {r.get('country_code','')} {r.get('exit_ip','')} | `{r.get('cli_command','')}` |"
        )
    return "\n".join(lines) + "\n"


def render_aether_matrix_csv(report: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Rank", "Wave", "Connected", "Status", "Score", "Protocol Group", "Protocol", "Carrier", "IP Family",
        "Peer", "Port", "Noize", "MASQUE SNI", "Opener", "QUICv2", "Fragment", "Frag Size", "Frag Delay",
        "TLS Profile", "Keepalive", "NAT64", "HandshakeVia", "PsiphonChain", "TorChain", "TorPT",
        "Ping Median (ms)", "Stability (%)", "Startup (s)", "Country", "Exit IP", "Error", "CLI",
    ])
    for r in (report.get("results") or []):
        w.writerow([
            r.get("rank", 0), r.get("wave", 1), "YES" if r.get("connected") else "NO", r.get("status", ""), r.get("score", 0),
            r.get("protocol_group", ""), r.get("protocol", ""), r.get("masque_carrier", ""), r.get("ip_family", ""),
            r.get("peer", ""), r.get("target_port") or "", r.get("noize", ""), r.get("masque_sni", ""), r.get("opener", ""),
            "YES" if r.get("quic_v2", True) else "NO", "YES" if r.get("fragment") else "NO",
            r.get("fragment_size") or "", r.get("fragment_delay") or "", r.get("tls_profile", ""),
            r.get("keepalive", 5), r.get("nat64", ""), r.get("handshake_via", ""), r.get("psiphon_chain", ""),
            r.get("tor_chain", ""), r.get("tor_pt", ""),
            "" if r.get("ping_median_ms") is None else r["ping_median_ms"],
            r.get("stability_pct", 0), r.get("startup_sec", 0), r.get("country_code", ""), r.get("exit_ip", ""),
            r.get("error", ""), r.get("cli_command", ""),
        ])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


# =============================================================================
# 5. کنترلر AutoTuner (مقاوم در برابر بلاک فایروال) و مدیر اجرایی موازی + تله‌متری زنده
# =============================================================================

class AetherAutoTunerController:
    """
    کنترلر زنده تعداد هسته‌های موازی Aether متصل به SystemMetricsSampler و تنظیمات AutoTuner:
    - حالت Auto (`enable_auto_tune=True`): CPU، RAM و خطای سیستمی محلی (نه بلاک فایروال!) را می‌سنجد
      تا روی شبکه‌های به شدت فیلترشده هرگز هسته‌های موازی به اشتباه به ۱ کاهش نیابند.
    - حالت Manual (`enable_auto_tune=False` یا انتخاب دستی `parallel_cores`): ثابت روی عدد دستی می‌ماند.
    """

    def __init__(
        self,
        core_control: dict[str, Any],
        *,
        sampler: SystemMetricsSampler | None = None,
    ) -> None:
        self.mode: str = str(core_control.get("mode") or "auto")
        self.profile: str = str(core_control.get("profile") or "balanced")
        self.interval_sec: float = float(core_control.get("interval_sec") or 2.0)
        self.min_instances: int = int(core_control.get("min_instances") or 1)
        self.max_instances: int = int(core_control.get("max_instances") or 4)
        self.gate = DynamicConcurrencyGate(
            int(core_control.get("resolved_instances") or 2),
            min_limit=self.min_instances,
            max_limit=self.max_instances,
        )
        self._sampler = sampler or SystemMetricsSampler()
        self.last_cpu_pct: float | None = None
        self.last_ram_pct: float | None = None
        self.last_action: str = "init"
        self.last_reason: str = str(core_control.get("reason_fa") or "")
        self._recent_local_errors: list[bool] = []

    def record_outcome(self, *, timed_out_or_failed: bool = False, local_error: bool = False) -> None:
        """ثبت صرفاً خطاهای سیستمی/محلی (بلاک شدن مسیر توسط فایروال نباید هسته‌ها را کم کند)."""
        self._recent_local_errors.append(bool(local_error))
        if len(self._recent_local_errors) > 12:
            self._recent_local_errors.pop(0)

    def snapshot(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "profile": self.profile,
            "active_cores": self.gate.active,
            "target_cores": self.gate.limit,
            "min_cores": self.min_instances,
            "max_cores": self.max_instances,
            "cpu_pct": round(self.last_cpu_pct, 1) if self.last_cpu_pct is not None else None,
            "ram_pct": round(self.last_ram_pct, 1) if self.last_ram_pct is not None else None,
            "action": self.last_action,
            "reason": self.last_reason,
        }

    async def step_once(self) -> dict[str, Any]:
        if self.mode != "auto":
            self.last_action = "manual_fixed"
            return self.snapshot()
        try:
            snap = await asyncio.to_thread(self._sampler.sample)
        except Exception:
            snap = None
        if snap is None or not getattr(snap, "sample_ok", True):
            self.last_action = "hold"
            self.last_reason = "سنسور سیستم در دسترس نیست"
            return self.snapshot()

        cpu = snap.cpu_pct
        ram = snap.ram_pct
        self.last_cpu_pct = cpu
        self.last_ram_pct = ram

        cpu_hi = 88.0 if self.profile == "overdrive" else (80.0 if self.profile == "turbo" else 74.0)
        cpu_lo = 68.0 if self.profile == "overdrive" else (58.0 if self.profile == "turbo" else 52.0)
        ram_hi = 88.0 if self.profile == "overdrive" else 84.0
        local_err_rate = (
            sum(1 for x in self._recent_local_errors if x) / len(self._recent_local_errors)
            if len(self._recent_local_errors) >= 4
            else 0.0
        )

        cur = self.gate.limit
        if (cpu is not None and cpu >= cpu_hi) or (ram is not None and ram >= ram_hi) or (local_err_rate >= 0.50 and cur > 1):
            nxt = max(self.min_instances, cur - 1)
            await self.gate.set_limit(nxt)
            self.last_action = "down" if nxt < cur else "hold"
            self.last_reason = (
                f"کاهش هسته‌ها به {nxt} (CPU={cpu or 0:.0f}% RAM={ram or 0:.0f}% SysErr={local_err_rate*100:.0f}%)"
                if nxt < cur
                else f"حداقل هسته ({nxt}) فعال است"
            )
        elif (cpu is None or cpu <= cpu_lo) and (ram is None or ram <= ram_hi - 8.0) and local_err_rate < 0.25 and cur < self.max_instances:
            nxt = min(self.max_instances, cur + 1)
            await self.gate.set_limit(nxt)
            self.last_action = "up"
            self.last_reason = f"افزایش هوشمند هسته‌های موازی Aether به {nxt} (CPU={cpu or 0:.0f}% RAM={ram or 0:.0f}%)"
        else:
            self.last_action = "steady"
            self.last_reason = f"پایدار روی {cur} هسته موازی Aether (CPU={cpu or 0:.0f}% RAM={ram or 0:.0f}%)"
        return self.snapshot()


class AetherMatrixManager:
    """مدیر اجرایی موازی تست همه جایگشت‌های Aether با تله‌متری لحظه‌ای هسته‌های فعال، سرعت و ETA."""

    def __init__(
        self,
        *,
        project_root: Path,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        on_result: Callable[[dict[str, Any]], None] | None = None,
        on_done: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self._root = project_root.resolve()
        self._on_progress = on_progress
        self._on_result = on_result
        self._on_done = on_done
        self._on_error = on_error

        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._active_procs: set[asyncio.subprocess.Process] = set()
        self._tuner_ctl: AetherAutoTunerController | None = None
        self._port_alloc = _MatrixPortAllocator()

        self._running = False
        self._preset = "omni_all"
        self._total = 0
        self._done = 0
        self._connected = 0
        self._failed = 0
        self._current_label = ""
        self._error = ""
        self._started_at = 0.0
        self._stop_after_connected = 0
        self._active_workers: dict[str, dict[str, Any]] = {}
        self._live_logs: list[dict[str, Any]] = []
        self._partial_results: list[AetherMatrixResult] = []
        self._discovered_gateways: dict[str, Any] | None = None
        self._last_report: dict[str, Any] | None = None

    @property
    def running(self) -> bool:
        return self._running and self._task is not None and not self._task.done()

    def get_variant_apply_settings(self, variant_id: str) -> dict[str, Any] | None:
        if self._last_report and isinstance(self._last_report.get("results"), list):
            for r in self._last_report["results"]:
                if r.get("variant_id") == variant_id and isinstance(r.get("apply_settings"), dict):
                    return dict(r["apply_settings"])
        for r in self._partial_results:
            if r.variant_id == variant_id:
                return dict(r.apply_settings)
        return None

    def _append_log(self, level: str, message: str) -> None:
        self._live_logs.append({
            "ts": time.strftime("%H:%M:%S"),
            "level": level,
            "message": message,
        })
        if len(self._live_logs) > 100:
            del self._live_logs[:-100]

    def _snapshot_active_workers(self) -> list[dict[str, Any]]:
        now = time.perf_counter()
        out: list[dict[str, Any]] = []
        for w in self._active_workers.values():
            item = dict(w)
            item["elapsed_sec"] = round(max(0.0, now - float(w.get("started_at", now))), 1)
            item.pop("started_at", None)
            out.append(item)
        out.sort(key=lambda x: x.get("slot_id", 0))
        return out

    def _build_live_metrics(self, elapsed_sec: float) -> dict[str, Any]:
        remaining = max(0, self._total - self._done)
        rate_per_min = round((self._done / elapsed_sec) * 60.0, 1) if (self._done > 0 and elapsed_sec >= 0.5) else 0.0
        eta_sec = round((remaining / (self._done / elapsed_sec)), 0) if (self._done > 0 and elapsed_sec >= 0.5 and remaining > 0) else 0
        ok_rows = [r for r in self._partial_results if r.connected]
        best_r = min(ok_rows, key=lambda r: (r.ping_median_ms if r.ping_median_ms is not None else 99999.0)) if ok_rows else None
        return {
            "total": self._total,
            "done": self._done,
            "connected": self._connected,
            "failed": self._failed,
            "remaining": remaining,
            "pct": min(100, round((self._done / max(1, self._total)) * 100)) if self._total > 0 else 0,
            "elapsed_sec": round(elapsed_sec, 1),
            "rate_per_min": rate_per_min,
            "eta_sec": int(eta_sec),
            "best_ping_ms": best_r.ping_median_ms if best_r else None,
            "best_label": best_r.label if best_r else "",
            "best_variant_id": best_r.variant_id if best_r else "",
        }

    def status(self, *, settings: dict[str, Any] | None = None) -> dict[str, Any]:
        live_snap = self._tuner_ctl.snapshot() if self._tuner_ctl is not None else None
        cc = resolve_obfs_core_control(settings)
        analysis = score_and_analyze_aether_matrix(list(self._partial_results)) if self._partial_results else {
            "protocol_summary": [],
            "endpoint_matrix": [],
            "sni_matrix": [],
            "multi_sni_recommendation": {"ipv4_multi_sni": "", "ipv6_multi_sni": "", "ipv6_only_snis": [], "ipv4_only_snis": [], "dual_stack_snis": []},
            "recommendations_fa": [],
            "winner": None,
        }
        elapsed = (time.perf_counter() - self._started_at) if (self._running and self._started_at) else (
            float((self._last_report or {}).get("elapsed_sec") or 0.0)
        )
        metrics = self._build_live_metrics(elapsed)
        return {
            "ok": True,
            "running": self.running,
            "preset": self._preset,
            **metrics,
            "current_label": self._current_label,
            "error": self._error,
            "core_control": cc,
            "autotuner_live": live_snap,
            "active_workers": self._snapshot_active_workers(),
            "recent_logs": list(self._live_logs[-40:]),
            "results": [r.to_dict() for r in self._partial_results],
            "protocol_summary": analysis["protocol_summary"],
            "endpoint_matrix": analysis["endpoint_matrix"],
            "sni_matrix": analysis["sni_matrix"],
            "multi_sni_recommendation": analysis["multi_sni_recommendation"],
            "recommendations_fa": analysis["recommendations_fa"],
            "winner": analysis["winner"],
            "discovered_gateways": self._discovered_gateways,
            "report": self._last_report,
        }

    async def start(
        self,
        *,
        settings: dict[str, Any] | None = None,
        preset: str = "omni_all",
        protocols: list[str] | None = None,
        ip_families: list[str] | None = None,
        snis: list[str] | str | None = None,
        sni_groups: list[str] | None = None,
        wg_noizes: list[str] | None = None,
        masque_noizes: list[str] | None = None,
        openers: list[str] | None = None,
        fragments: list[str] | None = None,
        tls_profiles: list[str] | None = None,
        keepalives: list[int] | None = None,
        nat64_options: list[str] | str | None = None,
        handshake_via: str = "",
        include_handshake_migration: bool = True,
        include_psiphon_reverse: bool = False,
        include_tor_reverse: bool = False,
        tor_bridge: str = "",
        include_non443_ports: bool = False,
        non443_ports: list[int] | str | None = None,
        masque_ports: list[int] | str | None = None,
        gateway_ips: list[str] | str | None = None,
        h2_gateway_ips: list[str] | str | None = None,
        port_probe_ip: str = "",
        auto_discover_gateways: bool = False,
        discover_full_slash24: bool = False,
        scan_mode: str = "turbo",
        max_variants: int = 240,
        parallel_cores: int | None = None,
        stop_after_connected: int = 0,
        startup_timeout_sec: float = 16.0,
        probe_timeout_sec: float = 6.0,
        rounds: int = 2,
        peer_override: str = "",
        exit_loc: str = "",
        output_dir: Path | None = None,
        explicit_bin: Path | None = None,
        evaluator_fn: Callable[[AetherMatrixVariant], Awaitable[AetherMatrixResult]] | None = None,
        gateway_probe_fn: Callable[[str, int, str], Awaitable[AetherCleanIpResult]] | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            if self.running:
                return {"ok": False, "error": "موتور تست جایگشت Aether هم‌اکنون در حال اجرا است."}

            s_map = settings or {}
            bin_path: Path | None = explicit_bin
            if bin_path is None:
                raw_bin = str(s_map.get("aether_path") or "").strip()
                exp_p = Path(raw_bin) if raw_bin else None
                if exp_p is not None and not exp_p.is_absolute():
                    exp_p = self._root / exp_p
                info = detect_aether_binary(self._root, exp_p, platform_info=detect_platform("auto"))
                if info.get("found") and info.get("path"):
                    bin_path = Path(str(info["path"]))
            if evaluator_fn is None and (bin_path is None or not bin_path.is_file()):
                return {"ok": False, "error": "باینری Aether نصب نیست؛ ابتدا از تب هسته Aether باینری را نصب یا ایمپورت کنید."}

            out_dir = output_dir or (self._root / str(s_map.get("output_dir") or "output"))
            eff_gw_ips = gateway_ips
            eff_h2_gw_ips = h2_gateway_ips
            self._discovered_gateways = None
            if auto_discover_gateways and (evaluator_fn is None or gateway_probe_fn is not None):
                disc = await discover_responsive_cloudflare_gateways(
                    sni=str(s_map.get("aether_masque_sni") or AETHER_DEFAULT_MASQUE_SNI).split(",")[0].strip(),
                    include_ipv6=(ip_families is None or "v6" in ip_families or "dual" in ip_families),
                    full_slash24=discover_full_slash24,
                    output_dir=out_dir,
                    probe_fn=gateway_probe_fn,
                )
                self._discovered_gateways = disc
                h3_live = list(disc.get("h3_v4_hosts") or []) + list(disc.get("h3_v6_hosts") or [])
                h2_live = list(disc.get("h2_v4_hosts") or []) + list(disc.get("h2_v6_hosts") or [])
                if h3_live:
                    eff_gw_ips = h3_live
                elif disc.get("all_responsive_hosts"):
                    eff_gw_ips = list(disc["all_responsive_hosts"])
                if h2_live:
                    eff_h2_gw_ips = h2_live

            variants = generate_aether_permutations(
                preset=preset,
                protocols=protocols,
                ip_families=ip_families,
                snis=snis,
                sni_groups=sni_groups,
                wg_noizes=wg_noizes,
                masque_noizes=masque_noizes,
                openers=openers,
                fragments=fragments,
                tls_profiles=tls_profiles,
                keepalives=keepalives,
                nat64_options=nat64_options,
                handshake_via=handshake_via,
                include_handshake_migration=include_handshake_migration,
                include_psiphon_reverse=include_psiphon_reverse,
                include_tor_reverse=include_tor_reverse,
                tor_bridge=tor_bridge,
                include_non443_ports=include_non443_ports,
                non443_ports=non443_ports,
                masque_ports=masque_ports,
                gateway_ips=eff_gw_ips,
                h2_gateway_ips=eff_h2_gw_ips,
                port_probe_ip=port_probe_ip or peer_override,
                scan_mode=scan_mode,
                max_variants=max_variants,
            )
            if not variants:
                return {"ok": False, "error": "هیچ جایگشتی تولید نشد؛ پروتکل‌ها و تنظیمات انتخابی را بررسی کنید."}

            cc = dict(resolve_obfs_core_control(s_map))
            if parallel_cores is not None and int(parallel_cores) > 0:
                pc = max(1, min(16, int(parallel_cores)))
                cc["mode"] = "manual"
                cc["resolved_instances"] = pc
                cc["min_instances"] = pc
                cc["max_instances"] = pc
                cc["reason_fa"] = f"تعداد دستی {pc} هسته موازی Aether انتخاب شده است"
            tuner_ctl = AetherAutoTunerController(cc)
            self._tuner_ctl = tuner_ctl
            self._stop_event = asyncio.Event()
            self._active_procs.clear()
            self._active_workers.clear()
            self._live_logs.clear()
            self._running = True
            self._preset = preset
            self._total = len(variants)
            self._done = 0
            self._connected = 0
            self._failed = 0
            self._stop_after_connected = max(0, int(stop_after_connected or 0))
            self._current_label = variants[0].label
            self._error = ""
            self._started_at = time.perf_counter()
            self._partial_results = []
            self._last_report = None

            if self._discovered_gateways:
                dg = self._discovered_gateways
                self._append_log(
                    "ok",
                    f"📡 پیش‌کشف کلادفلر: {dg.get('unique_responsive_ips', 0)} آی‌پی پاسخ‌گو (شامل {dg.get('new_responsive_count', 0)} آی‌پی جدید 🆕) از {dg.get('tested_probes', 0)} پروب در {dg.get('elapsed_sec', 0)}s شناسایی شد.",
                )
            self._append_log(
                "info",
                f"🚀 آغاز اسکن موازی {self._total} جایگشت ({preset}) روی {tuner_ctl.gate.limit} هسته Aether"
                + (f" · توقف خودکار پس از {self._stop_after_connected} مسیر باز" if self._stop_after_connected else ""),
            )

            cfg_path = str(s_map.get("aether_config_path") or "output/aether/aether.toml")
            eff_bin = bin_path or (self._root / "bin/aether")

            async def _worker() -> None:
                t_start = time.perf_counter()
                results_lock = asyncio.Lock()
                slot_counter = 0

                def _emit_prog(cur_lbl: str, vid: str, *, include_analysis: bool = False) -> None:
                    if self._on_progress is None:
                        return
                    try:
                        elapsed = time.perf_counter() - t_start
                        payload: dict[str, Any] = {
                            "running": True,
                            **self._build_live_metrics(elapsed),
                            "current_label": cur_lbl,
                            "variant_id": vid,
                            "autotuner": tuner_ctl.snapshot(),
                            "active_workers": self._snapshot_active_workers(),
                            "recent_logs": list(self._live_logs[-25:]),
                        }
                        if include_analysis and self._partial_results:
                            an = score_and_analyze_aether_matrix(list(self._partial_results))
                            payload["protocol_summary"] = an["protocol_summary"]
                            payload["endpoint_matrix"] = an["endpoint_matrix"]
                            payload["sni_matrix"] = an["sni_matrix"]
                            payload["recommendations_fa"] = an["recommendations_fa"]
                        self._on_progress(payload)
                    except Exception:
                        pass

                async def _tuner_loop() -> None:
                    while not self._stop_event.is_set():
                        await asyncio.sleep(max(0.5, tuner_ctl.interval_sec))
                        if self._stop_event.is_set():
                            break
                        prev_lim = tuner_ctl.gate.limit
                        snap = await tuner_ctl.step_once()
                        if snap.get("target_cores") != prev_lim:
                            self._append_log("info", f"⚙️ AutoTuner: {snap.get('reason', '')}")
                        _emit_prog(self._current_label, "", include_analysis=False)

                async def _run_one(v: AetherMatrixVariant) -> None:
                    nonlocal slot_counter
                    if self._stop_event.is_set():
                        return
                    async with tuner_ctl.gate.slot():
                        if self._stop_event.is_set():
                            return
                        slot_counter += 1
                        my_slot = slot_counter
                        self._current_label = v.label
                        self._active_workers[v.variant_id] = {
                            "slot_id": my_slot,
                            "variant_id": v.variant_id,
                            "label": v.label,
                            "wave": v.wave,
                            "protocol_group": v.protocol_group,
                            "ip_family": v.ip_family,
                            "opener": v.opener if v.masque_carrier == "h3" else "-",
                            "masque_sni": v.masque_sni,
                            "peer": v.peer or peer_override or "auto",
                            "target_port": v.target_port,
                            "local_port": 0,
                            "phase": "starting_core",
                            "last_log": "راه‌اندازی هسته Aether...",
                            "started_at": time.perf_counter(),
                        }
                        _emit_prog(v.label, v.variant_id, include_analysis=False)

                        def _on_phase(ph: str, lport: int, lmsg: str) -> None:
                            w_entry = self._active_workers.get(v.variant_id)
                            if w_entry is not None:
                                w_entry["phase"] = ph
                                if lport:
                                    w_entry["local_port"] = lport
                                if lmsg:
                                    w_entry["last_log"] = lmsg

                        try:
                            if evaluator_fn is not None:
                                r = await evaluator_fn(v)
                            else:
                                r = await evaluate_aether_variant_live(
                                    v,
                                    binary_path=eff_bin,
                                    project_root=self._root,
                                    config_path=cfg_path,
                                    peer_override=peer_override,
                                    exit_loc=exit_loc,
                                    startup_timeout_sec=startup_timeout_sec,
                                    probe_timeout_sec=probe_timeout_sec,
                                    rounds=rounds,
                                    active_procs=self._active_procs,
                                    port_allocator=self._port_alloc,
                                    on_phase=_on_phase,
                                )
                        finally:
                            self._active_workers.pop(v.variant_id, None)

                        tuner_ctl.record_outcome(
                            timed_out_or_failed=(not r.connected),
                            local_error=(r.status == "error"),
                        )
                        async with results_lock:
                            self._partial_results.append(r)
                            self._done += 1
                            if r.connected:
                                self._connected += 1
                                self._append_log(
                                    "ok",
                                    f"✅ [W{v.wave}] متصل شد: {v.label} | {r.ping_median_ms or 0:.0f}ms | {r.country_code or '--'} {r.exit_ip}",
                                )
                            else:
                                self._failed += 1
                                self._append_log(
                                    "warn",
                                    f"❌ [W{v.wave}] {r.status}: {v.label} ({(r.error or '')[:70]})",
                                )
                            hit_goal = (
                                self._stop_after_connected > 0
                                and self._connected >= self._stop_after_connected
                            )
                            if hit_goal and not self._stop_event.is_set():
                                self._append_log(
                                    "ok",
                                    f"🎯 هدف {self._stop_after_connected} مسیر باز محقق شد — توقف خودکار اسکن.",
                                )
                                self._stop_event.set()
                                for prc in list(self._active_procs):
                                    if prc.returncode is None:
                                        try:
                                            prc.terminate()
                                        except Exception:
                                            pass

                        if self._on_result is not None:
                            try:
                                self._on_result(r.to_dict())
                            except Exception:
                                pass
                        _emit_prog(v.label, v.variant_id, include_analysis=True)

                tuner_task = asyncio.create_task(_tuner_loop())
                try:
                    tasks = [asyncio.create_task(_run_one(v)) for v in variants]
                    await asyncio.gather(*tasks, return_exceptions=True)

                    analysis = score_and_analyze_aether_matrix(self._partial_results)
                    report: dict[str, Any] = {
                        "ok": True,
                        "generated_at": utc_now_iso(),
                        "preset": preset,
                        "stopped_early": self._stop_event.is_set(),
                        "total_planned": self._total,
                        "tested_count": len(self._partial_results),
                        "connected_count": sum(1 for r in self._partial_results if r.connected),
                        "failed_count": sum(1 for r in self._partial_results if not r.connected),
                        "elapsed_sec": round(time.perf_counter() - t_start, 2),
                        "core_control": cc,
                        "autotuner_final": tuner_ctl.snapshot(),
                        "winner": analysis["winner"],
                        "protocol_summary": analysis["protocol_summary"],
                        "endpoint_matrix": analysis["endpoint_matrix"],
                        "sni_matrix": analysis["sni_matrix"],
                        "multi_sni_recommendation": analysis["multi_sni_recommendation"],
                        "recommendations_fa": analysis["recommendations_fa"],
                        "discovered_gateways": self._discovered_gateways,
                        "recent_logs": list(self._live_logs[-40:]),
                        "results": [r.to_dict() for r in self._partial_results],
                    }

                    try:
                        m_dir = out_dir / "aether_matrix"
                        m_dir.mkdir(parents=True, exist_ok=True)
                        atomic_write_bytes(m_dir / "aether_matrix_report.json", orjson.dumps(report, option=orjson.OPT_INDENT_2), fsync=False)
                        atomic_write_bytes(m_dir / "aether_matrix_report.md", render_aether_matrix_markdown(report).encode("utf-8"), fsync=False)
                        atomic_write_bytes(m_dir / "aether_matrix_report.csv", render_aether_matrix_csv(report), fsync=False)
                    except Exception as exp_exc:
                        _LOG.warning("Failed exporting Aether matrix reports: %s", exp_exc)

                    self._last_report = report
                    if self._on_done is not None:
                        try:
                            self._on_done(report)
                        except Exception:
                            pass
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._error = str(exc)
                    if self._on_error is not None:
                        try:
                            self._on_error(str(exc))
                        except Exception:
                            pass
                finally:
                    tuner_task.cancel()
                    await asyncio.gather(tuner_task, return_exceptions=True)
                    self._active_workers.clear()
                    self._running = False

            self._task = asyncio.create_task(_worker())
            return {
                "ok": True,
                "started": True,
                "preset": preset,
                "total": self._total,
                "core_control": cc,
                "autotuner_live": tuner_ctl.snapshot(),
                "discovered_gateways": self._discovered_gateways,
            }

    async def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        for proc in list(self._active_procs):
            if proc.returncode is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        for proc in list(self._active_procs):
            if proc.returncode is None:
                try:
                    proc.kill()
                except Exception:
                    pass
        self._active_procs.clear()
        self._active_workers.clear()
        self._running = False
        return {"ok": True, "stopped": True}
