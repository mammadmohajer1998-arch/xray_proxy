from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from config import DEFAULT_MIN_CLEAN_SCORE, ENGINE_VERSION, AppConfig
from cores.base_runner import detect_core_versions
from cores.singbox_runner import SingBoxRunner
from cores.xray_runner import XrayRunner
from parsers.json_exporter import parse_and_export_single_json
from pipeline.context import PipelineDeps, classify_healthy_outputs
from pipeline.runner import execute_pipeline
from precheck.dns_resolver import run_dns_precheck
from scanner.rescue_engine import RescueEngine
from utils.cf_cleaner import find_clean_cloudflare_ips
from utils.dashboard import Dashboard
from utils.io_helpers import ensure_utf8_console as _ensure_utf8_console, load_dotenv_file
from utils.isp_tuner import run_isp_preflight
from utils.net_socket import detect_host_public_ips
from utils.platform_env import (
    apply_android_profile,
    detect_platform,
    prepare_executable_binary,
    resolve_core_binary,
    tune_posix_fd_limit,
)
from utils.upstream import UpstreamProxy, parse_upstream_url

__all__ = ["classify_healthy_outputs", "main", "run_pipeline"]


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"Dual-Core Xray Proxy Engine {ENGINE_VERSION} (Clean Layered Architecture + Resumable Stages + Unified Auto-Tuner)"
    )
    parser.add_argument("-i", "--input", type=Path, default=None, help="Input .txt file with proxy URIs (default: proxies.txt when --sub is not set)")
    parser.add_argument("-s", "--sub", type=Path, default=None, help="Input .txt file with one subscription URL per line (e.g. sub.txt)")
    parser.add_argument("--sub-concurrency", type=int, default=None, help="Max concurrent subscription downloads (default: 8)")
    parser.add_argument("--sub-timeout", type=float, default=None, help="Per-subscription download timeout in seconds (default: 15.0)")
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("output"), help="Output directory")
    parser.add_argument("--json-out", type=Path, default=None, help="Unified JSON output path (default: output/all_proxies.json)")
    parser.add_argument("--live-json-dir", type=Path, default=None, help="Folder to save each healthy proxy as an importable single-proxy JSON during scan (default: output/live_proxies)")
    parser.add_argument("--show-live-healthy", action="store_true", help="Print per-proxy [ALIVE] lines in terminal during scan (disabled by default)")
    parser.add_argument("--quiet-live", action="store_true", help="(Default) Suppress per-proxy [ALIVE] lines in terminal during scan (live JSON files are still saved)")
    parser.add_argument("--db", type=Path, default=None, help="SQLite DB path (default: output/proxy_scanner.db)")
    parser.add_argument("--xray", type=Path, default=None, help="Path to xray binary (auto-detected: bin/xray.exe on Windows; bin/xray or $PREFIX/bin/xray on Android/Linux)")
    parser.add_argument("--singbox", type=Path, default=None, help="Path to sing-box binary (auto-detected: bin/sing-box.exe on Windows; bin/sing-box or $PREFIX/bin/sing-box on Android/Linux)")
    parser.add_argument("--platform", choices=["auto", "android", "windows", "linux"], default="auto", help="Target OS profile (default: auto-detect Android/Termux/Windows/Linux)")
    parser.add_argument(
        "--stage",
        choices=["all", "convert", "doctor"],
        default="all",
        help="'convert' runs Stage 1 only; 'doctor' runs environment diagnostics; 'all' runs full pipeline",
    )
    parser.add_argument("--doctor", action="store_true", help="Run pre-scan environment health diagnostics (Windows 11 / Android 16) and exit")
    parser.add_argument("--doctor-network", action="store_true", help="Include live DoH & host-IP reachability checks in --doctor")
    parser.add_argument("--doctor-json", action="store_true", help="Output --doctor diagnostics as formatted JSON")
    parser.add_argument("--web", action="store_true", help="Launch live Web Dashboard UI (web/index.html) and local SSE API server")
    parser.add_argument("--web-host", type=str, default="127.0.0.1", help="Web Dashboard bind host (default: 127.0.0.1)")
    parser.add_argument("--web-port", type=int, default=8765, help="Web Dashboard HTTP port (default: 8765)")
    parser.add_argument("--web-token", type=str, default="", help="Optional Web Dashboard auth token (or 'auto' to generate one, or WEB_AUTH_TOKEN env)")
    parser.add_argument("--dns-mode", choices=["doh", "auto", "udp"], default=None, help="DNS mode (default: doh)")
    parser.add_argument("--no-dns-cache", action="store_true", help="Disable persistent SQLite DNS cache")
    parser.add_argument("--upstream", type=str, default="", help="Local upstream proxy, e.g. socks5://127.0.0.1:10808")
    parser.add_argument(
        "--upstream-mode",
        choices=["dual", "only"],
        default="dual",
        help="'dual': Iran direct + CleanCF + FinalMask first, then filtered via Proxy; 'only': scan all via Proxy",
    )
    parser.add_argument("--upstream-concurrency", type=int, default=None, help="Max concurrent probes via --upstream (default: 80)")
    parser.add_argument("--clean-cf-file", type=Path, default=None, help="Optional clean_cf_ips.txt file for CleanCF revival")
    parser.add_argument("--no-preflight", action="store_true", help="Skip Stage 0 ISP Auto-Tuner (DoH/DPI benchmark)")
    parser.add_argument("--no-clean-cf", action="store_true", help="Disable Layer 2 Cloudflare Clean-IP Revival")
    parser.add_argument("--no-cf-clean-all", action="store_true", help="Do not substitute Clean CF IPs on all Cloudflare proxies before Pass 1")
    parser.add_argument("--no-cdn-remark-tag", action="store_true", help="Do not append [CDN:<type>] / [Direct] tag to healthy proxy remarks")
    parser.add_argument("--no-finalmask", action="store_true", help="Disable Layer 3 FinalMask Fragment/UDP-Noise rescue")
    parser.add_argument("--no-anti-dpi-cut", action="store_true", help="Skip 64KB anti-DPI-cut & download speed test")
    parser.add_argument("--no-subnet-quarantine", action="store_true", help="Disable /24 blackholed subnet quarantine in TCP precheck")
    parser.add_argument("--resume", action="store_true", help="Continue from exact last interrupted stage checkpoint (or SQLite history if no unfinished checkpoint exists)")
    parser.add_argument("--reset-checkpoint", action="store_true", help="Delete any unfinished stage checkpoint and start fresh")
    parser.add_argument("--resume-mode", choices=["all", "healthy-only"], default="all", help="SQLite cross-run resume policy: 'all' skips healthy+failed, 'healthy-only' skips only previously healthy proxies")
    parser.add_argument("--resume-ttl", type=float, default=24.0, help="Resume lookback window in hours when no unfinished run exists (0=all history)")
    parser.add_argument("--rescan-last", choices=["", "healthy", "failed", "both"], default="", help="Targeted full scan ONLY on proxies from the last run in SQLite: healthy, failed, or both")
    parser.add_argument("--rescan-run-id", type=int, default=0, help="Specific SQLite run_id to rescan with --rescan-last (0=latest run)")
    parser.add_argument("--rescan-failure-stages", type=str, default="", help="Optional comma-separated failure_stage filter when --rescan-last includes failed (e.g. tcp_precheck,rescue_timeout)")
    parser.add_argument("--smart-order", action="store_true", help="Prioritize previously healthy & new proxies first using SQLite history")
    parser.add_argument("--auto-tune", action="store_true", help="(Default) Enable live OS CPU/RAM/NIC/Error dynamic Auto-Tuner")
    parser.add_argument("--no-auto-tune", action="store_true", help="Manually disable live Auto-Tuner and use fixed configured parameters")
    parser.add_argument("--auto-tune-interval", type=float, default=None, help="Live Auto-Tuner sampling & adjustment interval in seconds (default: 2.0)")
    parser.add_argument(
        "--scan-mode",
        choices=["ultra_fast", "fast", "balanced", "deep", "overdrive", "kyc", "dual10808"],
        default="",
        help="Preset scan speed mode auto-filling all timeouts, concurrencies, AIMD, and tier factors",
    )
    parser.add_argument("--auto-tune-profile", choices=["balanced", "turbo", "overdrive"], default=None, help="Auto-Tuner utilization profile: balanced (standard), turbo (high), overdrive (maximum above-standard utilization)")
    parser.add_argument("--retain-runs", type=int, default=20, help="Keep latest N scan runs in SQLite and prune older history (0=unlimited)")
    parser.add_argument("--fetch-subs", action="store_true", help="Download and expand http(s) subscription URLs found in input file")
    parser.add_argument("--no-shuffle", action="store_true", help="Disable anti-hammering IP/subnet interleaved shuffle")
    parser.add_argument("--speedtest-top", type=int, default=0, metavar="N", help="Run Warm Ping & 64KB Anti-DPI-Cut only on top N fastest healthy proxies (0=all)")
    parser.add_argument("--speed-url", type=str, default="", help="Custom download URL or Worker for 64KB Anti-DPI-Cut speed test")
    parser.add_argument("--no-streaming", action="store_true", help="Run TCP Pre-Check and Core Scan sequentially")
    parser.add_argument("--no-parallel-dns", action="store_true", help="Wait for all DNS resolution to finish before starting TCP/Core Scan (disable parallel streaming DNS)")
    parser.add_argument("--no-tcp-precheck", action="store_true", help="Disable Stage 3 TCP precheck")
    parser.add_argument("--no-dual-core", action="store_true", help="Use Xray only (disable sing-box routing)")
    parser.add_argument("--no-warm-ping", action="store_true", help="Skip Warm Ping calibration")
    parser.add_argument("--batch-size", type=int, default=None, help="Outbounds per core instance (default: 10)")
    parser.add_argument("--xray-instances", type=int, default=None, help="Parallel xray.exe instances (default: 24)")
    parser.add_argument("--singbox-instances", type=int, default=None, help="Parallel sing-box.exe instances (default: 4)")
    parser.add_argument("--tcp-concurrency", type=int, default=None, help="TCP precheck concurrent sockets (default: 150)")
    parser.add_argument("--strict-anti-leak", action="store_true", help="Abort scan if host public IP cannot be detected for anti-leak guard")
    parser.add_argument("--require-verified-ip", action="store_true", help="Do not mark 204-only proxies as ALIVE without a verified exit IPv4/IPv6")
    parser.add_argument("--ip2location-key", type=str, default="", help="IP2Location.io API key (or set in config.py / .env / IP2LOCATION_API_KEY)")
    parser.add_argument("--proxycheck-key", type=str, default="", help="proxycheck.io API key (or set in config.py / .env / PROXYCHECK_API_KEY)")
    parser.add_argument("--ipapi-key", type=str, default="", help="ipapi.is API key (or set in config.py / .env / IPAPI_IS_API_KEY)")
    parser.add_argument("--abuseipdb-key", type=str, default="", help="AbuseIPDB API key (or set in config.py / .env / ABUSEIPDB_API_KEY)")
    parser.add_argument("--ip-check-keyless", action="store_true", help="Enable real-time IP cleanliness check using IP2Location.io keyless mode (1,000 queries/day)")
    parser.add_argument("--accept-basic-clean", action="store_true", help="Allow basic/free-plan IP responses (without security flags) to be labeled Clean Residential")
    parser.add_argument("--no-ip-quality", action="store_true", help="Disable real-time IP cleanliness scoring")
    parser.add_argument("--min-clean-score", type=int, default=DEFAULT_MIN_CLEAN_SCORE, help=f"Minimum 0-100 cleanliness score for output/clean_residential.txt (default: {DEFAULT_MIN_CLEAN_SCORE})")
    parser.add_argument("--ip-cache-days", type=int, default=None, help="SQLite IP intelligence cache TTL in days (default: 0 = never re-check already analyzed IPs)")
    parser.add_argument("--ip-api-delay", type=float, default=None, help="Minimum delay in seconds between IP2Location API requests (default: 0.35)")
    parser.add_argument("--ip-concurrency", type=int, default=None, help="Concurrent IP cleanliness workers (1-8, default: 3)")
    parser.add_argument("--target-healthy", type=int, default=0, help="Early-stop scan once N healthy proxies are found (0=disabled)")
    parser.add_argument("--target-clean", type=int, default=0, help="Early-stop scan once N clean residential IPs are found (0=disabled)")
    parser.add_argument("--cf-mode", choices=["quick", "normal", "full"], default=None, help="Cloudflare /24 clean-IP sampling mode (default: normal)")
    parser.add_argument("--serial-benchmark-top", type=int, default=0, metavar="N", help="Run strictly serial (concurrency=1) real speed + upload + stability/Jitter benchmark on Top N proxies")
    parser.add_argument("--serial-benchmark-bytes", type=int, default=1048576, help="Download bytes per proxy for serial benchmark (default: 1MB)")
    parser.add_argument("--no-upload-check", action="store_true", help="Disable HTTP POST upload test inside serial benchmark")
    parser.add_argument("--site-check", type=str, default="", help="Comma-separated target sites to test unlock (e.g. google,youtube,github,telegram,openai)")
    parser.add_argument("--no-multi-export", action="store_true", help="Disable multi-format exports (Base64, Clash YAML, sing-box JSON, country/protocol split)")
    parser.add_argument("--routing-mode", choices=["iran-smart", "global"], default="iran-smart", help="Export routing mode for Clash/sing-box/Xray (default: iran-smart)")
    parser.add_argument("--no-block-ads", action="store_true", help="Disable ad/tracker blocking rules in exported Clash/sing-box/Xray configs")
    parser.add_argument("--resident-pool", action="store_true", help="Enable Resident Core Pool with Hot-Swap API slots")
    parser.add_argument("--install-cores", action="store_true", help="Auto-download latest compatible xray & sing-box binaries into bin/ (supports --upstream)")
    parser.add_argument("--mtproto", type=Path, default=None, help="Check Telegram MTProto proxy links (tg://proxy / t.me/proxy) from a text file and exit")
    parser.add_argument("--strict-security", action="store_true", help="Pre-filter unencrypted/plaintext or TLS allowInsecure=1 configs before scanning")
    parser.add_argument("--udp-nat-check", action="store_true", help="Run real SOCKS5 UDP Relay + STUN RFC 5780 NAT type check (FullCone/Symmetric/NoUDP) on Top-N")
    parser.add_argument("--dpi-grid-scan", action="store_true", help="Run 2-phase adaptive ISP Fragment grid search (packets x length x interval) with 24h SQLite cache")
    parser.add_argument("--warp-chain", action="store_true", help="Auto-generate Proxy-over-WARP chained Xray/sing-box configs for fast datacenter-IP proxies")
    parser.add_argument("--warp-key", type=str, default="", help="Optional WireGuard private key for Proxy-over-WARP chains")
    parser.add_argument("--warp-endpoint", type=str, default="162.159.192.1:2408", help="WARP endpoint host:port (default: 162.159.192.1:2408)")
    parser.add_argument("--warp-reserved", type=str, default="", help="Optional comma-separated 3 reserved bytes for WARP (e.g. 12,34,56)")
    parser.add_argument("--gateway-strategy", choices=["lowest-ping", "cleanest-ip", "round-robin", "sticky-per-host"], default="lowest-ping", help="Local rotating gateway node selection strategy")
    parser.add_argument("--kyc-audit", action="store_true", help="Run 100%% free KYC/Banking readiness audit (Spamhaus ZEN/DNSBL, RDAP/BGP/RPKI, rDNS, Multi-GeoIP, open ports, Elite headers & Sticky IP) — zero paid APIs")
    parser.add_argument("--kyc-audit-top", type=int, default=10, metavar="N", help="Number of top healthy proxies to run free KYC/Banking audit on (default: 10)")
    parser.add_argument("--ipqs-key", type=str, default="", help="Optional IPQualityScore free API key (1,000/mo, cached in SQLite)")
    parser.add_argument("--scamalytics-user", type=str, default="", help="Optional Scamalytics username or base URL")
    parser.add_argument("--scamalytics-key", type=str, default="", help="Optional Scamalytics free API key (5,000/mo, cached in SQLite)")
    parser.add_argument("--no-shodan-idb", action="store_true", help="Disable free keyless Shodan InternetDB lookup during KYC audit")
    parser.add_argument("--discover-subs", action="store_true", help="Auto-discover proxy subscription URLs from GitHub/Web/Telegram and build sub.txt")
    parser.add_argument("--github-token", type=str, default="", help="Optional GitHub token (or GITHUB_TOKEN env) for higher discovery API rate limit")
    parser.add_argument("--discover-keywords", type=str, default="", help="Comma-separated GitHub search keywords for --discover-subs")
    parser.add_argument("--discover-max-repos", type=int, default=15, help="Max GitHub repos to crawl in --discover-subs (default: 15)")
    parser.add_argument("--discover-min-proxies", type=int, default=3, help="Min valid proxies per subscription file in --discover-subs (default: 3)")
    parser.add_argument("--discover-replace", action="store_true", help="Replace sub.txt instead of merging when running --discover-subs")
    parser.add_argument("--recheck-healthy", action="store_true", help="Ultra-fast Keep-Alive recheck on previously healthy proxies from SQLite/verified.txt")
    parser.add_argument("--recheck-max", type=int, default=500, help="Max previously healthy nodes to recheck with --recheck-healthy (default: 500)")
    parser.add_argument("--autopilot", action="store_true", help="Run 24/7 headless Auto-Pilot daemon (discover -> scan/recheck -> prune -> publish)")
    parser.add_argument("--autopilot-interval", type=int, default=180, help="Auto-Pilot cycle interval in minutes (default: 180)")
    parser.add_argument("--autopilot-mode", choices=["smart", "recheck", "full"], default="smart", help="Auto-Pilot cycle mode (default: smart)")
    parser.add_argument("--publish-now", action="store_true", help="Publish current outputs to configured Telegram / Private Gist / Webhook channels")
    parser.add_argument("--utls-rotate", action="store_true", help="Rotate realistic uTLS browser fingerprints (chrome/firefox/safari/edge/ios) to resist JA3/JA4 blocking")
    parser.add_argument("--failed-retry-passes", type=int, default=None, help="Multi-pass retry waves on retryable failed proxies (0-5, default: 2)")
    parser.add_argument("--failed-retry-cooldown", type=float, default=None, help="Cooldown seconds between multi-pass retry waves (default: 2.0)")
    parser.add_argument("--no-failed-retry-rotate-ip", action="store_true", help="Disable automatic alternate DNS IP rotation during failed-proxy retry waves")
    parser.add_argument("--no-failed-retry-rotate-utls", action="store_true", help="Disable automatic uTLS fingerprint rotation during failed-proxy retry waves")
    parser.add_argument("--no-tiered-funnel", action="store_true", help="Disable 3-tier cascade funnel (Ultra-Fast -> Fast -> Normal) and use legacy single-pass Layer 1.")
    parser.add_argument("--tiered-mode", choices=["cascade", "ultra_fast", "fast", "normal"], default=None, help="3-tier cascade mode: cascade (all 3 tiers), ultra_fast (tier 1 only), fast (tiers 1+2), normal (deep tier 3 only).")
    parser.add_argument("--no-region-batch", action="store_true", help="Disable automatic same-country/same-region 5-proxy Failover Batch export (v89)")
    parser.add_argument("--region-batch-size", type=int, default=None, help="Healthy proxies per same-country/same-region Failover Batch (default: 5, range 2..50)")
    parser.add_argument("--region-batch-country", type=str, default=None, help="Target ISO-2 country code for regional Failover Batch (e.g. DE, NL)")
    parser.add_argument("--region-batch-region", type=str, default=None, help="Preferred region/city inside the target country (e.g. Frankfurt, Amsterdam)")
    parser.add_argument("--region-batch-strategy", choices=["leastPing", "fallback"], default=None, help="Failover strategy inside regional batch (leastPing or fallback)")
    parser.add_argument("--antidetect-export", action="store_true", help="Export bulk Anti-Detect profiles (Dolphin{anty}, AdsPower, GoLogin, JSON) into output/exports/")
    parser.add_argument("--warp-register", action="store_true", help="Auto-register a free Cloudflare WARP account (pure-Python X25519) and save to output/warp_account.json")
    parser.add_argument("--warp-scan", action="store_true", help="Scan official Cloudflare WARP UDP endpoints and save fastest endpoints to output/warp_endpoints.txt")
    parser.add_argument("--amneziawg-export", action="store_true", help="Generate AmneziaWG .conf + amneziawg:// URI + WARP-in-WARP sing-box JSON from saved/new WARP account")
    parser.add_argument("--smart-chain", action="store_true", help="Auto-build 2-hop Iran-Entry -> Clean-Residential/KYC-Exit configs (Xray/sing-box/Clash)")
    parser.add_argument("--security-audit", action="store_true", help="Enable in-tunnel MITM/tampering/DNS-leak security audit")
    parser.add_argument("--sync-rules", action="store_true", help="Sync & cache local Iran routing rule-sets (Clash YAML + sing-box JSON) into output/rules/ and exit")
    parser.add_argument("--scan-reality", action="store_true", help="Scan TLS 1.3 + ALPN h2 REALITY SNI/Dest targets from your ISP and save output/reality_targets.json & reality_snis.txt")
    parser.add_argument("--reality-targets", type=str, default="", help="Optional comma-separated domains, host:port, or IPv4 CIDRs for --scan-reality")
    return parser.parse_args()


_DISABLE_FLAG_MAP: tuple[tuple[str, str], ...] = (
    ("no_shuffle", "enable_anti_hammer_shuffle"),
    ("no_preflight", "enable_isp_preflight"),
    ("no_clean_cf", "enable_clean_cf_revival"),
    ("no_cf_clean_all", "scan_all_cf_with_clean_ip"),
    ("no_cdn_remark_tag", "tag_cdn_in_remark"),
    ("no_finalmask", "enable_finalmask_rescue"),
    ("no_anti_dpi_cut", "enable_anti_dpi_cut_check"),
    ("no_subnet_quarantine", "enable_subnet_24_quarantine"),
    ("no_streaming", "enable_streaming"),
    ("no_parallel_dns", "enable_parallel_dns"),
    ("no_tcp_precheck", "enable_tcp_precheck"),
    ("no_dual_core", "enable_dual_core"),
    ("no_warm_ping", "enable_warm_ping"),
)

_API_KEY_MAP: tuple[tuple[str, str, str], ...] = (
    ("ip2location_key", "IP2LOCATION_API_KEY", "ip2location_api_key"),
    ("proxycheck_key", "PROXYCHECK_API_KEY", "proxycheck_api_key"),
    ("ipapi_key", "IPAPI_IS_API_KEY", "ipapi_is_api_key"),
    ("abuseipdb_key", "ABUSEIPDB_API_KEY", "abuseipdb_api_key"),
    ("ipqs_key", "IPQS_API_KEY", "ipqs_api_key"),
    ("scamalytics_user", "SCAMALYTICS_USERNAME", "scamalytics_username"),
    ("scamalytics_key", "SCAMALYTICS_API_KEY", "scamalytics_api_key"),
)

_OPTIONAL_INT_BOUNDS: tuple[tuple[str, str, int, int | None], ...] = (
    ("min_clean_score", "ip_quality_min_clean_score", 0, 100),
    ("ip_cache_days", "ip_quality_cache_days", 0, None),
    ("ip_concurrency", "ip_quality_concurrency", 1, 8),
)


def _resolve_input_sources(cfg: AppConfig, args: argparse.Namespace) -> None:
    sub_arg: Path | None = getattr(args, "sub", None)
    input_arg: Path | None = getattr(args, "input", None)
    if input_arg is not None and sub_arg is None:
        cfg.input_file = input_arg
        cfg.sub_file = None
        cfg.read_proxy_input_file = True
    elif input_arg is None and sub_arg is not None:
        cfg.sub_file = sub_arg
        cfg.input_file = sub_arg
        cfg.read_proxy_input_file = False
    elif input_arg is not None and sub_arg is not None:
        cfg.input_file = input_arg
        cfg.sub_file = sub_arg
        cfg.read_proxy_input_file = True
    else:
        default_proxies = Path("proxies.txt")
        default_subs = Path("sub.txt")
        if default_proxies.exists():
            cfg.input_file = default_proxies
            cfg.sub_file = None
            cfg.read_proxy_input_file = True
        elif default_subs.exists():
            cfg.sub_file = default_subs
            cfg.input_file = default_subs
            cfg.read_proxy_input_file = False
        else:
            cfg.input_file = default_proxies
            cfg.sub_file = None
            cfg.read_proxy_input_file = True


def _apply_output_paths(cfg: AppConfig, args: argparse.Namespace) -> None:
    cfg.output_dir = args.output_dir
    cfg.single_json_path = args.json_out or (args.output_dir / "all_proxies.json")
    cfg.db_path = args.db or (args.output_dir / "proxy_scanner.db")
    live_json_arg = getattr(args, "live_json_dir", None)
    cfg.live_json_dir = live_json_arg if live_json_arg is not None else (args.output_dir / "live_proxies")
    cfg.show_live_healthy = bool(getattr(args, "show_live_healthy", False)) and not bool(getattr(args, "quiet_live", False))
    cfg.checkpoint_file = args.output_dir / ".scan_checkpoint.json"
    cfg.live_working_txt = args.output_dir / "candidates-live.txt"
    cfg.live_working_jsonl = args.output_dir / "candidates-live.jsonl"
    cfg.verified_working_txt = args.output_dir / "verified.txt"
    cfg.unverified_64kb_txt = args.output_dir / "unverified_64kb.txt"
    cfg.dpi_cut_txt = args.output_dir / "dpi_cut.txt"
    cfg.finalmask_ready_json = args.output_dir / "finalmask_ready.json"
    cfg.sub_fetched_txt = args.output_dir / "sub_fetched_proxies.txt"
    cfg.clean_residential_txt = args.output_dir / "clean_residential.txt"
    cfg.kyc_bank_ready_txt = args.output_dir / "kyc_bank_ready.txt"
    cfg.kyc_audit_report_json = args.output_dir / "kyc_audit_report.json"


def _configure_platform_and_binaries(cfg: AppConfig, args: argparse.Namespace) -> None:
    plat_override = getattr(args, "platform", "auto") or "auto"
    plat_info = detect_platform(plat_override)
    if plat_info.is_posix:
        soft_fd, hard_fd = tune_posix_fd_limit(8192)
        if soft_fd != plat_info.nofile_soft:
            plat_info = detect_platform(
                plat_override,
                total_ram_mb_override=plat_info.total_ram_mb,
                cpu_cores_override=plat_info.cpu_cores,
                nofile_override=(soft_fd, hard_fd),
            )

    explicit_cli: set[str] = {
        cli_k
        for cli_k in ("batch_size", "xray_instances", "singbox_instances", "tcp_concurrency", "upstream_concurrency")
        if getattr(args, cli_k, None) is not None
    }
    cfg.explicit_resource_bounds = set(explicit_cli)
    apply_android_profile(cfg, plat_info, explicit_cli_keys=explicit_cli)

    resolved_xray = resolve_core_binary("xray", getattr(args, "xray", None), platform_info=plat_info)
    resolved_sb = resolve_core_binary("sing-box", getattr(args, "singbox", None), platform_info=plat_info)
    cfg.xray_bin = prepare_executable_binary(resolved_xray, platform_info=plat_info)
    cfg.singbox_bin = prepare_executable_binary(resolved_sb, platform_info=plat_info)


def _apply_cli_overrides(cfg: AppConfig, args: argparse.Namespace) -> None:
    cfg.resume_from_db = bool(args.resume)
    cfg.resume_mode = args.resume_mode
    cfg.resume_ttl_hours = max(0.0, float(args.resume_ttl))
    rescan_mode = str(getattr(args, "rescan_last", "") or "").strip().lower()
    if rescan_mode in {"healthy", "failed", "both"}:
        cfg.rescan_last_run = rescan_mode
    rescan_rid = int(getattr(args, "rescan_run_id", 0) or 0)
    if rescan_rid > 0:
        cfg.rescan_run_id = rescan_rid
    rescan_stgs = str(getattr(args, "rescan_failure_stages", "") or "").strip()
    if rescan_stgs:
        cfg.rescan_failure_stages = rescan_stgs
    if cfg.rescan_last_run in {"healthy", "failed", "both"}:
        cfg.read_proxy_input_file = False
        cfg.sub_file = None
        cfg.resume_from_db = False
    cfg.strict_anti_leak = bool(args.strict_anti_leak)
    cfg.require_verified_exit_ip = bool(args.require_verified_ip)
    cfg.enable_smart_order = bool(args.smart_order)
    if getattr(args, "no_auto_tune", False):
        cfg.enable_auto_tune = False
    elif getattr(args, "auto_tune", False):
        cfg.enable_auto_tune = True
    at_int = getattr(args, "auto_tune_interval", None)
    if at_int is not None and at_int > 0:
        cfg.auto_tune_interval_sec = max(0.5, float(at_int))
    at_prof = str(getattr(args, "auto_tune_profile", "") or "").strip().lower()
    if at_prof in {"balanced", "turbo", "overdrive"}:
        cfg.auto_tune_profile = at_prof
    cfg.sqlite_retain_runs = max(0, int(args.retain_runs))
    cfg.fetch_subscriptions = bool(args.fetch_subs)
    sub_conc = getattr(args, "sub_concurrency", None)
    if sub_conc is not None and sub_conc > 0:
        cfg.sub_fetch_concurrency = max(1, min(32, int(sub_conc)))
    sub_to = getattr(args, "sub_timeout", None)
    if sub_to is not None and sub_to > 0:
        cfg.sub_fetch_timeout_sec = max(3.0, float(sub_to))

    for arg_name, cfg_attr in _DISABLE_FLAG_MAP:
        if getattr(args, arg_name, False):
            setattr(cfg, cfg_attr, False)

    if args.speedtest_top and args.speedtest_top > 0:
        cfg.speedtest_top_n = int(args.speedtest_top)
    if args.speed_url:
        cfg.custom_speed_url = args.speed_url.strip()
    if args.dns_mode:
        cfg.dns_mode = args.dns_mode
    if args.no_dns_cache:
        cfg.dns_cache_ttl_hours = 0.0
    if args.upstream:
        cfg.upstream_url = args.upstream.strip()
    if args.upstream_mode:
        cfg.upstream_mode = args.upstream_mode
    if args.clean_cf_file:
        cfg.clean_cf_ips_file = args.clean_cf_file

    # اعتبارسنجی و محدودسازی یکپارچه تمام آرگومان‌های هم‌زمانی و تعداد هسته (جلوگیری از مقادیر ۰/منفی/نجومی)
    if args.upstream_concurrency is not None:
        cfg.upstream_concurrency = max(10, min(1000, int(args.upstream_concurrency)))
    if args.batch_size is not None:
        bs = max(1, min(100, int(args.batch_size)))
        cfg.batch_size_per_core = bs
        cfg.upstream_batch_size = bs
        cfg.stream_min_batch_size = min(cfg.stream_min_batch_size, bs)
    if args.xray_instances is not None:
        cfg.xray_instances = max(1, min(128, int(args.xray_instances)))
    if args.singbox_instances is not None:
        cfg.singbox_instances = max(1, min(32, int(args.singbox_instances)))
    if args.tcp_concurrency is not None:
        cfg.tcp_precheck_concurrency = max(10, min(2000, int(args.tcp_concurrency)))
    cfg.target_healthy_count = max(0, int(getattr(args, "target_healthy", 0) or 0))
    cfg.target_clean_count = max(0, int(getattr(args, "target_clean", 0) or 0))
    cf_m_raw = getattr(args, "cf_mode", None)
    if cf_m_raw:
        cf_m = str(cf_m_raw).strip().lower()
        if cf_m in {"quick", "normal", "full"}:
            cfg.cf_scan_mode = cf_m
    cfg.serial_benchmark_top_n = max(0, int(getattr(args, "serial_benchmark_top", 0) or 0))
    sb_b = int(getattr(args, "serial_benchmark_bytes", 1048576) or 1048576)
    cfg.serial_benchmark_bytes = max(65536, min(20 * 1024 * 1024, sb_b))
    if getattr(args, "no_upload_check", False):
        cfg.serial_benchmark_upload = False
    raw_sites = str(getattr(args, "site_check", "") or "").strip()
    if raw_sites:
        cfg.site_check_targets = tuple(s.strip() for s in raw_sites.split(",") if s.strip())
    if getattr(args, "no_multi_export", False):
        cfg.enable_multi_export = False
    rm_val = str(getattr(args, "routing_mode", "iran-smart") or "iran-smart").strip().lower()
    if rm_val in {"iran-smart", "global"}:
        cfg.export_routing_mode = rm_val
    if getattr(args, "no_block_ads", False):
        cfg.export_block_ads = False
    if getattr(args, "utls_rotate", False):
        cfg.enable_utls_rotate = True
    if getattr(args, "failed_retry_passes", None) is not None:
        cfg.failed_retry_passes = max(0, min(5, int(args.failed_retry_passes)))
    if getattr(args, "failed_retry_cooldown", None) is not None:
        cfg.failed_retry_cooldown_sec = max(0.0, min(15.0, float(args.failed_retry_cooldown)))
    if getattr(args, "no_failed_retry_rotate_ip", False):
        cfg.failed_retry_rotate_ip = False
    if getattr(args, "no_failed_retry_rotate_utls", False):
        cfg.failed_retry_rotate_utls = False
    if getattr(args, "no_tiered_funnel", False):
        cfg.enable_tiered_funnel = False
    if getattr(args, "tiered_mode", None):
        from scanner.tiered_funnel import normalize_tier_mode
        cfg.tiered_funnel_mode = normalize_tier_mode(args.tiered_mode)
    if getattr(args, "no_region_batch", False):
        cfg.enable_regional_batches = False
    if getattr(args, "region_batch_size", None) is not None:
        cfg.regional_batch_size = max(2, min(50, int(args.region_batch_size)))
    if getattr(args, "region_batch_country", None):
        cfg.regional_batch_country = str(args.region_batch_country).strip().upper()[:2]
    if getattr(args, "region_batch_region", None):
        cfg.regional_batch_region = str(args.region_batch_region).strip()
    if getattr(args, "region_batch_strategy", None) in {"leastPing", "fallback"}:
        cfg.regional_batch_strategy = str(args.region_batch_strategy)
    if getattr(args, "antidetect_export", False):
        cfg.enable_antidetect_export = True
    if getattr(args, "smart_chain", False):
        cfg.enable_smart_chain = True
    if getattr(args, "security_audit", False):
        cfg.enable_security_audit = True
    if getattr(args, "resident_pool", False):
        cfg.enable_resident_pool = True
    if getattr(args, "strict_security", False):
        cfg.strict_security = True
    if getattr(args, "udp_nat_check", False):
        cfg.enable_udp_nat_check = True
    if getattr(args, "dpi_grid_scan", False):
        cfg.enable_dpi_grid_scan = True
    if getattr(args, "warp_chain", False):
        cfg.enable_warp_chain = True
    wk = str(getattr(args, "warp_key", "") or "").strip()
    if wk:
        cfg.warp_private_key = wk
    wep = str(getattr(args, "warp_endpoint", "") or "").strip()
    if wep:
        cfg.warp_endpoint = wep
    wr = str(getattr(args, "warp_reserved", "") or "").strip()
    if wr:
        cfg.warp_reserved = wr
    gws = str(getattr(args, "gateway_strategy", "") or "").strip()
    if gws:
        cfg.gateway_strategy = gws
    if getattr(args, "kyc_audit", False):
        cfg.enable_kyc_audit = True
    ktop = getattr(args, "kyc_audit_top", None)
    if ktop is not None and int(ktop) > 0:
        cfg.kyc_audit_top_n = max(1, min(100, int(ktop)))
    if getattr(args, "no_shodan_idb", False):
        cfg.enable_shodan_internetdb = False


def _apply_api_keys_and_ip_quality(cfg: AppConfig, args: argparse.Namespace) -> None:
    # بارگذاری خودکار .env محلی (بدون بازنویسی متغیرهای محیطی سیستم‌عامل)
    load_dotenv_file()
    for cli_attr, env_name, cfg_attr in _API_KEY_MAP:
        cli_val = (getattr(args, cli_attr, "") or "").strip()
        env_val = os.environ.get(env_name, "").strip()
        if cli_val:
            setattr(cfg, cfg_attr, cli_val)
        elif env_val:
            setattr(cfg, cfg_attr, env_val)

    cfg.ip_quality_keyless = bool(getattr(args, "ip_check_keyless", False))
    cfg.ip_quality_accept_basic_clean = bool(getattr(args, "accept_basic_clean", False))
    if getattr(args, "no_ip_quality", False):
        cfg.enable_ip_quality_check = False

    for arg_k, cfg_k, lo, hi in _OPTIONAL_INT_BOUNDS:
        raw_v = getattr(args, arg_k, None)
        if raw_v is not None and (arg_k != "ip_concurrency" or raw_v > 0):
            clamped = max(lo, int(raw_v))
            setattr(cfg, cfg_k, min(hi, clamped) if hi is not None else clamped)

    ip_dl = getattr(args, "ip_api_delay", None)
    if ip_dl is not None and ip_dl >= 0:
        cfg.ip_quality_api_delay_sec = float(ip_dl)


def _build_config(args: argparse.Namespace) -> tuple[AppConfig, UpstreamProxy | None]:
    from utils.advanced_config_registry import apply_advanced_config_overrides

    cfg = AppConfig()
    _resolve_input_sources(cfg, args)
    _apply_output_paths(cfg, args)
    _configure_platform_and_binaries(cfg, args)
    scan_mode_arg = str(getattr(args, "scan_mode", "") or "").strip().lower()
    if scan_mode_arg:
        from utils.scan_speed_modes import apply_scan_mode_to_config
        apply_scan_mode_to_config(cfg, scan_mode_arg, platform_info=detect_platform(getattr(args, "platform", "auto")))
    adv_ov = getattr(args, "advanced_overrides", None)
    if isinstance(adv_ov, dict) and adv_ov:
        apply_advanced_config_overrides(cfg, adv_ov, project_root=getattr(args, "project_root", None))
    _apply_cli_overrides(cfg, args)
    _apply_api_keys_and_ip_quality(cfg, args)
    upstream = parse_upstream_url(cfg.upstream_url) if cfg.upstream_url else None
    cfg.ensure_dirs()
    return cfg, upstream


async def run_pipeline(args: argparse.Namespace, *, event_bus: object | None = None) -> int:
    """نقطه اتصال CLI به ارکستراتور لایه‌بندی‌شده pipeline.runner.execute_pipeline (و --doctor / --web)."""
    if bool(getattr(args, "scan_reality", False)):
        from utils.reality_scanner import scan_reality_targets

        out_dir = getattr(args, "output_dir", Path("output"))
        raw_t = str(getattr(args, "reality_targets", "") or "").strip() or None
        rep = await scan_reality_targets(raw_t, output_dir=out_dir)
        print(
            f"[OK] REALITY Target Scan ({rep['elapsed_sec']}s): suitable={rep['suitable_count']}/{rep['tested']} "
            f"(Ideal={rep['ideal_count']}) | best={rep['best_sni'] or '-'} ({rep['best_latency_ms'] or '-'}ms) -> {out_dir / 'reality_snis.txt'}"
        )
        return 0

    if bool(getattr(args, "sync_rules", False)):
        from utils.rule_sets import sync_community_iran_rules

        load_dotenv_file()
        out_dir = getattr(args, "output_dir", Path("output"))
        up_raw = getattr(args, "upstream", "") or ""
        up_obj = parse_upstream_url(up_raw) if up_raw.strip() else None
        r_info = await sync_community_iran_rules(out_dir, upstream=up_obj)
        print(f"[OK] Local Iran Rule-Sets Ready -> {r_info['rules_dir']} | Iran={r_info['iran_domains_count']:,} | Ads={r_info['ad_domains_count']:,} | {r_info['note']}")
        return 0

    if bool(getattr(args, "warp_register", False)) or bool(getattr(args, "warp_scan", False)) or bool(getattr(args, "amneziawg_export", False)):
        from utils.io_helpers import atomic_write_bytes
        from utils.warp_toolkit import (
            build_amneziawg_uri,
            build_warp_in_warp_singbox,
            generate_amneziawg_params,
            load_warp_account,
            register_warp_account,
            render_amneziawg_conf,
            scan_warp_endpoints,
        )
        from utils import json_compat as _oj

        load_dotenv_file()
        out_dir = getattr(args, "output_dir", Path("output"))
        out_dir.mkdir(parents=True, exist_ok=True)
        up_raw = getattr(args, "upstream", "") or ""
        up_obj = parse_upstream_url(up_raw) if up_raw.strip() else None
        acct_path = out_dir / "warp_account.json"
        acct = load_warp_account(acct_path)

        if bool(getattr(args, "warp_register", False)) or (bool(getattr(args, "amneziawg_export", False)) and acct is None):
            acct = await register_warp_account(upstream=up_obj, save_path=acct_path)
            print(f"[OK] Registered Cloudflare WARP Account -> {acct_path} | IPv4={acct.local_v4} | reserved={acct.reserved} | endpoint={acct.endpoint}")

        best_ep = acct.endpoint if acct is not None else "162.159.192.1:2408"
        if bool(getattr(args, "warp_scan", False)):
            sc_res = await scan_warp_endpoints(
                sample_size=60, top_n=12, reserved=(acct.reserved if acct else None), output_dir=out_dir
            )
            if sc_res["best_endpoint"]:
                best_ep = sc_res["best_endpoint"]
            print(f"[OK] WARP Endpoint Scan ({sc_res['elapsed_sec']}s): reachable={sc_res['reachable']}/{sc_res['tested']} | best={best_ep}")

        if bool(getattr(args, "amneziawg_export", False)) and acct is not None:
            awg_p = generate_amneziawg_params(for_cloudflare_warp=True)
            conf_txt = render_amneziawg_conf(acct, awg_p, endpoint_override=best_ep)
            awg_uri = build_amneziawg_uri(acct, awg_p, endpoint_override=best_ep)
            wow_cfg = build_warp_in_warp_singbox(acct, entry_endpoint=best_ep)
            atomic_write_bytes(out_dir / "warp_amneziawg.conf", conf_txt.encode("utf-8"), fsync=True)
            atomic_write_bytes(out_dir / "warp_amneziawg_uri.txt", (awg_uri + "\n").encode("utf-8"), fsync=True)
            atomic_write_bytes(out_dir / "warp_in_warp_singbox.json", _oj.dumps(wow_cfg, option=_oj.OPT_INDENT_2), fsync=True)
            print(f"[OK] Exported AmneziaWG -> {out_dir / 'warp_amneziawg.conf'} & WARP-in-WARP -> {out_dir / 'warp_in_warp_singbox.json'}")
        return 0

    if bool(getattr(args, "recheck_healthy", False)):
        from utils.keepalive_recheck import run_keepalive_recheck
        from utils.notifier import PublishSummary, publish_all_channels
        from utils.settings_store import SettingsStore

        cfg_r, up_r = _build_config(args)
        rep = await run_keepalive_recheck(
            cfg_r,
            max_nodes=max(1, int(getattr(args, "recheck_max", 500) or 500)),
            upstream=up_r,
        )
        print(
            f"[OK] Keep-Alive Recheck ({rep.source}) in {rep.elapsed_sec:.1f}s | "
            f"Alive={rep.alive_count}/{rep.total_candidates} | Dead={rep.dead_count} | "
            f"Clean={rep.clean_alive_count} | Bank-Ready={rep.kyc_alive_count} | Fastest={rep.fastest_ms or '-'}ms"
        )
        if bool(getattr(args, "publish_now", False)):
            st_s = SettingsStore().load()
            pub_res = await publish_all_channels(
                settings=st_s,
                output_dir=cfg_r.output_dir,
                summary=PublishSummary(
                    mode="recheck",
                    healthy_count=rep.alive_count,
                    clean_count=rep.clean_alive_count,
                    kyc_ready_count=rep.kyc_alive_count,
                    failed_count=rep.dead_count,
                    elapsed_sec=rep.elapsed_sec,
                    fastest_ms=rep.fastest_ms,
                ),
                upstream=up_r,
            )
            print(f"[PUBLISH] ok={pub_res['ok_count']}/{pub_res['total_channels']} | gist={pub_res['gist_url'] or '-'}")
        return 0

    if bool(getattr(args, "publish_now", False)) and not bool(getattr(args, "autopilot", False)) and not bool(getattr(args, "web", False)):
        from utils.autopilot import publish_from_output_dir
        from utils.settings_store import SettingsStore

        load_dotenv_file()
        up_raw = getattr(args, "upstream", "") or ""
        up_obj = parse_upstream_url(up_raw) if up_raw.strip() else None
        st_s = SettingsStore().load()
        out_dir = getattr(args, "output_dir", Path("output"))
        pub_res = await publish_from_output_dir(st_s, out_dir, mode="test", upstream=up_obj)
        print(f"[PUBLISH] ok={pub_res['ok_count']}/{pub_res['total_channels']} | channels={pub_res['channels']}")
        return 0 if (not pub_res["any_enabled"] or pub_res["all_ok"]) else 1

    if bool(getattr(args, "autopilot", False)):
        from utils.autopilot import AutoPilotConfig
        from web_server import WebDashboardServer

        load_dotenv_file()
        srv = WebDashboardServer(host="127.0.0.1", port=0)
        ap_cfg = AutoPilotConfig.from_settings(srv.settings_store.load())
        ap_cfg.interval_minutes = max(5, int(getattr(args, "autopilot_interval", 180) or 180))
        ap_cfg.mode = str(getattr(args, "autopilot_mode", "smart") or "smart")
        print(f"[OK] Starting 24/7 Headless Auto-Pilot (mode={ap_cfg.mode}, every {ap_cfg.interval_minutes} min). Press Ctrl+C to stop.")
        await srv.autopilot.start(ap_cfg, run_immediately=True)
        try:
            while srv.autopilot.enabled:
                await asyncio.sleep(5)
        except (asyncio.CancelledError, KeyboardInterrupt):
            pass
        finally:
            await srv.stop()
        return 0

    if bool(getattr(args, "discover_subs", False)):
        from utils.sub_discoverer import DEFAULT_GITHUB_KEYWORDS, DiscoverOptions, run_sub_discovery

        load_dotenv_file()
        up_raw = getattr(args, "upstream", "") or ""
        up_obj = parse_upstream_url(up_raw) if up_raw.strip() else None
        raw_kw = str(getattr(args, "discover_keywords", "") or "").strip()
        kws = [k.strip() for k in raw_kw.split(",") if k.strip()] if raw_kw else list(DEFAULT_GITHUB_KEYWORDS)
        gh_tok = str(getattr(args, "github_token", "") or "").strip() or os.environ.get("GITHUB_TOKEN", "").strip()
        sub_out = getattr(args, "sub", None) or Path("sub.txt")
        out_dir = getattr(args, "output_dir", Path("output"))
        opts = DiscoverOptions(
            use_github_search=True,
            use_curated_repos=True,
            keywords=kws,
            github_token=gh_tok,
            max_repos=max(1, int(getattr(args, "discover_max_repos", 15) or 15)),
            min_proxies_per_sub=max(1, int(getattr(args, "discover_min_proxies", 3) or 3)),
            auto_save_sub=True,
            save_mode="replace" if bool(getattr(args, "discover_replace", False)) else "merge",
        )
        res = await run_sub_discovery(
            opts,
            sub_file_path=sub_out,
            output_dir=out_dir,
            upstream=up_obj,
            progress_callback=lambda p: print(f"[{p.get('phase')}] {p.get('message')}"),
        )
        print(
            f"\n[OK] Auto Sub Discovery Complete: repos={res.repos_scanned} | candidates={res.candidates_found} | "
            f"verified={res.verified_count} | proxies={res.total_proxies_discovered:,} | saved -> {sub_out} (total={res.saved_total_urls}, +{res.saved_new_urls} new)"
        )
        return 0
    if bool(getattr(args, "install_cores", False)):
        from utils.core_installer import CoreBinaryInstaller

        up = parse_upstream_url(getattr(args, "upstream", "") or "")
        inst = CoreBinaryInstaller()
        plat_ov = getattr(args, "platform", "auto") or "auto"

        async def _install_one(ck: str) -> None:
            try:
                res = await inst.install_core(ck, upstream=up, platform_override=plat_ov)
                print(f"[OK] Installed {ck} ({res['tag']}) -> {res['saved_path']} | {res['version']}")
            except Exception as exc:
                print(f"[WARN] Could not install {ck}: {exc}")

        await asyncio.gather(_install_one("xray"), _install_one("singbox"))
        return 0
    mt_file: Path | None = getattr(args, "mtproto", None)
    if mt_file is not None:
        from utils.mtproto_checker import check_mtproto_batch

        if not mt_file.is_file():
            print(f"[ERROR] MTProto file not found: {mt_file}")
            return 1
        res_list = await check_mtproto_batch(mt_file.read_text(encoding="utf-8", errors="replace"))
        alive_mt = [r for r in res_list if r.alive]
        print(f"MTProto Checked: {len(res_list)} | Alive: {len(alive_mt)}")
        for r in alive_mt[:50]:
            print(f"  [ALIVE] {r.ping_ms:6.1f}ms | {r.secret_mode:10s} | {r.raw_uri}")
        return 0
    if bool(getattr(args, "web", False)):
        from web_server import run_web_server

        load_dotenv_file()
        await run_web_server(
            host=str(getattr(args, "web_host", "127.0.0.1") or "127.0.0.1"),
            port=int(getattr(args, "web_port", 8765) or 8765),
            auth_token=str(getattr(args, "web_token", "") or ""),
        )
        return 0
    if bool(getattr(args, "doctor", False)) or getattr(args, "stage", "all") == "doctor":
        from utils.doctor import render_doctor_report, run_doctor

        report = await run_doctor(
            platform_override=getattr(args, "platform", "auto") or "auto",
            xray_path=getattr(args, "xray", None),
            singbox_path=getattr(args, "singbox", None),
            output_dir=getattr(args, "output_dir", Path("output")),
            input_file=getattr(args, "input", None),
            sub_file=getattr(args, "sub", None),
            upstream_url=getattr(args, "upstream", "") or "",
            check_network=bool(getattr(args, "doctor_network", False)),
        )
        render_doctor_report(report, as_json=bool(getattr(args, "doctor_json", False)))
        return report.exit_code(strict=False)

    deps = PipelineDeps(
        build_config=_build_config,
        dashboard_cls=Dashboard,
        xray_runner_cls=XrayRunner,
        singbox_runner_cls=SingBoxRunner,
        rescue_engine_cls=RescueEngine,
        detect_core_versions=detect_core_versions,
        detect_host_public_ips=detect_host_public_ips,
        parse_and_export_single_json=parse_and_export_single_json,
        run_isp_preflight=run_isp_preflight,
        find_clean_cloudflare_ips=find_clean_cloudflare_ips,
        run_dns_precheck=run_dns_precheck,
    )
    return await execute_pipeline(args, deps, event_bus=event_bus)  # type: ignore[arg-type]


def main() -> None:
    _ensure_utf8_console()
    args = _parse_args()
    try:
        exit_code = asyncio.run(run_pipeline(args))
    except KeyboardInterrupt:
        print(
            "\nInterrupted by user. Stage checkpoint, live single-proxy JSONs, and SQLite DB are saved — "
            "run with --resume to continue from the last interrupted stage."
        )
        exit_code = 130
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
