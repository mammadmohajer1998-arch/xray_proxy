"""Smart Config Auto-Healer (v85).

Before discarding failed / semi-dead TLS & CDN proxies, applies targeted protocol
healing mutations (uTLS fingerprint rotation, ALPN h2 <-> http/1.1 swap, Cloudflare
alternate TLS port mutation 443 -> 2053/2083/2087/2096/8443), re-probes them, and
persists ready-to-import healed URIs for any revived proxy.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from config import AppConfig
from models.schemas import HealthyProxyRecord, ProxyRecord, ScanRoute, TransportLayer
from scanner.adaptive_limiter import AdaptiveConcurrencyLimiter
from scanner.health_scanner import HealthScanner, SpeedCheckResult
from utils import json_compat as orjson
from utils.cf_cleaner import build_revived_uri
from utils.upstream import UpstreamProxy

CF_ALT_TLS_PORTS: tuple[int, ...] = (2053, 2083, 2087, 2096, 8443)
_HEALABLE_PROTOCOLS: frozenset[str] = frozenset({"vless", "vmess", "trojan"})


@dataclass(frozen=True, slots=True)
class HealMutation:
    name: str
    utls_fp: str = ""
    alpn: str = ""
    alt_port: int | None = None


def build_healed_uri(
    raw_uri: str,
    *,
    utls_fp: str = "",
    alpn: str = "",
    new_port: int | None = None,
) -> str:
    """اعمال جهش‌های درمانی (fp / alpn / port) مستقیم روی URI برای تولید لینک سالم آماده استفاده."""
    u = (raw_uri or "").strip()
    if not u:
        return u
    low = u.lower()
    if low.startswith("vmess://"):
        b64_part = u[8:].strip()
        pad = "=" * ((4 - len(b64_part) % 4) % 4)
        try:
            obj = orjson.loads(base64.b64decode(b64_part + pad))
            if isinstance(obj, dict):
                if utls_fp:
                    obj["fp"] = utls_fp
                if alpn:
                    obj["alpn"] = alpn
                if new_port is not None:
                    obj["port"] = int(new_port)
                return "vmess://" + base64.b64encode(orjson.dumps(obj)).decode("ascii")
        except Exception:
            return u

    if new_port is not None:
        sp0 = urlsplit(u)
        if sp0.hostname:
            u = build_revived_uri(u, sp0.hostname, new_port=new_port)

    sp = urlsplit(u)
    q_pairs = parse_qsl(sp.query, keep_blank_values=True)
    q_map: dict[str, str] = {k: v for k, v in q_pairs}
    if utls_fp:
        q_map["fp"] = utls_fp
    if alpn:
        q_map["alpn"] = alpn
    new_query = urlencode(list(q_map.items()))
    return urlunsplit((sp.scheme, sp.netloc, sp.path, new_query, sp.fragment))


def plan_healing_mutations(rec: ProxyRecord) -> list[HealMutation]:
    """تولید فهرست هوشمند و کم‌هزینه جهش‌های درمانی متناسب با نوع پراکسی شکست‌خورده."""
    if rec.protocol not in _HEALABLE_PROTOCOLS or rec.transport_layer != TransportLayer.TCP:
        return []
    if rec.security not in {"tls", "reality"}:
        return []

    muts: list[HealMutation] = []
    if rec.security == "reality":
        muts.append(HealMutation(name="utls_firefox", utls_fp="firefox"))
        muts.append(HealMutation(name="utls_randomized", utls_fp="randomized"))
        return muts

    muts.append(HealMutation(name="alpn_h1_firefox", utls_fp="firefox", alpn="http/1.1"))
    if rec.is_cloudflare:
        alt_p = next((p for p in CF_ALT_TLS_PORTS if p != rec.server_port), 2083)
        muts.append(HealMutation(name=f"cf_port_{alt_p}_safari", utls_fp="safari", alpn="h2,http/1.1", alt_port=alt_p))
    else:
        muts.append(HealMutation(name="alpn_h2_randomized", utls_fp="randomized", alpn="h2,http/1.1"))
    return muts


@dataclass(slots=True)
class AutoHealerSummary:
    candidates_tested: int = 0
    healed_healthy: list[HealthyProxyRecord] = field(default_factory=list)
    healed_sources: list[ProxyRecord] = field(default_factory=list)
    mutations_won: dict[str, int] = field(default_factory=dict)
    post_check_result: SpeedCheckResult = field(default_factory=SpeedCheckResult)
    post_checked_hashes: set[str] = field(default_factory=set)
    db_write_errors: int = 0


class SmartConfigAutoHealer:
    """درمانگر هوشمند پراکسی‌های نیمه‌مرده با ۲ موج جهش هدفمند و بازنویسی خودکار URI."""

    def __init__(self, config: AppConfig, scanner: HealthScanner) -> None:
        self._config = config
        self._scanner = scanner

    async def heal_candidates(
        self,
        candidates: list[ProxyRecord],
        *,
        upstream: UpstreamProxy | None = None,
        scan_route: str = ScanRoute.IRAN.value,
        max_candidates: int = 120,
        defer_failure_db_writes: bool = True,
        run_in_batch_post_check: bool = False,
        progress_cb: Any = None,
    ) -> AutoHealerSummary:
        summary = AutoHealerSummary()
        if not candidates:
            return summary

        eligible = [r for r in candidates if plan_healing_mutations(r)]
        eligible.sort(key=lambda r: (r.tcp_ms is None, r.tcp_ms if r.tcp_ms is not None else 99999.0))
        pool = eligible[: max(1, int(max_candidates))]
        if not pool:
            return summary

        summary.candidates_tested = len(pool)
        remaining = list(pool)

        for round_idx in range(2):
            if not remaining:
                break
            batch_recs: list[ProxyRecord] = []
            utls_ov: dict[str, str] = {}
            alpn_ov: dict[str, str] = {}
            addr_ov: dict[str, tuple[str, int | None]] = {}
            saved_state: dict[str, tuple[str, str, tuple[str, int | None] | None]] = {}
            mut_by_hash: dict[str, HealMutation] = {}

            for rec in remaining:
                muts = plan_healing_mutations(rec)
                if round_idx >= len(muts):
                    continue
                mut = muts[round_idx]
                saved_state[rec.canonical_hash] = (rec.revived_uri, rec.dpi_profile, rec.runtime_address_override)
                base_u = rec.revived_uri or rec.raw_uri
                rec.revived_uri = build_healed_uri(
                    base_u,
                    utls_fp=mut.utls_fp,
                    alpn=mut.alpn,
                    new_port=mut.alt_port,
                )
                rec.dpi_profile = f"healed:{mut.name}"
                if mut.utls_fp:
                    utls_ov[rec.canonical_hash] = mut.utls_fp
                if mut.alpn:
                    alpn_ov[rec.canonical_hash] = mut.alpn
                if mut.alt_port is not None:
                    eff_ip = (
                        rec.runtime_address_override[0]
                        if rec.runtime_address_override
                        else (rec.resolved_ip or rec.server_host)
                    )
                    addr_ov[rec.canonical_hash] = (eff_ip, mut.alt_port)
                mut_by_hash[rec.canonical_hash] = mut
                batch_recs.append(rec)

            if not batch_recs:
                break

            max_c = max(12, min(60, self._config.rescue_max_concurrency // 2))
            limiter = AdaptiveConcurrencyLimiter(
                initial_limit=min(32, max_c),
                min_limit=min(10, max_c),
                max_limit=max_c,
            )
            out = await self._scanner.scan_records(
                batch_recs,
                timeout_sec=min(12.0, self._config.primary_probe_timeout_sec + 3.0),
                limiter=limiter,
                rescue_pass=5,
                use_rescue_targets=True,
                upstream=upstream,
                scan_route=scan_route,
                defer_failure_db_writes=defer_failure_db_writes,
                address_overrides=addr_ov or None,
                utls_fp_overrides=utls_ov or None,
                alpn_overrides=alpn_ov or None,
                run_in_batch_post_check=run_in_batch_post_check,
                progress_callback=progress_cb,
            )

            won_round = {h.canonical_hash for h in out.healthy_records}
            summary.healed_healthy.extend(out.healthy_records)
            summary.healed_sources.extend(out.healthy_source_proxies)
            summary.post_check_result.merge(out.post_check_result)
            summary.post_checked_hashes.update(out.post_checked_hashes)
            summary.db_write_errors += out.db_write_errors

            next_rem: list[ProxyRecord] = []
            for rec in batch_recs:
                if rec.canonical_hash in won_round:
                    m_won = mut_by_hash[rec.canonical_hash]
                    summary.mutations_won[m_won.name] = summary.mutations_won.get(m_won.name, 0) + 1
                    if rec.canonical_hash in addr_ov:
                        rec.runtime_address_override = addr_ov[rec.canonical_hash]
                    if m_won.utls_fp:
                        rec.runtime_utls_fp = m_won.utls_fp
                else:
                    prev_rev, prev_dp, prev_ov = saved_state[rec.canonical_hash]
                    rec.revived_uri = prev_rev
                    rec.dpi_profile = prev_dp
                    rec.runtime_address_override = prev_ov
                    next_rem.append(rec)
            remaining = next_rem

        return summary
