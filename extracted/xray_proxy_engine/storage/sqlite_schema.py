"""SQLite DDL schemas, analytics views, provider table registry, and query chunking helpers.

Extracted from storage/sqlite_manager.py to separate schema declarations from runtime
connection management and async batching.
"""
from __future__ import annotations

from collections.abc import Iterator

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_runs (
    run_id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at               TEXT NOT NULL,
    finished_at              TEXT,
    xray_version             TEXT,
    singbox_version          TEXT,
    input_file               TEXT NOT NULL,
    json_output_file         TEXT NOT NULL,
    dns_mode                 TEXT DEFAULT 'doh',
    upstream_url             TEXT DEFAULT '',
    upstream_mode            TEXT DEFAULT 'dual',
    total_lines              INTEGER DEFAULT 0,
    unique_after_dedup       INTEGER DEFAULT 0,
    duplicate_count          INTEGER DEFAULT 0,
    parse_error_count        INTEGER DEFAULT 0,
    resumed_skipped          INTEGER DEFAULT 0,
    dns_cache_hits           INTEGER DEFAULT 0,
    dns_passed               INTEGER DEFAULT 0,
    udp_bypassed             INTEGER DEFAULT 0,
    subnet_quarantined_count INTEGER DEFAULT 0,
    tcp_passed               INTEGER DEFAULT 0,
    healthy_count            INTEGER DEFAULT 0,
    iran_healthy_count       INTEGER DEFAULT 0,
    clean_cf_rescued_count   INTEGER DEFAULT 0,
    finalmask_rescued_count  INTEGER DEFAULT 0,
    proxy_healthy_count      INTEGER DEFAULT 0,
    rescued_count            INTEGER DEFAULT 0,
    failed_count             INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dns_cache (
    domain            TEXT PRIMARY KEY,
    resolved_ip       TEXT NOT NULL,
    resolved_ips_json TEXT DEFAULT '',
    is_cloudflare     INTEGER DEFAULT 0,
    was_poisoned      INTEGER DEFAULT 0,
    expires_at        TEXT DEFAULT '',
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS healthy_proxies (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id               INTEGER NOT NULL,
    canonical_hash       TEXT NOT NULL,
    raw_uri              TEXT NOT NULL,
    working_uri          TEXT DEFAULT '',
    revived_uri          TEXT DEFAULT '',
    protocol             TEXT NOT NULL,
    remark               TEXT,
    server_host          TEXT NOT NULL,
    resolved_ip          TEXT,
    server_port          INTEGER NOT NULL,
    transport            TEXT,
    transport_layer      TEXT DEFAULT 'tcp',
    security             TEXT,
    sni                  TEXT,
    host_header          TEXT,
    allow_insecure       INTEGER DEFAULT 0,
    has_finalmask        INTEGER DEFAULT 0,
    core_engine          TEXT NOT NULL,
    json_filename        TEXT NOT NULL,
    outbound_tag         TEXT NOT NULL,
    exit_ipv4            TEXT NOT NULL,
    country_code         TEXT,
    country_name         TEXT DEFAULT '',
    colo                 TEXT,
    tcp_ms               REAL,
    ping_ms              REAL NOT NULL,
    ping_type            TEXT DEFAULT 'unknown',
    warm_ping_ms         REAL,
    speed_kbps           REAL,
    dpi_cut_passed       INTEGER,
    dpi_status           TEXT DEFAULT '',
    dpi_profile          TEXT DEFAULT '',
    loop_lag_ms          REAL,
    leak_guard_off       INTEGER DEFAULT 0,
    probe_source         TEXT,
    rescue_pass          INTEGER DEFAULT 0,
    is_cloudflare        INTEGER DEFAULT 0,
    is_cdn               INTEGER DEFAULT 0,
    cdn_type             TEXT DEFAULT 'Direct',
    scan_route           TEXT NOT NULL DEFAULT 'Iran',
    iran_failure_reason  TEXT DEFAULT '',
    clean_score          INTEGER,
    clean_grade          TEXT DEFAULT '',
    fraud_score          INTEGER,
    is_clean_residential INTEGER,
    ip_isp               TEXT DEFAULT '',
    ip_usage_type        TEXT DEFAULT '',
    ip_risk_flags        TEXT DEFAULT '',
    ip_status_reason     TEXT DEFAULT '',
    ip_providers_checked INTEGER DEFAULT 0,
    ip_consensus_summary TEXT DEFAULT '',
    real_speed_kbps      REAL,
    upload_ok            INTEGER,
    jitter_ms            REAL,
    stability_score      INTEGER,
    site_unlocks         TEXT DEFAULT '',
    sub_source_url       TEXT DEFAULT '',
    udp_ok               INTEGER,
    nat_type             TEXT DEFAULT '',
    kyc_score            INTEGER,
    kyc_grade            TEXT DEFAULT '',
    kyc_timezone         TEXT DEFAULT '',
    kyc_flags            TEXT DEFAULT '',
    kyc_summary          TEXT DEFAULT '',
    entry_country        TEXT DEFAULT '',
    is_relay             INTEGER DEFAULT 0,
    uptime_pct           REAL,
    alive_streak         INTEGER DEFAULT 0,
    ip_churn_count       INTEGER DEFAULT 0,
    security_status      TEXT DEFAULT '',
    scanned_at           TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES scan_runs(run_id)
);

CREATE TABLE IF NOT EXISTS ip_intelligence (
    ip                             TEXT PRIMARY KEY,
    country_code                   TEXT DEFAULT '',
    country_name                   TEXT DEFAULT '',
    region_name                    TEXT DEFAULT '',
    city_name                      TEXT DEFAULT '',
    zip_code                       TEXT DEFAULT '',
    idd_code                       TEXT DEFAULT '',
    latitude                       REAL,
    longitude                      REAL,
    timezone_olson                 TEXT DEFAULT '',
    timezone_offset                TEXT DEFAULT '',
    is_dst                         INTEGER DEFAULT 0,
    isp                            TEXT DEFAULT '',
    domain                         TEXT DEFAULT '',
    asn                            TEXT DEFAULT '',
    as_cidr                        TEXT DEFAULT '',
    usage_type                     TEXT DEFAULT '',
    as_usage_type                  TEXT DEFAULT '',
    address_type                   TEXT DEFAULT '',
    net_speed                      TEXT DEFAULT '',
    ads_category_name              TEXT DEFAULT '',
    mcc                            TEXT DEFAULT '',
    mnc                            TEXT DEFAULT '',
    mobile_brand                   TEXT DEFAULT '',
    fraud_score                    INTEGER,
    is_proxy                       INTEGER DEFAULT 0,
    proxy_type                     TEXT DEFAULT '',
    proxy_last_seen                INTEGER,
    proxy_threat                   TEXT DEFAULT '',
    proxy_provider                 TEXT DEFAULT '',
    is_vpn                         INTEGER DEFAULT 0,
    is_tor                         INTEGER DEFAULT 0,
    is_data_center                 INTEGER DEFAULT 0,
    is_public_proxy                INTEGER DEFAULT 0,
    is_web_proxy                   INTEGER DEFAULT 0,
    is_web_crawler                 INTEGER DEFAULT 0,
    is_ai_crawler                  INTEGER DEFAULT 0,
    is_residential_proxy           INTEGER DEFAULT 0,
    is_consumer_privacy_network    INTEGER DEFAULT 0,
    is_enterprise_private_network  INTEGER DEFAULT 0,
    is_spammer                     INTEGER DEFAULT 0,
    is_scanner                     INTEGER DEFAULT 0,
    is_botnet                      INTEGER DEFAULT 0,
    is_bogon                       INTEGER DEFAULT 0,
    clean_score                    INTEGER DEFAULT 0,
    clean_grade                    TEXT DEFAULT '',
    risk_flags                     TEXT DEFAULT '',
    data_depth                     TEXT DEFAULT 'full',
    is_clean_residential           INTEGER DEFAULT 0,
    status_reason                  TEXT DEFAULT '',
    providers_checked              INTEGER DEFAULT 0,
    providers_clean                INTEGER DEFAULT 0,
    providers_flagged              INTEGER DEFAULT 0,
    providers_used                 TEXT DEFAULT '',
    ip2location_score              INTEGER,
    proxycheck_score               INTEGER,
    ipapi_is_score                 INTEGER,
    abuseipdb_score                INTEGER,
    consensus_summary              TEXT DEFAULT '',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_ip2location (
    ip                             TEXT PRIMARY KEY,
    provider_score                 INTEGER NOT NULL DEFAULT 0,
    provider_grade                 TEXT DEFAULT '',
    is_clean                       INTEGER DEFAULT 0,
    data_depth                     TEXT DEFAULT 'full',
    fraud_score                    INTEGER,
    usage_type                     TEXT DEFAULT '',
    as_usage_type                  TEXT DEFAULT '',
    address_type                   TEXT DEFAULT '',
    country_code                   TEXT DEFAULT '',
    country_name                   TEXT DEFAULT '',
    city_name                      TEXT DEFAULT '',
    isp                            TEXT DEFAULT '',
    asn                            TEXT DEFAULT '',
    is_proxy                       INTEGER DEFAULT 0,
    proxy_type                     TEXT DEFAULT '',
    proxy_last_seen                INTEGER,
    proxy_threat                   TEXT DEFAULT '',
    proxy_provider                 TEXT DEFAULT '',
    is_vpn                         INTEGER DEFAULT 0,
    is_tor                         INTEGER DEFAULT 0,
    is_data_center                 INTEGER DEFAULT 0,
    is_public_proxy                INTEGER DEFAULT 0,
    is_web_proxy                   INTEGER DEFAULT 0,
    is_web_crawler                 INTEGER DEFAULT 0,
    is_ai_crawler                  INTEGER DEFAULT 0,
    is_residential_proxy           INTEGER DEFAULT 0,
    is_spammer                     INTEGER DEFAULT 0,
    is_scanner                     INTEGER DEFAULT 0,
    is_botnet                      INTEGER DEFAULT 0,
    is_bogon                       INTEGER DEFAULT 0,
    risk_flags                     TEXT DEFAULT '',
    status_reason                  TEXT DEFAULT '',
    raw_json                       TEXT DEFAULT '',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_proxycheck (
    ip                             TEXT PRIMARY KEY,
    provider_score                 INTEGER NOT NULL DEFAULT 0,
    provider_grade                 TEXT DEFAULT '',
    is_clean                       INTEGER DEFAULT 0,
    risk_score                     INTEGER,
    confidence                     INTEGER,
    is_proxy                       INTEGER DEFAULT 0,
    is_vpn                         INTEGER DEFAULT 0,
    is_tor                         INTEGER DEFAULT 0,
    is_hosting                     INTEGER DEFAULT 0,
    is_compromised                 INTEGER DEFAULT 0,
    is_scraper                     INTEGER DEFAULT 0,
    is_anonymous                   INTEGER DEFAULT 0,
    network_type                   TEXT DEFAULT '',
    provider_name                  TEXT DEFAULT '',
    organisation                   TEXT DEFAULT '',
    asn                            TEXT DEFAULT '',
    operator_name                  TEXT DEFAULT '',
    country_code                   TEXT DEFAULT '',
    country_name                   TEXT DEFAULT '',
    city_name                      TEXT DEFAULT '',
    timezone                       TEXT DEFAULT '',
    first_seen                     TEXT DEFAULT '',
    last_seen                      TEXT DEFAULT '',
    times_seen                     INTEGER,
    risk_flags                     TEXT DEFAULT '',
    status_reason                  TEXT DEFAULT '',
    raw_json                       TEXT DEFAULT '',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_ipapi_is (
    ip                             TEXT PRIMARY KEY,
    provider_score                 INTEGER NOT NULL DEFAULT 0,
    provider_grade                 TEXT DEFAULT '',
    is_clean                       INTEGER DEFAULT 0,
    data_depth                     TEXT DEFAULT 'full',
    is_bogon                       INTEGER DEFAULT 0,
    is_mobile                      INTEGER DEFAULT 0,
    is_satellite                   INTEGER DEFAULT 0,
    is_anycast                     INTEGER DEFAULT 0,
    is_crawler                     INTEGER DEFAULT 0,
    is_datacenter                  INTEGER DEFAULT 0,
    is_tor                         INTEGER DEFAULT 0,
    is_proxy                       INTEGER DEFAULT 0,
    is_vpn                         INTEGER DEFAULT 0,
    is_abuser                      INTEGER DEFAULT 0,
    vpn_service                    TEXT DEFAULT '',
    datacenter_name                TEXT DEFAULT '',
    company_name                   TEXT DEFAULT '',
    company_type                   TEXT DEFAULT '',
    company_abuser_score           REAL,
    asn                            TEXT DEFAULT '',
    asn_org                        TEXT DEFAULT '',
    asn_type                       TEXT DEFAULT '',
    asn_abuser_score               REAL,
    country_code                   TEXT DEFAULT '',
    country_name                   TEXT DEFAULT '',
    city_name                      TEXT DEFAULT '',
    timezone                       TEXT DEFAULT '',
    risk_flags                     TEXT DEFAULT '',
    status_reason                  TEXT DEFAULT '',
    raw_json                       TEXT DEFAULT '',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_abuseipdb (
    ip                             TEXT PRIMARY KEY,
    provider_score                 INTEGER NOT NULL DEFAULT 0,
    provider_grade                 TEXT DEFAULT '',
    is_clean                       INTEGER DEFAULT 0,
    abuse_confidence_score         INTEGER,
    is_tor                         INTEGER DEFAULT 0,
    is_whitelisted                 INTEGER DEFAULT 0,
    usage_type                     TEXT DEFAULT '',
    isp                            TEXT DEFAULT '',
    domain                         TEXT DEFAULT '',
    country_code                   TEXT DEFAULT '',
    total_reports                  INTEGER DEFAULT 0,
    num_distinct_users             INTEGER DEFAULT 0,
    last_reported_at               TEXT DEFAULT '',
    risk_flags                     TEXT DEFAULT '',
    status_reason                  TEXT DEFAULT '',
    raw_json                       TEXT DEFAULT '',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS parse_errors (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id               INTEGER NOT NULL,
    line_number          INTEGER NOT NULL,
    raw_uri              TEXT NOT NULL,
    detected_protocol    TEXT,
    remark               TEXT,
    error_category       TEXT NOT NULL,
    failure_cause        TEXT,
    error_message        TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES scan_runs(run_id)
);

CREATE TABLE IF NOT EXISTS scan_failures (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id               INTEGER NOT NULL,
    canonical_hash       TEXT NOT NULL,
    raw_uri              TEXT NOT NULL,
    protocol             TEXT,
    remark               TEXT,
    server_host          TEXT,
    resolved_ip          TEXT,
    server_port          INTEGER DEFAULT 0,
    transport            TEXT,
    transport_layer      TEXT DEFAULT 'tcp',
    security             TEXT,
    sni                  TEXT,
    host_header          TEXT,
    allow_insecure       INTEGER DEFAULT 0,
    has_finalmask        INTEGER DEFAULT 0,
    core_engine          TEXT,
    json_filename        TEXT,
    outbound_tag         TEXT,
    tcp_ms               REAL,
    is_cloudflare        INTEGER DEFAULT 0,
    scan_route           TEXT NOT NULL DEFAULT 'Iran',
    failure_stage        TEXT NOT NULL,
    triage_reason        TEXT,
    failure_cause        TEXT,
    last_error           TEXT,
    iran_failure_reason  TEXT DEFAULT '',
    attempts             INTEGER DEFAULT 1,
    failed_at            TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES scan_runs(run_id)
);


CREATE TABLE IF NOT EXISTS isp_fragment_cache (
    isp_key      TEXT PRIMARY KEY,
    profile_name TEXT NOT NULL,
    packets      TEXT NOT NULL,
    length       TEXT NOT NULL,
    interval     TEXT NOT NULL,
    utls_fp      TEXT DEFAULT 'chrome',
    median_ms    REAL,
    ok_count     INTEGER DEFAULT 0,
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_shodan_idb (
    ip                             TEXT PRIMARY KEY,
    found                          INTEGER DEFAULT 0,
    ports_json                     TEXT DEFAULT '[]',
    tags_json                      TEXT DEFAULT '[]',
    hostnames_json                 TEXT DEFAULT '[]',
    vulns_json                     TEXT DEFAULT '[]',
    cpes_json                      TEXT DEFAULT '[]',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_ipqs (
    ip                             TEXT PRIMARY KEY,
    fraud_score                    INTEGER,
    is_proxy                       INTEGER DEFAULT 0,
    is_vpn                         INTEGER DEFAULT 0,
    active_vpn                     INTEGER DEFAULT 0,
    is_tor                         INTEGER DEFAULT 0,
    active_tor                     INTEGER DEFAULT 0,
    recent_abuse                   INTEGER DEFAULT 0,
    bot_status                     INTEGER DEFAULT 0,
    is_crawler                     INTEGER DEFAULT 0,
    is_mobile                      INTEGER DEFAULT 0,
    abuse_velocity                 TEXT DEFAULT '',
    connection_type                TEXT DEFAULT '',
    isp                            TEXT DEFAULT '',
    organization                   TEXT DEFAULT '',
    asn                            TEXT DEFAULT '',
    country_code                   TEXT DEFAULT '',
    city                           TEXT DEFAULT '',
    timezone                       TEXT DEFAULT '',
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_check_scamalytics (
    ip                             TEXT PRIMARY KEY,
    score                          INTEGER,
    risk                           TEXT DEFAULT '',
    is_datacenter                  INTEGER DEFAULT 0,
    is_vpn                         INTEGER DEFAULT 0,
    is_proxy                       INTEGER DEFAULT 0,
    is_tor                         INTEGER DEFAULT 0,
    checked_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sub_sources (
    url                TEXT PRIMARY KEY,
    last_run_id        INTEGER DEFAULT 0,
    total_runs         INTEGER DEFAULT 0,
    ok_runs            INTEGER DEFAULT 0,
    last_status        TEXT DEFAULT '',
    extracted_count    INTEGER DEFAULT 0,
    unique_valid_count INTEGER DEFAULT 0,
    healthy_count      INTEGER DEFAULT 0,
    clean_count        INTEGER DEFAULT 0,
    kyc_count          INTEGER DEFAULT 0,
    health_rate_pct    REAL DEFAULT 0.0,
    zero_yield_streak  INTEGER DEFAULT 0,
    quarantined_until  TEXT DEFAULT '',
    avg_ping_ms        REAL,
    elapsed_ms         REAL DEFAULT 0.0,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_reliability (
    canonical_hash     TEXT PRIMARY KEY,
    raw_uri            TEXT DEFAULT '',
    protocol           TEXT DEFAULT '',
    country_code       TEXT DEFAULT '',
    entry_country      TEXT DEFAULT '',
    is_relay           INTEGER DEFAULT 0,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT NOT NULL,
    last_alive         TEXT DEFAULT '',
    total_checks       INTEGER DEFAULT 0,
    alive_checks       INTEGER DEFAULT 0,
    alive_streak       INTEGER DEFAULT 0,
    uptime_pct         REAL DEFAULT 0.0,
    last_exit_ip       TEXT DEFAULT '',
    ip_churn_count     INTEGER DEFAULT 0,
    last_ping_ms       REAL,
    clean_score        INTEGER,
    kyc_score          INTEGER,
    security_status    TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS isp_hourly_telemetry (
    isp_key            TEXT NOT NULL,
    hour               INTEGER NOT NULL,
    combo_key          TEXT NOT NULL,
    alive_count        INTEGER DEFAULT 0,
    dpi_cut_count      INTEGER DEFAULT 0,
    failed_count       INTEGER DEFAULT 0,
    median_ping_ms     REAL,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (isp_key, hour, combo_key)
);

CREATE TABLE IF NOT EXISTS isp_harvested_edges (
    isp_key            TEXT NOT NULL,
    cdn_type           TEXT NOT NULL,
    ip                 TEXT NOT NULL,
    port               INTEGER NOT NULL DEFAULT 443,
    ewma_latency_ms    REAL DEFAULT 100.0,
    verified_hits      INTEGER DEFAULT 1,
    last_verified      TEXT NOT NULL,
    PRIMARY KEY (isp_key, cdn_type, ip, port)
);

CREATE INDEX IF NOT EXISTS idx_healthy_run_ping
    ON healthy_proxies(run_id, ping_ms);

CREATE INDEX IF NOT EXISTS idx_healthy_run_ip
    ON healthy_proxies(run_id, exit_ipv4);

CREATE INDEX IF NOT EXISTS idx_healthy_hash
    ON healthy_proxies(run_id, canonical_hash);

CREATE INDEX IF NOT EXISTS idx_parse_errors_run_cat
    ON parse_errors(run_id, error_category);

CREATE INDEX IF NOT EXISTS idx_failures_run_stage
    ON scan_failures(run_id, failure_stage);

CREATE INDEX IF NOT EXISTS idx_ip_intel_clean_score
    ON ip_intelligence(clean_score DESC, is_clean_residential);

CREATE INDEX IF NOT EXISTS idx_ip_check_ip2loc_score ON ip_check_ip2location(provider_score DESC, is_clean);
CREATE INDEX IF NOT EXISTS idx_ip_check_proxycheck_score ON ip_check_proxycheck(provider_score DESC, is_clean);
CREATE INDEX IF NOT EXISTS idx_ip_check_ipapi_score ON ip_check_ipapi_is(provider_score DESC, is_clean);
CREATE INDEX IF NOT EXISTS idx_ip_check_abuse_score ON ip_check_abuseipdb(provider_score DESC, is_clean);
"""

OVERVIEW_VIEW_SQL = """
DROP VIEW IF EXISTS proxy_scan_overview;
CREATE VIEW proxy_scan_overview AS
SELECT
    run_id,
    'Working' AS status,
    scan_route,
    protocol,
    remark,
    server_host,
    resolved_ip,
    server_port,
    transport,
    transport_layer,
    security,
    sni,
    core_engine,
    exit_ipv4,
    country_code,
    country_name,
    colo,
    tcp_ms,
    ping_ms,
    ping_type,
    warm_ping_ms,
    speed_kbps,
    dpi_cut_passed,
    dpi_status,
    dpi_profile,
    clean_score,
    clean_grade,
    fraud_score,
    is_clean_residential,
    ip_risk_flags,
    ip_providers_checked,
    ip_consensus_summary,
    kyc_score,
    kyc_grade,
    entry_country,
    is_relay,
    uptime_pct,
    alive_streak,
    ip_churn_count,
    security_status,
    is_cloudflare,
    is_cdn,
    cdn_type,
    rescue_pass,
    '' AS failure_stage,
    '' AS triage_reason,
    '' AS failure_cause,
    '' AS last_error,
    iran_failure_reason,
    json_filename,
    outbound_tag,
    CASE WHEN COALESCE(working_uri, '') != '' THEN working_uri WHEN COALESCE(revived_uri, '') != '' THEN revived_uri ELSE raw_uri END AS effective_uri,
    raw_uri,
    revived_uri,
    scanned_at AS recorded_at
FROM healthy_proxies
WHERE COALESCE(dpi_cut_passed, 1) != 0
UNION ALL
SELECT
    run_id,
    'Failed' AS status,
    scan_route,
    protocol,
    remark,
    server_host,
    resolved_ip,
    server_port,
    transport,
    transport_layer,
    security,
    sni,
    core_engine,
    '' AS exit_ipv4,
    '' AS country_code,
    '' AS country_name,
    '' AS colo,
    tcp_ms,
    NULL AS ping_ms,
    '' AS ping_type,
    NULL AS warm_ping_ms,
    NULL AS speed_kbps,
    NULL AS dpi_cut_passed,
    '' AS dpi_status,
    '' AS dpi_profile,
    NULL AS clean_score,
    '' AS clean_grade,
    NULL AS fraud_score,
    NULL AS is_clean_residential,
    '' AS ip_risk_flags,
    0 AS ip_providers_checked,
    '' AS ip_consensus_summary,
    NULL AS kyc_score,
    '' AS kyc_grade,
    '' AS entry_country,
    0 AS is_relay,
    NULL AS uptime_pct,
    0 AS alive_streak,
    0 AS ip_churn_count,
    '' AS security_status,
    is_cloudflare,
    0 AS is_cdn,
    CASE WHEN COALESCE(is_cloudflare, 0) = 1 THEN 'Cloudflare' ELSE 'Direct' END AS cdn_type,
    0 AS rescue_pass,
    failure_stage,
    triage_reason,
    failure_cause,
    last_error,
    iran_failure_reason,
    json_filename,
    outbound_tag,
    raw_uri AS effective_uri,
    raw_uri,
    '' AS revived_uri,
    failed_at AS recorded_at
FROM scan_failures;
"""


_PROVIDER_TABLES: dict[str, str] = {
    "ip2location": "ip_check_ip2location",
    "proxycheck": "ip_check_proxycheck",
    "ipapi_is": "ip_check_ipapi_is",
    "abuseipdb": "ip_check_abuseipdb",
    "shodan_idb": "ip_check_shodan_idb",
    "ipqs": "ip_check_ipqs",
    "scamalytics": "ip_check_scamalytics",
}


def _chunk_ids(ids: list[int], chunk_size: int = 500) -> Iterator[list[int]]:
    """تقسیم لیست شناسه‌ها به دسته‌های <=500 تایی جهت جلوگیری از خطای too many SQL variables (سقف ۹۹۹ SQLite)."""
    step = max(1, chunk_size)
    for idx in range(0, len(ids), step):
        yield ids[idx : idx + step]

