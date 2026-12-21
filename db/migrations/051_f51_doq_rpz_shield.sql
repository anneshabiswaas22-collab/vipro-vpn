-- R28-F51: DNS-over-QUIC & RPZ Ad/Tracker Shield (Issue #3)
-- Normalized persistent schema for DoQ/DoH3 split-horizon resolvers, RPZ rules, and 1-click allowlists.

CREATE TABLE IF NOT EXISTS vipro_vpn_doq_rpz_shield_f51 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    upstream_protocol TEXT NOT NULL CHECK (upstream_protocol IN ('doq', 'doh3')),
    upstream_resolver TEXT NOT NULL,
    blocked_categories_json TEXT NOT NULL DEFAULT '[]',
    allowlist_domains_json TEXT NOT NULL DEFAULT '[]',
    zero_log_cache BOOLEAN NOT NULL DEFAULT TRUE,
    dga_scorer_url TEXT NOT NULL DEFAULT '',
    policy_digest TEXT NOT NULL,
    policy_signature TEXT NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    last_probe_code TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL,
    deleted_by TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_f51_doq_rpz_tenant_active
    ON vipro_vpn_doq_rpz_shield_f51 (tenant_id, deleted_at, updated_at DESC);
