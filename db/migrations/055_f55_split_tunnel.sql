-- R28-F55: Per-App Split Tunneling (Desktop/Mobile) (Issue #3)
-- Normalized persistent schema for cross-platform per-app include/exclude split-tunnel rulesets.

CREATE TABLE IF NOT EXISTS vipro_vpn_split_tunnel_f55 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('macos', 'windows', 'linux', 'ios', 'android')),
    mode TEXT NOT NULL CHECK (mode IN ('include', 'exclude')),
    app_identifiers_json TEXT NOT NULL,
    bypass_cidrs_json TEXT NOT NULL DEFAULT '[]',
    sync_probe_url TEXT NOT NULL DEFAULT '',
    ruleset_digest TEXT NOT NULL,
    ruleset_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f55_split_tunnel_tenant_active
    ON vipro_vpn_split_tunnel_f55 (tenant_id, deleted_at, updated_at DESC);
