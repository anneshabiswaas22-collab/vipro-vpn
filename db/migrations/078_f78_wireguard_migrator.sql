-- R28-F78: One-Click Tailscale/WireGuard Migrator (Issue #3)
-- Normalized persistent schema for Tailscale, WireGuard, Headscale, and ZeroTier migration jobs.

CREATE TABLE IF NOT EXISTS vipro_vpn_wireguard_migrator_f78 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    job_name TEXT NOT NULL,
    source_platform TEXT NOT NULL CHECK (source_platform IN ('tailscale', 'wireguard_conf', 'headscale', 'zerotier')),
    peer_count INTEGER NOT NULL CHECK (peer_count BETWEEN 1 AND 100000),
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    encrypted_import_bundle TEXT NOT NULL,
    source_probe_url TEXT NOT NULL DEFAULT '',
    job_digest TEXT NOT NULL,
    job_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f78_wireguard_migrator_tenant_active
    ON vipro_vpn_wireguard_migrator_f78 (tenant_id, deleted_at, updated_at DESC);
