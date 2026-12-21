-- R28-F60: 1-Click BYO-Cloud Relay Provisioner (Issue #3)
-- Normalized persistent schema for BYO-Cloud WireGuard relay deployments and signed bootstrap manifests.

CREATE TABLE IF NOT EXISTS vipro_vpn_byo_cloud_relay_f60 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    relay_name TEXT NOT NULL,
    cloud_provider TEXT NOT NULL CHECK (cloud_provider IN ('aws', 'gcp', 'azure', 'hetzner', 'digitalocean')),
    region TEXT NOT NULL,
    instance_type TEXT NOT NULL,
    encrypted_bootstrap_token TEXT NOT NULL,
    provision_api_url TEXT NOT NULL DEFAULT '',
    manifest_digest TEXT NOT NULL,
    manifest_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f60_byo_cloud_tenant_active
    ON vipro_vpn_byo_cloud_relay_f60 (tenant_id, deleted_at, updated_at DESC);
