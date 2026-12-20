-- R28-F40: Final Platform Integration — P8 Aether Edge & Geo Suite (Issue #2)
-- Normalized persistent schema for cross-repo platform bindings and CloudEvents 1.0 audit log.

CREATE TABLE IF NOT EXISTS vipro_vpn_platform_integration_bindings_f40 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    platform_id TEXT NOT NULL DEFAULT 'P8',
    participating_repos_json TEXT NOT NULL DEFAULT '["R13","R25","R28","R31","R32"]',
    binding_status TEXT NOT NULL CHECK (binding_status IN ('active', 'standalone_fallback', 'suspended')),
    zed_token TEXT NOT NULL DEFAULT '',
    standalone_guaranteed BOOLEAN NOT NULL DEFAULT TRUE,
    peer_bus_url TEXT NOT NULL DEFAULT '',
    envelope_digest TEXT NOT NULL,
    envelope_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f40_platform_bindings_tenant_active
    ON vipro_vpn_platform_integration_bindings_f40 (tenant_id, deleted_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS vipro_vpn_platform_events_f40 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (binding_id) REFERENCES vipro_vpn_platform_integration_bindings_f40 (id)
);
