-- R28-F63: Private Internal App Reverse Connector (Issue #3)
-- Normalized persistent schema for zero-inbound private internal app reverse connectors.

CREATE TABLE IF NOT EXISTS vipro_vpn_reverse_connector_f63 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    connector_name TEXT NOT NULL,
    app_protocol TEXT NOT NULL CHECK (app_protocol IN ('https', 'tcp', 'ssh', 'rdp')),
    internal_port INTEGER NOT NULL CHECK (internal_port BETWEEN 1 AND 65535),
    mtls_required BOOLEAN NOT NULL DEFAULT TRUE,
    encrypted_connector_secret TEXT NOT NULL,
    probe_url TEXT NOT NULL DEFAULT '',
    connector_digest TEXT NOT NULL,
    connector_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f63_reverse_connector_tenant_active
    ON vipro_vpn_reverse_connector_f63 (tenant_id, deleted_at, updated_at DESC);
