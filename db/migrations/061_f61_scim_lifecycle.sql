-- R28-F61: SCIM 2.0 & SAML/OIDC Lifecycle Sync (Issue #3)
-- Normalized persistent schema for SCIM 2.0 identity provider connectors and automatic peer revocation sync.

CREATE TABLE IF NOT EXISTS vipro_vpn_scim_lifecycle_f61 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    connector_name TEXT NOT NULL,
    idp_protocol TEXT NOT NULL CHECK (idp_protocol IN ('scim2', 'saml2', 'oidc')),
    auto_revoke_on_deprovision BOOLEAN NOT NULL DEFAULT TRUE,
    sync_interval_mins INTEGER NOT NULL CHECK (sync_interval_mins BETWEEN 1 AND 1440),
    encrypted_scim_bearer TEXT NOT NULL,
    idp_sync_url TEXT NOT NULL DEFAULT '',
    sync_digest TEXT NOT NULL,
    sync_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f61_scim_lifecycle_tenant_active
    ON vipro_vpn_scim_lifecycle_f61 (tenant_id, deleted_at, updated_at DESC);
