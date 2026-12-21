-- R28-F68: Encrypted Team Config & Secret Vault (Issue #3)
-- Normalized persistent schema for AES-256-GCM encrypted team configuration secrets.

CREATE TABLE IF NOT EXISTS vipro_vpn_secret_vault_f68 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    secret_name TEXT NOT NULL,
    secret_scope TEXT NOT NULL CHECK (secret_scope IN ('mesh_config', 'dns_override', 'exit_credentials', 'webhook_key')),
    rotation_days INTEGER NOT NULL CHECK (rotation_days BETWEEN 1 AND 365),
    encrypted_secret_payload TEXT NOT NULL,
    kms_probe_url TEXT NOT NULL DEFAULT '',
    vault_digest TEXT NOT NULL,
    vault_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f68_secret_vault_tenant_active
    ON vipro_vpn_secret_vault_f68 (tenant_id, deleted_at, updated_at DESC);
