-- R28-F32: Sandboxed Plugin & Marketplace Hook Runtime
-- Owner: Core-Unique (internal.core.v1)
-- CloudEvent: com.aether.r28.sandboxed_plugin_marketplace_hook_runtime.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_installed_extensions_f32 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    plugin_slug TEXT NOT NULL,
    plugin_version TEXT NOT NULL,
    capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    cpu_quota_ms INTEGER NOT NULL DEFAULT 15,
    ram_quota_mb INTEGER NOT NULL DEFAULT 64,
    lifecycle_status TEXT NOT NULL CHECK (lifecycle_status IN ('installed', 'enabled', 'quarantined', 'revoked')),
    ed25519_sig_b64 TEXT NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f32_ext_tenant_idem
    ON vipro_vpn_installed_extensions_f32 (tenant_id, idempotency_key);

CREATE INDEX IF NOT EXISTS idx_f32_ext_tenant_status
    ON vipro_vpn_installed_extensions_f32 (tenant_id, lifecycle_status)
    WHERE deleted_at IS NULL;
