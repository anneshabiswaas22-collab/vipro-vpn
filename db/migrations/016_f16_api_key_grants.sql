-- 016_f16_api_key_grants.sql
-- Feature R28-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs
-- Dialect: SQLite / PostgreSQL compatible IF NOT EXISTS DDL

CREATE TABLE IF NOT EXISTS vipro_vpn_api_key_grants_f16 (
    grant_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    label TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_sha256 TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    sdk_version TEXT NOT NULL,
    contract_sha256 TEXT NOT NULL,
    manifest_signature TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vipro_f16_tenant_grants
    ON vipro_vpn_api_key_grants_f16 (tenant_id, revoked, created_at);
