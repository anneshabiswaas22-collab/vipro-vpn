-- 000_foundation.sql
-- Shared Control-Plane Persistence Schema for vipro-vpn (Phase 0 Foundation)
-- Dialect: SQLite / PostgreSQL compatible IF NOT EXISTS DDL

CREATE TABLE IF NOT EXISTS vipro_api_keys (
    key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    lookup_hash TEXT NOT NULL UNIQUE,
    roles_json TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vipro_api_keys_tenant_lookup
    ON vipro_api_keys (tenant_id, lookup_hash);

CREATE TABLE IF NOT EXISTS vipro_idempotency_keys (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_vipro_idempotency_expires
    ON vipro_idempotency_keys (expires_at);
