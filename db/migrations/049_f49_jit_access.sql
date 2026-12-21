-- R28-F49: Just-in-Time (JIT) Privileged Access (Issue #3)
-- Normalized persistent schema for auto-expiring JIT tunnel grants and immutable approval ledger.

CREATE TABLE IF NOT EXISTS vipro_vpn_jit_access_grants_f49 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    justification TEXT NOT NULL,
    ttl_minutes INTEGER NOT NULL CHECK (ttl_minutes BETWEEN 5 AND 480),
    escalation_approvers_json TEXT NOT NULL DEFAULT '[]',
    grant_state TEXT NOT NULL CHECK (grant_state IN ('pending', 'approved', 'expired', 'revoked')),
    approval_webhook_url TEXT NOT NULL DEFAULT '',
    ledger_digest TEXT NOT NULL,
    ledger_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f49_jit_tenant_active
    ON vipro_vpn_jit_access_grants_f49 (tenant_id, deleted_at, updated_at DESC);
