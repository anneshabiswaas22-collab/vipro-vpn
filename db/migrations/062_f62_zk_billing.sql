-- R28-F62: Zero-Knowledge Anonymous Billing (Issue #3)
-- Normalized persistent schema for blinded zero-knowledge anonymous billing vouchers and signed receipts.

CREATE TABLE IF NOT EXISTS vipro_vpn_zk_billing_f62 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    voucher_label TEXT NOT NULL,
    plan_tier TEXT NOT NULL CHECK (plan_tier IN ('privacy_pro', 'mesh_team', 'enterprise_zk')),
    credit_days INTEGER NOT NULL CHECK (credit_days BETWEEN 1 AND 3650),
    blinded_commitment_sha256 TEXT NOT NULL,
    verification_url TEXT NOT NULL DEFAULT '',
    receipt_digest TEXT NOT NULL,
    receipt_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f62_zk_billing_tenant_active
    ON vipro_vpn_zk_billing_f62 (tenant_id, deleted_at, updated_at DESC);
