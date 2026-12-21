-- R28-F48: Zero-Trust SSH & K8s Ephemeral PAM (Issue #3)
-- Normalized persistent schema for short-lived OIDC SSH/K8s certificates and asciicast session audit.

CREATE TABLE IF NOT EXISTS vipro_vpn_ephemeral_pam_f48 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('ssh', 'k8s')),
    target_host TEXT NOT NULL,
    principal_email TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL CHECK (ttl_seconds BETWEEN 60 AND 3600),
    asciicast_digest TEXT NOT NULL DEFAULT '',
    risk_state TEXT NOT NULL CHECK (risk_state IN ('clean', 'flagged', 'revoked')),
    detector_probe_url TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_f48_pam_tenant_active
    ON vipro_vpn_ephemeral_pam_f48 (tenant_id, deleted_at, updated_at DESC);
