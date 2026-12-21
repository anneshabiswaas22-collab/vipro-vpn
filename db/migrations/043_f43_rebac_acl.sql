-- R28-F43: R22 ReBAC Dynamic ACL Policy Engine (Issue #3)
-- Normalized persistent schema for dynamic OIDC+R22 tuple-compiled WireGuard ACL policies.

CREATE TABLE IF NOT EXISTS vipro_vpn_rebac_acl_policies_f43 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    subject_group TEXT NOT NULL,
    relation TEXT NOT NULL,
    target_cidrs_json TEXT NOT NULL DEFAULT '[]',
    action TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
    zed_token TEXT NOT NULL DEFAULT '',
    r22_endpoint_url TEXT NOT NULL DEFAULT '',
    policy_digest TEXT NOT NULL,
    policy_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f43_rebac_acl_tenant_active
    ON vipro_vpn_rebac_acl_policies_f43 (tenant_id, deleted_at, updated_at DESC);
