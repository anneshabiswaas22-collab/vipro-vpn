-- R28-F70: Automated Compliance Geo-Fencing (Issue #3)
-- Normalized persistent schema for signed GDPR/HIPAA/SOC2/FedRAMP geo-fencing policies.

CREATE TABLE IF NOT EXISTS vipro_vpn_compliance_geofence_f70 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    framework TEXT NOT NULL CHECK (framework IN ('gdpr', 'hipaa', 'soc2', 'fedramp')),
    allowed_region TEXT NOT NULL CHECK (allowed_region IN ('eu-only', 'us-only', 'apac-only', 'global-strict')),
    block_on_drift BOOLEAN NOT NULL DEFAULT TRUE,
    attestation_url TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_f70_compliance_geofence_tenant_active
    ON vipro_vpn_compliance_geofence_f70 (tenant_id, deleted_at, updated_at DESC);
