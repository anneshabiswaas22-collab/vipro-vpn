-- R28-F66: MDM Zero-Touch Fleet Enrollment (Issue #3)
-- Normalized persistent schema for Jamf/Intune/Kandji/Mosyle zero-touch VPN fleet enrollment profiles.

CREATE TABLE IF NOT EXISTS vipro_vpn_mdm_enrollment_f66 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    fleet_name TEXT NOT NULL,
    mdm_vendor TEXT NOT NULL CHECK (mdm_vendor IN ('jamf', 'intune', 'kandji', 'mosyle')),
    enforce_always_on BOOLEAN NOT NULL DEFAULT TRUE,
    max_devices INTEGER NOT NULL CHECK (max_devices BETWEEN 1 AND 100000),
    encrypted_enrollment_token TEXT NOT NULL,
    mdm_webhook_url TEXT NOT NULL DEFAULT '',
    profile_digest TEXT NOT NULL,
    profile_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f66_mdm_enrollment_tenant_active
    ON vipro_vpn_mdm_enrollment_f66 (tenant_id, deleted_at, updated_at DESC);
