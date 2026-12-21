-- R28-F44: Continuous Device Posture & EDR Gate (Issue #3)
-- Normalized persistent schema for zero-PII device posture hashes and signed ZTNA gate verdicts.

CREATE TABLE IF NOT EXISTS vipro_vpn_device_posture_f44 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    posture_hash TEXT NOT NULL,
    tpm_attested BOOLEAN NOT NULL DEFAULT FALSE,
    disk_encrypted BOOLEAN NOT NULL DEFAULT FALSE,
    edr_provider TEXT NOT NULL CHECK (edr_provider IN ('crowdstrike', 'sentinelone', 'osquery', 'local')),
    gate_state TEXT NOT NULL CHECK (gate_state IN ('compliant', 'grace_warn', 'quarantined')),
    edr_probe_url TEXT NOT NULL DEFAULT '',
    verdict_digest TEXT NOT NULL,
    verdict_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f44_device_posture_tenant_active
    ON vipro_vpn_device_posture_f44 (tenant_id, deleted_at, updated_at DESC);
