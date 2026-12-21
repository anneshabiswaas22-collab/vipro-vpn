-- R28-F77: Sovereign Air-Gapped Control Appliance (Issue #3)
-- Normalized persistent schema for air-gapped offline sovereign control-plane appliances.

CREATE TABLE IF NOT EXISTS vipro_vpn_airgap_appliance_f77 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    appliance_name TEXT NOT NULL,
    isolation_tier TEXT NOT NULL CHECK (isolation_tier IN ('scif_offline', 'sovereign_enclave', 'factory_dmz', 'classified_airgap')),
    offline_bundle_ttl_hours INTEGER NOT NULL CHECK (offline_bundle_ttl_hours BETWEEN 1 AND 8760),
    encrypted_seal_key TEXT NOT NULL,
    sync_probe_url TEXT NOT NULL DEFAULT '',
    appliance_digest TEXT NOT NULL,
    appliance_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f77_airgap_appliance_tenant_active
    ON vipro_vpn_airgap_appliance_f77 (tenant_id, deleted_at, updated_at DESC);
