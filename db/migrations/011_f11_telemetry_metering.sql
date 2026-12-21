-- R28-F11: Opt-In Tenant Usage & Error Telemetry Metering (Controlplane 4-Layer Parity)
CREATE TABLE IF NOT EXISTS vipro_vpn_f11_telemetry_metering (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('opt_in_minimal', 'opt_in_full', 'paused_zero')),
    quota_limit INTEGER NOT NULL CHECK (quota_limit >= 1),
    applied_count INTEGER NOT NULL DEFAULT 0,
    probe_url TEXT NOT NULL DEFAULT '',
    payload_digest TEXT NOT NULL,
    signature TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS vipro_vpn_f11_telemetry_metering_ledger (
    entry_id TEXT PRIMARY KEY,
    record_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (record_id) REFERENCES vipro_vpn_f11_telemetry_metering(id)
);

CREATE INDEX IF NOT EXISTS idx_f11_telemetry_metering_tenant_active
    ON vipro_vpn_f11_telemetry_metering (tenant_id, deleted_at, updated_at DESC);
