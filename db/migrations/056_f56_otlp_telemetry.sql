-- R28-F56: Transparent OTLP Mesh Flow Telemetry (Issue #3)
-- Normalized persistent schema for zero-PII OTLP flow collectors and sampling policies.

CREATE TABLE IF NOT EXISTS vipro_vpn_otlp_telemetry_f56 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    collector_name TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('grpc', 'http')),
    sampling_rate DOUBLE PRECISION NOT NULL CHECK (sampling_rate >= 0.01 AND sampling_rate <= 1.0),
    zero_pii_metadata_only BOOLEAN NOT NULL DEFAULT TRUE,
    otlp_collector_url TEXT NOT NULL DEFAULT '',
    config_digest TEXT NOT NULL,
    config_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f56_otlp_tenant_active
    ON vipro_vpn_otlp_telemetry_f56 (tenant_id, deleted_at, updated_at DESC);
