-- R28-F67: R07 Bandwidth Metering & Quota Guard (Issue #3)
-- Normalized persistent schema for tenant bandwidth quota policies and immutable usage ledger entries.

CREATE TABLE IF NOT EXISTS vipro_vpn_bandwidth_quota_f67 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    quota_name TEXT NOT NULL,
    monthly_cap_gb INTEGER NOT NULL CHECK (monthly_cap_gb BETWEEN 1 AND 1000000),
    used_gb INTEGER NOT NULL DEFAULT 0 CHECK (used_gb >= 0),
    overage_action TEXT NOT NULL CHECK (overage_action IN ('throttle', 'alert_only', 'block')),
    telemetry_url TEXT NOT NULL DEFAULT '',
    quota_digest TEXT NOT NULL,
    quota_signature TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS vipro_vpn_bandwidth_ledger_f67 (
    entry_id TEXT PRIMARY KEY,
    quota_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    delta_gb INTEGER NOT NULL CHECK (delta_gb > 0),
    recorded_by TEXT NOT NULL,
    recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_f67_bandwidth_quota_tenant_active
    ON vipro_vpn_bandwidth_quota_f67 (tenant_id, deleted_at, updated_at DESC);
