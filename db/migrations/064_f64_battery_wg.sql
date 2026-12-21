-- R28-F64: Mobile Battery-Adaptive WireGuard (Issue #3)
-- Normalized persistent schema for mobile battery-adaptive WireGuard keepalive and idle-sleep profiles.

CREATE TABLE IF NOT EXISTS vipro_vpn_battery_wg_f64 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    power_mode TEXT NOT NULL CHECK (power_mode IN ('balanced', 'ultra_saver', 'performance')),
    keepalive_secs INTEGER NOT NULL CHECK (keepalive_secs BETWEEN 15 AND 300),
    idle_sleep_secs INTEGER NOT NULL CHECK (idle_sleep_secs BETWEEN 30 AND 3600),
    wake_on_push BOOLEAN NOT NULL DEFAULT TRUE,
    probe_url TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_f64_battery_wg_tenant_active
    ON vipro_vpn_battery_wg_f64 (tenant_id, deleted_at, updated_at DESC);
