-- R28-F71: Multi-WAN Cellular+Wi-Fi Failover (Issue #3)
-- Normalized persistent schema for seamless multi-WAN cellular + Wi-Fi failover profiles.

CREATE TABLE IF NOT EXISTS vipro_vpn_multiwan_failover_f71 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    primary_link TEXT NOT NULL CHECK (primary_link IN ('wifi', 'ethernet', 'cellular_5g')),
    failover_link TEXT NOT NULL CHECK (failover_link IN ('cellular_5g', 'cellular_lte', 'wifi', 'starlink')),
    failover_threshold_ms INTEGER NOT NULL CHECK (failover_threshold_ms BETWEEN 50 AND 10000),
    auto_failback BOOLEAN NOT NULL DEFAULT TRUE,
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

CREATE INDEX IF NOT EXISTS idx_f71_multiwan_failover_tenant_active
    ON vipro_vpn_multiwan_failover_f71 (tenant_id, deleted_at, updated_at DESC);
