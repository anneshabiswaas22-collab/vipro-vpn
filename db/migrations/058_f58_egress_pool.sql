-- R28-F58: Residential/ISP Egress Pool API (P3) (Issue #3)
-- Normalized persistent schema for residential/ISP egress pool leases and sticky TTL policies.

CREATE TABLE IF NOT EXISTS vipro_vpn_egress_pool_f58 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pool_name TEXT NOT NULL,
    country_code TEXT NOT NULL CHECK (LENGTH(country_code) = 2),
    asn INTEGER NOT NULL CHECK (asn > 0),
    pool_tier TEXT NOT NULL CHECK (pool_tier IN ('residential', 'isp_static', 'mobile_4g')),
    sticky_ttl_secs INTEGER NOT NULL CHECK (sticky_ttl_secs BETWEEN 60 AND 86400),
    max_concurrent_sessions INTEGER NOT NULL CHECK (max_concurrent_sessions BETWEEN 1 AND 10000),
    probe_url TEXT NOT NULL DEFAULT '',
    lease_digest TEXT NOT NULL,
    lease_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f58_egress_pool_tenant_active
    ON vipro_vpn_egress_pool_f58 (tenant_id, deleted_at, updated_at DESC);
