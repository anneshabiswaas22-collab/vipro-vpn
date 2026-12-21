-- R28-F57: 4via6 Overlapping-CIDR Subnet Router (Issue #3)
-- Normalized persistent schema for stateless 4via6 site-ID overlapping IPv4-to-IPv6 ULA subnet translations.

CREATE TABLE IF NOT EXISTS vipro_vpn_4via6_router_f57 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    site_name TEXT NOT NULL,
    site_id INTEGER NOT NULL CHECK (site_id BETWEEN 1 AND 65535),
    ipv4_cidr TEXT NOT NULL,
    translated_ipv6_prefix TEXT NOT NULL,
    health_probe_url TEXT NOT NULL DEFAULT '',
    route_digest TEXT NOT NULL,
    route_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f57_4via6_tenant_active
    ON vipro_vpn_4via6_router_f57 (tenant_id, deleted_at, updated_at DESC);
