-- R28-F73: MagicDNS Internal Service Discovery (Issue #3)
-- Normalized persistent schema for MagicDNS internal mesh service discovery records.

CREATE TABLE IF NOT EXISTS vipro_vpn_magicdns_discovery_f73 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    service_name TEXT NOT NULL,
    zone_suffix TEXT NOT NULL CHECK (zone_suffix IN ('mesh.internal', 'corp.local', 'svc.vpn')),
    record_type TEXT NOT NULL CHECK (record_type IN ('A', 'AAAA', 'SRV', 'TXT')),
    ttl_seconds INTEGER NOT NULL CHECK (ttl_seconds BETWEEN 10 AND 86400),
    resolver_probe_url TEXT NOT NULL DEFAULT '',
    record_digest TEXT NOT NULL,
    record_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f73_magicdns_discovery_tenant_active
    ON vipro_vpn_magicdns_discovery_f73 (tenant_id, deleted_at, updated_at DESC);
