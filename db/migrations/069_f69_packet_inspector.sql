-- R28-F69: Live Packet Flow & Route Inspector (Issue #3)
-- Normalized persistent schema for live packet flow and route inspector capture sessions.

CREATE TABLE IF NOT EXISTS vipro_vpn_packet_inspector_f69 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_name TEXT NOT NULL,
    capture_filter TEXT NOT NULL CHECK (capture_filter IN ('all', 'wireguard', 'dns', 'blocked')),
    sample_rate_pct INTEGER NOT NULL CHECK (sample_rate_pct BETWEEN 1 AND 100),
    ring_buffer_mb INTEGER NOT NULL CHECK (ring_buffer_mb BETWEEN 1 AND 512),
    collector_url TEXT NOT NULL DEFAULT '',
    session_digest TEXT NOT NULL,
    session_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f69_packet_inspector_tenant_active
    ON vipro_vpn_packet_inspector_f69 (tenant_id, deleted_at, updated_at DESC);
