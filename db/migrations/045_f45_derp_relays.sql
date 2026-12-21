-- R28-F45: Self-Hosted Geo-Anycast DERP Relays (Issue #3)
-- Normalized persistent schema for HTTP/3+QUIC DERP relay nodes with PoW DDoS defense.

CREATE TABLE IF NOT EXISTS vipro_vpn_derp_relays_f45 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    region_code TEXT NOT NULL,
    anycast_hostname TEXT NOT NULL,
    quic_port INTEGER NOT NULL CHECK (quic_port BETWEEN 1024 AND 65535),
    pow_difficulty INTEGER NOT NULL CHECK (pow_difficulty BETWEEN 8 AND 28),
    p95_rtt_ms INTEGER NOT NULL DEFAULT 25,
    relay_status TEXT NOT NULL CHECK (relay_status IN ('active', 'draining', 'degraded')),
    encrypted_relay_key TEXT NOT NULL,
    probe_url TEXT NOT NULL DEFAULT '',
    map_digest TEXT NOT NULL,
    map_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f45_derp_relays_tenant_active
    ON vipro_vpn_derp_relays_f45 (tenant_id, deleted_at, updated_at DESC);
