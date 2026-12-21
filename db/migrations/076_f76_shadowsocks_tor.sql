-- R28-F76: Shadow-SOCKS & Tor Bridge Fallback (Issue #3)
-- Normalized persistent schema for Shadowsocks and Tor pluggable-transport fallback profiles.

CREATE TABLE IF NOT EXISTS vipro_vpn_shadowsocks_tor_f76 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    bridge_name TEXT NOT NULL,
    transport_mode TEXT NOT NULL CHECK (transport_mode IN ('shadowsocks_2022', 'tor_obfs4', 'tor_snowflake', 'hybrid_auto')),
    bridge_port INTEGER NOT NULL CHECK (bridge_port BETWEEN 1 AND 65535),
    encrypted_bridge_credential TEXT NOT NULL,
    bridge_probe_url TEXT NOT NULL DEFAULT '',
    bridge_digest TEXT NOT NULL,
    bridge_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f76_shadowsocks_tor_tenant_active
    ON vipro_vpn_shadowsocks_tor_f76 (tenant_id, deleted_at, updated_at DESC);
