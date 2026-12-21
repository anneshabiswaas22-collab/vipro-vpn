-- R28-F52: Censorship-Resistant Stealth (AmneziaWG) (Issue #3)
-- Normalized persistent schema for AmneziaWG junk-packet obfuscation and WebSocket/TLS fallback profiles.

CREATE TABLE IF NOT EXISTS vipro_vpn_stealth_amneziawg_f52 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    junk_packet_count INTEGER NOT NULL CHECK (junk_packet_count BETWEEN 1 AND 128),
    junk_min_bytes INTEGER NOT NULL CHECK (junk_min_bytes >= 16),
    junk_max_bytes INTEGER NOT NULL CHECK (junk_max_bytes >= junk_min_bytes),
    ws_tls_fallback BOOLEAN NOT NULL DEFAULT TRUE,
    encrypted_obfs_key TEXT NOT NULL,
    dpi_probe_url TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_f52_stealth_tenant_active
    ON vipro_vpn_stealth_amneziawg_f52 (tenant_id, deleted_at, updated_at DESC);
