-- R28-F41: AmneziaWG 2.0 Anti-DPI Transport (Issue #3)
-- Normalized persistent schema for AmneziaWG 2.0 obfuscation profiles and ISP DPI probe ledgers.

CREATE TABLE IF NOT EXISTS vipro_vpn_amneziawg_profiles_f41 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    jc INTEGER NOT NULL CHECK (jc BETWEEN 1 AND 128),
    jmin INTEGER NOT NULL CHECK (jmin BETWEEN 8 AND 1280),
    jmax INTEGER NOT NULL CHECK (jmax BETWEEN 16 AND 1280),
    s1 INTEGER NOT NULL CHECK (s1 BETWEEN 0 AND 1132),
    s2 INTEGER NOT NULL CHECK (s2 BETWEEN 0 AND 1132),
    h1 BIGINT NOT NULL,
    h2 BIGINT NOT NULL,
    h3 BIGINT NOT NULL,
    h4 BIGINT NOT NULL,
    adaptive_pmtu INTEGER NOT NULL CHECK (adaptive_pmtu BETWEEN 1200 AND 1420),
    encrypted_psk TEXT NOT NULL,
    profile_digest TEXT NOT NULL,
    profile_signature TEXT NOT NULL,
    tuner_probe_url TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_f41_amneziawg_tenant_active
    ON vipro_vpn_amneziawg_profiles_f41 (tenant_id, deleted_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS vipro_vpn_amneziawg_probes_f41 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    dpi_bypass_rate_bps INTEGER NOT NULL,
    degraded BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (profile_id) REFERENCES vipro_vpn_amneziawg_profiles_f41 (id)
);
