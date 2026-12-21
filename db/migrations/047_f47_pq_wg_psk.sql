-- R28-F47: Post-Quantum Hybrid WireGuard PSK (Issue #3)
-- Normalized persistent schema for Rosenpass/ML-KEM-768 rolling WireGuard PSK epochs.

CREATE TABLE IF NOT EXISTS vipro_vpn_pq_wg_psk_f47 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    kem_algorithm TEXT NOT NULL CHECK (kem_algorithm IN ('ML-KEM-768', 'Rosenpass-Classic-McEliece-Kyber')),
    rotation_interval_secs INTEGER NOT NULL CHECK (rotation_interval_secs >= 120),
    epoch BIGINT NOT NULL DEFAULT 1,
    encrypted_hybrid_psk TEXT NOT NULL,
    exchange_probe_url TEXT NOT NULL DEFAULT '',
    epoch_digest TEXT NOT NULL,
    epoch_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f47_pq_psk_tenant_active
    ON vipro_vpn_pq_wg_psk_f47 (tenant_id, deleted_at, updated_at DESC);
