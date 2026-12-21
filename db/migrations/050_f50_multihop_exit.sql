-- R28-F50: Multi-Hop Privacy Exit Orchestrator (Issue #3)
-- Normalized persistent schema for nested 2-hop WireGuard/AmneziaWG RAM-only exit chains.

CREATE TABLE IF NOT EXISTS vipro_vpn_multihop_exit_f50 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    entry_country TEXT NOT NULL,
    exit_country TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('wireguard', 'amneziawg')),
    ram_only_attested BOOLEAN NOT NULL DEFAULT TRUE,
    overhead_ms INTEGER NOT NULL DEFAULT 42,
    chain_state TEXT NOT NULL CHECK (chain_state IN ('active', 'failover_single_hop', 'draining')),
    encrypted_hop_key TEXT NOT NULL,
    exit_probe_url TEXT NOT NULL DEFAULT '',
    chain_digest TEXT NOT NULL,
    chain_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f50_multihop_tenant_active
    ON vipro_vpn_multihop_exit_f50 (tenant_id, deleted_at, updated_at DESC);
