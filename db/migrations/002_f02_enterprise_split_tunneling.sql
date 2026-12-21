-- R28-F02: Enterprise Split-Tunneling Policy Compiler (Controlplane 4-Layer Parity)
CREATE TABLE IF NOT EXISTS vipro_vpn_f02_enterprise_split_tunneling (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('include_cidr', 'exclude_cidr', 'app_scoped')),
    quota_limit INTEGER NOT NULL CHECK (quota_limit >= 1),
    applied_count INTEGER NOT NULL DEFAULT 0,
    probe_url TEXT NOT NULL DEFAULT '',
    payload_digest TEXT NOT NULL,
    signature TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS vipro_vpn_f02_enterprise_split_tunneling_ledger (
    entry_id TEXT PRIMARY KEY,
    record_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (record_id) REFERENCES vipro_vpn_f02_enterprise_split_tunneling(id)
);

CREATE INDEX IF NOT EXISTS idx_f02_enterprise_split_tunneling_tenant_active
    ON vipro_vpn_f02_enterprise_split_tunneling (tenant_id, deleted_at, updated_at DESC);
