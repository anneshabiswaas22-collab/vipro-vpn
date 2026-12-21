-- R28-F80: Autonomous Natural-Language AI Execution Engine (Issue #3)
-- Normalized persistent schema for policy-bounded natural-language AI network execution plans and immutable audit ledger.

CREATE TABLE IF NOT EXISTS vipro_vpn_autonomous_nl_engine_f80 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workflow_name TEXT NOT NULL,
    execution_mode TEXT NOT NULL CHECK (execution_mode IN ('plan_only', 'approval_gated', 'policy_bounded_auto')),
    max_blast_radius INTEGER NOT NULL CHECK (max_blast_radius BETWEEN 1 AND 500),
    executed_runs INTEGER NOT NULL DEFAULT 0,
    orchestrator_probe_url TEXT NOT NULL DEFAULT '',
    workflow_digest TEXT NOT NULL,
    workflow_signature TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS vipro_vpn_autonomous_nl_ledger_f80 (
    entry_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    nl_prompt_sha256 TEXT NOT NULL,
    affected_nodes INTEGER NOT NULL CHECK (affected_nodes >= 0),
    actor_id TEXT NOT NULL,
    recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (workflow_id) REFERENCES vipro_vpn_autonomous_nl_engine_f80(id)
);

CREATE INDEX IF NOT EXISTS idx_f80_autonomous_nl_tenant_active
    ON vipro_vpn_autonomous_nl_engine_f80 (tenant_id, deleted_at, updated_at DESC);
