-- R28-F35: Self-Optimizing Autonomous Domain Agent v2
-- Feature: Core-Unique | Contract: internal.core.v1
-- CloudEvent: com.aether.r28.self_optimizing_autonomous_domain_agent_v2.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_autonomous_agent_runs_f35 (
    id                      TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL,
    actor_id                TEXT NOT NULL,
    goal                    TEXT NOT NULL,
    domain                  TEXT NOT NULL DEFAULT 'vipro_vpn',
    state                   TEXT NOT NULL CHECK (state IN ('PLANNED', 'RUNNING', 'AWAITING_CHECKPOINT', 'COMPLETED', 'FAILED', 'CANCELLED', 'DELETED')),
    max_steps               INTEGER NOT NULL CHECK (max_steps >= 1 AND max_steps <= 25),
    step_count              INTEGER NOT NULL DEFAULT 0 CHECK (step_count >= 0 AND step_count <= max_steps),
    allowed_tools_json      TEXT NOT NULL DEFAULT '[]',
    plan_summary            TEXT NOT NULL DEFAULT '',
    sandbox_endpoint        TEXT NOT NULL DEFAULT '',
    trace_digest            TEXT NOT NULL,
    receipt_signature       TEXT NOT NULL,
    cloudevent_type         TEXT NOT NULL DEFAULT 'com.aether.r28.self_optimizing_autonomous_domain_agent_v2.v1',
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    fallback_code           TEXT NOT NULL DEFAULT '',
    version                 INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ NULL
);

CREATE TABLE IF NOT EXISTS vipro_vpn_agent_step_checkpoints_f35 (
    id                      TEXT PRIMARY KEY,
    run_id                  TEXT NOT NULL REFERENCES vipro_vpn_autonomous_agent_runs_f35(id) ON DELETE CASCADE,
    tenant_id               TEXT NOT NULL,
    step_index              INTEGER NOT NULL CHECK (step_index >= 1 AND step_index <= 25),
    phase                   TEXT NOT NULL CHECK (phase IN ('PLAN', 'THOUGHT', 'ACT', 'OBSERVE', 'OPTIMIZE', 'FINISH')),
    tool_name               TEXT NOT NULL DEFAULT '',
    input_digest            TEXT NOT NULL,
    output_summary          TEXT NOT NULL DEFAULT '',
    prev_trace_digest       TEXT NOT NULL,
    step_trace_digest       TEXT NOT NULL,
    checkpoint_signature    TEXT NOT NULL,
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (run_id, step_index)
);

CREATE INDEX IF NOT EXISTS idx_f35_runs_tenant_state
    ON vipro_vpn_autonomous_agent_runs_f35 (tenant_id, state)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f35_runs_tenant_created
    ON vipro_vpn_autonomous_agent_runs_f35 (tenant_id, created_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f35_runs_tenant_deleted
    ON vipro_vpn_autonomous_agent_runs_f35 (tenant_id, deleted_at);

CREATE INDEX IF NOT EXISTS idx_f35_checkpoints_tenant_run_step
    ON vipro_vpn_agent_step_checkpoints_f35 (tenant_id, run_id, step_index ASC);

CREATE INDEX IF NOT EXISTS idx_f35_checkpoints_run_digest
    ON vipro_vpn_agent_step_checkpoints_f35 (run_id, step_trace_digest);
