-- 012_f12_mcp_tool_invocations.sql
-- Feature R28-F12: Typed MCP Server & Tool-Schema Contract
-- Dialect: SQLite / PostgreSQL compatible IF NOT EXISTS DDL

CREATE TABLE IF NOT EXISTS vipro_vpn_mcp_tool_invocations_f12 (
    invocation_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    params_json TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    approval_state TEXT NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    cloudevent_id TEXT NOT NULL,
    degraded INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vipro_f12_tenant_state
    ON vipro_vpn_mcp_tool_invocations_f12 (tenant_id, approval_state, created_at);
