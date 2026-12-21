-- R28-F72: MCP Server for Agentic Network Ops (Issue #3)
-- Normalized persistent schema for Model Context Protocol (MCP) agentic network operations endpoints.

CREATE TABLE IF NOT EXISTS vipro_vpn_mcp_netops_f72 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    server_name TEXT NOT NULL,
    tool_scope TEXT NOT NULL CHECK (tool_scope IN ('read_only', 'route_diag', 'peer_ops', 'full_admin')),
    require_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    encrypted_agent_token TEXT NOT NULL,
    mcp_health_url TEXT NOT NULL DEFAULT '',
    server_digest TEXT NOT NULL,
    server_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f72_mcp_netops_tenant_active
    ON vipro_vpn_mcp_netops_f72 (tenant_id, deleted_at, updated_at DESC);
