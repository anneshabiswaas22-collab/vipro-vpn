-- R28-F38: Standalone Web Application (Issue #2)
-- Normalized persistent schema for web workspace sessions and encrypted API/MCP key grants.

CREATE TABLE IF NOT EXISTS vipro_vpn_web_workspace_sessions_f38 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    active_route TEXT NOT NULL CHECK (active_route IN ('/overview', '/fleet', '/relays', '/policies', '/metering', '/audit')),
    prefs_json TEXT NOT NULL DEFAULT '{}',
    onboarding_steps_json TEXT NOT NULL DEFAULT '[]',
    wcag_high_contrast BOOLEAN NOT NULL DEFAULT FALSE,
    bootstrap_digest TEXT NOT NULL,
    bootstrap_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f38_web_sessions_tenant_active
    ON vipro_vpn_web_workspace_sessions_f38 (tenant_id, deleted_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS vipro_vpn_web_api_keys_f38 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    key_label TEXT NOT NULL,
    encrypted_secret TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (session_id) REFERENCES vipro_vpn_web_workspace_sessions_f38 (id)
);
