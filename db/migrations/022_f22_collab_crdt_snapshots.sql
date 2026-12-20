-- R28-F22: R11 CRDT Multiplayer Co-Editing & Presence
-- Part of #2 (R28-F22), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_collab_crdt_snapshots_f22 (
    doc_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    state_vector_json TEXT NOT NULL DEFAULT '{}',
    entries_json TEXT NOT NULL DEFAULT '{}',
    snapshot_sha256 TEXT NOT NULL,
    provider_status TEXT NOT NULL DEFAULT 'HEALTHY',
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f22_crdt_tenant
    ON vipro_vpn_collab_crdt_snapshots_f22 (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS vipro_vpn_collab_presence_f22 (
    presence_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    cursor_json TEXT NOT NULL DEFAULT '{}',
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
