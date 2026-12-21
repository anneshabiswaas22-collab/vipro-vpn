-- R28-F42: Sovereign HA Control Plane (Headscale+) (Issue #3)
-- Normalized persistent schema for Raft quorum coordination clusters and signed snapshots.

CREATE TABLE IF NOT EXISTS vipro_vpn_sovereign_ha_clusters_f42 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    cluster_name TEXT NOT NULL,
    raft_term BIGINT NOT NULL DEFAULT 1,
    leader_node_id TEXT NOT NULL,
    peer_nodes_json TEXT NOT NULL DEFAULT '[]',
    quorum_state TEXT NOT NULL CHECK (quorum_state IN ('quorum_healthy', 'leader_election', 'degraded_readonly')),
    peer_probe_url TEXT NOT NULL DEFAULT '',
    snapshot_digest TEXT NOT NULL,
    snapshot_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f42_sovereign_ha_tenant_active
    ON vipro_vpn_sovereign_ha_clusters_f42 (tenant_id, deleted_at, updated_at DESC);
