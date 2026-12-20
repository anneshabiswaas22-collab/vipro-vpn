-- R28-F28: R42 LightRAG Multi-Hop Context Enrichment
-- Owner: OWN-08 (contracts.rag.graph.http.v1)
-- CloudEvent: com.aether.r28.r42_lightrag_multi_hop_context_enrichment.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_graph_sync_entities_f28 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    edges_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    hop_depth INTEGER NOT NULL DEFAULT 2,
    sync_status TEXT NOT NULL CHECK (sync_status IN ('indexed', 'degraded_local', 'deleted')),
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f28_graph_tenant_idem
    ON vipro_vpn_graph_sync_entities_f28 (tenant_id, idempotency_key);

CREATE INDEX IF NOT EXISTS idx_f28_graph_tenant_name
    ON vipro_vpn_graph_sync_entities_f28 (tenant_id, entity_name)
    WHERE deleted_at IS NULL;
