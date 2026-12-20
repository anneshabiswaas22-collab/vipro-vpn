-- R28-F14: Hybrid Lexical+Vector Search Adapter (BM25 + int8 cosine + RRF k=60)
-- Part of #2 (R28-F14), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_search_sync_checkpoints_f14 (
    checkpoint_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    cursor_token TEXT NOT NULL,
    indexed_doc_count INTEGER NOT NULL DEFAULT 0,
    vector_dim INTEGER NOT NULL DEFAULT 8,
    quantization_mode TEXT NOT NULL DEFAULT 'int8_symmetric',
    checksum_sha256 TEXT NOT NULL,
    provider_status TEXT NOT NULL DEFAULT 'HEALTHY',
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f14_checkpoints_tenant
    ON vipro_vpn_search_sync_checkpoints_f14 (tenant_id, index_name, deleted_at);

CREATE TABLE IF NOT EXISTS vipro_vpn_search_documents_f14 (
    doc_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    embedding_int8_json TEXT NOT NULL,
    embedding_scale REAL NOT NULL DEFAULT 1.0,
    content_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f14_docs_tenant
    ON vipro_vpn_search_documents_f14 (tenant_id, index_name, deleted_at);
