-- 013_f13_cloudevents_outbox.sql
-- Feature R28-F13: R03 CloudEvents & Durable Workflow Bridge
-- Dialect: SQLite / PostgreSQL compatible IF NOT EXISTS DDL

CREATE TABLE IF NOT EXISTS vipro_vpn_cloudevents_outbox_f13 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    spec_version TEXT NOT NULL DEFAULT '1.0',
    event_type TEXT NOT NULL DEFAULT 'com.aether.r28.r03_cloudevents_durable_workflow_bridge.v1',
    source TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL,
    workflow_edges_json TEXT NOT NULL DEFAULT '[]',
    target_url TEXT NOT NULL,
    signature_hmac_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    last_error_code TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vipro_f13_tenant_status_created
    ON vipro_vpn_cloudevents_outbox_f13 (tenant_id, status, created_at);
