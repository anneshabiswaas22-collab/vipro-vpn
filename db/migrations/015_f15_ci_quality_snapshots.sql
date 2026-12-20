-- R28-F15: Automated Contract, Load & Regression CI Suite
-- Part of #2 (R28-F15), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_ci_quality_snapshots_f15 (
    snapshot_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    baseline_schema_sha256 TEXT NOT NULL,
    candidate_schema_sha256 TEXT NOT NULL,
    schema_drift_detected INTEGER NOT NULL DEFAULT 0,
    drift_details_json TEXT NOT NULL DEFAULT '[]',
    idor_matrix_passed INTEGER NOT NULL DEFAULT 1,
    idor_failures_json TEXT NOT NULL DEFAULT '[]',
    p95_latency_ms REAL NOT NULL DEFAULT 0,
    p99_latency_ms REAL NOT NULL DEFAULT 0,
    sla_threshold_ms REAL NOT NULL DEFAULT 250,
    status TEXT NOT NULL DEFAULT 'PASSED',
    prev_ledger_hash TEXT NOT NULL,
    ledger_hash TEXT NOT NULL,
    hmac_signature TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f15_snapshots_tenant
    ON vipro_vpn_ci_quality_snapshots_f15 (tenant_id, suite_name, created_at);
