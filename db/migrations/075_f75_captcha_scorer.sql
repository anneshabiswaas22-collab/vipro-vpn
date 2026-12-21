-- R28-F75: Automated Exit-Node Captcha Scorer (Issue #3)
-- Normalized persistent schema for automated exit-node IP cleanliness and captcha scoring.

CREATE TABLE IF NOT EXISTS vipro_vpn_captcha_scorer_f75 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    exit_node_name TEXT NOT NULL,
    exit_region TEXT NOT NULL CHECK (exit_region IN ('us-east', 'eu-central', 'ap-south', 'jp-tokyo')),
    cleanliness_score INTEGER NOT NULL CHECK (cleanliness_score BETWEEN 0 AND 100),
    quarantine_threshold INTEGER NOT NULL CHECK (quarantine_threshold BETWEEN 0 AND 100),
    quarantined BOOLEAN NOT NULL DEFAULT FALSE,
    reputation_probe_url TEXT NOT NULL DEFAULT '',
    score_digest TEXT NOT NULL,
    score_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f75_captcha_scorer_tenant_active
    ON vipro_vpn_captcha_scorer_f75 (tenant_id, deleted_at, updated_at DESC);
