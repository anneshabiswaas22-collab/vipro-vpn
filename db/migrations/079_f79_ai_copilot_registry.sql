-- R28-F79: Open-Weight AI Model Research & Policy Copilot Registry (Issue #3)
-- Normalized persistent schema for open-weight AI policy copilot models and attestations.

CREATE TABLE IF NOT EXISTS vipro_vpn_ai_copilot_registry_f79 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    license_tier TEXT NOT NULL CHECK (license_tier IN ('apache_2_0', 'mit', 'gemma_terms', 'research_only')),
    quantization TEXT NOT NULL CHECK (quantization IN ('fp16', 'q8_0', 'q4_k_m', 'int4')),
    max_context_tokens INTEGER NOT NULL CHECK (max_context_tokens BETWEEN 1024 AND 2097152),
    inference_probe_url TEXT NOT NULL DEFAULT '',
    model_digest TEXT NOT NULL,
    model_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f79_ai_copilot_registry_tenant_active
    ON vipro_vpn_ai_copilot_registry_f79 (tenant_id, deleted_at, updated_at DESC);
