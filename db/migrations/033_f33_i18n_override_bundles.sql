-- R28-F33: Full i18n, RTL & Regional Compliance Pack
-- Owner: Core-Unique (internal.core.v1)
-- CloudEvent: com.aether.r28.full_i18n_rtl_regional_compliance_pack.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_i18n_override_bundles_f33 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    locale TEXT NOT NULL,
    text_direction TEXT NOT NULL CHECK (text_direction IN ('ltr', 'rtl')),
    compliance_pack TEXT NOT NULL CHECK (compliance_pack IN ('GDPR', 'DPDP', 'CCPA', 'LGPD', 'GLOBAL')),
    gzip_size_bytes INTEGER NOT NULL,
    messages_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    hmac_sig_hex TEXT NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f33_i18n_tenant_idem
    ON vipro_vpn_i18n_override_bundles_f33 (tenant_id, idempotency_key);

CREATE INDEX IF NOT EXISTS idx_f33_i18n_tenant_locale
    ON vipro_vpn_i18n_override_bundles_f33 (tenant_id, locale)
    WHERE deleted_at IS NULL;
