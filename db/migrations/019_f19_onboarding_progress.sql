-- Migration: 019_f19_onboarding_progress.sql
-- Feature: R28-F19 Zero-Friction Importer & Interactive Templates
-- Tracking: Part of #2 (R28-F19), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_onboarding_templates_f19 (
    tenant_id        TEXT        NOT NULL,
    template_id      TEXT        NOT NULL,
    display_name     TEXT        NOT NULL,
    description      TEXT        NOT NULL,
    category         TEXT        NOT NULL DEFAULT 'general',
    profile_format   TEXT        NOT NULL CHECK (profile_format IN ('wireguard', 'singbox', 'openvpn')),
    config_snippet   TEXT        NOT NULL,
    content_sha256   TEXT        NOT NULL CHECK (length(content_sha256) = 64),
    fields_json      TEXT        NOT NULL DEFAULT '[]',
    recommended      BOOLEAN     NOT NULL DEFAULT FALSE,
    version          BIGINT      NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted_at       TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, template_id)
);

CREATE INDEX IF NOT EXISTS idx_f19_templates_format_active
    ON vipro_vpn_onboarding_templates_f19 (tenant_id, profile_format)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS vipro_vpn_onboarding_progress_f19 (
    tenant_id        TEXT        NOT NULL,
    session_id       TEXT        NOT NULL,
    stage            TEXT        NOT NULL CHECK (stage IN ('DISCOVERED', 'IMPORTED', 'CONFIGURED', 'VERIFIED', 'COMPLETED')),
    template_id      TEXT,
    profile_format   TEXT        CHECK (profile_format IS NULL OR profile_format IN ('wireguard', 'singbox', 'openvpn')),
    profile_sha256   TEXT        CHECK (profile_sha256 IS NULL OR length(profile_sha256) = 64),
    endpoint_summary TEXT        NOT NULL DEFAULT '',
    config_notes     TEXT        NOT NULL DEFAULT '',
    disclosure_step  INTEGER     NOT NULL DEFAULT 1 CHECK (disclosure_step >= 1 AND disclosure_step <= 5),
    version          BIGINT      NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted_at       TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_f19_progress_tenant_stage
    ON vipro_vpn_onboarding_progress_f19 (tenant_id, stage)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f19_progress_tenant_updated
    ON vipro_vpn_onboarding_progress_f19 (tenant_id, updated_at DESC)
    WHERE deleted_at IS NULL;
