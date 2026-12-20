-- R28-F31: Air-Gapped Sovereign Docker/Helm Bundle
-- Tier: Core-Unique | API: internal.core.v1
-- CloudEvent: com.aether.r28.air_gapped_sovereign_docker_helm_bundle.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_deployment_release_meta_f31 (
    id                      TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL,
    release_version         TEXT NOT NULL,
    bundle_name             TEXT NOT NULL,
    helm_chart              TEXT NOT NULL,
    helm_version            TEXT NOT NULL,
    airgap_mode             TEXT NOT NULL DEFAULT 'strict'
        CHECK (airgap_mode IN ('strict', 'hybrid', 'offline_verified')),
    airgap_strict           BOOLEAN NOT NULL DEFAULT TRUE,
    egress_zero_validated   BOOLEAN NOT NULL DEFAULT FALSE,
    status                  TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'verified', 'reconciled', 'rolled_back')),
    images_json             JSONB NOT NULL DEFAULT '[]'::jsonb,
    sbom_json               JSONB NOT NULL DEFAULT '{}'::jsonb,
    sbom_sha256             TEXT NOT NULL,
    manifest_sha256         TEXT NOT NULL,
    signature_ed25519       TEXT NOT NULL,
    signer_public_key       TEXT NOT NULL,
    signature_verified      BOOLEAN NOT NULL DEFAULT FALSE,
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    degraded_reason         TEXT,
    attestation_url         TEXT,
    idempotency_key         TEXT,
    audit_checksum          TEXT NOT NULL,
    version                 BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_by              TEXT NOT NULL,
    updated_by              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS vipro_vpn_sovereign_reconcile_log_f31 (
    log_id                  TEXT PRIMARY KEY,
    bundle_id               TEXT NOT NULL REFERENCES vipro_vpn_deployment_release_meta_f31(id) ON DELETE RESTRICT,
    tenant_id               TEXT NOT NULL,
    from_status             TEXT NOT NULL,
    to_status               TEXT NOT NULL,
    bundle_version          BIGINT NOT NULL CHECK (bundle_version >= 1),
    actor_id                TEXT NOT NULL,
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    degraded_reason         TEXT,
    cloudevent_id           TEXT NOT NULL,
    cloudevent_type         TEXT NOT NULL DEFAULT 'com.aether.r28.air_gapped_sovereign_docker_helm_bundle.v1',
    audit_checksum          TEXT NOT NULL,
    note                    TEXT,
    reconciled_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Core lookup, isolation, and compliance indexes
CREATE INDEX IF NOT EXISTS idx_f31_meta_tenant_id
    ON vipro_vpn_deployment_release_meta_f31 (tenant_id);

CREATE INDEX IF NOT EXISTS idx_f31_meta_release_version
    ON vipro_vpn_deployment_release_meta_f31 (tenant_id, release_version)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f31_meta_airgap_mode
    ON vipro_vpn_deployment_release_meta_f31 (tenant_id, airgap_mode);

CREATE INDEX IF NOT EXISTS idx_f31_meta_status
    ON vipro_vpn_deployment_release_meta_f31 (tenant_id, status)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f31_meta_deleted_at
    ON vipro_vpn_deployment_release_meta_f31 (deleted_at);

CREATE INDEX IF NOT EXISTS idx_f31_meta_version
    ON vipro_vpn_deployment_release_meta_f31 (id, version);

CREATE INDEX IF NOT EXISTS idx_f31_meta_audit_checksum
    ON vipro_vpn_deployment_release_meta_f31 (audit_checksum);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f31_meta_tenant_idempotency_key
    ON vipro_vpn_deployment_release_meta_f31 (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_f31_reconcile_log_bundle_tenant
    ON vipro_vpn_sovereign_reconcile_log_f31 (tenant_id, bundle_id, reconciled_at DESC);

CREATE INDEX IF NOT EXISTS idx_f31_reconcile_log_audit_checksum
    ON vipro_vpn_sovereign_reconcile_log_f31 (audit_checksum);
