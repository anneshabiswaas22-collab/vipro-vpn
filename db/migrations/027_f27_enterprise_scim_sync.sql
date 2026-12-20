-- R28-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log
-- Owner: OWN-19 (contracts.auth.rebac.grpc.v1)
-- CloudEvent: com.aether.r28.sso_saml_oidc_scim_immutable_audit_log.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_enterprise_scim_sync_f27 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('saml2', 'oidc', 'scim2')),
    idp_issuer TEXT NOT NULL,
    encrypted_secret_b64 TEXT NOT NULL,
    scim_group_id TEXT NOT NULL,
    rebac_relation TEXT NOT NULL,
    rebac_object TEXT NOT NULL,
    member_count INTEGER NOT NULL DEFAULT 0,
    sync_status TEXT NOT NULL CHECK (sync_status IN ('synced', 'degraded_local', 'revoked')),
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL DEFAULT 1,
    audit_checksum TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f27_scim_tenant_idem
    ON vipro_vpn_enterprise_scim_sync_f27 (tenant_id, idempotency_key);

CREATE INDEX IF NOT EXISTS idx_f27_scim_tenant_active
    ON vipro_vpn_enterprise_scim_sync_f27 (tenant_id, sync_status)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS vipro_vpn_immutable_audit_log_f27 (
    seq BIGINT NOT NULL,
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    ed25519_sig_hex TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_f27_audit_tenant_resource
    ON vipro_vpn_immutable_audit_log_f27 (tenant_id, resource_id, created_at DESC);
