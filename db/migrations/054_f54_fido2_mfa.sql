-- R28-F54: Hardware FIDO2/Passkey Tunnel MFA (Issue #3)
-- Normalized persistent schema for WebAuthn/FIDO2 hardware key tunnel MFA policies and signed assertion receipts.

CREATE TABLE IF NOT EXISTS vipro_vpn_fido2_tunnel_mfa_f54 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    credential_hash TEXT NOT NULL,
    authenticator_type TEXT NOT NULL CHECK (authenticator_type IN ('yubikey', 'passkey', 'platform_tpm')),
    reauth_cadence_mins INTEGER NOT NULL CHECK (reauth_cadence_mins BETWEEN 5 AND 1440),
    user_verification_required BOOLEAN NOT NULL DEFAULT TRUE,
    idp_probe_url TEXT NOT NULL DEFAULT '',
    assertion_digest TEXT NOT NULL,
    assertion_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f54_fido2_tenant_active
    ON vipro_vpn_fido2_tunnel_mfa_f54 (tenant_id, deleted_at, updated_at DESC);
