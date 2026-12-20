-- R28-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode + Zanzibar ReBAC Graph
-- Part of #2 (R28-F18), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_security_audit_ledger_f18 (
    audit_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    action TEXT NOT NULL,
    rebac_allowed INTEGER NOT NULL DEFAULT 1,
    decision_latency_us INTEGER NOT NULL DEFAULT 0,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_signature TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f18_audit_tenant
    ON vipro_vpn_security_audit_ledger_f18 (tenant_id, vault_id, created_at);

CREATE TABLE IF NOT EXISTS vipro_vpn_e2ee_vault_items_f18 (
    vault_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_actor_id TEXT NOT NULL,
    label TEXT NOT NULL,
    ciphertext_aes256gcm TEXT NOT NULL,
    aad_sha256 TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vipro_vpn_rebac_tuples_f18 (
    tuple_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    object_ref TEXT NOT NULL,
    relation TEXT NOT NULL,
    subject_ref TEXT NOT NULL,
    created_at TEXT NOT NULL
);
