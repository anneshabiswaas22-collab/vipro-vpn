-- R28-F37: Cross-Org Federated Sharing & Data Marketplace (Issue #2)
-- Normalized persistent schema with tenant isolation, optimistic locking, and soft-delete tombstones.

CREATE TABLE IF NOT EXISTS vipro_vpn_ecosystem_federation_links_f37 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    peer_org_id TEXT NOT NULL,
    peer_endpoint_url TEXT NOT NULL,
    capability_scopes_json TEXT NOT NULL DEFAULT '[]',
    trust_state TEXT NOT NULL CHECK (trust_state IN ('pending', 'verified', 'degraded', 'revoked')),
    handshake_digest TEXT NOT NULL,
    handshake_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f37_federation_tenant_active
    ON vipro_vpn_ecosystem_federation_links_f37 (tenant_id, deleted_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS vipro_vpn_federation_listings_f37 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    link_id TEXT NOT NULL,
    dataset_slug TEXT NOT NULL,
    access_tier TEXT NOT NULL CHECK (access_tier IN ('public', 'partner', 'restricted')),
    audit_checksum TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (link_id) REFERENCES vipro_vpn_ecosystem_federation_links_f37 (id)
);
