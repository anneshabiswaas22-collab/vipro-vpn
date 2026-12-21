-- R28-F53: Kernel-Level Kill Switch & Leak Audit (Issue #3)
-- Normalized persistent schema for nftables/pf/wfp kill-switch policies and signed leak-audit attestations.

CREATE TABLE IF NOT EXISTS vipro_vpn_kill_switch_audit_f53 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    firewall_backend TEXT NOT NULL CHECK (firewall_backend IN ('nftables', 'pf', 'wfp')),
    block_ipv6_leaks BOOLEAN NOT NULL DEFAULT TRUE,
    block_dns_leaks BOOLEAN NOT NULL DEFAULT TRUE,
    lan_bypass_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    audit_state TEXT NOT NULL CHECK (audit_state IN ('sealed', 'leak_detected', 'degraded')),
    leak_probe_url TEXT NOT NULL DEFAULT '',
    attestation_digest TEXT NOT NULL,
    attestation_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f53_killswitch_tenant_active
    ON vipro_vpn_kill_switch_audit_f53 (tenant_id, deleted_at, updated_at DESC);
