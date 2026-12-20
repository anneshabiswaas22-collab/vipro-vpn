-- R28-F39: Standalone Desktop Application (Issue #2)
-- Normalized persistent schema for native desktop offline-first sync cursors and conflict diffs.

CREATE TABLE IF NOT EXISTS vipro_vpn_desktop_sync_state_f39 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    os_bridge TEXT NOT NULL CHECK (os_bridge IN ('windows_wintun_wfp', 'macos_ne_pf', 'linux_nftables_ebpf')),
    air_gapped_mode BOOLEAN NOT NULL DEFAULT FALSE,
    last_seq BIGINT NOT NULL DEFAULT 0,
    pending_ops_json TEXT NOT NULL DEFAULT '[]',
    encrypted_keychain_blob TEXT NOT NULL DEFAULT '',
    update_manifest_sig TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_f39_desktop_sync_tenant_active
    ON vipro_vpn_desktop_sync_state_f39 (tenant_id, deleted_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS vipro_vpn_desktop_conflicts_f39 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    sync_state_id TEXT NOT NULL,
    conflict_key TEXT NOT NULL,
    resolution_state TEXT NOT NULL CHECK (resolution_state IN ('open', 'resolved_local', 'resolved_remote')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (sync_state_id) REFERENCES vipro_vpn_desktop_sync_state_f39 (id)
);
