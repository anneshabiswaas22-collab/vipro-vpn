-- R28-F59: Voice/WebRTC Low-Jitter QoS Fast-Path (Issue #3)
-- Normalized persistent schema for DSCP-marked low-jitter WebRTC QoS fast-path policies.

CREATE TABLE IF NOT EXISTS vipro_vpn_webrtc_qos_f59 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    dscp_class TEXT NOT NULL CHECK (dscp_class IN ('EF', 'AF41', 'CS5')),
    max_jitter_ms INTEGER NOT NULL CHECK (max_jitter_ms BETWEEN 1 AND 100),
    fec_redundancy_pct INTEGER NOT NULL CHECK (fec_redundancy_pct BETWEEN 0 AND 50),
    udp_port_range TEXT NOT NULL,
    probe_url TEXT NOT NULL DEFAULT '',
    policy_digest TEXT NOT NULL,
    policy_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f59_webrtc_qos_tenant_active
    ON vipro_vpn_webrtc_qos_f59 (tenant_id, deleted_at, updated_at DESC);
