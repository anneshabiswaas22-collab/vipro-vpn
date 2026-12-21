-- R28-F74: IoT & Edge Robotics Fleet Overlay (Issue #3)
-- Normalized persistent schema for IoT and edge robotics fleet WireGuard overlays.

CREATE TABLE IF NOT EXISTS vipro_vpn_iot_robotics_overlay_f74 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    fleet_name TEXT NOT NULL,
    fleet_class TEXT NOT NULL CHECK (fleet_class IN ('drone', 'amr_robot', 'plc_gateway', 'sensor_hub')),
    heartbeat_ms INTEGER NOT NULL CHECK (heartbeat_ms BETWEEN 100 AND 60000),
    max_peers INTEGER NOT NULL CHECK (max_peers BETWEEN 1 AND 50000),
    broker_probe_url TEXT NOT NULL DEFAULT '',
    overlay_digest TEXT NOT NULL,
    overlay_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f74_iot_robotics_overlay_tenant_active
    ON vipro_vpn_iot_robotics_overlay_f74 (tenant_id, deleted_at, updated_at DESC);
