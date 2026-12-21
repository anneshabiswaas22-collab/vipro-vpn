-- R28-F65: OpenWrt / GL.iNet Travel Router Image (Issue #3)
-- Normalized persistent schema for signed OpenWrt / GL.iNet travel router firmware releases.

CREATE TABLE IF NOT EXISTS vipro_vpn_openwrt_image_f65 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    release_name TEXT NOT NULL,
    router_model TEXT NOT NULL CHECK (router_model IN ('gl-mt3000', 'gl-axt1800', 'gl-mt6000', 'openwrt-generic')),
    openwrt_version TEXT NOT NULL,
    image_sha256 TEXT NOT NULL CHECK (LENGTH(image_sha256) = 64),
    mirror_url TEXT NOT NULL DEFAULT '',
    manifest_digest TEXT NOT NULL,
    manifest_signature TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f65_openwrt_image_tenant_active
    ON vipro_vpn_openwrt_image_f65 (tenant_id, deleted_at, updated_at DESC);
