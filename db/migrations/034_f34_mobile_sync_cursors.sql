-- R28-F34: Offline-First Responsive PWA & Push Alerts
-- Service Tier: Core-Unique | Contract: internal.core.v1
-- CloudEvent: com.aether.r28.offline_first_responsive_pwa_push_alerts.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_mobile_sync_cursors_f34 (
    id                      TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL,
    actor_id                TEXT NOT NULL,
    device_id               TEXT NOT NULL,
    platform                TEXT NOT NULL DEFAULT 'web',
    storage_backend         TEXT NOT NULL DEFAULT 'indexeddb' CHECK (storage_backend IN ('opfs', 'indexeddb', 'hybrid')),
    opfs_cursor             TEXT NOT NULL DEFAULT '',
    indexeddb_cursor        TEXT NOT NULL DEFAULT '',
    monotonic_seq           BIGINT NOT NULL DEFAULT 0,
    version                 BIGINT NOT NULL DEFAULT 1,
    sync_status             TEXT NOT NULL DEFAULT 'active' CHECK (sync_status IN ('active', 'queued_offline', 'degraded', 'deleted')),
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    degraded_reason         TEXT NOT NULL DEFAULT '',
    last_synced_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_f34_cursors_tenant_device_active
    ON vipro_vpn_mobile_sync_cursors_f34 (tenant_id, device_id)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f34_cursors_tenant_active
    ON vipro_vpn_mobile_sync_cursors_f34 (tenant_id, updated_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f34_cursors_tenant_seq
    ON vipro_vpn_mobile_sync_cursors_f34 (tenant_id, monotonic_seq DESC);

CREATE TABLE IF NOT EXISTS vipro_vpn_pwa_push_subscriptions_f34 (
    id                      TEXT PRIMARY KEY,
    cursor_id               TEXT NOT NULL REFERENCES vipro_vpn_mobile_sync_cursors_f34(id),
    tenant_id               TEXT NOT NULL,
    device_id               TEXT NOT NULL,
    endpoint_url            TEXT NOT NULL,
    p256dh_ciphertext       TEXT NOT NULL,
    auth_ciphertext         TEXT NOT NULL,
    key_version             TEXT NOT NULL DEFAULT 'v1',
    last_dispatch_status    TEXT NOT NULL DEFAULT 'pending' CHECK (last_dispatch_status IN ('pending', 'sent', 'queued_offline', 'failed')),
    last_dispatch_at        TIMESTAMPTZ,
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    degraded_reason         TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_f34_push_subs_cursor_active
    ON vipro_vpn_pwa_push_subscriptions_f34 (tenant_id, cursor_id)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f34_push_subs_tenant_status
    ON vipro_vpn_pwa_push_subscriptions_f34 (tenant_id, last_dispatch_status)
    WHERE deleted_at IS NULL;
