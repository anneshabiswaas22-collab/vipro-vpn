-- R28-F36: Active-Active Multi-Region Geo-Replication
-- Tier: Core-Unique | Service: internal.core.v1
-- CloudEvent: com.aether.r28.active_active_multi_region_geo_replication.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_regional_shard_directory_f36 (
    id                      TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL,
    home_region             TEXT NOT NULL,
    replica_regions         JSONB NOT NULL DEFAULT '[]'::jsonb,
    geo_dns_record          TEXT NOT NULL,
    replication_lag_ms      BIGINT NOT NULL DEFAULT 0 CHECK (replication_lag_ms >= 0),
    quorum_state            TEXT NOT NULL DEFAULT 'healthy'
                            CHECK (quorum_state IN ('healthy', 'draining', 'failover')),
    peer_probe_url          TEXT,
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    last_probe_code         TEXT,
    last_probe_at           TIMESTAMPTZ,
    snapshot_digest         TEXT,
    snapshot_signature      TEXT,
    version                 INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_by              TEXT NOT NULL,
    updated_by              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ,
    deleted_by              TEXT
);

CREATE TABLE IF NOT EXISTS vipro_vpn_region_failover_events_f36 (
    event_id                TEXT PRIMARY KEY,
    shard_id                TEXT NOT NULL REFERENCES vipro_vpn_regional_shard_directory_f36(id),
    tenant_id               TEXT NOT NULL,
    event_type              TEXT NOT NULL DEFAULT 'com.aether.r28.active_active_multi_region_geo_replication.v1',
    action                  TEXT NOT NULL
                            CHECK (action IN ('register', 'update', 'drain', 'failover', 'delete', 'probe_ok', 'probe_degraded')),
    from_region             TEXT,
    to_region               TEXT,
    from_quorum_state       TEXT,
    to_quorum_state         TEXT,
    replication_lag_ms      BIGINT NOT NULL DEFAULT 0 CHECK (replication_lag_ms >= 0),
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    snapshot_signature      TEXT,
    actor_id                TEXT NOT NULL,
    version                 INTEGER NOT NULL CHECK (version >= 1),
    payload                 JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_f36_shard_tenant_active
    ON vipro_vpn_regional_shard_directory_f36 (tenant_id)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f36_shard_region_quorum
    ON vipro_vpn_regional_shard_directory_f36 (home_region, quorum_state)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f36_failover_shard_created
    ON vipro_vpn_region_failover_events_f36 (shard_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_f36_failover_tenant_created
    ON vipro_vpn_region_failover_events_f36 (tenant_id, created_at DESC);
