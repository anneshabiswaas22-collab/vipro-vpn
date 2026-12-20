-- Part of #2 (R28-F25), Refs #18
-- Migration 025: R16 Feature Flags & Controlled Rollout SDK

CREATE TABLE IF NOT EXISTS vipro_vpn_experiment_assignments_f25 (
    flag_key       TEXT        NOT NULL,
    tenant_id      TEXT        NOT NULL,
    enabled        BOOLEAN     NOT NULL DEFAULT FALSE,
    rollout_pct    INTEGER     NOT NULL DEFAULT 0 CHECK (rollout_pct >= 0 AND rollout_pct <= 100),
    variants_json  TEXT        NOT NULL DEFAULT '[]',
    salt           TEXT        NOT NULL,
    version        BIGINT      NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted_at     TIMESTAMPTZ NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, flag_key)
);

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_exp_assignments_f25_tenant_active
    ON vipro_vpn_experiment_assignments_f25 (tenant_id, deleted_at);

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_exp_assignments_f25_updated_at
    ON vipro_vpn_experiment_assignments_f25 (updated_at);

CREATE TABLE IF NOT EXISTS vipro_vpn_flag_exposures_f25 (
    exposure_id      TEXT        PRIMARY KEY,
    tenant_id        TEXT        NOT NULL,
    flag_key         TEXT        NOT NULL,
    subject_key      TEXT        NOT NULL,
    variant          TEXT        NOT NULL,
    bucket_bps       INTEGER     NOT NULL CHECK (bucket_bps >= 0 AND bucket_bps <= 9999),
    enabled          BOOLEAN     NOT NULL DEFAULT FALSE,
    flag_version     BIGINT      NOT NULL CHECK (flag_version >= 1),
    reason           TEXT        NOT NULL,
    cloud_event_type TEXT        NOT NULL,
    signature        TEXT        NOT NULL,
    synced_at        TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_vipro_vpn_flag_exposures_f25_assignment
        FOREIGN KEY (tenant_id, flag_key)
        REFERENCES vipro_vpn_experiment_assignments_f25 (tenant_id, flag_key)
);

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_flag_exposures_f25_tenant_flag_created
    ON vipro_vpn_flag_exposures_f25 (tenant_id, flag_key, created_at);

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_flag_exposures_f25_tenant_unsynced
    ON vipro_vpn_flag_exposures_f25 (tenant_id, synced_at);
