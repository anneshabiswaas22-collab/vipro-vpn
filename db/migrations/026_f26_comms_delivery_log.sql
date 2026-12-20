-- Part of #2 (R28-F26), Refs #18
-- R25 Branded Email Edge & Inbound Reply Pipe delivery log schema

CREATE TABLE IF NOT EXISTS vipro_vpn_comms_delivery_log_f26 (
    message_id      TEXT        PRIMARY KEY,
    tenant_id       TEXT        NOT NULL,
    sender_domain   TEXT        NOT NULL,
    recipient       TEXT        NOT NULL,
    subject         TEXT        NOT NULL,
    body_sha256     TEXT        NOT NULL,
    dkim_signature  TEXT        NOT NULL,
    mta_sts_mode    TEXT        NOT NULL DEFAULT 'enforce'
                                CHECK (mta_sts_mode IN ('enforce', 'testing')),
    reply_token     TEXT        NOT NULL,
    direction       TEXT        NOT NULL
                                CHECK (direction IN ('OUTBOUND', 'INBOUND')),
    status          TEXT        NOT NULL,
    provider_status TEXT        NOT NULL,
    version         BIGINT      NOT NULL DEFAULT 1,
    deleted_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_f26_comms_tenant_created
    ON vipro_vpn_comms_delivery_log_f26 (tenant_id, created_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f26_comms_tenant_dir_status
    ON vipro_vpn_comms_delivery_log_f26 (tenant_id, direction, status)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f26_comms_reply_token
    ON vipro_vpn_comms_delivery_log_f26 (reply_token);
