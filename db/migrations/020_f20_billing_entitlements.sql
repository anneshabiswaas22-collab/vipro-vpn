-- Migration 020: R28-F20 Stripe/Usage Metering & Self-Serve Billing
-- Part of #2 (R28-F20), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_billing_entitlements_f20 (
    entitlement_id     TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL,
    plan_tier          TEXT NOT NULL CHECK (plan_tier IN ('free', 'pro', 'enterprise')),
    seat_limit         INTEGER NOT NULL CHECK (seat_limit >= 0),
    bandwidth_gb_limit DOUBLE PRECISION NOT NULL CHECK (bandwidth_gb_limit >= 0),
    active_seats       INTEGER NOT NULL DEFAULT 0 CHECK (active_seats >= 0),
    used_bandwidth_gb  DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (used_bandwidth_gb >= 0),
    status             TEXT NOT NULL CHECK (status IN ('active', 'past_due', 'suspended', 'deleted')),
    stripe_customer_id TEXT NOT NULL DEFAULT '',
    version            INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted_at         TIMESTAMP NULL,
    created_at         TIMESTAMP NOT NULL,
    updated_at         TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f20_entitlements_tenant
    ON vipro_vpn_billing_entitlements_f20 (tenant_id, status)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f20_entitlements_stripe_customer
    ON vipro_vpn_billing_entitlements_f20 (stripe_customer_id)
    WHERE stripe_customer_id <> '';

-- Immutable append-only usage metering ledger with cryptographic hash chaining
CREATE TABLE IF NOT EXISTS vipro_vpn_usage_ledger_f20 (
    entry_id         TEXT PRIMARY KEY,
    seq              BIGINT NOT NULL UNIQUE,
    tenant_id        TEXT NOT NULL,
    entitlement_id   TEXT NOT NULL REFERENCES vipro_vpn_billing_entitlements_f20 (entitlement_id),
    metric_name      TEXT NOT NULL CHECK (metric_name IN ('bandwidth_gb', 'seat_count')),
    quantity         DOUBLE PRECISION NOT NULL CHECK (quantity >= 0),
    window_start     TIMESTAMP NOT NULL,
    window_end       TIMESTAMP NOT NULL CHECK (window_end >= window_start),
    cloud_event_type TEXT NOT NULL DEFAULT 'com.aether.r28.stripe_usage_metering_self_serve_billing.v1',
    prev_hash        TEXT NOT NULL,
    entry_hash       TEXT NOT NULL,
    hmac_signature   TEXT NOT NULL,
    recorded_at      TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f20_usage_ledger_tenant_window
    ON vipro_vpn_usage_ledger_f20 (tenant_id, window_start, window_end);

CREATE INDEX IF NOT EXISTS idx_f20_usage_ledger_entitlement_seq
    ON vipro_vpn_usage_ledger_f20 (entitlement_id, seq);
