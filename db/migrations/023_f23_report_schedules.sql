-- R28-F23: R37 Embedded Analytics & Executive Dashboards (RS256 Embed JWT + Report Schedules)
-- Part of #2 (R28-F23), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_report_schedules_f23 (
    schedule_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    dashboard_id TEXT NOT NULL,
    name TEXT NOT NULL,
    cron_expr TEXT NOT NULL,
    recipient_channel TEXT NOT NULL,
    provider_status TEXT NOT NULL DEFAULT 'HEALTHY',
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f23_schedules_tenant
    ON vipro_vpn_report_schedules_f23 (tenant_id, dashboard_id, deleted_at);
