-- R28-F24: R01 Deterministic PDF & Branded Report Export
-- Part of #2 (R28-F24), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_document_export_jobs_f24 (
    job_id          TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    template_name   TEXT NOT NULL,
    title           TEXT NOT NULL,
    ast_json        TEXT NOT NULL,
    rendered_html   TEXT NOT NULL,
    pdf_sha256      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'completed',
    provider_status TEXT NOT NULL DEFAULT 'LOCAL_DETERMINISTIC',
    version         INTEGER NOT NULL DEFAULT 1,
    deleted_at      TIMESTAMP NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_f24_export_jobs_tenant_created
    ON vipro_vpn_document_export_jobs_f24 (tenant_id, created_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f24_export_jobs_tenant_sha256
    ON vipro_vpn_document_export_jobs_f24 (tenant_id, pdf_sha256);
