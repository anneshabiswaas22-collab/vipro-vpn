-- R28-F30: R34 Neural OCR & R43 Attachment Ingestion
-- Provider: OWN-02 | Contract: contracts.pdf.ops.http.v1
-- CloudEvent: com.aether.r28.r34_neural_ocr_r43_attachment_ingestion.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_ocr_extraction_jobs_f30 (
    id                      TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL,
    actor_id                TEXT NOT NULL,
    idempotency_key         TEXT NOT NULL DEFAULT '',
    filename                TEXT NOT NULL,
    mime_type               TEXT NOT NULL CHECK (mime_type IN (
                                'application/pdf',
                                'image/png',
                                'image/jpeg',
                                'image/webp'
                            )),
    size_bytes              BIGINT NOT NULL CHECK (size_bytes > 0),
    document_digest         TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN (
                                'pending',
                                'processing',
                                'completed',
                                'degraded',
                                'failed'
                            )),
    engine_tier             TEXT NOT NULL CHECK (engine_tier IN (
                                'tesseract-cpu-fast',
                                'surya-layout',
                                'paddle-ocr',
                                'minicpm-v-neural'
                            )),
    confidence_score        DOUBLE PRECISION NOT NULL CHECK (
                                confidence_score >= 0.0 AND confidence_score <= 1.0
                            ),
    extracted_text          TEXT NOT NULL DEFAULT '',
    markdown_tables         TEXT NOT NULL DEFAULT '',
    provider_code           TEXT NOT NULL DEFAULT 'OWN-02',
    contract_ref            TEXT NOT NULL DEFAULT 'contracts.pdf.ops.http.v1',
    cloudevent_type         TEXT NOT NULL DEFAULT 'com.aether.r28.r34_neural_ocr_r43_attachment_ingestion.v1',
    degraded_fallback_used  BOOLEAN NOT NULL DEFAULT FALSE,
    error_code              TEXT NOT NULL DEFAULT '',
    audit_checksum          TEXT NOT NULL,
    hmac_signature          TEXT NOT NULL DEFAULT '',
    version                 INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ NULL
);

CREATE TABLE IF NOT EXISTS vipro_vpn_ocr_bounding_boxes_f30 (
    id          TEXT PRIMARY KEY,
    job_id      TEXT NOT NULL REFERENCES vipro_vpn_ocr_extraction_jobs_f30(id) ON DELETE CASCADE,
    tenant_id   TEXT NOT NULL,
    page_number INTEGER NOT NULL DEFAULT 1 CHECK (page_number >= 1),
    seq_order   INTEGER NOT NULL DEFAULT 0 CHECK (seq_order >= 0),
    x           DOUBLE PRECISION NOT NULL CHECK (x >= 0.0 AND x <= 1.0),
    y           DOUBLE PRECISION NOT NULL CHECK (y >= 0.0 AND y <= 1.0),
    width       DOUBLE PRECISION NOT NULL CHECK (width >= 0.0 AND width <= 1.0),
    height      DOUBLE PRECISION NOT NULL CHECK (height >= 0.0 AND height <= 1.0),
    text        TEXT NOT NULL,
    confidence  DOUBLE PRECISION NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes on vipro_vpn_ocr_extraction_jobs_f30
CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_tenant_id
    ON vipro_vpn_ocr_extraction_jobs_f30 (tenant_id);

CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_status
    ON vipro_vpn_ocr_extraction_jobs_f30 (tenant_id, status)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_engine_tier
    ON vipro_vpn_ocr_extraction_jobs_f30 (tenant_id, engine_tier)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_confidence_score
    ON vipro_vpn_ocr_extraction_jobs_f30 (tenant_id, confidence_score DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_deleted_at
    ON vipro_vpn_ocr_extraction_jobs_f30 (deleted_at);

CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_version
    ON vipro_vpn_ocr_extraction_jobs_f30 (id, version);

CREATE INDEX IF NOT EXISTS idx_f30_ocr_jobs_audit_checksum
    ON vipro_vpn_ocr_extraction_jobs_f30 (audit_checksum);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f30_ocr_jobs_idempotency_key
    ON vipro_vpn_ocr_extraction_jobs_f30 (tenant_id, idempotency_key)
    WHERE idempotency_key <> '' AND deleted_at IS NULL;

-- Indexes on vipro_vpn_ocr_bounding_boxes_f30
CREATE INDEX IF NOT EXISTS idx_f30_ocr_boxes_job_id
    ON vipro_vpn_ocr_bounding_boxes_f30 (job_id, page_number, seq_order);

CREATE INDEX IF NOT EXISTS idx_f30_ocr_boxes_tenant_id
    ON vipro_vpn_ocr_bounding_boxes_f30 (tenant_id);
