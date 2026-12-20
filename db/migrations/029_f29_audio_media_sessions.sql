-- R28-F29: R02 Multilingual TTS & R10 Voice Command Mode
-- Contract: contracts.audio.tts.http.v1 (OWN-09)
-- CloudEvent: com.aether.r28.r02_multilingual_tts_r10_voice_command_mode.v1

CREATE TABLE IF NOT EXISTS vipro_vpn_audio_media_sessions_f29 (
    session_id             TEXT        PRIMARY KEY,
    tenant_id              TEXT        NOT NULL,
    actor_id               TEXT        NOT NULL,
    status                 TEXT        NOT NULL CHECK (status IN ('ACTIVE', 'SYNTHESIZED', 'DEGRADED_FALLBACK', 'COMPLETED', 'DELETED')),
    locale                 TEXT        NOT NULL CHECK (locale IN ('en-US', 'hi-IN', 'es-ES', 'fr-FR', 'de-DE', 'ja-JP', 'ar-SA')),
    voice_id               TEXT        NOT NULL DEFAULT 'default-neural',
    input_text             TEXT        NOT NULL,
    codec                  TEXT        NOT NULL CHECK (codec IN ('pcm_16khz', 'opus_24khz', 'opus_48khz')),
    sample_rate_hz         INTEGER     NOT NULL,
    frame_duration_ms      INTEGER     NOT NULL,
    chunk_count            INTEGER     NOT NULL DEFAULT 0,
    chunks_json            TEXT        NOT NULL DEFAULT '[]',
    vad_engine             TEXT        NOT NULL DEFAULT 'silero-vad-v5',
    vad_threshold          REAL        NOT NULL DEFAULT 0.50,
    silence_duration_ms    INTEGER     NOT NULL DEFAULT 450,
    speech_detected        INTEGER     NOT NULL DEFAULT 1,
    endpoint_reached       INTEGER     NOT NULL DEFAULT 1,
    receipt_hmac_sha256    TEXT        NOT NULL,
    provider_code          TEXT        NOT NULL DEFAULT 'OWN-09',
    provider_status        TEXT        NOT NULL,
    degraded_fallback_used INTEGER     NOT NULL DEFAULT 0,
    cloud_event_type       TEXT        NOT NULL DEFAULT 'com.aether.r28.r02_multilingual_tts_r10_voice_command_mode.v1',
    idempotency_key        TEXT,
    audit_checksum         TEXT        NOT NULL,
    version                INTEGER     NOT NULL DEFAULT 1,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at             TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_f29_audio_sessions_tenant_id
    ON vipro_vpn_audio_media_sessions_f29 (tenant_id);

CREATE INDEX IF NOT EXISTS idx_f29_audio_sessions_status
    ON vipro_vpn_audio_media_sessions_f29 (status);

CREATE INDEX IF NOT EXISTS idx_f29_audio_sessions_locale
    ON vipro_vpn_audio_media_sessions_f29 (locale);

CREATE INDEX IF NOT EXISTS idx_f29_audio_sessions_deleted_at
    ON vipro_vpn_audio_media_sessions_f29 (deleted_at);

CREATE INDEX IF NOT EXISTS idx_f29_audio_sessions_version
    ON vipro_vpn_audio_media_sessions_f29 (version);

CREATE INDEX IF NOT EXISTS idx_f29_audio_sessions_audit_checksum
    ON vipro_vpn_audio_media_sessions_f29 (audit_checksum);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f29_audio_sessions_tenant_idem
    ON vipro_vpn_audio_media_sessions_f29 (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS vipro_vpn_voice_commands_f29 (
    command_id             TEXT        PRIMARY KEY,
    session_id             TEXT        NOT NULL REFERENCES vipro_vpn_audio_media_sessions_f29 (session_id),
    tenant_id              TEXT        NOT NULL,
    actor_id               TEXT        NOT NULL,
    locale                 TEXT        NOT NULL CHECK (locale IN ('en-US', 'hi-IN', 'es-ES', 'fr-FR', 'de-DE', 'ja-JP', 'ar-SA')),
    transcript             TEXT        NOT NULL,
    intent                 TEXT        NOT NULL,
    target_region          TEXT,
    confidence             REAL        NOT NULL DEFAULT 0.0,
    vad_endpoint_ms        INTEGER     NOT NULL DEFAULT 0,
    chunk_receipt_hmac     TEXT        NOT NULL,
    idempotency_key        TEXT,
    audit_checksum         TEXT        NOT NULL,
    status                 TEXT        NOT NULL CHECK (status IN ('PARSED', 'EXECUTED', 'DEGRADED_FALLBACK', 'REJECTED', 'DELETED')),
    version                INTEGER     NOT NULL DEFAULT 1,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at             TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_tenant_id
    ON vipro_vpn_voice_commands_f29 (tenant_id);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_session_id
    ON vipro_vpn_voice_commands_f29 (session_id);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_status
    ON vipro_vpn_voice_commands_f29 (status);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_locale
    ON vipro_vpn_voice_commands_f29 (locale);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_deleted_at
    ON vipro_vpn_voice_commands_f29 (deleted_at);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_version
    ON vipro_vpn_voice_commands_f29 (version);

CREATE INDEX IF NOT EXISTS idx_f29_voice_commands_audit_checksum
    ON vipro_vpn_voice_commands_f29 (audit_checksum);

CREATE UNIQUE INDEX IF NOT EXISTS idx_f29_voice_commands_tenant_idem
    ON vipro_vpn_voice_commands_f29 (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
