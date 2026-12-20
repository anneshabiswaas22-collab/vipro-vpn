-- R28-F17: Postgres/Object-Store Partitioning & Backup
-- Part of #2 (R28-F17), Refs #18

CREATE TABLE IF NOT EXISTS vipro_vpn_storage_partition_catalog_f17 (
    partition_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    hash_bucket INTEGER NOT NULL,
    hash_modulus INTEGER NOT NULL DEFAULT 16,
    range_start TEXT NOT NULL,
    range_end TEXT NOT NULL,
    row_count_estimate INTEGER NOT NULL DEFAULT 0,
    object_store_uri TEXT NOT NULL DEFAULT '',
    backup_sha256 TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 90,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    version INTEGER NOT NULL DEFAULT 1,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f17_partitions_tenant
    ON vipro_vpn_storage_partition_catalog_f17 (tenant_id, table_name, hash_bucket, deleted_at);

CREATE TABLE IF NOT EXISTS vipro_vpn_storage_backups_f17 (
    backup_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    partition_id TEXT NOT NULL,
    object_store_uri TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    hmac_signature TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
