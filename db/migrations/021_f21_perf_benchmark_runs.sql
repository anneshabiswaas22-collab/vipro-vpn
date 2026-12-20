-- Part of #2 (R28-F21), Refs #18
-- Migration 021: Edge Caching, Streaming & Latency Optimization benchmark runs

CREATE TABLE IF NOT EXISTS vipro_vpn_perf_benchmark_runs_f21 (
    run_id              TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL,
    route_key           TEXT NOT NULL,
    baseline_p95_ms     DOUBLE PRECISION NOT NULL CHECK (baseline_p95_ms > 0),
    optimized_p95_ms    DOUBLE PRECISION NOT NULL CHECK (optimized_p95_ms >= 0),
    reduction_pct       DOUBLE PRECISION NOT NULL,
    sla_met             BOOLEAN NOT NULL DEFAULT FALSE,
    cache_hit_rate      DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (cache_hit_rate >= 0 AND cache_hit_rate <= 1),
    coalesced_requests  BIGINT NOT NULL DEFAULT 0 CHECK (coalesced_requests >= 0),
    version             BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    deleted_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_perf_benchmark_runs_f21_tenant_updated
    ON vipro_vpn_perf_benchmark_runs_f21 (tenant_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_perf_benchmark_runs_f21_tenant_route
    ON vipro_vpn_perf_benchmark_runs_f21 (tenant_id, route_key)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_vipro_vpn_perf_benchmark_runs_f21_active_sla
    ON vipro_vpn_perf_benchmark_runs_f21 (tenant_id, sla_met)
    WHERE deleted_at IS NULL;
