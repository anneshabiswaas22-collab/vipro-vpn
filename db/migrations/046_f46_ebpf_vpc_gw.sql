-- R28-F46: eBPF/XDP 10Gbps VPC Peering Gateway (Issue #3)
-- Normalized persistent schema for eBPF/XDP BGP FRR VPC peering gateways and TUN fallback state.

CREATE TABLE IF NOT EXISTS vipro_vpn_ebpf_vpc_gateways_f46 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    gateway_name TEXT NOT NULL,
    local_asn BIGINT NOT NULL CHECK (local_asn BETWEEN 1 AND 4294967295),
    peer_asn BIGINT NOT NULL CHECK (peer_asn BETWEEN 1 AND 4294967295),
    vpc_cidr TEXT NOT NULL,
    datapath_mode TEXT NOT NULL CHECK (datapath_mode IN ('ebpf_xdp', 'tun_fallback')),
    target_gbps INTEGER NOT NULL CHECK (target_gbps BETWEEN 1 AND 100),
    encrypted_bgp_secret TEXT NOT NULL,
    gateway_probe_url TEXT NOT NULL DEFAULT '',
    route_digest TEXT NOT NULL,
    route_signature TEXT NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    last_probe_code TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL,
    deleted_by TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_f46_ebpf_vpc_gw_tenant_active
    ON vipro_vpn_ebpf_vpc_gateways_f46 (tenant_id, deleted_at, updated_at DESC);
