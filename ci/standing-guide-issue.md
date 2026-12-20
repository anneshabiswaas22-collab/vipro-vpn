# Vipro VPN Standing Feature Implementation & Verification Guide (Mirror)

This file mirrors the mandatory production standards in `docs/engineering/verification.md` and GitHub Issue #18.

- Every roadmap feature (`R28-F12`–`R28-F80`) MUST be delivered on its own isolated branch (`1 feature = 1 PR`) branched cleanly off `prod/foundation-vipro-vpn`.
- Every feature MUST satisfy all 4 production layers:
  1. Real persistent ACID storage (`bbolt` + normalized `IF NOT EXISTS` SQL migrations in `db/migrations/`).
  2. Complete domain logic with real standard cryptography (`HMAC-SHA256`, `AES-256-GCM`, `Ed25519`, `SHA-256`, constant-time compare), per-tenant isolation, circuit breakers, rate limiters, idempotency, and optimistic locking.
  3. Centralized fail-closed server-side auth guard (`controlplane/pkg/auth`) with zero spoofable identity headers and dedicated schema-validated routes returning `400/401/403/409/429/200/201` + `Cache-Control: no-store`.
  4. Mounted interactive Flutter UI in `lib/features/vipro_prod/` + full 3-tier automated tests (Unit + Integration + UI/Widget).
- Never use GitHub closing keywords on master trackers `#2`, `#3`, or `#18`. Always reference `Part of #2 (<ID>)` or `Part of #3 (<ID>)` and `Refs #18`.
