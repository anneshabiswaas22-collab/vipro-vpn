# Vipro VPN Engineering Verification Standard

This document supplements [docs/verification.md](../verification.md) and [Issue #18](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18) with the exact 4-layer production standard, 3-tier automated test requirements, and local/CI verification commands for the `vipro-vpn` Dart/Flutter + Go control-plane stack.

## 1. Exact 4-Layer 100% Production Standard

Every roadmap feature (`R28-F12`–`R28-F80`) MUST be delivered on its own isolated branch (`pr/feat-issue-<N>-r28-fXX-<slug>`) branched cleanly off `prod/foundation-vipro-vpn` with zero file overlap across sibling feature PRs:

1. **Layer 1 — Real Persistence, Migrations & Live Repository Layer**
   - Normalized SQL `IF NOT EXISTS` DDL migration in `db/migrations/` with primary keys and composite tenant-scoped indexes.
   - Real on-disk ACID persistent `bbolt` repository in `controlplane/` wired directly into production HTTP/RPC handlers (zero volatile in-memory maps/slices in production handlers).
2. **Layer 2 — Complete Domain Logic, Real Cryptography & Protocol Plumbing**
   - Standard Go/Dart cryptography only (`crypto/hmac`, `crypto/aes` GCM, `crypto/ed25519`, `crypto/sha256`, `crypto/subtle.ConstantTimeCompare`). No FNV-1a, MD5, SHA-1, or plaintext secrets.
   - Strict per-tenant isolation, per-tenant sliding-window circuit breakers (5 failures / 30s), adaptive token-bucket rate limiters (`429`), DB-backed `Idempotency-Key` deduplication (`409` on payload mismatch), optimistic locking (`409` on version mismatch), immutable usage ledgers, cascading soft-deletes, and SSRF-protected outbound HTTP clients (`[SES-2]`).
3. **Layer 3 — Real Auth, Validated Secrets & Dedicated Validated Endpoints**
   - Every protected route uses `controlplane/pkg/auth` fail-closed server-side authentication (DB-backed SHA-256 API keys or HMAC-SHA256 signed session tokens with validated `VIPRO_AUTH_SIGNING_SECRET`).
   - Spoofable identity headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) are never trusted and are rejected with `401`.
   - Dedicated schema-validated endpoint per feature plus exact roadmap slug alias returning `400/401/403/409/429/200/201` with `Cache-Control: no-store`.
4. **Layer 4 — Mounted Interactive Flutter UI & 3-Tier Automated Tests**
   - Interactive Flutter screen/panel in `lib/features/vipro_prod/` mounted via `vipro_prod_registry.dart` with loading, empty, error, degraded, and success states.
   - Full 3-tier automated tests: Unit, Integration (real bbolt DB + auth + status codes + cross-tenant IDOR), and UI/Widget tests.

## 2. Exact Local & CI Verification Commands

```bash
# 1. Go formatting, vetting, build, and 3-tier tests with race detector & JSON report
(cd controlplane && gofmt -l . && go vet ./... && go build ./... && go test -race -json ./... > ../controlplane-test-report.json)

# 2. Dart formatting check (120-char width matching analysis_options.yaml)
dart format --set-exit-if-changed --line-length 120 lib/features/vipro_prod test/features/vipro_prod

# 3. PR evidence & diff gate
node --test scripts/ci/verify-pr-evidence.test.mjs
node scripts/ci/verify-pr-evidence.mjs --diff feature.patch --test-report controlplane-test-report.json

# 4. Existing repository policy & standalone integrity checks
bash tool/verify_standalone.sh
python3 -m unittest discover -s tool/quality -p 'test_*.py'
git diff --check
```

## 3. Tracker Safety Rules

- NEVER use `Closes #2`, `Fixes #2`, `Closes #3`, `Fixes #3`, or `Closes #18` in any commit message or PR description.
- ALWAYS reference `Part of #2 (<FEATURE_ID>)` or `Part of #3 (<FEATURE_ID>)` and `Refs #18`.
