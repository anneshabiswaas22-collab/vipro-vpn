# Vipro VPN Engineering Audit & Incident Catalog

Durable record of systemic defects identified during the Phase 0 audit of `anneshabiswaas22-collab/vipro-vpn` (`main` HEAD `be21b94a8fdcf55709bd022bc7041b8f48c569f4`) and the permanent controls installed to prevent recurrence.

## INC-001: Overly Permissive Workflow Tokens (`permissions: write-all`)
- **Locations**:
  - `.github/workflows/ci.yml:29` (`permissions: write-all`)
  - `.github/workflows/release.yml:23` (`permissions: write-all`)
- **Risk**: Violates least-privilege CI token scoping; allows compromised build steps to push tags, edit releases, or tamper with repository state.
- **Permanent Control**:
  - New verification gate `.github/workflows/vipro-vpn-verification-gate.yml` enforces top-level `permissions: { contents: read }` and uses `step-security/harden-runner`.
  - `scripts/ci/verify-pr-evidence.mjs` and `tool/quality/policy.py` fail closed if any added workflow line introduces `permissions: write-all`.

## INC-002: Silent Failure Suppression (`continue-on-error: true`) in Build & Release Workflows
- **Locations**:
  - `.github/workflows/build-android.yml:48`
  - `.github/workflows/build-linux.yml:36`
  - `.github/workflows/build-macos.yml:40`
  - `.github/workflows/build-windows.yml:44`, `:260`
  - `.github/workflows/google-play.yml:31`
  - `.github/workflows/testflight.yml:62`, `:72`
  - `.github/workflows/virustotal_scan.yml:76`
- **Risk**: Masks build, packaging, or security scan failures as green workflow runs.
- **Permanent Control**:
  - `.github/workflows/vipro-vpn-verification-gate.yml` contains zero `continue-on-error: true` directives.
  - `scripts/ci/verify-pr-evidence.mjs` rejects any diff adding `continue-on-error: true`.

## INC-003: Absence of Centralized Control-Plane Auth, Idempotency & Resilient HTTP Foundation
- **Location**: Repository root (`controlplane/` did not exist prior to `prod/foundation-vipro-vpn`).
- **Risk**: Individual feature PRs implementing ad-hoc auth, volatile in-memory maps, weak hashes, or unprotected outbound HTTP clients cause cross-PR file collisions and inconsistent tenant isolation.
- **Permanent Control**:
  - Centralized `controlplane/pkg/auth`, `controlplane/pkg/idempotency`, `controlplane/pkg/crypto`, `controlplane/pkg/resilienthttp`, and `controlplane/pkg/ratelimit` on `prod/foundation-vipro-vpn`.
  - All 69 remaining roadmap features (`R28-F12`–`R28-F80`) branch cleanly off `prod/foundation-vipro-vpn` with zero file overlap.

## INC-004: Missing Automated PR Evidence & Machine-Readable Test Report Validator
- **Location**: `scripts/ci/` (did not exist prior to `prod/foundation-vipro-vpn`).
- **Risk**: PRs could merge with skipped tests, zero executed tests, spoofable identity headers, weak placeholder hashes, or accidental `Closes #2` / `Closes #3` / `Closes #18` tracker closures.
- **Permanent Control**:
  - `scripts/ci/verify-pr-evidence.mjs` + `scripts/ci/verify-pr-evidence.test.mjs` enforces fail-closed validation on PR bodies, git diffs, and Go/Flutter/Vitest JSON test reports.
