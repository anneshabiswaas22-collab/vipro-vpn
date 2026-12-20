# Vipro VPN In-Repo Controls & Host-Side Activation Inventory

## In-Repo Controls

| Control | Path | Purpose |
| --- | --- | --- |
| Hardened CI Verification Gate | `.github/workflows/vipro-vpn-verification-gate.yml` | Runs Policy Gate + Go/Dart format, vet, build, race tests, and evidence validator on every PR and push to `main`. |
| PR Evidence & Diff Validator | `scripts/ci/verify-pr-evidence.mjs` | Fails closed on missing PR sections, `Closes #2/#3/#18`, skipped tests, `continue-on-error: true`, `TODO`/`FIXME`, spoofable headers, weak hashes, or failing/empty test reports. |
| Validator Unit Tests | `scripts/ci/verify-pr-evidence.test.mjs` | Verifies positive and negative enforcement rules of `verify-pr-evidence.mjs`. |
| Existing Policy & Quality Suite | `tool/quality/policy.py`, `tool/verify_standalone.sh` | Protects repo standalone integrity, forbids local absolute paths, and enforces Issue #18 standards. |
| CODEOWNERS Protection | `.github/CODEOWNERS` | Requires owner review on workflows, CI scripts, security foundation packages, docs, and tests. |
| Main Branch Ruleset Spec | `ci/main-rules.json` | GitHub Ruleset definition requiring PR review, CODEOWNERS approval, linear history, and green verification checks on `main`. |
| Main Protection Installer | `ci/protect-main.sh` | Idempotent `gh api` script to apply `ci/main-rules.json` on GitHub. |
| Standing Guide Mirror | `ci/standing-guide-issue.md`, `ci/install-standing-guide.sh` | Syncs standing engineering verification standards to GitHub Issue #18. |

## Host-Side Activation Commands (Run Locally with Authenticated `gh` CLI)

```bash
# 1. Verify GitHub CLI authentication (no raw PATs in repo)
gh auth status

# 2. Apply branch protection ruleset to main
bash ci/protect-main.sh anneshabiswaas22-collab/vipro-vpn

# 3. Sync standing guide reference comment/body if needed
bash ci/install-standing-guide.sh anneshabiswaas22-collab/vipro-vpn 18
```
