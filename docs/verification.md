# Mandatory Feature Implementation, Testing & Verification Guide

This standard applies to every human and AI contributor to Vipro VPN. Use the [version in main](https://github.com/anneshabiswaas22-collab/vipro-vpn/blob/main/docs/verification.md) and the [PR template](https://github.com/anneshabiswaas22-collab/vipro-vpn/blob/main/.github/pull_request_template.md). Keep this issue open as a reference. Link it with “Refs” and never use a closing keyword for it or a roadmap.

## 1. Define done before writing code

1. Read the entire issue, discussion, roadmap section, shared standards, dependencies and open changes. Record the feature ID, affected clients, owners and dependencies. For each acceptance criterion write the input, expected observable result, failure behavior, measurable limits and named test. Resolve ambiguous or conflicting requirements before claiming completion.
2. Trace the production path from a real user or API entry point through routing, permission checks, storage, the Go core, native adapters and the observable result. Identify which component owns the change. Review existing contracts, defaults, deployment modes, version pins, migrations, previous incidents and tests. Reuse the existing path. Fix the cause in its owning layer.
3. Reproduce each defect on the base revision with synthetic data. Save the failing assertion and the reason it failed. Add a regression that fails for the original defect and passes after the fix. For new functionality demonstrate a missing outcome or use a controlled mutation. A compiler failure alone does not demonstrate a behavioral regression.
4. Implement every required path including configuration, user access, errors, cleanup, recovery and documentation. Follow the code beyond the new helper. Verify that the built client actually invokes it and that a failure is visible. Prove the difference between accepting a request, persisting it, applying it and delivering its result.

## 2. Required for every feature

| Check | Evidence the reviewer must see |
| --- | --- |
| Unit and negative tests | Exercise decisions and boundaries, empty and malformed input, repeated calls, invalid state and relevant limits. Assert the returned value, observable effect and forbidden side effects. |
| Integration and contract | Exercise the real boundary with production serialization, authentication and storage. Check version, status, error shape and a conflicting input. For UI-only work test the real component with its owning state. |
| End to end | Drive the supported entry point to a visible or externally observable result on a built target. Include one failure and recovery. Use an isolated test account and controlled loopback peers. Show a sanitized trace, screenshot or transcript. |
| Regression and compatibility | Run the existing suites, reproduce the old failure, test an existing profile or saved state and retain previous defaults. Explain compatibility, migration and rollback. |
| Security and resources | Document data crossing trust boundaries and minimum permissions. Verify redaction, denial, no leaked secrets and bounded time, memory, storage and background work. Check dependency advisories and pin changes. |
| Static and build checks | Check formatting of changed source, lint, analysis, API mirrors, workflow syntax, dependency locks and a real build. Inspect the staged diff and generated files. |
| Documentation | Run the documented setup and example from clean state. Describe default behavior, opt-in steps, credentials, failure modes and limits. Update examples, translations, tests and the issue matrix together. |

Assertions must distinguish the correct implementation from an empty return, fake success, hardcoded sample, wrong tenant, duplicate effect or stale state. Check distinct inputs, verify stored and returned data independently, and prove the failing path was reached. Use mocks at external boundaries only and pair them with a real integration path. Reject placeholder handlers, unused implementations, ignored errors, arbitrary sleeps, tautologies and snapshots that just copy the output.

## 3. Additional tests when relevant

| Risk | Required extension |
| --- | --- |
| HTTP, gRPC, DNS or events | Golden compatible request and response plus malformed, duplicate, oversized, unknown, mis-cased and cross-version input. Verify cancellation, stream resume, error codes and old clients. Compare protobuf descriptors and Android mirrors. |
| Tenant access, credentials, provider calls | Test wrong tenant, missing or stale authorization, expiry, tampering, concurrent replay, redirects, outage and recovery. Verify no cross-tenant disclosure, external call or charge after denial. Use synthetic secrets. |
| Durable state, counters, queues | Exercise crash and reopen, lost acknowledgements, missing records, key conflict, full queues, checksum failure and replay. Count committed effects separately from requests. |
| Concurrency and workers | Run the Go race detector. Force overlap with barriers. Exercise cancellation, late replies, lock ordering, subscriber visibility, shutdown and capacity recovery. Bound each wait. Use separate clients for independent deadlines. |
| Performance-sensitive changes | Record hardware, data distribution, warmup, request rate, concurrency, sample count, p95/p99 and worst case. Compare to the stated budget and base. Include cold and warm runs, deep cursors, saturation, CPU and memory where relevant. Report every outlier and investigate it. |
| App, native and platform changes | Exercise each affected OS including an actual device or emulator for native behavior. Verify offline, reconnect, upgrade and permission denial. Check light/dark and RTL where applicable. Cross-compilation alone cannot establish runtime behavior. |
| CI, dependency or documentation changes | Exercise a clean checkout and a failing fixture. Verify action input compatibility, least privileges, lockfiles, target versions and absence of publishing or signing on PRs. Documentation-only changes need runnable examples and link review. |

## 4. Run locally before review

Use Linux, Git LFS, Python 3.11+, Go 1.27.5, Flutter 3.50.2 with Dart 3.14.2, OpenSSL 3, GNU Make, ShellCheck, GitHub CLI, jq, curl and GNU coreutils. The Buf installer below is for Linux x86-64. Use the repository root and the pinned dependency manifest. The [build guide](https://github.com/anneshabiswaas22-collab/vipro-vpn/blob/main/README.md) lists platform prerequisites. Stage the intended changes first. Use a clean checkout for the final run.

```bash
set -euo pipefail
git fetch origin main
git lfs pull
git diff --cached --check
bash tool/verify_standalone.sh
python3 -m unittest discover -s tool/quality -p 'test_*.py'
python3 -m unittest discover -s tool -p 'test_sync_android_protos.py'
make check-android-protos
go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
export PATH="$(go env GOPATH)/bin:$PATH"
buf_bin=$(mktemp)
curl --retry 3 -fsSL https://github.com/bufbuild/buf/releases/download/v1.76.0/buf-Linux-x86_64 -o "$buf_bin"
echo "a5207dc47826c273d84ce310b803e802c44d5de7d00e999ab3f240905696a0b8  $buf_bin" | sha256sum --check
install -m755 "$buf_bin" "$(go env GOPATH)/bin/buf"
rm "$buf_bin"
osv_bin=$(mktemp)
curl --retry 3 -fsSL https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64 -o "$osv_bin"
echo "8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494  $osv_bin" | sha256sum --check
install -m755 "$osv_bin" "$(go env GOPATH)/bin/osv-scanner"
rm "$osv_bin"
python3 -I tool/quality/dependencies.py origin/main
bash tool/quality/controls.sh "$(git rev-parse origin/main)"
make core-deps
(cd hiddify-core && go mod download && go vet -mod=readonly ./...)
bash tool/quality/core.sh test origin/main
bash tool/quality/core.sh race origin/main
bash tool/quality/core.sh build origin/main
bash tool/quality/core.sh fuzz origin/main
bash tool/quality/core.sh security origin/main
make common-prepare
bash tool/quality/app.sh origin/main
```

For the full Linux native build run `make build-core-local`. For a device run the platform prepare command from the README, then `flutter devices` and `flutter run -d DEVICE_ID`. For a focused tenant boundary fuzz session run `(cd hiddify-core && go test -run '^$' -fuzz '^FuzzTelemetryTenant$' -fuzztime=30s ./auth/rebac)`. For an isolated scheduler load test run `(cd hiddify-core && VIPRO_SHIELD_LOAD=1 go test -count=1 -run '^TestSustainedDispatch$' -v ./core/dns-over-https)`. Never aim load tests at real users or production.

Run the commands in the [verification reference](https://github.com/anneshabiswaas22-collab/vipro-vpn/blob/main/docs/quality-controls.md) for additional tools, gate definitions, regression cases and platform limits. Coverage must reach 85% of statements in the selected Go feature packages and 85% of instrumented changed application lines in each measured language. Review all uncovered behavior, including code excluded from instrumentation. Do not lower a threshold to unblock a change.

## 5. Merge decision

- Complete the checklist and map every requirement to an executable test and observed result. Include the revision, exact commands, versions, pass/fail/skip counts, coverage scope, performance measurements, redacted evidence and unresolved risks. A checked box alone proves nothing.
- Never remove a test, relax a timeout, hide a warning, bypass a job or add a skip to make a failure disappear. Changes to verification controls and existing test guarantees need independent review. Preserve equivalent or stronger checks and demonstrate that the old defect is still rejected.
- For unavailable capabilities, record the exact restriction and get evidence on an appropriate runner. Missing mandatory evidence blocks completion. Record a reason for each inapplicable conditional test. Do not label a mock, simulator or compilation result as a production check.
- The reviewer must trace the acceptance matrix against the diff, inspect the real outcome, verify every required result for the latest revision and check the merge target. Re-run after changes. Green CI alone cannot certify completeness.
- After merge verify the resulting commit and its checks. Close only resolved standalone issues. Update just the relevant tracker items with PR links and keep this guide open.
