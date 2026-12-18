# Vipro verification reference

Use the [mandatory guide](verification.md) and [standing issue #18](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18) for the contributor process. This reference explains what the automation can establish.

## What went wrong and how to repeat the checks

The [reviewed changes](https://github.com/anneshabiswaas22-collab/vipro-vpn/compare/30b7e15...ec81896) contained several defects that passed narrow happy-path tests. The explanations below describe the observable coverage gaps, without speculating about contributor intent. Run the named tests in the corresponding packages from `hiddify-core` using `go test -count=1 -run '^TestName$' ./package`. Use the CLI tags for native integrations.

| PR | Failure and why it escaped | Repair and required evidence |
| --- | --- | --- |
| [6](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/6) | A validator could ignore cancellation. A cooperative stub returned before the deadline. The pick tests depended on connection timing. | Bound execution, discard late results, hold a real loopback connection pending and use an independent replay deadline. Run `TestValidationDeadlineAndLateResult`, `TestConcurrentSubmissionsSurviveRestart` and both KeepTop pick cases. |
| [7](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/7) | Serial requests missed burst rejection. Warm progress could mask changed storage. | Queue within capacity and verify stored progress. `TestRESTBatchTurnaround`, `TestCancelQueuedRequestDoesNotConsumeKey` and `TestCachedReplayOwnsPlansAndChecksStorage` check saturation, ownership and cancellation. |
| [8](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/8) | A persisted availability report survived restart. Live-only tests never reopened the database. | Require fresh state after restart. `TestRestartRequiresFreshReport` and `TestReserveCoreSlotAndInvalidateOnRestart` distinguish durable history from current health. |
| [9](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/9) | Quick responses missed the combined retry and model timeout. | Give the whole request a deadline. `TestStalledModelFallbackBudget` and `TestStalledModelTripsCircuit` hold requests through cancellation and check fallback and isolation. |
| [10](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/10) | Replays normally found their receipts. Removing a record could make old usage look new. | Verify journal integrity before writes. `TestMissingReceiptDeniesBeforeNextWrite` and `TestAuditTamperingLatchesDeny` cover missing and altered data. |
| [11](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/11) | Initial-page timing missed work proportional to the cursor offset. | Bound the seek. Compare results to exhaustive ranking, including tied scores and permission gaps in `TestDeepCursorReturnsOnlyTheAuthorizedSuffix`. Measure first and deep pages on ten million rows. |
| [12](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/12) | Preflight checks missed pool loss during lookup. Durable publication allowed readers to see an applied job before protection became active. The one-minute workload was opt-in. | Cancel in flight, synchronize publication and run `TestMidflightPoolOutage`, `TestAppliedReceiptFollowsPublication`, `TestAllAppliedReadersWaitForPublication`, `TestLostAckAndTargetIsolation` and `TestSustainedDispatch`. Verify all 10,000 IDs and worst dispatch lag. |
| [13](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/13) | Integration conflicts and real-clock scheduling could obscure replay failures. Static analysis later found private file operations following paths outside the selected directory. | Resolve the conflict without dropping checks. Exercise deadline and replay with `TestConcurrentReplayAndStream` and `TestHookTimeoutReleasesPendingSlot`. Root relative file access and reject escaping links before reading credentials or creating state. |
| [14](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/14) | A single valid header missed ambiguous ticket bindings. | Reject duplicate tenant or digest values. Run `TestAmbiguousTicketBindingIsDenied` and `TestDesktopHTTPSToCore`. |
| [15](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/15) | Ordinary decoded objects hid duplicate or differently cased keys. | Validate the raw response and verify no second dispatch in `TestNoSecondaryDispatchAfterPolicyOrSchemaRejection` and `TestEscapedDuplicateProviderKeysNeverDispatchAgain`. |
| [16](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/16) | An empty queue and simple consent missed ambiguous requests and charges before capacity was reserved. | Check fresh permission, opt-in and priority reservation. Run `TestTelemetryRequiresFreshManage`, `TestMeteredTraceSurvivesRoutineQueuePressure` and `TestReservedCostAnomalySurvivesPressure`. |
| [17](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/17) | No product defect found. Action updates crossed 17 files. Looking at a single workflow would miss shared action inputs. | Review upstream manifests, pin audited actions and run actionlint plus the affected jobs. |

The original path filters could omit verification entirely. Older Flutter jobs selected directories, leaving the stale home title assertion undiscovered. A desktop smoke test returned successfully when the native library was absent. A full discovery count alone cannot distinguish this from a real mTLS RPC. The PR runner now builds and stages the library before launching tests and checks the machine report. The release build workflow also runs full Flutter discovery. Signing, publishing and store credentials stay outside PR jobs.

## Before and after

| Area | Previous baseline at ec81896 | Current repository policy |
| --- | --- | --- |
| Trigger and merge | Filtered PR paths, manual platform build and independent jobs | Every PR including edits, merge groups and main pushes. Five independent jobs feed an always-running verdict. Missing, cancelled, failed and skipped jobs fail the verdict. |
| Review | Outdated upstream directions and unstructured claims | Vipro issue matrix, checklist, measured evidence, an indexed diff check against the base policy and independent review for protected edits. |
| Go | Vet and tagged tests, duplicated DNS selection | Tagged tests include real scheduler load, race runs exercise the feature packages separately, critical names and skip decisions are checked, and coverage is measured. |
| Flutter | Warnings nonfatal, no required native binary | Analyzer warnings fail. Run every discovered test with coverage, a built Linux library, CLI version check and the compiled Go service against the desktop client. |
| Security | No PR advisory or code scanner | OSV checks both dependency inventories and blocks new advisory matches at every severity. Two tenant fuzz targets must execute generated cases. govulncheck examines reachable code. gosec checks high-confidence, high-severity findings in services and commands. Security failures block the gate. |
| Compatibility | Android sync on selected paths | Test the mirror on every PR and compare tracked protobuf contracts with the base via Buf. Cross-build four service commands for Linux and macOS ARM64. |
| Workloads | Benchmarks and DNS load relied on manual execution | Enforce control, propagation, receipt, cold-start, pagination and warm telemetry budgets. Fail on absent or invalid measurements. |

## How to exercise the controls

Use the installation steps in [verification.md](verification.md). On Linux x86-64 install Buf 1.76.0 as in [the workflow](../.github/workflows/ci-standalone-verify.yml). Review and stage the intended files. The checks use the Git index so new files are included.

```bash
base=$(git rev-parse origin/main)
bash tool/quality/controls.sh "$base"
python3 -m unittest discover -v -s tool/quality
make check-android-protos
make core-deps
(cd hiddify-core && go test -count=1 -v ./cmd/fleet-mdm)
bash tool/quality/core.sh security "$base"
bash tool/quality/core.sh build "$base"
```

The test fixtures exercise the actual aggregate verdict, a dropped job, cancelled and skipped results, an incomplete checklist, missing tests, a false green native run, reduced coverage and corrupt benchmark data. A failed command must return nonzero. Avoid concurrent compilers during timing runs. Run the full core and app commands from the guide as well.

The [GitHub dependency review attempt](https://github.com/anneshabiswaas22-collab/vipro-vpn/actions/runs/50309212644) returned HTTP 403 for the dependency comparison endpoint despite contents and PR read access. The mandatory scanner now compares two fresh inventories using a checksum-pinned OSV-Scanner. It reads tracked manifests from isolated Git trees, without the PR's scanner configuration or ignore files. It rejects new advisory matches by source, ecosystem, package, version and advisory ID, including version changes that retain the same advisory. A missing manifest, absent inventory, corrupt output or API failure blocks verification. The log lists existing findings by manifest, package, version and advisory so maintainers can triage them. OSV compares all versions without filtering by reachability. Only manifest files exist in those two snapshots. The separate mandatory govulncheck job uses the actual Go source and its restored dependencies.

In the [bootstrap comparison](https://github.com/anneshabiswaas22-collab/vipro-vpn/actions/runs/50310491213), OSV reported 111 advisory matches before the update and 91 after, with no new matches. These are package and advisory pairs, which can include aliases and code that the built application does not use. The source scan separately found no reachable Go advisories. Do not treat either result as clearance for other platforms. For each existing finding, inspect the locked version, affected platform, runtime or build path and available fix. Upgrade and rerun the affected integration and regression checks. Keep new findings blocking while reducing the old inventory.

This comparison covers the current Go, Dart and npm manifests. Review native Podfile and Swift package pins, Gradle configuration, GitHub Actions and the pinned local replacements independently. Changes to those files still require dependency review even where OSV has no supported lockfile. Authentication fuzzing runs after timing checks to avoid contention.

The core test command also runs `go mod verify` after dependency restoration. The pinned `masterdnsvpn-go` module has a local-only import path. Go 1.27.5 attempted to find a nonexistent proxy zip hash when checking it as a remote download. A temporary workspace names it as a local module for that audit only. The build and test commands still use the normal module graph. Review the pinned replacements in [the core dependency lock](../tool/core-dependencies.lock) separately.

The Go coverage floor covers the 20 service, policy and command packages listed in [results.py](../tool/quality/results.py). The patch floor covers instrumented Go blocks projected onto lines and Dart LCOV lines separately. An absent report fails. A statement, declaration or native branch outside instrumentation still needs review. The initial minimum counts are 344 distinct top-level passes in the tagged suite, 169 under the race detector and 737 visible Flutter passes. Review the inventory on additions and raise the minimum when a larger suite becomes the baseline. The only permitted test skips are the external live service probe in the tagged suite and the minute-long DNS workload in the race suite, where the normal suite already exercises it. Run `HIDDIFY_SERVICE_CHECK_E2E=1` only for an approved external service test.

The [workload checks](../tool/quality/bench.py) use the units emitted by the production benchmarks. The telemetry budget covers reuse at ten events per second. The forced reconnect case is a stress measurement. Repeat the end-to-end run on target devices, compare cold and sustained CPU, and investigate outliers. A local substitute cannot sign off production providers, store builds, mobile networking, external platform contracts, the R38 MCP scanner or own-guard.

The [50-session run](https://github.com/anneshabiswaas22-collab/vipro-vpn/actions/runs/50312108180) exceeded the 45 ms propagation limit at 54.92 ms p95. The earlier benchmark closed the HTTP response before consuming its receipt, which could prevent connection reuse. It also checked only the delivered revision. The harness now consumes and verifies the entire acknowledgement and matches its revision, digest and audit checksum to every WebSocket update. It retains the original first-20 p95 gate and also requires p95 below 45 ms across all 200 updates. No samples are dropped. It reports the maximum and separates time to validated acknowledgement from time spent finishing the subscriber reads. These phases can overlap on the server. A slow acknowledgement includes the synchronous database write and HTTP work. Never skip the durable write to meet a timing target.

## Repository settings

The versioned [ruleset](../.github/rulesets/main.json) specifies strict status checks from GitHub Actions, approval of the latest push, code owner review, stale approval dismissal, resolved conversations, no force-pushes or deletion and no bypass actors. A file in Git does not activate GitHub settings. After the bootstrap PR passes, an administrator can run `bash tool/quality/protect.sh --apply` with authenticated GitHub CLI and jq, then `bash tool/quality/protect.sh` to verify. The installer refuses to overwrite an existing ruleset. Ensure independent reviewers are available. Add eligible code owners when the repository owner authors protected changes.

The base policy requires a fresh review for edits to existing tests and controls, including insertions that could silently return early. For protected edits obtain a fresh approval and edit the PR description to retrigger the verification with the current review. The gate does not trust checklist wording as an approval. A reviewer must examine semantic weakening, hidden no-ops, thresholds, workflow changes and actual acceptance criteria. Keep admin credentials out of PR jobs. The main-only guide job may edit and pin issue #18 after the required jobs pass.

## Reproducing failures and validating the controls

During the review of [PR #19](https://github.com/anneshabiswaas22-collab/vipro-vpn/pull/19) on 18 December 2026, the [negative GitHub run](https://github.com/anneshabiswaas22-collab/vipro-vpn/actions/runs/50306501345) rejected an intentionally unchecked item in the otherwise complete PR body. The same workflow must pass with the evidence completed. The Python suite runs the gate program from the workflow itself against missing, failed, cancelled and skipped inputs and an all-success control. It also checks that an unrelated repository rule, absent rule, incomplete effective rules or a bypass actor cannot be mistaken for enforcement. These are offline API fixtures. Live verification still requires a repository administrator.

The following eight tests failed their behavioral assertions with defective production code and passed against the corrected implementation. To avoid mixing incompatible APIs across revisions, the last three cases use a single temporary production-code mutation. The test files and assertions stay identical across both runs.

| Regression | Reproduction | Observed defect |
| --- | --- | --- |
| RestartRequiresFreshReport | Use `core/automated/service.go` from `b47199c^1` | Stale availability survived a restart. |
| StalledModelFallbackBudget | Use `core/dedicated/adapter.go` from `673e90b^1` | A stalled model took about 301 ms against the 35 ms limit. |
| MissingReceiptDeniesBeforeNextWrite | Use `core/per-tenant/ledger.go` from `daf35dc^1` | The sequence advanced from 2 to 3 despite a missing receipt. |
| MidflightPoolOutage | Use `core/dns-over-https/doh.go` from `0b5e28b^1` | An in-flight lookup took 5 seconds after the pool became unavailable. The limit is 500 ms. |
| AllAppliedReadersWaitForPublication | Use `core/dns-over-https/store.go` from `c2d9b38^1` | The webhook reader crossed the publication barrier early. |
| CachedReplayOwnsPlansAndChecksStorage | Omit the stored digest comparison when replaying the cached checkpoint | Replay returned success after storage corruption. |
| AmbiguousTicketBindingIsDenied | Accept more than one tenant or tag value | The first header masked an ambiguous request. |
| EscapedDuplicateProviderKeysNeverDispatchAgain | Decode the provider envelope with the permissive legacy JSON decoder | The provider route accepted a duplicate key instead of rejecting the reply locally. |

For example, run this pair in a disposable checkout after `make core-deps`. Only the production source in the first invocation changes. Confirm that the failing output identifies the expected assertion. Investigate any build error separately.

```bash
cd hiddify-core
tmp=$(mktemp -d)
git show b47199c^1:hiddify-core/core/automated/service.go > "$tmp/old.go"
jq -n --arg new "$PWD/core/automated/service.go" --arg old "$tmp/old.go" \
  '{Replace:{($new):$old}}' > "$tmp/overlay.json"
if go test -count=1 -overlay "$tmp/overlay.json" -run '^TestRestartRequiresFreshReport$' ./core/automated; then
  echo "The old defect was missed" >&2
  exit 1
fi
go test -count=1 -run '^TestRestartRequiresFreshReport$' ./core/automated
rm -rf "$tmp"
```

The previous suite also lacked independent security checks. A clean-room test of the fleet command on the base demonstrated that it followed a configuration link into another directory, created a state database and attempted a fetch with a redirected token. The corrected command confines these operations with Go's directory-root API. The regression checks rejection before database creation, safe replacement, cleanup and a valid relative output. Separately, Buf rejected an isolated change of `HelloRequest.name` from string to uint32.

The initial default-build `govulncheck ./...` reported 12 reachable advisories. Repeating that scan after the updates below reported zero on the review date. Re-run it on every revision because the advisory database and code paths change.

| Dependency scope | Previous | Updated | Advisory IDs in the initial scan |
| --- | --- | --- | --- |
| Go and x/net | 1.27.3 and 0.63.0 | 1.27.5 and 0.64.0 | GO-2026-7052, 7051, 7049, 7039, 7038, 7037, 6859 |
| OpenTelemetry SDK | 1.45.0 | 1.47.0 | GO-2026-6974 |
| go-jose/v4 | 4.1.4 | 4.1.6 | GO-2026-6813, 6812, 6810 |
| quic-go | 0.59.0 | 0.59.1 | GO-2026-5676 |

These checks do not certify unbuilt platform-specific code, third-party services or features outside the exercised paths. The original local Linux environment denied seven Unix-socket tests and eleven netlink tests. The hosted Linux runner executed the full tagged suite successfully with those tests still enabled.
