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
| Security | No PR advisory or code scanner | Dependency review blocks new high or critical advisories. govulncheck examines reachable code. gosec checks high-confidence, high-severity findings in services and commands. Security failures block the gate. |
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

The Go coverage floor covers the 20 service, policy and command packages listed in [results.py](../tool/quality/results.py). The patch floor covers instrumented Go blocks projected onto lines and Dart LCOV lines separately. An absent report fails. A statement, declaration or native branch outside instrumentation still needs review. The only permitted test skips are the external live service probe in the tagged suite and the minute-long DNS workload in the race suite, where the normal suite already exercises it. Run `HIDDIFY_SERVICE_CHECK_E2E=1` only for an approved external service test.

The [workload checks](../tool/quality/bench.py) use the units emitted by the production benchmarks. The telemetry budget covers reuse at ten events per second. The forced reconnect case is a stress measurement. Repeat the end-to-end run on target devices, compare cold and sustained CPU, and investigate outliers. A local substitute cannot sign off production providers, store builds, mobile networking, external platform contracts, the R38 MCP scanner or own-guard.

## Repository settings

The versioned [ruleset](../.github/rulesets/main.json) specifies strict status checks from GitHub Actions, approval of the latest push, code owner review, stale approval dismissal, resolved conversations, no force-pushes or deletion and no bypass actors. A file in Git does not activate GitHub settings. After the bootstrap PR passes, an administrator can run `bash tool/quality/protect.sh --apply` with authenticated GitHub CLI and jq, then `bash tool/quality/protect.sh` to verify. The installer refuses to overwrite an existing ruleset. Ensure independent reviewers are available. Add eligible code owners when the repository owner authors protected changes.

The base policy inspects removed test lines and changes to controls. For protected edits obtain a fresh approval and edit the PR description to retrigger the verification with the current review. The gate does not trust checklist wording as an approval. A reviewer must examine semantic weakening, hidden no-ops, thresholds, workflow changes and actual acceptance criteria. Keep admin credentials out of PR jobs. The main-only guide job may edit and pin issue #18 after the required jobs pass.
