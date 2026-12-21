import assert from "node:assert/strict";
import test from "node:test";
import {
  validateDiff,
  validatePrBody,
  validateTestReport,
} from "./verify-pr-evidence.mjs";

const VALID_PR_BODY = `
## Issue and outcome
Part of #2 (R28-F12). Refs #18. Implements typed MCP server with bbolt persistence.

## Acceptance evidence
| Requirement | Test | Expected | Observed |
| --- | --- | --- | --- |
| Tenant isolation | TestTenantIDOR | 403 | 403 |

## Verification
\`go test -race -json ./...\` — 24 passed, 0 failed, 0 skipped.

## Risks and rollback
Additive isolated package; rollback by reverting commit.

## Mandatory checklist
- [x] Mapped every acceptance criterion to an observable result.
- [x] Tested the real entry point, negative cases and recovery.
- [x] Added regression evidence and preserved existing guarantees.
- [x] Ran required checks and reported failures, skips and coverage.
- [x] Checked security, resource limits, compatibility and rollback.
- [x] Verified documentation and disclosed remaining risks.
`;

test("validatePrBody accepts complete valid PR body", () => {
  assert.deepEqual(validatePrBody(VALID_PR_BODY), []);
});

test("validatePrBody rejects tracker closing keyword on #2/#3/#18", () => {
  const bad = VALID_PR_BODY.replace("Part of #2", "Closes #2");
  const errs = validatePrBody(bad);
  assert.ok(errs.some((e) => e.includes("forbidden tracker closing keyword")));
});

test("validateDiff accepts clean production Go diff", () => {
  const diff = [
    "+++ b/controlplane/features/f12/handler.go",
    "+package f12",
    "+func Handle() int { return 200 }",
  ].join("\n");
  assert.deepEqual(validateDiff(diff), []);
});

test("validateDiff rejects spoofable headers, weak hashes, and continue-on-error", () => {
  const diff = [
    "+++ b/controlplane/features/f12/bad.go",
    '+tenant := r.Header.Get("x-tenant-id")',
    "+h := md5.New()",
    "+++ b/.github/workflows/bad.yml",
    "+continue-on-error: true",
  ].join("\n");
  const errs = validateDiff(diff);
  assert.equal(errs.length, 3);
});

test("validateTestReport passes clean Go NDJSON report and rejects failures/skips", () => {
  const goodNdjson = [
    JSON.stringify({ Action: "run", Package: "pkg/auth", Test: "TestGuard" }),
    JSON.stringify({ Action: "pass", Package: "pkg/auth", Test: "TestGuard" }),
  ].join("\n");
  assert.deepEqual(validateTestReport(goodNdjson), []);

  const badNdjson = [
    JSON.stringify({ Action: "pass", Package: "pkg/auth", Test: "TestA" }),
    JSON.stringify({ Action: "skip", Package: "pkg/auth", Test: "TestB" }),
  ].join("\n");
  const errs = validateTestReport(badNdjson);
  assert.ok(errs.some((e) => e.includes("skipped")));
});
