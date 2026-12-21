#!/usr/bin/env node
/**
 * Fail-closed PR Evidence, Diff & Machine-Readable Test Report Validator for vipro-vpn.
 *
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs [--pr-body <file>] [--diff <file>] [--test-report <file>]
 */

import fs from "node:fs";
import process from "node:process";

const FORBIDDEN_TRACKER_CLOSE_RE =
  /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(?:2|3|18)\b/i;

const REQUIRED_PR_SECTIONS = [
  "Issue and outcome",
  "Acceptance evidence",
  "Verification",
  "Risks and rollback",
  "Mandatory checklist",
];

const SPOOFABLE_HEADER_TRUST_RE =
  /(?:Header\.Get|headers\[|getHeader)\s*\(\s*["'`](?:x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions)["'`]\s*\)/i;

const WEAK_HASH_RE =
  /\b(?:fnv\.New32|fnv\.New64|md5\.New|md5\.Sum|sha1\.New|sha1\.Sum|createHash\s*\(\s*["'`](?:md5|sha1)["'`]\s*\))\b/;

const SKIP_TEST_RE =
  /\b(?:t\.Skip|t\.Skipf|t\.SkipNow|test\.skip|describe\.skip|it\.skip|test\.only|describe\.only|it\.only)\s*\(/;

const TODO_MARKER_RE = /(?:\/\/|#|\/\*)\s*(?:TODO|FIXME)\b/i;

const CONTINUE_ON_ERROR_RE = /continue-on-error:\s*true\b/i;
const WRITE_ALL_RE = /permissions:\s*write-all\b/i;

export function validatePrBody(body) {
  const errors = [];
  if (!body || !body.trim()) {
    return ["PR body is empty"];
  }
  if (FORBIDDEN_TRACKER_CLOSE_RE.test(body)) {
    errors.push(
      "PR body contains forbidden tracker closing keyword for #2, #3, or #18; use 'Part of #2'/'Part of #3' and 'Refs #18'"
    );
  }
  const clean = body.replace(/<!--[\s\S]*?-->/g, "");
  for (const section of REQUIRED_PR_SECTIONS) {
    const pattern = new RegExp(`^##\\s+${section}\\s*$`, "m");
    if (!pattern.test(clean)) {
      errors.push(`PR body missing required section: ## ${section}`);
    }
  }
  const checkedBoxes = (clean.match(/^- \[[xX]\] /gm) || []).length;
  if (checkedBoxes < 6) {
    errors.push(
      `PR body mandatory checklist requires at least 6 completed items (found ${checkedBoxes})`
    );
  }
  return errors;
}

export function validateDiff(diffText) {
  const errors = [];
  if (!diffText || !diffText.trim()) {
    return errors;
  }

  let currentFile = "";
  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith("+++ b/")) {
      currentFile = rawLine.slice(6).trim();
      continue;
    }
    if (!rawLine.startsWith("+") || rawLine.startsWith("+++ ")) {
      continue;
    }
    const added = rawLine.slice(1);
    const isValidatorSelf =
      currentFile.startsWith("scripts/ci/verify-pr-evidence") ||
      currentFile.startsWith("tool/quality/policy.py") ||
      currentFile.startsWith("docs/engineering/");

    if (FORBIDDEN_TRACKER_CLOSE_RE.test(added) && !isValidatorSelf) {
      errors.push(
        `${currentFile || "<diff>"}: forbidden tracker closing keyword for #2, #3, or #18`
      );
    }

    if (isValidatorSelf) {
      continue;
    }

    const isWorkflow =
      currentFile.startsWith(".github/workflows/") &&
      (currentFile.endsWith(".yml") || currentFile.endsWith(".yaml"));

    if (isWorkflow) {
      if (CONTINUE_ON_ERROR_RE.test(added)) {
        errors.push(`${currentFile}: workflow adds continue-on-error: true`);
      }
      if (WRITE_ALL_RE.test(added)) {
        errors.push(`${currentFile}: workflow adds permissions: write-all`);
      }
    }

    const isCode = /\.(?:go|dart|js|mjs|ts|tsx|py)$/.test(currentFile);
    const isTest =
      /(?:_test\.go|_test\.dart|\.test\.m?js|\.test\.tsx?|test_.*\.py)$/.test(
        currentFile
      );

    if (isCode) {
      if (SKIP_TEST_RE.test(added)) {
        errors.push(`${currentFile}: added skipped or focused (.only) test`);
      }
      if (!isTest && TODO_MARKER_RE.test(added)) {
        errors.push(`${currentFile}: added unresolved stub marker in non-test code`);
      }
      if (!isTest && WEAK_HASH_RE.test(added)) {
        errors.push(`${currentFile}: added weak/non-cryptographic hash function`);
      }
      if (
        !isTest &&
        !currentFile.endsWith("controlplane/pkg/auth/guard.go") &&
        SPOOFABLE_HEADER_TRUST_RE.test(added)
      ) {
        errors.push(
          `${currentFile}: added direct read of spoofable identity/role header`
        );
      }
    }
  }

  return [...new Set(errors)];
}

export function validateTestReport(rawText) {
  const errors = [];
  if (!rawText || !rawText.trim()) {
    return ["Test report is empty"];
  }

  const trimmed = rawText.trim();

  // Format 1: Go `go test -json` NDJSON lines
  if (trimmed.startsWith("{") && trimmed.includes("\n")) {
    let passed = 0;
    let failed = 0;
    let skipped = 0;
    let parsedLines = 0;

    for (const line of trimmed.split(/\r?\n/)) {
      const s = line.trim();
      if (!s) continue;
      let ev;
      try {
        ev = JSON.parse(s);
      } catch {
        continue;
      }
      parsedLines++;
      if (ev.Test && ev.Action === "pass") passed++;
      if (ev.Test && ev.Action === "fail") failed++;
      if (ev.Test && ev.Action === "skip") skipped++;
      if (!ev.Test && ev.Action === "fail") failed++;
    }

    if (parsedLines > 0) {
      if (failed > 0) errors.push(`Go test report has ${failed} failed test(s)`);
      if (skipped > 0) errors.push(`Go test report has ${skipped} skipped test(s)`);
      if (passed === 0) errors.push("Go test report recorded 0 passed tests");
      return errors;
    }
  }

  // Format 2: Single JSON object (Vitest / custom summary)
  try {
    const obj = JSON.parse(trimmed);
    const passed =
      obj.numPassedTests ?? obj.passed ?? obj.summary?.passed ?? 0;
    const failed =
      obj.numFailedTests ?? obj.failed ?? obj.summary?.failed ?? 0;
    const skipped =
      obj.numPendingTests ??
      obj.numSkippedTests ??
      obj.skipped ??
      obj.summary?.skipped ??
      0;

    if (failed > 0) errors.push(`Test report has ${failed} failed test(s)`);
    if (skipped > 0) errors.push(`Test report has ${skipped} skipped test(s)`);
    if (passed <= 0) errors.push("Test report recorded 0 passed tests");
    return errors;
  } catch (err) {
    return [`Failed to parse test report JSON: ${err.message}`];
  }
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--pr-body" && argv[i + 1]) opts.prBody = argv[++i];
    else if (arg === "--diff" && argv[i + 1]) opts.diff = argv[++i];
    else if (arg === "--test-report" && argv[i + 1]) opts.testReport = argv[++i];
  }
  return opts;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.prBody && !opts.diff && !opts.testReport) {
    console.error(
      "Usage: node scripts/ci/verify-pr-evidence.mjs [--pr-body <file>] [--diff <file>] [--test-report <file>]"
    );
    process.exit(2);
  }

  const allErrors = [];
  if (opts.prBody) {
    allErrors.push(...validatePrBody(fs.readFileSync(opts.prBody, "utf8")));
  }
  if (opts.diff) {
    allErrors.push(...validateDiff(fs.readFileSync(opts.diff, "utf8")));
  }
  if (opts.testReport) {
    allErrors.push(
      ...validateTestReport(fs.readFileSync(opts.testReport, "utf8"))
    );
  }

  if (allErrors.length > 0) {
    console.error("PR EVIDENCE GATE FAILED:");
    for (const err of allErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }
  console.log("PR EVIDENCE GATE PASSED");
}
