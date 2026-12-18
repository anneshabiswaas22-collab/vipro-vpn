"""Fail closed on missing test results and uncovered executable changes."""
import json
from pathlib import Path
import re
import subprocess
import sys

MODULE = "github.com/hiddify/hiddify-core/"
FEATURES = {
    "core/multi-protocol": "ValidationDeadlineAndLateResult ConcurrentSubmissionsSurviveRestart",
    "core/zero-trust": "RESTBatchTurnaround CachedReplayOwnsPlansAndChecksStorage CancelQueuedRequestDoesNotConsumeKey",
    "core/automated": "RestartRequiresFreshReport ReserveCoreSlotAndInvalidateOnRestart",
    "core/dedicated": "StalledModelFallbackBudget StalledModelTripsCircuit",
    "core/per-tenant": "MissingReceiptDeniesBeforeNextWrite AuditTamperingLatchesDeny",
    "core/post-quantum": "DeepCursorReturnsOnlyTheAuthorizedSuffix SeekAcrossFilteredWords FederationMatchesExhaustiveRanking",
    "core/dns-over-https": "AllAppliedReadersWaitForPublication MidflightPoolOutage AppliedReceiptFollowsPublication LostAckAndTargetIsolation",
    "core/fleet": "ConcurrentReplayAndStream HookTimeoutReleasesPendingSlot",
    "auth/rebac": "AmbiguousTicketBindingIsDenied TelemetryRequiresFreshManage DesktopHTTPSToCore",
    "ai/router": "EscapedDuplicateProviderKeysNeverDispatchAgain NoSecondaryDispatchAfterPolicyOrSchemaRejection MeteredTraceSurvivesRoutineQueuePressure",
    "telemetry/otel": "ReservedCostAnomalySurvivesPressure AdaptiveSelection",
}
NATIVE = {
    "v2/hcore": "KeepTopAnsweringPicks KeepTopCountriesPicks ShieldHeartbeatReadiness",
    "cmd/fleet-mdm": "PrivateFilesCannotEscapeEnrollment InstallConfinesReplacementAndCleansUp PrivateFilesMissingRootsAndRelativeOutput",
    "v2/config": "DNSShieldAppToResolver ShieldRejectsPartialSettingsAndUnsafeClient",
    "core/multi-protocol": "MixedProtocolControlPlane",
    "core/dns-over-https": "SustainedDispatch",
}
COVERED = set(FEATURES) | {"auth/rebac/contract", "internal/provider", "core/fleet/policy"} | {
    "cmd/" + cmd for cmd in ("mesh", "split-tunnel", "tenant-access", "fleet-mdm", "dns-shield", "hybrid-index")
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def go_results(events, race):
    wanted = {(pkg, "Test" + name) for group in ([FEATURES] if race else [FEATURES, NATIVE])
              for pkg, names in group.items() for name in names.split()}
    allowed = {("core/dns-over-https", "TestSustainedDispatch")} if race else {
        ("v2/hcore", "TestServiceChecksLive")}
    passed, skipped = set(), set()
    for event in events:
        name = event.get("Test")
        pair = event.get("Package", "").removeprefix(MODULE), name
        action = event["Action"]
        require(action not in ("fail", "build-fail"), f"failed Go result {pair}")
        if not name:
            continue  # Packages with no tests emit package-level skip events.
        if action == "skip":
            require(pair in allowed, f"unexpected skipped Go test {pair}")
            skipped.add(pair)
        if action == "pass" and "/" not in name:
            passed.add(pair)
    print(f"Go tests passed {len(passed)}, intentional skips {sorted(skipped)}")
    require(not wanted - passed, f"missing required Go tests {sorted(wanted - passed)}")
    require(len(passed) >= (169 if race else 344), "Go test count fell below the reviewed floor")


def machine_events(lines, dart=False):
    for line in lines:
        if not line.strip():
            continue
        # flutter_tester forwards native stdout between machine events.
        # Only the tool's explicit Shell prefix is non-protocol output.
        if dart and line.startswith("Shell: "):
            continue
        yield json.loads(line)


def flutter_results(events):
    passed = set()
    success = False
    for event in events:
        if isinstance(event, list):
            require(all(item.get("event", "").startswith("test.") for item in event),
                    "unexpected Flutter service event")
            continue
        if event["type"] == "print":
            require("native core not built" not in event["message"], "native mTLS test bypassed")
        if event["type"] == "testDone":
            require(not event.get("skipped"), f"unexpected skipped Flutter test {event['testID']}")
            require(event["result"] == "success", f"failed Flutter test {event['testID']}")
            if not event["hidden"]:
                passed.add(event["testID"])
        if event["type"] == "done":
            success = event["success"]
    print(f"Flutter tests passed {len(passed)}")
    require(success and len(passed) >= 737, "incomplete Flutter results or missing tests")


def patch(base, lang):
    args = ["git", "diff", "--cached", "--no-renames", "--no-ext-diff", "-U0", base, "--"]
    pathspec = "hiddify-core/*.go" if lang == "go" else "lib/*.dart"
    files = subprocess.check_output(args[:2] + ["--name-only", "-z"] + args[2:] + [pathspec])
    changes = {}
    for path in filter(None, files.decode().split("\0")):
        if path.endswith("_test.go"):
            continue
        delta = subprocess.check_output(args + [":(literal)" + path], text=True)
        lines = set()
        for start, count in re.findall(r"(?m)^@@ .*? \+(\d+)(?:,(\d+))? @@", delta):
            lines.update(range(int(start), int(start) + int(count or 1)))
        if lines:
            changes[path] = lines
    return changes


def threshold(hits, total, scope):
    require(total > 0, f"missing coverage for {scope}")
    print(f"{scope}: {hits}/{total} ({100 * hits / total:.2f}%)")
    require(hits * 100 >= total * 85, f"coverage below 85% for {scope}")


def coverage(lines, changes, lang):
    hits = total = 0
    packages, measured, covered = set(), set(), set()
    path = None
    for raw in lines:
        line = raw.strip()
        if lang == "go":
            if line.startswith("mode:"):
                continue
            span, size, count = line.split()
            file, region = span.rsplit(":", 1)
            if not file.startswith(MODULE):
                continue
            file = file.removeprefix(MODULE)
            path = "hiddify-core/" + file
            pkg = file.rsplit("/", 1)[0]
            if pkg in COVERED:
                packages.add(pkg)
                total += int(size)
                if int(count) > 0:
                    hits += int(size)
            if path not in changes:
                continue
            start, end = (int(v.split(".")[0]) for v in region.split(","))
            nums = range(start, end + 1) if int(size) else ()
        else:
            if line.startswith("SF:"):
                file = Path(line[3:])
                path = str(file.relative_to(Path.cwd()) if file.is_absolute() else file)
            if not line.startswith("DA:"):
                continue
            number, count, *_ = line[3:].split(",")
            require(path is not None, "lcov data without source")
            total += 1
            hits += int(count) > 0
            nums = [int(number)]
        for num in nums:
            if num in changes.get(path, ()):
                measured.add((path, num))
                if int(count) > 0:
                    covered.add((path, num))
    if lang == "go":
        require(not COVERED - packages, f"missing feature coverage {sorted(COVERED - packages)}")
        threshold(hits, total, "Go feature statements")
    else:
        require(total > 0 and hits > 0, "empty Flutter coverage")
        print(f"Flutter line coverage {hits}/{total}")
    if measured:
        threshold(len(covered), len(measured), f"{lang} changed lines")
    for file, changed in changes.items():
        if any(path == file for path, _ in measured):
            continue
        source = Path(file).read_text().splitlines()
        code = [source[i-1].strip() for i in changed]
        if any(re.search(r"^func\s|=>|\b(?:return|throw|await|if|for|switch)\b", s)
               for s in code if not s.startswith(("//", "/*", "*"))):
            raise ValueError(f"no executable coverage for changes in {file}")
        print("Review uninstrumented change:", file)


if __name__ == "__main__":
    if sys.argv[1] == "failures":
        with open(sys.argv[2]) as f:
            events = [json.loads(line) for line in f]
        failed = {e.get("Package") for e in events if e["Action"] in ("fail", "build-fail")}
        for e in events:
            if e.get("Package") in failed and "Output" in e:
                print(e["Output"], end="")
        sys.exit(1)
    mode, base, events, *profile = sys.argv[1:]
    with open(events) as f:
        data = machine_events(f, mode == "dart")
        if mode == "dart":
            flutter_results(data)
        else:
            go_results(data, mode == "race")
    if mode != "race":
        with open(profile[0]) as f:
            coverage(f, patch(base, mode), mode)
