"""Positive and mutation tests for the merge controls, using real repository files."""
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

import bench
import policy
import results


class Policy(unittest.TestCase):
    def test_removing_tests_and_suppressing_results(self):
        self.assertTrue(policy.inspect("test/feature_test.dart", "", True))
        self.assertTrue(policy.inspect("hiddify-core/x/a_test.go", "", True))
        self.assertTrue(policy.inspect(".github/workflows/check.yml", "+continue-on-error: true"))
        self.assertTrue(policy.inspect(".github/workflows/check.yml", "+run: cmd || true"))
        self.assertFalse(policy.inspect("lib/example.dart", "+return state.active;"))

    def test_reject_disabled_tests_and_placeholder(self):
        for path, line in [
            ("lib/example.dart", "throw Unimplemented" + "Error();"),
            ("test/r_test.dart", "expect(true," + " isTrue);"),
            ("test/r_test.dart", "}, skip" + ": true);"),
            ("hiddify-core/f_test.go", "t." + 'Skip("later")'),
            ("tool/test_m.py", "@unittest." + "skip('later')"),
        ]:
            with self.subTest(line=line):
                self.assertTrue(policy.inspect(path, "+" + line))

    def test_template_requires_actual_evidence_and_all_checkboxes(self):
        template = Path(".github/pull_request_template.md").read_text()
        self.assertTrue(policy.evidence(template, template))
        body = re.sub(r"<!--.*?-->", "", template, flags=re.S).replace("[ ]", "[x]")
        self.assertTrue(policy.evidence(body, template))
        body = body.replace("## Issue and outcome", "## Issue and outcome\n#18 enforce review policy")
        body = body.replace("| | | | |", "| Regressions | disabled test | fail | rejected |")
        body = body.replace("## Verification", "## Verification\n\x60python3 -m unittest\x60 passed 12 tests")
        body = body.replace("## Risks and rollback", "## Risks and rollback\nRevert and verify the previous checks")
        self.assertEqual([], policy.evidence(body, template))
        self.assertTrue(policy.evidence(body.replace("[x]", "[ ]", 1), template))
        self.assertTrue(policy.evidence(body.replace("rejected", " "), template))

    def test_approval_requires_current_independent_write_access(self):
        pr = {"number": 9, "head": {"sha": "current"}, "user": {"login": "author"}}
        vote = {"state": "APPROVED", "user": {"login": "reviewer"}, "commit_id": "current"}
        for votes, level, allowed in [
            ([vote], "write", True),
            ([vote], "read", False),
            ([dict(vote, user=pr["user"])], "write", False),
            ([dict(vote, commit_id="stale")], "admin", False),
            ([vote, dict(vote, state="DISMISSED")], "admin", False),
            ([vote, dict(vote, state="CHANGES_REQUESTED")], "maintain", False),
        ]:
            pages = json.dumps([[item] for item in votes])
            with patch.object(subprocess, "check_output", side_effect=[pages, level]):
                self.assertEqual(allowed, policy.owner_review(pr, "example/repo"))

    def test_job_gate_executes_the_actual_inline_program(self):
        source = Path(".github/workflows/ci-standalone-verify.yml").read_text()
        body = source.split("python3 - <<'PY'\n")[1].split("\n          PY")[0]
        code = "\n".join(line[10:] for line in body.splitlines())
        required = ("controls", "structure-and-go", "security", "compatibility", "flutter")
        for state in ("success", "failure", "skipped", "cancelled", "missing"):
            jobs = {name: {"result": "success"} for name in required}
            if state == "missing":
                del jobs["security"]
            else:
                jobs["security"]["result"] = state
            run = subprocess.run([sys.executable, "-I", "-c", code], env={"RESULTS": json.dumps(jobs)},
                                 capture_output=True, text=True)
            self.assertEqual(state == "success", run.returncode == 0, run.stderr)


class Results(unittest.TestCase):
    def test_missing_regression_despite_high_count(self):
        events = [{"Action": "pass", "Package": results.MODULE + "core/fleet", "Test": f"Test{i}"}
                  for i in range(300)]
        with self.assertRaisesRegex(ValueError, "missing required"):
            results.go_results(events, False)

    def test_count_drops_even_with_all_named_regressions(self):
        for race, floor in [(False, 344), (True, 169)]:
            groups = [results.FEATURES] if race else [results.FEATURES, results.NATIVE]
            events = [{"Action": "pass", "Package": results.MODULE + pkg, "Test": "Test" + name}
                      for group in groups for pkg, names in group.items() for name in names.split()]
            events.extend({"Action": "pass", "Package": "rest", "Test": f"Test{i}"}
                          for i in range(floor - len(events)))
            results.go_results(events, race)
            with self.assertRaisesRegex(ValueError, "test count"):
                results.go_results(events[:-1] + [events[0]], race)

    def test_go_unexpected_skip(self):
        with self.assertRaisesRegex(ValueError, "unexpected skipped"):
            results.go_results([{"Action": "skip", "Test": "TestNew", "Package": "app"}], True)

    def test_only_native_shell_lines_may_be_interleaved(self):
        end = {"type": "done", "success": True}
        stream = ["Shell: H CORE grpcServer started", json.dumps(end)]
        self.assertEqual([end], list(results.machine_events(stream, True)))
        with self.assertRaises(json.JSONDecodeError):
            list(results.machine_events(["{malformed"], True))
        with self.assertRaises(json.JSONDecodeError):
            list(results.machine_events(stream))

    def test_flutter_failure_and_silent_native_return(self):
        complete = [{"type": "testDone", "testID": i, "result": "success", "hidden": False}
                    for i in range(737)] + [{"type": "done", "success": True}]
        results.flutter_results(complete)
        for bad in [complete[1:], complete[:-1], [dict(complete[0], skipped=True)] + complete[1:],
                    [dict(complete[0], result="failure")] + complete[1:],
                    [{"type": "print", "message": "skip library (native core not built)"}] + complete]:
            with self.assertRaises(ValueError):
                results.flutter_results(bad)

    def test_good_overall_coverage_cannot_hide_uncovered_patch(self):
        data = ["SF:lib/test.dart"] + [f"DA:{i},1" for i in range(1, 100)] + ["DA:100,0"]
        results.coverage(data, {"lib/test.dart": {1, 2}}, "dart")
        with self.assertRaisesRegex(ValueError, "below 85%"):
            results.coverage(data, {"lib/test.dart": {100}}, "dart")
        with self.assertRaisesRegex(ValueError, "empty Flutter"):
            results.coverage([], {}, "dart")

    def test_coverage_boundary_and_missing_package(self):
        results.threshold(85, 100, "statements")
        with self.assertRaises(ValueError):
            results.threshold(8499, 10000, "statements")
        with self.assertRaisesRegex(ValueError, "missing feature"):
            results.coverage(["mode: set"], {}, "go")

    def test_missing_slow_or_invalid_metrics(self):
        lines = [f"Benchmark{k}-2 20 {limit / 2} {unit}" for k, (unit, limit) in bench.BUDGETS.items()]
        propagation = list(bench.BUDGETS).index("Propagation50")
        lines[propagation] = "BenchmarkPropagation50-2 200 10 ms/p95 12 ms/first20-p95"
        bench.verify("\n".join(lines))
        for case in ["200 10 ms/p95 54.92 ms/first20-p95", "200 54.92 ms/p95 10 ms/first20-p95",
                     "20 10 ms/p95 12 ms/first20-p95", "200 10 ms/p95"]:
            copy = lines.copy()
            copy[propagation] = "BenchmarkPropagation50-2 " + case
            with self.assertRaises(ValueError):
                bench.verify("\n".join(copy))
        for invalid in ["", "BenchmarkMeshControlPlane-2 20 180 ms/p95",
                        "BenchmarkMeshControlPlane-2 20 NaN ms/p95",
                        "BenchmarkMeshControlPlane-2 1 10 ms/p95"]:
            with self.assertRaises(ValueError):
                bench.verify("\n".join([invalid] + lines[1:]))
