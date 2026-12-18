"""Exercise the administrator script without using credentials or making network calls."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


class Protection(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads(Path(".github/rulesets/main.json").read_text())
        self.actual = dict(self.spec, id=55)
        self.effective = [dict(r, ruleset_id=55) for r in self.actual["rules"]]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        gh = self.tmp / "gh"
        gh.write_text(r"""#!/bin/bash
set -eu
case "$*" in
  *--method*) touch "$FIXTURE/attempted-write"; exit 2 ;;
  *rulesets\?*) cat "$FIXTURE/list" ;;
  *rulesets/55) cat "$FIXTURE/actual" ;;
  */rules/branches/main*) cat "$FIXTURE/effective" ;;
  *) exit 2 ;;
esac
""")
        gh.chmod(0o700)

    def invoke(self, listed=True):
        others = '[{"name":"Other policy","id":33}]'
        (self.tmp / "list").write_text(others + "\n" + json.dumps([self.actual] if listed else []))
        for key in ("actual", "effective"):
            (self.tmp / key).write_text(json.dumps(getattr(self, key)))
        env = {"PATH": str(self.tmp) + ":" + os.environ["PATH"], "FIXTURE": str(self.tmp)}
        cmd = ["bash", "tool/quality/protect.sh"]
        result = subprocess.run(cmd + (["--apply"] if listed else []), env=env, capture_output=True, text=True)
        self.assertFalse((self.tmp / "attempted-write").exists())
        return result

    def test_all_six_jobs_are_required_from_actions(self):
        source = Path(".github/workflows/ci-standalone-verify.yml").read_text().split("  guide:\n")[0]
        jobs = re.findall(r"^    name: (.+)$", source, re.M)
        rule = next(r for r in self.actual["rules"] if r["type"] == "required_status_checks")
        required = rule["parameters"]["required_status_checks"]
        self.assertEqual(6, len(jobs))
        self.assertCountEqual(jobs, [item["context"] for item in required])
        self.assertEqual({15368}, {item["integration_id"] for item in required})
        self.assertTrue(rule["parameters"]["strict_required_status_checks_policy"])
        self.assertEqual([], self.actual["bypass_actors"])
        self.assertEqual("active", self.actual["enforcement"])
        result = self.invoke()
        self.assertEqual(0, result.returncode, result.stderr)

    def test_missing_unapplied_or_bypassable_rules_fail(self):
        self.assertNotEqual(0, self.invoke(False).returncode)
        complete = self.effective
        self.effective = complete[:-1]
        self.assertNotEqual(0, self.invoke().returncode)
        self.effective = complete
        self.actual["bypass_actors"] = [{"actor_id": 1}]
        self.assertNotEqual(0, self.invoke().returncode)
        self.actual["bypass_actors"] = []
        self.actual["rules"][-1]["parameters"]["required_status_checks"].pop()
        self.assertNotEqual(0, self.invoke().returncode)
