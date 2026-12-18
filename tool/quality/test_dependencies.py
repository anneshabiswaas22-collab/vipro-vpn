"""An unavailable advisory service or incomplete diff must never signal success."""
from pathlib import Path
import unittest

import dependencies


class DependencyGate(unittest.TestCase):
    def test_new_vulnerable_version_is_not_a_baseline_finding(self):
        old = ("go.mod", "Go", "example.com/sample", "1.0.0", "TEST-1")
        changed = (*old[:3], "1.1.0", "TEST-1")
        dependencies.compare({old}, set())
        dependencies.compare({old}, {old})
        with self.assertRaisesRegex(ValueError, "must be fixed"):
            dependencies.compare({old}, {changed})
        with self.assertRaisesRegex(ValueError, "must be fixed"):
            dependencies.compare(set(), {old})

    def test_incomplete_or_unavailable_scan(self):
        item = {"package": {"name": "sample", "ecosystem": "Pub", "version": "1.2.0"}}
        data = {"results": [{"source": {"path": "pubspec.lock"}, "packages": [item]}]}
        root = Path.cwd()
        expected = {"pubspec.lock"}
        self.assertEqual(set(), dependencies.inventory(data, 0, root, expected))
        for status in (1, 127, 128, 129, 130):
            with self.assertRaises(ValueError):
                dependencies.inventory(data, status, root, expected)
        with self.assertRaisesRegex(ValueError, "Missing dependency"):
            dependencies.inventory(data, 0, root, expected | {"go.mod"})
        item["vulnerabilities"] = [{"id": "TEST-2"}]
        hit = ("pubspec.lock", "Pub", "sample", "1.2.0", "TEST-2")
        self.assertEqual({hit}, dependencies.inventory(data, 1, root, expected))
        self.assertEqual({hit}, dependencies.inventory(data, 0, root, expected))
