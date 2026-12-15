"""Exercise the Android protocol mirror in an isolated checkout."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class AndroidProtoSyncTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.script = self.root / "tool/sync_android_protos.py"
        self.script.parent.mkdir()
        shutil.copyfile(Path(__file__).with_name(self.script.name), self.script)
        self.core = self.root / "hiddify-core"
        self.android = self.root / "android/app/src/main/protos"
        for tree in (self.core, self.android):
            self.write(tree / "v2/hcore/core.proto", b"message Core {}\n")
            self.write(tree / "extension/ext.proto", b"message Extension {}\n")

    @staticmethod
    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def invoke(self, *args, success=True):
        result = subprocess.run(
            [sys.executable, str(self.script), *args], cwd=self.script.parent,
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def snapshot(self):
        return {p.relative_to(self.root): p.read_bytes()
                for p in self.root.rglob("*") if p.is_file()}

    def test_detect_and_repair_drift(self):
        self.write(self.android / "tombstone/tombstone.proto", b"Android only")
        self.write(self.android / "v2/hcore/notes.txt", b"keep")
        self.write(self.core / "extension/notes.txt", b"do not mirror")
        self.invoke("--check")
        expected = self.snapshot()
        for path, data in (
            ("v2/hcore/core.proto", b"message Old {}\n"),
            ("extension/ext.proto", None),
            ("v2/old/stale.proto", b"message Stale {}\n"),
        ):
            with self.subTest(path=path):
                if data is None:
                    (self.android / path).unlink()
                else:
                    self.write(self.android / path, data)
                before = self.snapshot()
                output = self.invoke("--check", success=False)
                self.assertIn(Path(path).name, output)
                self.assertEqual(before, self.snapshot())
                self.invoke()
                self.invoke("--check")
                self.invoke()
                self.assertEqual(expected, self.snapshot())

    def assert_rejected_without_changes(self):
        self.write(self.android / "v2/stale.proto", b"keep on error")
        before = self.snapshot()
        self.invoke("--check", success=False)
        self.invoke(success=False)
        self.assertEqual(before, self.snapshot())

    def test_empty_or_missing_source_preserves_android(self):
        extension = self.core / "extension"
        (extension / "ext.proto").unlink()
        self.assert_rejected_without_changes()
        extension.rmdir()
        self.assert_rejected_without_changes()

    def test_reject_symlink_escape(self):
        outside = self.root / "outside"
        self.write(outside / "core.proto", b"do not overwrite")
        self.write(self.core / "v2/new/core.proto", b"message New {}\n")
        for folder in (self.android / "v2/new", self.core / "extension/link"):
            with self.subTest(link=folder):
                try:
                    folder.symlink_to(outside, target_is_directory=True)
                except (NotImplementedError, OSError) as exc:
                    self.skipTest(f"Cannot create directory symlinks on this host: {exc}")
                self.assert_rejected_without_changes()
                self.assertTrue(folder.is_symlink())
                folder.unlink()


if __name__ == "__main__":
    unittest.main()
