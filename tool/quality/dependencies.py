"""Compare independent OSV inventories from two Git trees, without a GitHub graph."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

REQUIRED = {"hiddify-core/go.mod", "pubspec.lock", "hiddify-core/package-lock.json"}
LOCKS = {"go.mod", "pubspec.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
         "Cargo.lock", "Gemfile.lock", "requirements.txt", "poetry.lock", "uv.lock",
         "pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile"}


def inventory(payload, code, root, expected):
    # 1 means the scanner found advisories. Errors (including 127-130) are fatal.
    if code not in (0, 1):
        raise ValueError(f"OSV-Scanner failed with exit code {code}")
    found, sources = set(), {}
    for group in payload["results"]:
        filename = (root / group["source"]["path"]).resolve().relative_to(root).as_posix()
        for row in group["packages"]:
            pkg = row["package"]
            if not pkg["name"] or not (pkg["version"] or pkg.get("commit")):
                if row.get("vulnerabilities"):
                    raise ValueError("Incomplete coordinate for security finding")
                continue
            sources[filename] = sources.get(filename, 0) + 1
            for issue in row.get("vulnerabilities", []):
                found.add((filename, pkg["ecosystem"], pkg["name"], pkg["version"] or pkg["commit"], issue["id"]))
    missing = expected - sources.keys()
    if missing or not sources:
        raise ValueError(f"Missing dependency inventory for {sorted(missing)}")
    if code == 1 and not found:
        raise ValueError("OSV reported findings but returned no advisory data")
    print(f"OSV scanned {sum(sources.values())} package records in {len(sources)} manifests, "
          f"{len(found)} advisory matches")
    return found


def scan(tree):
    # Only extract manifests. A PR cannot supply OSV exceptions, executable files or symlinks.
    entries = subprocess.check_output(["git", "ls-tree", "-rz", tree]).split(b"\0")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        expected = set()
        for entry in filter(None, entries):
            meta, path = entry.decode().split("\t", 1)
            if Path(path).name not in LOCKS:
                continue
            mode, kind, sha = meta.split()
            if kind != "blob" or mode not in ("100644", "100755") or not (root / path).resolve().is_relative_to(root):
                raise ValueError("Invalid dependency manifest")
            expected.add(path)
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(subprocess.check_output(["git", "cat-file", "blob", sha]))
        if REQUIRED - expected:
            raise ValueError(f"Required lockfiles removed: {sorted(REQUIRED - expected)}")
        # Compare all package advisories, regardless of reachability. Only manifests
        # exist here. The security job runs mandatory govulncheck on the real source.
        cmd = ["osv-scanner", "scan", "source", "--recursive", "--all-packages", "--format=json",
               "--no-call-analysis=go", "--output-file=report.json", "."]
        proc = subprocess.run(cmd, cwd=root, timeout=220)
        report = root / "report.json"
        if not report.is_file():
            raise ValueError(f"OSV produced no report, exit code {proc.returncode}")
        return inventory(json.loads(report.read_text()), proc.returncode, root, expected)


def compare(base, head):
    added = head - base
    print(f"Removed {len(base - head)} advisory matches, introduced {len(added)}")
    for item in sorted(head & base):
        print("Existing advisory match:", json.dumps(item))
    if added:
        for item in sorted(added):
            print("New vulnerable dependency:", json.dumps(item))
        raise ValueError("New vulnerable dependencies must be fixed")


if __name__ == "__main__":
    compare(scan(sys.argv[1]), scan(subprocess.check_output(["git", "write-tree"], text=True).strip()))
