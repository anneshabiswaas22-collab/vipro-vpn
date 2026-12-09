"""Restore the pinned Go local replacements into ignored build directories."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "hiddify-core"


def run(*command, cwd=None):
    subprocess.run(command, cwd=cwd, check=True)


def restore(dependency):
    path, url, commit = dependency
    destination = CORE / path
    stamp = destination / ".vipro-source-commit"
    if stamp.is_file() and stamp.read_text().strip() == commit:
        return
    if destination.exists() and any(destination.iterdir()):
        raise RuntimeError(f"{destination} already exists with different or unverified contents")

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".dependency-", dir=destination.parent) as directory:
        staging = Path(directory)
        repository = staging / "repository"
        source = staging / "source"
        source.mkdir()
        run("git", "init", "--quiet", str(repository))
        run("git", "fetch", "--quiet", "--depth=1", url, commit, cwd=repository)
        archive = staging / "source.tar"
        run("git", "archive", "--format=tar", f"--output={archive}", commit, cwd=repository)
        run("tar", "-xf", str(archive), "-C", str(source))
        (source / ".vipro-source-commit").write_text(commit + "\n")
        if destination.is_dir():
            destination.rmdir()
        shutil.move(source, destination)
        print(f"Resolved {path} at {commit[:12]}", flush=True)


def main():
    lock = ROOT / "tool/core-dependencies.lock"
    dependencies = [line.split() for line in lock.read_text().splitlines() if line and not line.startswith("#")]
    for dependency in dependencies:
        if "/" not in dependency[0]:
            restore(dependency)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(restore, (dependency for dependency in dependencies if "/" in dependency[0])))


if __name__ == "__main__":
    main()
