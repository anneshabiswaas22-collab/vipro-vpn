"""Mirror the core's protobuf sources used by Android's Wire plugin."""

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "hiddify-core"
ANDROID = ROOT / "android/app/src/main/protos"


def read_protos(base):
    files = {}

    def visit(directory):
        for path in directory.iterdir():
            if path.is_symlink():
                raise ValueError(f"Refusing symlink {path.relative_to(ROOT)}")
            if path.is_dir():
                visit(path)
            elif path.suffix == ".proto":
                if not path.is_file() or (base == ANDROID and path.stat().st_nlink > 1):
                    raise ValueError(f"Unsafe proto file {path.relative_to(ROOT)}")
                files[path.relative_to(base)] = path.read_bytes()

    # Android also owns independent schemas, e.g. tombstone, outside these trees.
    for name in ("v2", "extension"):
        directory = base / name
        if directory.resolve() != directory:
            raise ValueError(f"Refusing symlink in {directory.relative_to(ROOT)}")
        count = len(files)
        if directory.exists():
            visit(directory)
        if base == CORE and len(files) == count:
            raise ValueError(f"No source protos in {directory.relative_to(ROOT)}")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report drift without writing files")
    args = parser.parse_args()

    # Validate both complete trees before changing any file.
    source = read_protos(CORE)
    mirror = read_protos(ANDROID)
    drift = False
    for name in sorted(source.keys() | mirror.keys()):
        if source.get(name) == mirror.get(name):
            continue
        drift = True
        target = ANDROID / name
        relative = target.relative_to(ROOT)
        if name not in source:
            print(f"stale {relative}")
            if not args.check:
                target.unlink()
        else:
            reason = "missing" if name not in mirror else "changed"
            print(f"{reason} {relative}")
            if not args.check:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source[name])

    if drift and args.check:
        sys.exit("Run 'make generate_kotlin_protos' to sync the Android schemas.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(str(error))
