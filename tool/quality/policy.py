"""Inspect the indexed PR tree. Do not import or execute contributor code here."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

GUIDE = "https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18"
PROTECTED = (".github/", "tool/quality/", "tool/verify_", "tool/resolve_core_",
             "tool/sync_android_", "tool/test_sync_", "Makefile", "hiddify-core/Makefile",
             "analysis_options.yaml", "dart_test.yaml", "build.yaml", "AGENTS.md",
             "CONTRIBUTING.md", "docs/verification.md", "docs/quality-controls.md",
             "hiddify-core/AGENTS.md")
SOURCE = (".go", ".dart", ".kt", ".swift", ".java", ".py", ".sh", ".cc", ".cpp", ".c")
DISABLE = re.compile(
    r"\.(?:Skip|Skipf|SkipNow)\s*\(|\bskip\s*:\s*(?!false\b)\S|@(?:Skip|Ignore|Disabled)\b"
    r"|(?:^|\s)(?:x(?:test|it|describe)|pytest\.skip)\s*\(|//\s*(?:ignore(?:_for_file)?:|nolint|#nosec)"
    r"|(?:^|\s)#\s*(?:nosec|noqa|type:\s*ignore|pragma:\s*no cover)|//\s*coverage:ignore"
    r"|\b(?:assert|expect)\s*\(\s*(?:true|True)\s*(?:\)|,\s*(?:isTrue|true)\s*\))"
    r"|\brequire\.True\(\s*\w+,\s*true\s*\)|\b(?:test|describe|it)\.(?:only|skip)\("
    r"|@unittest\.skip|@pytest\.mark\.(?:skip|xfail)"
)
STUB = re.compile(r'(?:^|//|#|/\*)\s*(?:TODO|FIXME)\b|\b(?:NotImplementedError|UnimplementedError)\s*\('
                  r'|(?:panic|throw|errors\.New|UnsupportedError)\s*\(?\s*["\x27](?:todo|stub|not implemented)\b', re.I)
SUPPRESS = re.compile(r"continue-on-error:\s*(?!false\s*$)\S|\|\|\s*(?:true|:)\s*$"
                      r"|--no-fatal-warnings|\bset \+e\b|\bpermissions:\s*write-all")


def git(*args):
    return subprocess.check_output(["git", *args]).decode()


def is_test(path):
    name = Path(path).name
    return (path.startswith(("test/", "integration_test/")) or name.startswith("test_")
            or name.endswith(("_test.go", "_test.dart", "Test.kt", "Tests.swift", "Test.java", "_test.py")))


def evidence(body, template):
    clean = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    result = []
    sections = re.split(r"(?m)^## (.+)$", clean)
    parts = dict(zip(sections[1::2], sections[2::2]))
    for title in re.findall(r"(?m)^## (.+)$", template):
        if len(parts.get(title, "").strip()) < 20:
            result.append(f"Missing evidence under {title}")
    if not re.search(r"#\d+\b|/issues/\d+", parts.get("Issue and outcome", "")):
        result.append("Link the issue in Issue and outcome")
    rows = [x.strip(" |").split("|") for x in parts.get("Acceptance evidence", "").splitlines()
            if x.strip().startswith("|")]
    if not any(len(row) == 4 and all(c.strip() and c.strip().lower() not in
               {"todo", "tbd", "n/a", "-", "pending"} for c in row) for row in rows[2:]):
        result.append("Provide an acceptance row with the expected and actual result")
    run = parts.get("Verification", "")
    if not (re.search(r"\x60[^\x60\n]{4,}\x60", run) and re.search(r"\d", run)
            and re.search(r"pass(?:ed)?|fail(?:ed)?|exit|success|green", run, re.I)):
        result.append("Provide a command in backticks, a measured count and the actual result")
    lines = parts.get("Mandatory checklist", "").replace("[X]", "[x]").splitlines()
    checks = re.findall(r"(?m)^- \[ \] .+$", template)
    if len(checks) < 6 or any(c.replace("[ ]", "[x]") not in lines for c in checks):
        result.append("Complete the original mandatory checklist")
    return result


def inspect(path, patch, deleted=False):
    errors = []
    if deleted and (is_test(path) or path.startswith(PROTECTED)):
        errors.append("deleting tests or verification controls requires a migration that preserves them")
    for line in patch.splitlines():
        if not line.startswith("+") or line.startswith("+++ "):
            continue
        code = line[1:].strip()
        if path.endswith(SOURCE):
            if DISABLE.search(code):
                errors.append("disabled check, suppressed error or tautological assertion")
            if not is_test(path) and STUB.search(code):
                errors.append("unfinished implementation")
        if path.startswith(".github/") and path.endswith((".yml", ".yaml")) and SUPPRESS.search(code):
            errors.append("workflow suppresses errors or grants broad write permissions")
    return [f"{path}: {msg}" for msg in sorted(set(errors))]


def owner_review(pr, repo):
    # Consult GitHub, never a label or an approval string supplied by the PR.
    path = f"repos/{repo}/pulls/{int(pr['number'])}/reviews?per_page=100"
    pages = json.loads(subprocess.check_output(["gh", "api", "--paginate", "--slurp", path]))
    latest = {}
    for page in pages:
        for vote in page:
            if vote["state"] in ("APPROVED", "DISMISSED", "CHANGES_REQUESTED"):
                latest[vote["user"]["login"]] = vote
    for reviewer, vote in latest.items():
        if (reviewer == pr["user"]["login"] or vote["state"] != "APPROVED"
                or vote["commit_id"] != pr["head"]["sha"]):
            continue
        if not re.fullmatch(r"[a-zA-Z0-9-]+", reviewer):
            continue
        level = subprocess.check_output(
            ["gh", "api", f"repos/{repo}/collaborators/{reviewer}/permission", "--jq", ".permission"],
            text=True).strip()
        if level in ("admin", "write", "maintain"):
            return True
    return False


def main(base):
    base = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip()
    pr = None
    if os.getenv("GITHUB_EVENT_NAME") == "pull_request":
        pr = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["pull_request"]
        if pr["base"]["sha"] != base:
            raise SystemExit("Incorrect comparison revision")
    errors = []
    critical = []
    production = False
    tested = False
    names = git("diff", "--cached", "--no-renames", "--name-only", "-z", base).split("\0")
    for name in filter(None, names):
        if "\n" in name or "\r" in name:
            errors.append("Unexpected newline in filename")
            continue
        path = ":(literal)" + name
        patch = git("diff", "--no-ext-diff", "--no-textconv", "--cached", "--no-renames",
                    "--unified=0", base, "--", path)
        deleted = "\ndeleted file mode " in patch
        errors.extend(inspect(name, patch, deleted))
        if name.startswith(PROTECTED) or (is_test(name) and git("ls-tree", base, "--", path)):
            critical.append(name)
        if not deleted and is_test(name) and name.endswith(SOURCE):
            additions = [s[1:].strip() for s in patch.splitlines() if s.startswith("+")
                         and not s.startswith("+++ ")]
            if any(s and not s.startswith(("//", "#", "/*", "*")) for s in additions):
                tested = True
        if not is_test(name) and name.endswith(SOURCE) and name.startswith(
                ("lib/", "hiddify-core/", "android/", "ios/", "macos/", "windows/", "linux/")):
            production = True
    if production and not tested:
        errors.append("Production code changed without an executable test change")
    for path in ("CONTRIBUTING.md", "AGENTS.md", "hiddify-core/AGENTS.md"):
        doc = git("show", ":" + path)
        if "docs/verification.md" not in doc or GUIDE not in doc:
            errors.append(f"{path} must reference the canonical guide and issue")
    if pr:
        template = ".github/pull_request_template.md"
        trusted = bool(git("ls-tree", base, "--", "tool/quality/policy.py"))
        original = git("show", (base if trusted else "") + ":" + template)
        errors.extend(evidence(pr["body"] or "", original))
        if critical and trusted and not owner_review(pr, os.environ["GITHUB_REPOSITORY"]):
            errors.append("Existing tests or controls changed. An independent maintainer must approve "
                          "the current head and re-trigger review by editing the PR description.")
    if errors:
        raise SystemExit("\n".join(errors))
    print("Indexed changes verified. Protected paths:", len(critical))


if __name__ == "__main__":
    main(sys.argv[1])
