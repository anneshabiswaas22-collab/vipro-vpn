#!/usr/bin/env bash
# Run on an authenticated administrator workstation. Never put an admin token in PR jobs.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
repo=anneshabiswaas22-collab/vipro-vpn
spec=.github/rulesets/main.json
dest="repos/$repo/rulesets"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gh api --paginate "$dest?includes_parents=false&per_page=100" | jq -s . > "$tmp/list"
id=$(jq -er --slurpfile spec "$spec" '[.[][] | select(.name == $spec[0].name)] |
  if length>1 then error("duplicate names") else .[0].id // "absent" end' "$tmp/list")
if [[ $id == absent ]]; then
  if [[ ${1:-} != --apply ]]; then echo "Main verification ruleset is absent" >&2; exit 1; fi
  id=$(gh api --method POST "$dest" --input "$spec" --jq .id)
fi
# Never replace independent rules or silently weaken a stronger existing ruleset.
gh api "$dest/$id" > "$tmp/current"
gh api --paginate "repos/$repo/rules/branches/main?per_page=100" | jq -s 'add' > "$tmp/effective"
python3 - "$spec" "$tmp/current" "$tmp/effective" <<'PY'
import json, sys
from pathlib import Path
spec, actual, effective = (json.loads(Path(path).read_text()) for path in sys.argv[1:])

def check(want, got, label):
    if isinstance(want, dict):
        for key, val in want.items():
            check(val, got[key], label + "." + key)
    elif isinstance(want, list) and want and isinstance(want[0], dict):
        key = "type" if label.endswith(".rules") else "context"
        index = {v[key]: v for v in got}
        for val in want:
            check(val, index[val[key]], label + "." + val[key])
    elif want != got:
        raise SystemExit(f"Ruleset differs at {label}. Inspect it before making any changes.")

check(spec, actual, "main")
active = [r for r in effective if r.get("ruleset_id") == actual["id"]]
check(spec["rules"], active, "effective.rules")
print("Active main rules verified with all required contexts and no bypass actors")
PY
