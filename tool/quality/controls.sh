#!/usr/bin/env bash
set -euo pipefail
base=${1:?comparison revision required}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git diff --cached --check "$base"
# Use the base policy for PR enforcement, including PRs that edit the policy itself.
if [[ -n $(git ls-tree "$base" -- tool/quality/policy.py) ]]; then
  git show "$base:tool/quality/policy.py" > "$tmp/check.py"
elif [[ $base == ec81896b10dd7a7806bec05eb16389cb1d217e1c ]]; then
  cp tool/quality/policy.py "$tmp/check.py"
else
  echo "Missing base policy for $base" >&2
  exit 1
fi
python3 -I "$tmp/check.py" "$base"
unset GH_TOKEN
git diff --cached --name-only --diff-filter=ACMR -z "$base" -- '*.go' > "$tmp/go"
xargs -0 -r gofmt -l < "$tmp/go" > "$tmp/unformatted"
if [[ -s "$tmp/unformatted" ]]; then
  cat "$tmp/unformatted"
  exit 1
fi
git diff --cached --name-only --diff-filter=ACMR -z "$base" -- '*.py' > "$tmp/python"
xargs -0 -r python3 -m py_compile < "$tmp/python"
python3 -m unittest discover -s tool/quality -p 'test_*.py'
bash tool/verify_standalone.sh
actionlint
shellcheck tool/quality/*.sh
bash tool/quality/contracts.sh "$base"
