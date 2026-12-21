#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-anneshabiswaas22-collab/vipro-vpn}"
RULES_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/main-rules.json"

echo "Applying GitHub main branch ruleset to ${REPO}..."
gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/rulesets" \
  --input "${RULES_FILE}"
echo "Ruleset applied successfully to ${REPO}."
