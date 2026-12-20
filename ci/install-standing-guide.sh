#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-anneshabiswaas22-collab/vipro-vpn}"
ISSUE_NUMBER="${2:-18}"
GUIDE_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/standing-guide-issue.md"

echo "Posting standing verification guide update comment on ${REPO}#${ISSUE_NUMBER}..."
gh issue comment "${ISSUE_NUMBER}" --repo "${REPO}" --body-file "${GUIDE_FILE}"
echo "Standing guide comment posted."
