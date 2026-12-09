#!/usr/bin/env bash
set -euo pipefail

archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl --fail --location --retry 3 --output "$archive" "$1"
tar -xzf "$archive" -C "$2"
