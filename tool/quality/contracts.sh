#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
base=${1:?comparison revision required}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for tree in "$base" "$(git write-tree)"; do
  # Only repository-owned schemas belong to this protobuf module.
  mkdir -p "$work/$tree"
  git archive "$tree" -- 'hiddify-core/v2/*.proto' 'hiddify-core/extension/*.proto' | tar -x -C "$work/$tree"
done
buf breaking "$work/$(git write-tree)/hiddify-core" --against "$work/$base/hiddify-core"
