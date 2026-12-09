#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
if [[ -n "$(git ls-files -- ':(glob)**/.gitmodules')" ]] ||
   git ls-files --stage | awk '$1 == "160000" { bad=1 } END { exit !bad }'; then
    echo 'Unexpected submodule metadata or gitlink' >&2
    exit 1
fi
if [[ -n "$(find . -mindepth 2 -name .git -print -quit)" ]]; then
    echo 'Unexpected nested Git checkout' >&2
    exit 1
fi

reject_tracked_text() {
    local pattern=$1 status
    if git grep -IlE "$pattern" --; then
        return 1
    else
        status=$?
        [[ "$status" == 1 ]]
    fi
}

reject_tracked_text '^version https://git-lfs.github.com/spec/v1$'
# Match absolute filesystem paths without treating registry URLs as local paths.
reject_tracked_text '(^|[[:space:][:punct:]])/(tmp|workspace)/'
git lfs fsck
test -s hiddify-core/go.mod
test -s hiddify-core/cmd/launcher/main.c
test -s hiddify-core/v2/hcore/hcore.proto
test -s test.configs/free_configs
for entry in third_party/flutter_animate third_party/launch_at_startup; do
    test -s "$entry/pubspec.yaml"
    test -s "$entry/LICENSE"
done
for entry in lib android ios macos windows linux web .github/workflows; do
    test -d "$entry"
done
test -s Makefile
test -s LICENSE.md
