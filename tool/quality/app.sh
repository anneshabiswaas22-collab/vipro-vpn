#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
base=${1:?comparison commit required}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
git diff --cached --name-only --diff-filter=ACMR -z "$base" -- '*.dart' > "$out/dart"
xargs -0 -r dart format --output=none --set-exit-if-changed -- < "$out/dart"
git diff --exit-code -- pubspec.lock
flutter analyze --no-pub --no-fatal-infos
# Without this library the native mTLS test can return without making an RPC.
make build-core-local
test -s hiddify-core/bin/lib/hiddify-core.so
test -x hiddify-core/bin/HiddifyCli
hiddify-core/bin/HiddifyCli version
cp hiddify-core/bin/lib/hiddify-core.so hiddify-core/hiddify-core.so
(cd hiddify-core && go build -mod=readonly -o "$out/tenant-access" ./cmd/tenant-access)
dart run tool/verify_tenant_access.dart "$out/tenant-access" --load
rm -f coverage/lcov.info
if ! flutter test --no-pub --machine --coverage --concurrency=2 > "$out/flutter.jsonl"; then
  grep -E '"type":"(error|print)"' "$out/flutter.jsonl" | tail -80
  exit 1
fi
python3 tool/quality/results.py dart "$base" "$out/flutter.jsonl" coverage/lcov.info
