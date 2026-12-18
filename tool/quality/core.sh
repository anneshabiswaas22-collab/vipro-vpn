#!/usr/bin/env bash
# Same entry points on a developer machine and the Linux runners.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
root=$PWD
mode=${1:?test, race, fuzz, build or security required}
base=${2:?comparison commit required}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd hiddify-core
packages=(./core/... ./auth/... ./ai/... ./internal/... ./telemetry/...)
commands=(./cmd/{dns-shield,fleet-mdm,hybrid-index,tenant-access,mesh,split-tunnel})
case "$mode" in
  test|race)
    flags=(-mod=readonly -count=1 -timeout=5m -json)
    if [[ $mode == test ]]; then
      # masterdnsvpn-go is local-only and has no proxy zip. Mark it as a
      # workspace module for the cache audit. Never change the build graph.
      (
        export GOWORK="$out/go.work"
        go work init . ./hiddify-sing-box/replace/MasterDnsVPN
        go mod verify
      )
      tags=$(make -s NAIVE=0 print-CLI_TAGS)
      test -n "$tags"
      export VIPRO_SHIELD_LOAD=1
      flags+=(-p 2 -tags "$tags" -ldflags=-checklinkname=0 -coverprofile="$out/core.cover" ./...)
      kind=go
    else
      # Keep resource-sensitive tests separate from other package test binaries.
      flags+=(-p 1 -race "${packages[@]}")
      kind=race
    fi
    if ! go test "${flags[@]}" > "$out/tests.jsonl"; then
      python3 "$root/tool/quality/results.py" failures "$out/tests.jsonl"
      exit 1
    fi
    cd "$root"
    python3 tool/quality/results.py "$kind" "$base" "$out/tests.jsonl" "$out/core.cover"
    ;;
  fuzz)
    for target in FuzzTenantIsolation FuzzTelemetryTenant; do
      go test -v -mod=readonly -p 2 -parallel 2 -timeout=3m -run '^$' -fuzz "^${target}$" \
        -fuzztime=30s ./auth/rebac | tee "$out/$target"
      grep -Eq 'execs: [1-9][0-9]* ' "$out/$target"
    done
    ;;
  security)
    go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
    go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0
    govulncheck ./...
    gosec -quiet -severity high -confidence high "${packages[@]}" "${commands[@]}"
    ;;
  build)
    for target in linux darwin; do
      mkdir "$out/$target"
      CGO_ENABLED=0 GOOS="$target" GOARCH=arm64 go build -mod=readonly -o "$out/$target/" \
        ./cmd/{dns-shield,fleet-mdm,hybrid-index,tenant-access}
      for app in dns-shield fleet-mdm hybrid-index tenant-access; do
        test -s "$out/$target/$app"
      done
    done
    go test -mod=readonly -tags with_wireguard -p 1 -run '^$' -count=1 -benchtime=20x \
      -bench '^(BenchmarkMeshControlPlane|BenchmarkCachedGRPC|BenchmarkColdPolicy|BenchmarkColdIsolate|BenchmarkFederation10M|BenchmarkDeepCursor10M|BenchmarkHook)$' \
      ./core/{multi-protocol,per-tenant,fleet,post-quantum} ./telemetry/otel | tee "$out/bench"
    go test -mod=readonly -tags with_wireguard -p 1 -run '^$' -count=1 -benchtime=200x \
      -bench '^BenchmarkPropagation50$' ./core/automated | tee -a "$out/bench"
    python3 "$root/tool/quality/bench.py" "$out/bench"
    ;;
  *) echo "unknown verification mode: $mode" >&2; exit 2 ;;
esac
