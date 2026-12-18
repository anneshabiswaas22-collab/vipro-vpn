# Managed VPN and router policies

The optional `fleet-mdm` controller publishes signed, per-device policies for
the desktop admin background service. The controller runs unprivileged on
loopback. Your MDM distributes a document and pins its identity, revision and
public key in the privileged service's environment. Devices need neither a
connection to the controller nor its signing key at boot.

**An enrolled service keeps the native kill-switch firewall engaged even
when the VPN stops.** Have local console access and a recovery plan before
enrolling a device. Test the rollout below without enrolling the host first.
Ordinary installations with `VIPRO_FLEET_ID` unset retain their current behavior.

## Local trial

After `make core-deps` at the repository root, run these commands from
`hiddify-core` with Go 1.27.5, Bash, curl and jq. This trial only writes
local files and talks to the controller. It leaves the system firewall alone.

```bash
set -euo pipefail
work=$(mktemp -d)
go build -o "$work/fleet-mdm" ./cmd/fleet-mdm
cd "$work"
./fleet-mdm init -dir private -tenant local -device desktop
./fleet-mdm serve -dir private &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
url=http://127.0.0.1:17908/api/v2/vipro_vpn/fleet-mdm-config-kill-switch

# Keep the token out of curl's command line.
admin() {
  printf 'Authorization: Bearer %s\n' "$(cat private/admin.token)" |
    curl --noproxy '*' -fsS --retry 3 --retry-connrefused -H @- "$@"
}
request='{"version":"internal.core.v1","device_id":"desktop","revision":1,"mode":"vpn","kill_switch":true,"allow_lan":false}'
id=$(admin -H 'Content-Type: application/json' -H 'Idempotency-Key: desktop-1' \
  -d "$request" "$url" | jq -er .id)
admin "$url/$id/events"
admin "$url/$id" | jq '{status, events}'

pin="local/desktop/1/$(cat private/public.key)"
./fleet-mdm fetch -dir private -enrollment "$pin" -out fleet-policy.json
jq 'del(.signature)' fleet-policy.json
kill "$server"
wait "$server"
trap - EXIT
```

The sample finishes as `degraded` because it has no pool heartbeat. The
policy requires a strict VPN tunnel and a firewall with no LAN exception.
Reusing the same key and request returns the original job, including after
a restart. An unexpected signature or revision leaves an existing output intact.

## Operator configuration

Keep the private directory outside the checkout on a local filesystem with
restricted access. The generated `config.json` must be owner-only. It contains
an Ed25519 seed for the tenant and SHA-256 digests of separate admin and
device bearer tokens. Provision each caller only its own token. The local
trial stores both roles together for convenience. Protect the state database
and signing keys together. Back them up with the controller stopped.

- Each element of `tenants` has a unique `id`, `signing_seed` (base64, 32 bytes),
  `admin_sha256` and a list of `devices`. Each device has an `id`,
  `token_sha256`, `router` and `allow_lan`. Both capabilities default to false.
  IDs are 1–64 ASCII letters, digits, underscores, dots or hyphens, starting
  with a letter or digit. Use unique random tokens of 32–128 characters.
- To add a tenant, run `init` in a fresh private directory and append the
  tenant entry to the controller configuration. Use separate device token
  files for each additional device. Restart the controller after edits.
  Rotating a token changes its digest. Rotating a signing seed requires
  a new state database and independent re-enrollment because journal
  authentication also depends on that seed.
- An optional tenant `heartbeat` is the local path to a trusted pool
  readiness source, such as a representative core's
  `data/running<mode>.json` with an RFC 3339 `seen_at`. A heartbeat indicates
  process liveness only. Missing, invalid, future or older-than-30-second
  samples remove the LAN exception at publication and device download.
  A rollout published degraded requires a newer revision to grant LAN access.
  Previously installed offline documents stay in force until the next rollout.
- The controller accepts only numeric loopback addresses. Use a trusted
  local account and keep access to the listening port private. Keep the
  controller off public interfaces. Use your authenticated MDM channel for
  device delivery. No hosted identity, telemetry or external pool is required.

## Enrollment and recovery

1. Use `fetch` with the device credential and an independently provisioned
   pin. Deploy the resulting `fleet-policy.json` into the admin service's
   protected control data directory (Linux default
   `/var/lib/hiddify-admin-bgservice`). Only administrators should be able
   to replace the document or change the service environment.
2. Configure `VIPRO_FLEET_ID` on the installed service as
   `tenant/device/revision/public-key-hex`. Use the exact authorized revision
   and a trusted copy of `public.key`. Set the service's existing tunnel control
   secret during installation. A blank enrollment value is an error.
3. Restart the admin service. It first reasserts the restrictive firewall,
   then verifies credentials, signature and pin before serving RPCs. Check
   `HiddifyCli admin_bgservice killswitch status`. Verify connectivity on a
   test device before distributing widely. A failed firewall operation
   prevents tunnel startup and requires operator attention. Software cannot
   guarantee a block on a host that refuses the firewall operation.
4. Publish a higher revision for changes. Distribute the new document and
   matching pin together and restart the service. A stale document cannot
   satisfy a newer pin. To roll back settings, issue them as a higher revision.

The managed service refuses bridge-only and proxy-only starts. It enforces
strict TUN routing and the native firewall on start, restart and reload.
`router` mode uses the existing [Linux router mode](router-mode.md), including
its root and auto-redirect requirements. An allowed LAN firewall exception
does not force direct LAN routing. The rule retains the native core, tunnel
and link-maintenance exceptions. Manage trusted VPN profiles separately.
This feature does not inspect arbitrary proxy paths or manage mobile OS VPNs.

To unenroll, use administrator access to stop the service, **remove** the
environment variable and move the managed file out of the control directory.
Restart without enrollment and use the normal kill-switch controls. If the
service cannot start, its existing administrator recovery command
`HiddifyCli admin_bgservice killswitch release` removes the leftover firewall.
Releasing it allows traffic outside the tunnel.

## API and recovery semantics

The base path is `/api/v2/vipro_vpn/fleet-mdm-config-kill-switch`. Every
request requires exactly one bearer token. The token determines the tenant
and role. Use the Go SDK in `core/fleet` with `NewClient`, `Submit`, `Job`
and `Fetch`. The shared contract is in `core/fleet/policy`.

| Request | Role | Behavior |
| --- | --- | --- |
| POST base | Tenant admin | A v1 request as above and an `Idempotency-Key` return 202 with a job and Location. A replay returns 200. |
| GET `/{id}` | Same tenant admin | Job status and authenticated transition checksums. |
| GET `/{id}/events` | Same tenant admin | Resumable SSE with event type `com.aether.r28.fleet_mdm_config_kill_switch.v1`. Reconnect after five seconds with the last numeric `Last-Event-ID`. A completed cursor returns 204. |
| GET `/policy` | Device | Latest signed document for this device only. |

Inputs are limited to 4 KiB. The API rejects ambiguous JSON, unrecognized
versions, a disabled kill switch and unauthorized capabilities. A reused key
with different content, a non-increasing published revision or a second
pending rollout for the same device returns 409. Failures include a code,
retryability, fallback indicator and correlation ID.

The bbolt bucket `vipro_vpn_core_f08_state_f08` stores jobs under each tenant.
The scheduler resumes queued or evaluating jobs at startup. The signed result,
final transition and active pointer commit together. A denied or failed hook
preserves the previous policy. A new attempt after a failure uses a new key.
Retain the database for the desired replay period and monitor its disk usage.
If an audit check fails, stop the controller and restore a trusted backup.

## Optional hook ABI

Only the operator can configure a base64 `hook_wasm` on a tenant. Omit it
for the built-in rules. The SDK's `fleet.HookModule` builds a single
`fleet_v1(phase, router, allowLAN) -> i32` function. Validation (0) precedes
publication (1). The hook can deny (0), keep (1) or remove LAN access (2).
A later keep vote cannot reverse a restriction. For example, this expression
removes LAN permission whenever requested.

```go
module, err := fleet.HookModule([]byte{0x41, 2, 0x41, 1, 0x20, 2, 0x1b})
// After checking err, assign module to Tenant.Hook and marshal the config.
```

The v1 envelope admits at most 96 bytes of straight-line i32 expressions
using local.get, constants 0–2, eqz, eq, ne, and, or, xor and select.
It rejects loops, calls, guest memory, tables and imports before execution.
This bounds guest work and stack use independently of timer scheduling.
A disposable wazero interpreter process receives only the module and two
flags over stdin. Its two calls have a 4 ms deadline. The controller allows
250 ms for OS startup, IPC and cleanup. A bad vote, crash or timeout fails
the job. Host scheduling and kernel timing are outside the guest quotas.

## Verification

```bash
go test -race ./core/fleet/... ./cmd/fleet-mdm
go test ./core/fleet -run '^$' -bench ColdIsolate -benchtime=100x
go test ./core/fleet -run '^$' -fuzz FuzzTenantIsolation -fuzztime 10s
go test -tags "$(make -s NAIVE=0 print-TAGS)" -ldflags=-checklinkname=0 ./v2/hcore/adminbgservice
```

The service tests use a simulated firewall and validate a built sing-box
configuration. They do not change host routing or prove packet blocking on
a privileged machine.
