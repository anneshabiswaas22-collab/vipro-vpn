# Tenant bandwidth and abuse metering

Run `tenant-meter` on a trusted host. A reporter submits cumulative byte
counters from a core dedicated to one tenant, plus its confirmed incident
count and current pool state. An administrator installs signed limits.
Callers can check a proposed byte count over gRPC and follow the durable
history over HTTP. The command is opt-in. It does not intercept packets,
classify traffic or change the VPN service.

## Local example

Start at the repository root on Linux. Use the Go version in `hiddify-core/go.mod`.
This example uses Python with `cryptography` for a disposable offline signer.
The meter never needs the signing private key.

```sh
make core-deps
cd hiddify-core
umask 077
demo=$(mktemp -d)
tags=$(make -s NAIVE=0 print-CLI_TAGS)
go build -mod=readonly -tags "$tags" -ldflags=-checklinkname=0 -o "$demo/vipro-cli" ./cmd/main

python3 - "$demo" <<'PY'
import hashlib, json, pathlib, secrets, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

directory = pathlib.Path(sys.argv[1])
signer = Ed25519PrivateKey.generate()
public = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
account = dict(tenant="demo", policy_public_key=public.hex(), audit_key=secrets.token_hex(32))
for role in ("admin", "reporter", "reader"):
    token = secrets.token_hex(32)
    account[role + "_sha256"] = hashlib.sha256(token.encode()).hexdigest()
    (directory / role).write_text("Authorization: Bearer " + token + "\n")
(directory / "access.json").write_text(json.dumps([account]))
now = time.time_ns() // 1000000
policy = dict(version="internal.core.v1", tenant="demo", revision=1,
              valid_from_ms=now, expires_ms=now+3600000, max_sample_age_ms=60000,
              root="allow", rules=[
                  dict(id="bytes", op="bytes_below", limit=1000),
                  dict(id="abuse", op="abuse_below", limit=2),
                  dict(id="allow", op="all", inputs=["bytes", "abuse"])])
raw = json.dumps(policy).encode()
digest = hashlib.sha256(raw).hexdigest()
signature = signer.sign(b"internal.core.v1/TenantMeter/Policy\n" + digest.encode())
(directory / "policy").write_bytes(raw)
(directory / "signature").write_text(
    "X-Policy-SHA256: " + digest + "\nX-Policy-Signature: " + signature.hex() + "\n")
PY

"$demo/vipro-cli" tenant-meter --state-dir "$demo" &
pid=$!
```

After the command prints its listening address, use the same shell.

```sh
url=http://127.0.0.1:18096/api/v2/vipro_vpn/per-tenant-bandwidth-abuse-metering
curl --disable --noproxy '*' -fsS -H "@$demo/admin" -H "@$demo/signature" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: policy-1' \
  --data-binary "@$demo/policy" "$url/policy"

echo '{"uplinkTotal":"120","downlinkTotal":"380"}' | \
  "$demo/vipro-cli" tenant-meter project --session 1 --observed-at-ms "$(date +%s%3N)" \
  --pool-state READY --abuse-total 0 > "$demo/reading"
curl --disable --noproxy '*' -fsS -H "@$demo/reporter" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: first-sample' --data-binary "@$demo/reading" "$url"
curl --disable --noproxy '*' -fsS -H "@$demo/reader" "$url"
curl --disable --noproxy '*' -fsS -H "@$demo/admin" "$url/audit"
kill "$pid"
wait "$pid"
```

The first event denies access until a fresh reading arrives. The second
records 500 bytes used. The example then permits a 500-byte request and
denies a 501-byte request.

## Trust and inputs

- Use a persistent owner-only directory (0700), a regular `access.json`
  file (0600) and one entry per tenant, up to 256 tenants. The optional
  `reader_sha256` and required `admin_sha256` and `reporter_sha256` are
  SHA-256 digests of independent 64-character lowercase hex bearer tokens.
  Generate a separate random 32-byte audit key for every tenant. Store
  that key and the 32-byte Ed25519 public key as lowercase hex. Keep
  credentials outside the checkout. Restart to reload roles. Retain
  verification and audit keys for the lifetime of a journal.
- Authenticate every call using `Authorization: Bearer <token>`. Use only
  local clients on a trusted host. The listener accepts numeric loopback
  addresses and serves HTTP/1.1 and cleartext HTTP/2. Tenant identity comes
  from the credential. No credentials or identifiers belong in URL queries.
- Admins POST a policy to `/policy` under the base URL above. Sign the
  exact request body as demonstrated, including any whitespace. Each new
  revision must increase. Validity is `[valid_from_ms, expires_ms)`. Sample
  age must be between 1 and 300000 ms. Times are Unix milliseconds.
- A policy has a root and up to 64 uniquely named rules. `bytes_below`
  limits combined lifetime upload and download. `abuse_below` limits
  confirmed incidents. Both have a positive integer `limit`. Combine rules
  with `all` or `any` and two or more distinct input IDs. Cycles, missing or
  unreachable nodes and any grant path missing either cap are rejected.
- Reporters POST readings to the base URL. Required fields are `version`
  (`internal.core.v1`), `session`, `observed_at_ms`, `upload_total`,
  `download_total`, `abuse_total` and `pool_state` (`READY`, `DEGRADED` or
  `OFFLINE`). Use exact unsigned integers for counters. `project` reads
  protobuf JSON from `GetSystemInfo` or `GetSystemInfoStream`. Include both
  totals explicitly, even at zero. Supply the actual sample time and a
  monotonically increasing positive session number. Increment it only
  when the core counters restart. The trusted reporter supplies the
  session's cumulative abuse count. Shared core totals cannot attribute
  traffic to individual tenants.
- Counters must never decrease within a session. Time must strictly advance.
  The first reading of a new session adds its full counts. Further readings
  contribute only their increases. Recording continues during denials.
  Policy changes and core restarts preserve lifetime usage.

## Admission and audit

The unary method `/internal.core.v1.TenantMeter/Check` takes a
`google.protobuf.UInt64Value` (proposed bytes) and returns a
`google.protobuf.BoolValue`. Use bearer authorization metadata. Go callers
can use `meter.Check(ctx, conn, requested)` from `core/per-tenant`.
Deny on any RPC error. Checks are read-only and reserve no capacity.
The calling application must enforce the decision and serialize admissions
if concurrent requests could spend the same remaining quota. Only fresh
readings taken during an active policy with a ready pool can permit traffic.
The check evaluates expiry and freshness on every call.

Both writes require JSON (up to 16 KiB) and one `Idempotency-Key` of
1–128 printable non-space ASCII characters excluding commas. A new event
returns 201 and a receipt URL. Identical retries return the historical event
with 200. Key conflicts and regressing counters return 409. Use the current
check for authorization, since receipt decisions describe past usage.

- `GET` the base URL for current totals, policy revision, decision and head.
- `GET /receipts/{id}` reads one tenant-scoped receipt.
- `GET /events` streams durable `policy_installed` and `usage_recorded`
  events as SSE with event name `com.aether.r28.per_tenant_bandwidth_abuse_metering.v1`.
  Supply `Last-Event-ID` to resume after a tenant-local sequence.
- `GET /audit` requires the admin credential. It replays the tenant journal
  under a lock and verifies every signature, decision, chained HMAC-SHA256,
  receipt reference and separately authenticated head. Startup performs the
  same verification. Integrity failures block checks and writes.

Before treating a missing receipt as a new key, the ledger verifies its
index prefix against keyed digests built from the authenticated journal
(128 KiB per tenant). A mismatch latches denial until repair and restart.
LevelDB retains a record and receipt index for every accepted change. Plan
disk space and replay time accordingly. Protect the state directory and
back up authenticated heads independently to detect rollback of the entire
database to a previously valid copy.

## Verification

```sh
go test -mod=readonly -race ./core/per-tenant
go test -mod=readonly -tags "$tags" -ldflags=-checklinkname=0 -run '^TestMeter' ./cmd
go test -mod=readonly -run '^$' -bench . -benchtime=1000x ./core/per-tenant
```

The cached benchmark uses loopback gRPC. The cold benchmark separately
verifies the digest and signature, compiles the graph and evaluates it in
process. Full database recovery time depends on journal size.
