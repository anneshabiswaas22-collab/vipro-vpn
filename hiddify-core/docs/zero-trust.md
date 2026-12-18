# Local split-tunnel policy compiler

`cmd/split-tunnel` validates IP routing policies, stores checksummed jobs per tenant and streams their progress. It runs only when started explicitly. Compiling a policy leaves the active VPN, Flutter client, network interfaces and host routes unchanged.

## Start on a trusted local host

On a POSIX machine with Go 1.27.5 and Python 3, run these commands from the repository root. Use an unprivileged account.

```sh
make core-deps
cd hiddify-core
go build -mod=readonly -o bin/split-tunnel ./cmd/split-tunnel
umask 077
demo=$(mktemp -d)
python3 - "$demo" <<'PY'
import hashlib, json, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
roles = {}
for role in ("writer", "reader"):
    token = secrets.token_hex(32)
    roles[role + "_sha256"] = hashlib.sha256(token.encode()).hexdigest()
    (root / (role + ".headers")).write_text("Authorization: Bearer " + token + "\n")
(root / "access.json").write_text(json.dumps({"demo": roles}))
PY
bin/split-tunnel -dir "$demo" -http 127.0.0.1:18092 -grpc 127.0.0.1:18093 &
pid=$!
```

The example creates separate private header files for each client. Keep those files out of source control and distribute each token only to its intended holder. For repeated use, keep client credentials separate from the server's persistent directory.

## Submit a policy and read the result

After the listening message appears, run the following in the same shell. This example starts without a healthy tunnel marker. The result should be `degraded`, blocking tunnel destinations while retaining the explicit direct exception.

```sh
base=http://127.0.0.1:18092/api/v2/vipro_vpn/zero-trust-enterprise-split-tunneling
job=$(curl --disable --noproxy '*' -fsS -H "@$demo/writer.headers" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: example-1' \
  -d '{"version":"internal.core.v1","rules":[{"cidr":"192.0.2.0/24","action":"tunnel"},{"cidr":"192.0.2.5/32","action":"direct"}]}' \
  "$base" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl --disable --noproxy '*' -fsSN -H "@$demo/reader.headers" "$base/$job/events"
curl --disable --noproxy '*' -fsS -H "@$demo/reader.headers" "$base/$job"
kill "$pid"
wait "$pid"
```

Remove the private demo directory when finished.

## Authorization and availability

- Both listeners require numeric loopback addresses. REST and gRPC run in plaintext. Keep them local. The command uses local reader and writer roles and has no external identity provider or tenant provisioning API.
- Supply a dedicated private directory (0700) with a regular `access.json` file (0600, at most 1 MiB). Each tenant ID starts with a lowercase ASCII letter or digit and can contain lowercase letters, digits, underscores or hyphens up to 64 characters. Each tenant has a `reader_sha256`, a `writer_sha256` or both. Use unique, random 32-byte tokens encoded as lowercase hex. Hash the encoded text without a newline using SHA-256, then store the lowercase hex digest. Restart the service to reload role changes.
- A single `Authorization: Bearer <token>` header determines the tenant and role. Readers can follow all jobs in their tenant. Writers can also submit policies, including direct routing exceptions. Restrict writer access to trusted policy administrators.
- An operator's local health monitor may renew an empty, private, regular `<tenant>.ready` file (0600) in the server directory only while that tenant's tunnel pool is verified healthy. Remove the file immediately when health degrades. Missing, symlinked, nonempty, future-dated or 60-second-old markers fail closed. The compiler checks file metadata with a 200 ms service deadline and never probes a remote destination.
- Each new job snapshots availability. A missing heartbeat or timeout converts all `tunnel` actions to `block`. Existing `direct` and `block` rules survive. A completed result does not track later health changes. Recheck availability before use and submit with a fresh key after any change.

## API and durability

- POST one `application/json` request of at most 64 KiB with an `Idempotency-Key` of 1–128 visible ASCII characters without spaces. Use 1–256 canonical IPv4 or IPv6 CIDRs, each with action `direct`, `tunnel` or `block`. Duplicate networks, host bits and direct defaults, even expressed as multiple prefixes, are rejected. The most specific prefix wins and unmatched destinations are blocked.
- `202` includes a job ID and relative `Location`. Replaying the same key and policy within the tenant reuses the job. Conflicting reuse returns `409`. `GET /{id}` under the base URL gives the current job. Missing and cross-tenant jobs both return `404`.
- `GET /{id}/events` streams SSE with event name `com.aether.r28.zero_trust_enterprise_split_tunneling.v1`. Send the last sequence number in `Last-Event-ID` to resume. HTTP header, read and write timeouts are 3, 5 and 30 seconds respectively.
- The bidirectional gRPC method `/internal.core.v1.SplitTunnel/Progress` accepts `authorization` metadata with the same bearer format. Send a `google.protobuf.StringValue` job ID. Each `google.protobuf.BytesValue` contains JSON with `event` and `job`. The stream finishes one job's history before following the next ID. Limit each input to 1 KiB. Each connection allows 16 concurrent streams.
- A single process owns `split-jobs/` under the server directory. The service allows up to 16 active jobs, 1,024 rules across those jobs and 32 live subscriptions per job. This admits four 256-rule policies at once. When active capacity is full, up to 80 REST submissions wait for capacity for up to 500 ms. Excess requests and expired waits receive HTTP 429. Client cancellation removes a pending request. Honor `Retry-After` and retry with the same idempotency key. A previously accepted job remains readable during saturation. Live subscribers share one encoded frame per transport and transition. Jobs and idempotency keys persist across restarts without automatic expiry. Interrupted jobs recover a degraded policy on first access. Protect the database as sensitive policy data. Removing it while stopped clears local history and deduplication.

### gRPC client contract

The following client schema describes the registered method. The server uses the standard protobuf wrappers. The job JSON in the response uses the same fields as the REST result.

```proto
syntax = "proto3";
package internal.core.v1;
import "google/protobuf/wrappers.proto";

service SplitTunnel {
  rpc Progress(stream google.protobuf.StringValue) returns (stream google.protobuf.BytesValue);
}
```

## Consuming a compiled policy

Use only an authenticated `succeeded` or `degraded` job with a non-nil `plan` whose `digest` equals the job's `plan_digest`. Verify that the policy is current and belongs to the intended tenant. The checksum chain detects corruption under trusted local storage. It provides no cryptographic proof of authorship.

A Go consumer can call `job.Plan.Decide(address)` for one resolved IP or `job.Plan.RouteRules(tunnelTag, directTag)` to obtain ordered sing-box rules ending in unconditional rejection. Bind distinct tags to verified outbounds. Abort on errors, a failed job or a missing plan. Ensure no earlier rules bypass this policy and IP matching is enabled. Evaluate and pin each destination address individually. A sing-box CIDR rule may match any address in multi-answer metadata, so authorizing an entire hostname on one match can bypass a block. Consumers are responsible for safe installation and ongoing health enforcement.

## Test and measure

Run from `hiddify-core/` after restoring local replacements.

```sh
go test -mod=readonly -race -cover ./core/zero-trust ./cmd/split-tunnel
go test -mod=readonly -run '^$' -bench '^BenchmarkService' -benchmem ./core/zero-trust
```

The REST burst test follows 80 requests through HTTP and SSE, including any server-directed retries. The burst benchmark submits 80 distinct jobs with 256 rules each. It measures completion of the entire batch, resubmitting rejected work after each wave drains. This in-process measurement includes local storage and job notifications. Network transport and client retry delays are outside the measurement. The replay benchmark reverses the input order and checks the returned job ID, plan digest, audit checksum and number of pool checks.
