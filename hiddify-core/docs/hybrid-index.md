# Hybrid key exchange index

Use `hybrid-index` to compare the TLS group a profile requests with the group a
verified connection actually used. A result keeps the source and evidence kind
next to every match. A configured preference alone cannot prove a handshake.

The command runs separately from the VPN on numeric loopback. It uses the
core's sing-box outbound TLS type for profile projection and Go's TLS 1.3
implementation for the index listener. The listener requires
`X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` and disables
session tickets. This policy applies only to the index. Running it leaves
existing VPN transports, traffic, routes and tunnel defaults unchanged.

## Try it locally

Start in the repository root with Go 1.27.5, Python 3, Bash, OpenSSL 3.5
and a curl build that supports the hybrid group. The following demo creates
a short-lived certificate, random credentials and a synthetic session.
Use a private directory outside the checkout.

```bash
make core-deps
cd hiddify-core
umask 077
demo=$(mktemp -d)
go build -mod=readonly -o "$demo/hybrid-index" ./cmd/hybrid-index
mkdir "$demo/demo"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$demo/server.key" -out "$demo/server.crt"
printf '%s\n' '{"enabled":true,"curve_preferences":["X25519MLKEM768"]}' |
  "$demo/hybrid-index" project --subject 1 --transport tcp --observed-ms 1000 \
  > "$demo/demo/profiles.ndjson"
printf '%s\n' '{"subject":1,"observed_ms":2000,"group":"X25519MLKEM768","transport":"tcp"}' \
  > "$demo/demo/sessions.ndjson"
python3 - "$demo" <<'PY'
import hashlib, json, pathlib, secrets, sys, time
root = pathlib.Path(sys.argv[1])
token = secrets.token_hex(32)
(root / "header").write_text("Authorization: Bearer " + token + "\n")
(root / "access.json").write_text(json.dumps([{
    "tenant": "demo", "cursor_key": secrets.token_hex(32),
    "sources": [{"name": "profiles", "kind": "configured"},
                {"name": "sessions", "kind": "negotiated", "requires_pool": True}],
    "readers": [{"token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                 "expires_ms": int(time.time() * 1000) + 3600000,
                 "subjects": [{"first": 1, "last": 1}]}]
}]))
PY
"$demo/hybrid-index" --state-dir "$demo" &
pid=$!
```

Once the listener starts, run the following in the same shell. Expect three
events ending in `completed` and a hit for subject 1 with both kinds of evidence.

```bash
url=https://127.0.0.1:18097/api/v2/vipro_vpn/post-quantum-hybrid-key-exchange
client=(curl --disable --noproxy '*' -fsS --cacert "$demo/server.crt" \
  --curves X25519MLKEM768 -H "@$demo/header")
printf '%s\n' STARTED > "$demo/demo/pool.state"
job=$("${client[@]}" -H 'Idempotency-Key: query-1' -H 'Content-Type: application/json' \
  -d '{"version":"internal.core.v1","limit":10}' "$url" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
"${client[@]}" "$url/$job/events"
"${client[@]}" "$url/$job" | python3 -m json.tool
kill "$pid"
wait "$pid"
```

Delete the disposable demo directory after use. Keep production client tokens
outside the server directory. Verify the server certificate and send exactly
one `Authorization: Bearer <token>` header on every request.

## Provision snapshots

- Restrict the state and tenant directories to the owner (0700) and private
  files to 0600. Use a trusted local filesystem. Each tenant needs a separate
  random 32-byte `cursor_key` encoded as lowercase hex. Hash the **text** of
  each unique 64-character hex bearer token with SHA-256 for `token_sha256`.
- Supply `access.json` as a local snapshot of R22 grants. An authenticated
  reader belongs to one tenant. Its sorted, disjoint inclusive `subjects`
  intervals grant access until `expires_ms`. An empty grant allows no rows.
  Requests cannot supply tenant IDs, grants, paths or endpoints. Restart with
  a new catalog to revoke access early or refresh sources. A changed grant,
  key or source digest invalidates the affected reader's receipts and cursors.
  The service does not connect to a live identity server.
- Each `<tenant>/<source>.ndjson` holds one row per subject, newest first,
  with smaller IDs first for equal timestamps. Use integer tenant-local IDs
  1–10,000,000, positive Unix milliseconds, `tcp` or `quic` and a group from
  [index.go](../core/post-quantum/index.go). Keep lines below 1 KiB. Limits
  are 32 tenants, 32 readers and eight sources per tenant, and 10 million rows
  across the catalog. Source and tenant names start with a letter or digit
  and contain up to 48 ASCII letters, digits, hyphens or underscores.
- Feed `project` one outbound TLS options object (up to 256 KiB) over stdin.
  It emits only configured metadata. Automatic or ambiguous preferences yield
  `unspecified`. For `negotiated` data, trusted producers should call
  `hybrid.Negotiated` with a completed, certificate-verified TLS 1.3 client
  connection state. The index trusts the operator's files. It cannot verify
  the provenance of manually written rows. Do not store keys, hostnames,
  traffic or raw profiles in the observations.
- For each pool-dependent source, arrange for the operator to refresh the
  tenant's private `pool.state` from the core lifecycle. Only `STARTED` with
  a file age of at most 30 seconds qualifies. A missing, malformed or stale
  heartbeat excludes selected pool-dependent sources and sets
  `degraded_fallback_used`. The remaining selected sources still respect the
  same grants. A request for only unavailable sources returns an empty page.

## Query and replay

Use the base URL from the demo. JSON bodies are limited to 8 KiB. Use
`version: "internal.core.v1"` and `limit` from 1 to 100. Optional filters are
`sources` (unique names, empty selects all), `group`, `transport`, inclusive
`from_ms` and exclusive `until_ms`. Omit a time bound or use zero to leave it open.

| Request | Result |
| --- | --- |
| `POST` at the base URL | Send `Content-Type: application/json` and one `Idempotency-Key` (1–128 visible ASCII characters excluding comma). Returns 202 with `id` and `Location`. Repeating the same request returns 200 and the stored job. Reusing the key with different input returns 409. |
| `GET /{id}` | Returns the job with its events and completed page. Use `next_cursor` as `cursor` with the same filters, limit and a fresh key. A changed pool selection or invalid cursor returns 409. |
| `GET /{id}/events` | Server-sent events named `com.aether.r28.post_quantum_hybrid_key_exchange.v1`. Resume with `Last-Event-ID` set to the last sequence received. Completed streams close automatically. |
| `POST /graphql` | Send a GraphQL query and variables in JSON. The query below reads the same job. `observedAt` is a decimal millisecond string. |
| Arrow Flight `DoGet` | Use the UTF-8 job ID as the ticket and the bearer header in gRPC metadata on the same TLS port. Each row represents one hit and one piece of evidence. Batch metadata carries the job ID, checksum, cursor and degradation flag. |

```graphql
query View($id: String!) {
  result(id: $id) {
    id status checksum
    page {
      nextCursor degraded
      hits { subject score evidence { source kind transport group observedAt rank } }
    }
  }
}
```

The private LevelDB directory `vipro_vpn_core_f06_state_f06` contains jobs
partitioned by a digest of the tenant, reader grant and snapshot. The job ID
derives from a scoped HMAC of the idempotency key. Each transition includes
the previous checksum and a SHA-256 payload digest. An HMAC authenticates
the stored receipt and page. Queued and running jobs become `interrupted`
on the first read after an unclean stop. Use a fresh key for a new attempt
or to obtain current pool health. Stored records persist until the operator
retires the database offline. Protect them like the source snapshots.

## Cost and verification

The planner narrows each source by time, intersects the grant and predicate
bitmaps, and visits the smallest filtered lists first. A subject receives
`1 / (60 + rank)` per source. Only authorized matches affect rank. A bounded
heap retains one extra result for pagination and breaks ties by subject ID.

The shared catalog is built at startup. A query needs at most one 16-byte
rank word per 64 rows per source, around 2.5 MB at the catalog limit.
`--memory-bytes` sets the rank budget (8 MiB by default, maximum 256 MiB).
Smaller budgets spill rank words into a private temporary file. Use
`--memory-bytes 1` to exercise spilling. The 512 MiB per-query target excludes
shared indexes and process overhead. Search has a five-second deadline and
admits four concurrent jobs per reader and 16 overall.

Run these commands from `hiddify-core`. The benchmarks time filtered
100-hit pages over two prebuilt synthetic sources of five million rows
each. One measures the first page and the other resumes after 4.5 million
subjects shared by both sources. The p95 measurements exclude ingestion,
TLS, persistence and serialization.

```bash
go test -mod=readonly -race ./core/post-quantum ./cmd/hybrid-index
go test -mod=readonly -run '^$' -fuzz '^FuzzTenantIsolation$' -fuzztime=10s ./core/post-quantum
go test -mod=readonly -run '^$' -bench 'Benchmark(Federation|DeepCursor)10M' -benchtime=100x -benchmem ./core/post-quantum
```
