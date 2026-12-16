# Local connection status sync

The optional `connection-sync` command gives native clients a consistent view of
connection health. It runs separately from the app. It never starts a VPN,
changes a route or reads a profile. The service accepts reports from authorized
writers and can observe one local core's `CoreInfoListener` over mutual TLS.

## Try it on Linux

Use Go from `go.mod` and start at the repository root. The linker flag matches
the core Makefile. The example creates a temporary, private directory outside
the checkout. Use a persistent private directory to retain state across restarts.

```sh
make core-deps
cd hiddify-core
umask 077
demo=$(mktemp -d)
tags=$(make -s NAIVE=0 print-CLI_TAGS)
go build -mod=readonly -tags "$tags" -ldflags=-checklinkname=0 -o "$demo/vipro-cli" ./cmd/main

python3 - "$demo" <<'PY'
import hashlib, json, pathlib, secrets, sys
directory = pathlib.Path(sys.argv[1])
grants = []
for role in ("writer", "reader"):
    token = secrets.token_hex(32)
    grant = {"tenant": "demo", "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
    if role == "writer":
        grant["source"] = "desktop"
    grants.append(grant)
    (directory / (role + ".header")).write_text("Authorization: Bearer " + token + "\n")
(directory / "access.json").write_text(json.dumps(grants))
PY

"$demo/vipro-cli" connection-sync --state-dir "$demo" &
pid=$!
```

After the listening message, use the same shell to submit and read a report.

```sh
url=http://127.0.0.1:18094/api/v2/vipro_vpn/automated-censorship-dpi-evasion
curl --disable --noproxy '*' -fsS -H "@$demo/writer.header" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: example-1' \
  -d '{"version":"internal.core.v1","group":"north","clock":1,"state":"STARTED"}' "$url"
curl --disable --noproxy '*' -fsS -H "@$demo/reader.header" "$url"
kill "$pid"
wait "$pid"
```

Keep the generated header files private. For production, give each client its
own random 64-character lowercase hex token through a secure channel. Store
only its SHA-256 digest in `access.json` (0600) in the state directory (0700).
The catalog allows up to 512 unique credentials. A source grants write access
to the named tenant's groups. Omitting it gives read-only access. Restart the
command to apply credential changes and disconnect existing readers.

## Optional local core

Supply `--core-addr 127.0.0.1:PORT --core-tenant demo` together. Use the actual
loopback port of the core and an authorized tenant. Place its public certificate
in `core-server.crt` and an already authorized client's certificate and private
key in `core-client.crt` and `core-client.key` (0600) in the private state
directory. Use PEM files. The adapter checks the server name and pins the
certificate. It has no plaintext fallback or certificate registration path.

Only the lifecycle enum enters the reserved group `local-core`. On startup,
unknown state or stream loss, readers see `UNAVAILABLE` until a fresh observation
arrives. The adapter reconnects after a dropped stream. Identical observations
produce no new revision. No core message text is stored or forwarded.

## Client contract

Use `Authorization: Bearer <token>` on every request, including the WebSocket
handshake. The HTTP server binds only to a numeric loopback address. Use a
trusted local host and keep this endpoint private. Native event clients must
omit `Origin`. Tenant and reporter identity come solely from the credential.

- `POST` to the URL above with one `Idempotency-Key` of 1–128 visible ASCII
  characters and a JSON body of at most 4096 bytes. The four example fields
  are required. Duplicate or unknown fields are rejected. Identifiers start
  with a letter or digit and contain up to 48 ASCII letters, digits, `-` or `_`.
- Use a positive Lamport `clock` up to 2^53 − 1. Advance it past the latest
  clock observed for your group. Higher clocks win. At equal clocks, the
  following states win in increasing order of precedence, then the
  lexicographically larger source wins.
  `STARTED`, `HOT_RELOADING`, `STARTING`, `WAITING`, `STOPPING`, `STOPPED`,
  `NO_AVAILABLE_PROXIES`, `UNAVAILABLE`. Only `STARTED` sets `available`.
  A restarted service marks previously available reporters UNAVAILABLE at
  their last clock. Replayed receipts remain valid but cannot restore stale
  availability. Send a new key with a greater clock to resume reporting.
  The last two states in the ordering above set `degraded_fallback_used` and mark the group unavailable.
- A successful POST returns HTTP 200 with an `id`, `status`, `revision`,
  `state_digest` and `audit_checksum`. Only `applied` advances the revision.
  `unchanged` and `superseded` acknowledge identical and stale reports.
  A retry with the same tenant, key, writer and payload returns the original
  receipt even after restart. Reusing a key for a different write returns 409.
- `GET` returns a versioned snapshot with a tenant-local revision and sorted
  `groups`. Connect to `/events` appended to the same path using `ws://`.
  Each binary frame is UTF-8 JSON with `version` set to `internal.core.v1`,
  `event` set to `com.aether.r28.automated_censorship_dpi_evasion.v1` and
  either `snapshot` or `delta`. A new subscription starts with a snapshot.
- Reconnect with `?after=N` for deltas strictly after revision N. A future
  cursor returns 409. A compacted cursor receives a full snapshot. Apply each
  delta's `entry` by group only when its `revision` is consecutive and its
  `previous` matches the last `audit_checksum`. On mismatch request a new
  snapshot. Keep cursors separate by tenant and database.
- Each tenant has 128 reporter groups plus the reserved group, 128 live
  subscribers and up to 64 deltas between checkpoints. The local LevelDB
  stores receipts separately for the lifetime of the database. Budget disk
  space for each unique write key. Keep access limited to trusted writers.
  SHA-256 checks detect corruption. They do not protect against a local
  administrator replacing the database.

To verify a transition, hash compact UTF-8 JSON with SHA-256 and encode
the result as lowercase hex. The state digest covers `[version,groups]`.
The audit checksum starts at the hash of `[version,tenant]` and advances
by hashing `[previous,revision,entry,state_digest]`. Use the wire field
order for each entry (`group`, `source`, `clock`, `state`, `available`,
`degraded_fallback_used`) and sort groups by ASCII identifier. Converged
states have equal digests even when their histories differ.

## Verification

From `hiddify-core`, with `tags` as above, run the focused suite and benchmark.
The benchmark measures from HTTP submission through receipt and decoding by
the last of 50 subscribed clients. Loopback results depend on the host.

```sh
go test -mod=readonly -race ./core/automated
go test -mod=readonly -tags "$tags" -ldflags=-checklinkname=0 -v ./cmd
go test -mod=readonly -run '^$' -bench '^BenchmarkPropagation50$' -benchtime=100x ./core/automated
```
