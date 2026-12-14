# Regional health reports

`regional-health` summarizes a completed core `ServiceCheckReport` for an
authorized tenant. Use it to review historical service availability in a
region. The command never initiates checks, provisions endpoints or changes
routing. Local analysis works offline. Both the optional structured-output
adapter and completion webhooks use operator-configured Unix sockets.

## Try a report on Linux

Use the Go version in `hiddify-core/go.mod`. Start at the repository root.
The linker option matches the core Makefile.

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
account = {"tenant": "demo"}
for role in ("writer", "reader"):
    token = secrets.token_hex(32)
    account[role + "_sha256"] = hashlib.sha256(token.encode()).hexdigest()
    (directory / (role + ".header")).write_text("Authorization: Bearer " + token + "\n")
(directory / "access.json").write_text(json.dumps([account]))
PY

"$demo/vipro-cli" regional-health --state-dir "$demo" &
pid=$!
```

Once the server prints its loopback address, run these commands in the same shell.

```sh
url=http://127.0.0.1:18095/api/v2/vipro_vpn/dedicated-regional-osint-exit-pools
curl --disable --noproxy '*' -fsS -H "@$demo/reader.header" "$url/schema"

"$demo/vipro-cli" regional-health project --pool-state READY > "$demo/report" <<'JSON'
{
  "done": true,
  "address": {"countryCode": "DE"},
  "results": [{"status":"SERVICE_STATUS_AVAILABLE"},{"status":"SERVICE_STATUS_PARTIAL"}]
}
JSON

job=$(curl --disable --noproxy '*' -fsS -H "@$demo/writer.header" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: report-1' \
  --data-binary "@$demo/report" "$url" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl --disable --noproxy '*' -fsSN -H "@$demo/reader.header" "$url/$job/events"
curl --disable --noproxy '*' -fsS -H "@$demo/reader.header" "$url/$job"
kill "$pid"
wait "$pid"
```

`project` accepts at most 2 MiB of protobuf JSON on stdin. It removes tags,
service names, IPs, URLs, detail strings and transcripts. It retains the
address's two-letter country code (`ZZ` when absent) and the ordered final
status labels. Unfinished reports and unknown enum numbers fail validation.
Supply the observed pool state explicitly. The default is `OFFLINE`.

## Contract and persistence

- Use a separate private state directory (0700) and regular `access.json`
  file (0600). Each of up to 256 tenants has a unique `tenant`, a
  `writer_sha256` and an optional `reader_sha256`. Use independent random
  32-byte tokens encoded as lowercase hex. Hash the ASCII token with SHA-256.
  Keep the header files private and restart the service to rotate credentials.
- Use `Authorization: Bearer <token>` on every request. The writer can also
  read. Only the credential determines tenant identity. Another tenant's
  reports return 404. Keep the numeric loopback HTTP listener on a trusted host.
- `GET /schema` under the base URL returns the JSON Schema 2020-12 request
  contract plus `$defs.analysis` for the result and `$defs.structured_output`
  for the optional adapter. Submit a JSON object of up to 4096 bytes with
  `version: "internal.core.v1"`, `region`, `pool_state` (`READY`, `DEGRADED`,
  `OFFLINE`) and `observations` (1–64 final statuses).
- `POST` to the base URL with one `Idempotency-Key` of 1–128 visible ASCII
  characters excluding commas. A new report returns 202 and `Location`.
  An identical retry returns 200 with the current state. A conflicting payload
  returns 409. The service allows eight concurrent jobs per tenant and 64 total.
- `GET /{id}` returns the latest transition and webhook delivery state.
  `GET /{id}/events` streams `queued`, `analyzing` and `completed` as SSE
  events named `com.aether.r28.dedicated_regional_osint_exit_pools.v1`.
  Resume with `Last-Event-ID` set to the last sequence received. A fully
  consumed stream returns 204.
- Verify the SSE event chain by hashing each compact UTF-8 JSON object in
  wire order without its final `audit_checksum` field. `previous` is empty
  for the first event. Each later value matches the preceding SHA-256 hex
  digest. The local LevelDB stores reports and receipts across restarts.
  Interrupted analyses finish locally. Plan disk space for each distinct key.
  Checksums detect corruption. A local administrator can replace the database.

## Score and evidence

The score is the integer part of `(100 × available + 50 × partial) / total`.
Blocked, failed and unknown observations contribute zero. This describes the
submitted sample. The separate `pool_state` describes current availability.
Confidence in basis points starts at `floor(10000 × known / (total + 4))`,
where known excludes `UNKNOWN`. The four additional observations temper small
samples. Confidence is a heuristic measure of support.

To verify evidence, join the submitted labels with LF and no trailing newline.
Check the UTF-8 SHA-256 against `source_sha256`. Bytes `[start,end)` must equal
the full cited status. Local analysis cites the first observation of the most
severe status, ordered `FAILED`, `BLOCKED`, `PARTIAL`, `UNKNOWN`, `AVAILABLE`.

## Optional local integrations

- `--r38-socket` takes an absolute path to a trusted local R38 adapter.
  This service defines the bridge contract. A deployment must supply the
  adapter. `POST /v1/structured` carries `version`, `task`
  (`regional_health_evidence`), `source`, `source_sha256` and `schema`.
  The response contains `source_sha256`, `evidence` and `confidence_bp`.
  The model can highlight a verified observation and scale confidence by
  its own basis-point fraction. It cannot increase the ceiling, change
  counts or present a mixed report as wholly available.
- Degraded, offline, unknown-region and inconclusive reports bypass inference.
  A missing, invalid or slow adapter returns local evidence with a
  `fallback_reason`. The inference budget is 300 ms including retries.
- To receive completions, add `webhook_socket` (absolute path) and
  `webhook_key` (unique random 32-byte secret encoded as lowercase hex)
  to the tenant account. The receiver gets `POST /events` with the final
  event as JSON. Verify `X-Vipro-Signature` as `sha256=` followed by the hex
  HMAC-SHA256 of the raw body using the decoded secret. Deduplicate on
  `X-Vipro-Delivery`, the report ID. A crash before acknowledgement is saved
  can cause redelivery. Failure is visible via `GET /{id}`.
- Use sockets in trusted private directories. Both bridges refuse redirects
  and allow three jittered retries for HTTP 429 and 5xx within their budgets.
  Five failures in 30 seconds open the tenant's circuit. After 15 seconds
  the next request checks `GET /healthz` for HTTP 200 before resuming.

## Verification

```sh
go test -mod=readonly -race ./core/dedicated
go test -mod=readonly -tags "$tags" -ldflags=-checklinkname=0 -run '^TestRegional' ./cmd
go test -mod=readonly -run '^$' -bench . -benchtime=200x ./core/dedicated
```

The structured inference benchmark uses a local test adapter. Measure real
model latency separately with your deployment's adapter.
