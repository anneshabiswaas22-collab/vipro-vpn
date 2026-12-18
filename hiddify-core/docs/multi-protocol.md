# Local VLESS and WireGuard mesh compiler

The optional `cmd/mesh` service validates a graph of tenant-local profiles against the bundled sing-box core. It reports progress and a checksum for each job. A successful job means the configuration passed validation. The service does **not** start a tunnel, contact peers, configure the host, or change the Flutter app's active profile.

## Run a local example

From the repository root on a POSIX host with Go 1.27.5 and Python 3, build using the core's WireGuard-enabled tags.

```sh
make core-deps
cd hiddify-core
TAGS=$(make -s NAIVE=0 print-TAGS)
go build -mod=readonly -tags "$TAGS" -ldflags=-checklinkname=0 -o bin/mesh ./cmd/mesh
```

Create an isolated demo directory. This example generates a fresh bearer token and a synthetic VLESS profile. Only the client needs the plaintext token. Keep the demo header file private.

```sh
umask 077
demo=$(mktemp -d)
python3 - "$demo" <<'PY'
import hashlib, json, pathlib, secrets, sys, uuid
root = pathlib.Path(sys.argv[1])
token = secrets.token_hex(32)
(root / "client.headers").write_text("Authorization: Bearer " + token + "\n")
(root / "tenants.json").write_text(json.dumps({
    "demo": {
        "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
        "profiles": {
            "relay": {"type": "vless", "server": "relay.example",
                      "server_port": 443, "uuid": str(uuid.uuid4())}
        }
    }
}))
PY
bin/mesh -dir "$demo" -listen 127.0.0.1:18091 &
pid=$!
```

After the listening message appears, use the same shell to submit a job, follow its events and retrieve its status. The helper passes the bearer header through a private file and disables proxying.

```sh
base=http://127.0.0.1:18091/api/v2/vipro_vpn/multi-protocol-sing-box-mesh-vless-wg
mesh_request() {
    curl --disable --noproxy '*' -fsS -H "@$demo/client.headers" "$@"
}
job=$(mesh_request -H 'Content-Type: application/json' -H 'Idempotency-Key: demo-1' \
    -d '{"version":"internal.core.v1","nodes":[{"id":"exit","protocol":"vless","profile":"relay"}]}' \
    "$base" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
mesh_request -N "$base/$job/events"
mesh_request "$base/$job"
kill "$pid"
wait "$pid"
```

Remove the private demo directory when finished. Use a persistent private directory and separate client credential storage for repeated use.

## Profiles and authorization

- Run unprivileged with a dedicated `-dir` directory (0700) containing a regular `tenants.json` file (0600, up to 4 MiB). Use a single process per directory. The service stores local job state in `mesh-jobs/`. Protect the directory and any backups like credentials.
- Each tenant has its own unique `token_sha256`, the lowercase SHA-256 hex digest of a random 64-character lowercase hex bearer token, with no newline. One token can submit jobs and read all jobs for its tenant. Restart the process to rotate a token or reload profiles.
- The API only accepts a numeric loopback listener. Use one `Authorization: Bearer <token>` header on every request. The token determines the tenant. Keep this plain HTTP service on a trusted local host. It has no external identity provider, per-user permissions or TLS.
- A profile is one trusted sing-box VLESS outbound or WireGuard endpoint of up to 64 KiB. VLESS requires a UUID. A WireGuard endpoint has `type: wireguard`, interface `address` prefixes, a base64 `private_key` and a `peers` array with peer `address`, `port`, base64 `public_key` and `allowed_ips`.
- Omit `tag`, `detour`, `lazy`, TLS trust or key file paths, WireGuard system mode and listening ports. The compiler assigns tags and detours from the graph and sets `route.final` to the last node in canonical order. Use opaque IDs in API requests and keep key material in the private catalog.

## Job contract

`POST` the JSON request to the base URL with one `Idempotency-Key` (1–128 visible ASCII characters, no spaces). The request is limited to 64 KiB and 128 nodes. Each node names a unique `id`, a `protocol` of `vless` or `wireguard`, and a local `profile`. IDs start with an ASCII letter or digit and allow letters, digits, hyphens and underscores up to 64 characters. To detour through a node named `entry`, add `"depends_on":["entry"]` to the dependent node. Each node can specify at most one parent. The compiler rejects unknown dependencies and cycles.

A `202` response includes the job `id`. A repeated key for the same tenant and plan reuses the job. A conflicting plan returns `409`. Use a fresh key when revalidating after a profile update.

- `GET /{id}` under the base URL returns the latest job. Missing jobs and jobs belonging to another tenant both return `404`.
- `GET /{id}/events` replays and streams `com.aether.r28.multi_protocol_sing_box_mesh_vless_wg.v1` server-sent events until the job is terminal. Resume after a sequence with `Last-Event-ID`. The local HTTP write timeout is 30 seconds.
- Terminal states are `succeeded`, `failed` and `degraded`. A degraded result preserves the compiled plan when validation times out or the executor is unavailable. Only `succeeded` confirms successful core validation.

The service allows 16 active jobs and 32 event subscribers per job. Validation has a 250 ms deadline. On timeout the service publishes a degraded local plan without authorizing a tunnel. A late result cannot replace it. At most 16 validators can run, including any still returning after cancellation. Jobs interrupted by a process crash become failed on first access after restart. Plan references and progress remain in the local database until it is removed while the service is stopped. Clearing it also clears idempotency history. Checksums detect corruption under the assumption that the local store is trusted.
