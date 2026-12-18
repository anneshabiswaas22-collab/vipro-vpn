# DNS-over-HTTPS ad and tracker shield

The optional `dns-shield` service applies scheduled domain policies to DNS
queries from Vipro VPN. Each tenant has a private queue, one active policy
and independent webhook workers. The scheduler keeps running while the
service is running. Restarting it resumes overdue work from disk.

## Local setup

On Linux, start at the repository root with Go 1.27.5, Bash, curl and Python 3.
The example uses Cloudflare as an explicit upstream. Choose a trusted HTTPS
resolver whose certificate covers its numeric IP address. The demo lookup
is blocked locally.

```bash
make core-deps
cd hiddify-core
umask 077
work=$(mktemp -d)
state="$work/operator"
go build -mod=readonly -o "$work/dns-shield" ./cmd/dns-shield
"$work/dns-shield" init --state-dir "$state" --resolver https://1.1.1.1/dns-query
"$work/dns-shield" --state-dir "$state" &
pid=$!
```

Initialization creates a new owner-only directory and refuses to overwrite
an existing installation. For ongoing use, choose persistent private storage
outside the repository and supervise the service. After the listener starts,
run the following in the same shell.

```bash
base=https://127.0.0.1:18098
url="$base/api/v2/vipro_vpn/dns-over-https-ad-tracker-shield"
admin=(curl --disable --noproxy '*' -fsS --cacert "$state/server.crt" -H "@$state/admin.header")
job=$("${admin[@]}" -H 'Content-Type: application/json' -H 'Idempotency-Key: demo-1' \
  -d '{"version":"internal.core.v1","mode":"protect","ads":["ads.example"],"trackers":["tracker.example"],"allow":["ok.ads.example"]}' \
  "$url" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
"${admin[@]}" "$url/$job/events"
"${admin[@]}" "$url/active"
export VIPRO_DNS_SHIELD_DIR="$state/client"
python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex("12340100000100000000000003616473076578616d706c650000010001"))' |
  curl --disable --noproxy '*' -fsS --cacert "$state/server.crt" \
    --cert "$state/client/client.crt" --key "$state/client/client.key" \
    -H 'Content-Type: application/dns-message' --data-binary @- "$base/dns-query" |
  python3 -c 'import sys; b=sys.stdin.buffer.read(); assert b[:2]==b"\x12\x34" and (b[3]&15)==5; print("REFUSED")'
```

Expect `scheduled` and `applied` events and a DNS `REFUSED` response.
Replace the example domains with your own ad and tracking suffixes. Every
request replaces the whole policy. The service never downloads a list.
To stop the demo, run `kill "$pid"` and `wait "$pid"`. Retire the disposable
directory securely when finished.

## Connect the app

1. Make the private `client/` directory available to the process running the
   Go core. Set `VIPRO_DNS_SHIELD_DIR` in that process to the absolute path
   of the directory. A service manager may have a separate environment.
2. In the app's DNS settings, set **both Remote DNS and Direct DNS** to
   `shield://local`, turn off Fake DNS and reconnect. The profile merge
   preserves this choice. Partial settings fail configuration validation.
3. The core uses mutual TLS 1.3 on loopback for the remote, direct and
   no-WARP DNS routes. It disables its DNS cache and removes the ordinary
   resolver fallbacks while shielded. Change both addresses back to their
   previous values and reconnect before retiring the service.

Only questions that go through the core DNS path are covered. Applications
using their own resolver and existing OS caches can bypass that path.
The client bundle contains the resolver's trust anchor, address and its own
certificate and key. Keep `admin.header` and `access.json` on the operator side.

### Upstream routing and outages

By default the service connects directly to the chosen HTTPS resolver and
webhook destinations. It ignores ambient HTTP proxies and rejects redirects.
For VPN-routed upstream requests, configure `--mixed-proxy 127.0.0.1:PORT`
at initialization using the running core's SOCKS5-capable mixed port. This
also routes webhooks through that proxy. Use a VPN endpoint that can start
independently of the shield, for example one addressed by IP.

To gate upstream traffic on pool health, set `--pool-heartbeat` to the absolute
path of the core's `data/running<mode>.json`. With the client directory set,
the core refreshes its regular heartbeat on state changes as well. Only
`STARTED` seen within 30 seconds is healthy. Use this option only with a pool
whose startup and connectivity checks can complete independently of the
gated resolver.

During a reported outage or a missing, malformed or stale heartbeat, scheduled
changes still apply locally with `degraded_fallback_used` set. Blocked names
return `REFUSED`, other names return `SERVFAIL` and notifications stay queued
without consuming attempts. In-flight resolver requests with pool gating
recheck the heartbeat every 75 ms and cancel on loss. Recovery resumes delivery. Before the first
policy or on an upstream error the resolver also returns `SERVFAIL`.
The resolver accepts RFC 8484 GET and POST requests. It strips EDNS client
subnet and cookies, validates the matching answer and checks alias targets.
It does not retain DNS traffic.

## Durable queue API

Use the demo base path, one bearer header per request and JSON bodies up to
256 KiB. An operator may add a read-only `reader_sha256` token digest to a
tenant in `access.json`. Token hashes are SHA-256 of the lowercase hex token
text. Each entry has one unique tenant name, expiry in Unix milliseconds,
a client leaf certificate fingerprint, resolver and private state key.
The service reads the catalog only at startup. Rotate credentials before the
one-year demo expiry. Preserve the state key for existing records.

| Operation | Behavior |
| --- | --- |
| `POST` at the base path | Submit `version: "internal.core.v1"`, policy and optional `at_ms` and `target`. Supply one `Idempotency-Key` of 1–128 visible ASCII characters excluding comma. A new job returns 202 and a `Location`. A replay returns 200 and the same receipt. Conflicting reuse returns 409. |
| `GET /active` | Get the current job ID and live degradation flag. |
| `GET /{id}` | Read a receipt with its due time, request digest and checksummed transitions. Another tenant's IDs return 404. |
| `GET /{id}/events` | Read server-sent events. Reconnect after seven seconds with `Last-Event-ID` set to the last sequence number. A completed stream with no remaining events returns 204. |
| `DELETE /{id}` | Cancel a pending schedule. Cancelling an applied change returns 409. |

Use `mode: "protect"` with at least one suffix in `ads` or `trackers`.
Optional `allow` entries create exceptions. The most specific suffix wins
at a DNS label boundary. Use up to 4,096 distinct names across the three
lists. IP literals, public suffixes and wildcard syntax are rejected.
Use `mode: "pause"` without lists to suspend filtering while retaining DoH.

Set `at_ms` to an absolute Unix millisecond deadline up to 365 days ahead.
Omit it or use zero for immediate application. New requests up to 60 seconds
late run immediately. Schedule separate requests with different keys to
start and end a window. Ties execute in acceptance order.

One bbolt database per tenant stores `vipro_vpn_core_f07_state_f07` jobs.
The scoped ID is an HMAC of the idempotency key. Each transition chains
the preceding checksum and payload digest. A separate HMAC protects each
stored record. Policy, receipt and outbox writes commit atomically.
Databases contain domain lists and retained receipts. Protect and monitor
the storage, including backups. Removing old state also removes deduplication
history.

## Webhook contract

Add an operator-defined `targets` array to a tenant, restart and include the
target name in the request. For example, a target object has fields `name`
(`audit`), `url` (`https://receiver.example/events`) and `key` (a fresh 32-byte
secret encoded as lowercase hex). Use separate secrets per destination.
Requests can select only a configured name. An optional `upstream-ca.crt`
replaces system roots for the service's outbound HTTPS clients.

The receiver gets a structured CloudEvents 1.0 POST with type
`com.aether.r28.dns_over_https_ad_tracker_shield.v1` and a stable event ID
and `Idempotency-Key`. The event contains the mode, application time,
degradation flag and checksums. It omits lists and questions.
`X-Vipro-Signature` is `sha256=` followed by the hex HMAC-SHA256 of the
exact body with the decoded secret.

Return 2xx after committing. Use [shield.Receive](../core/dns-over-https/delivery.go)
or equivalent transactional deduplication by source and ID. A lost response
can cause repeat delivery. Exactly-once effects require committing the
deduplication record and receiver change together.

Each target gets three retries for transport errors, 429 and 5xx, with
exponential jitter, a 1.5-second dial timeout and a five-second request
deadline. Five retryable failures in 30 seconds open only that target's
circuit. With pending work it probes `/healthz` after 15 seconds and resumes
on 2xx. A permanent delivery failure leaves the local policy active.
Pending events stay bound to the original destination and key.

## Verification

From `hiddify-core`, run these checks on a local filesystem. The opt-in
workload sends 10,000 schedules over one minute to a loopback TLS receiver
and checks maximum dispatch lag and duplicate IDs.

```bash
go test -mod=readonly -race ./core/dns-over-https ./cmd/dns-shield
go test -mod=readonly -run '^$' -fuzz '^FuzzTenantIsolation$' -fuzztime=10s ./core/dns-over-https
VIPRO_SHIELD_LOAD=1 go test -mod=readonly -count=1 -run TestSustainedDispatch -v ./core/dns-over-https
tags=$(make -s NAIVE=0 print-CLI_TAGS)
go test -mod=readonly -tags "$tags" -ldflags=-checklinkname=0 -run 'Test(DNSShield|Shield)' ./v2/config ./v2/hcore
```
