# Tenant access for connection health and service checks

[R28-F09](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/2) is opt-in for managed Linux and macOS desktops. Each adapter process serves **one organization and one identity**. The app checks access before opening connection health. The core independently checks each `CheckServices` RPC before it selects a proxy or starts a probe. Other VPN operations and existing unmanaged installations are unchanged.

## Trust boundary

Run the adapter as a separate unprivileged service under an administrator-controlled account. Protect its directory, key, configuration, and journal from the desktop user. Provision the app and **every core process that can serve its RPCs**, including privileged services, with the same trusted enrollment. An app launcher alone cannot enforce policy on a separately started core. An administrator who controls the binaries or service environment can remove the enrollment.

The adapter listens only on `127.0.0.1` over HTTPS. The app and core trust only the provisioned certificate for this connection. The OIDC or local bearer travels from the app to the adapter. The gRPC call carries a random single-use ticket, bound to the organization and SHA-256 of the exact UTF-8 proxy tag. The ticket expires after 10 seconds or at identity expiry, whichever comes first. Attempts to consume it with the wrong tenant or tag also spend it.

## Set up one enrollment

From the repository root run `make core-deps`. Build the adapter with `go build -mod=readonly -o tenant-access ./cmd/tenant-access` from `hiddify-core`. Use a private directory (mode `0700`) outside the repository for each enrollment. Place `config.json`, `access.key` and `access.crt` there. The service creates `incidents.db` in the same directory.

For a standalone test, run these commands inside a new, private enrollment directory using OpenSSL 3.

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 -keyout access.key -out access.crt
openssl rand -hex 32 > session.token
digest=$(tr -d '\n' < session.token | openssl dgst -sha256 -r | cut -d ' ' -f 1)
printf '{"tenant_id":"acme","port":9149,"local":{"role":"reader","token_sha256":"%s"}}\n' "$digest" > config.json
```

Start `tenant-access` with the directory path as its only argument. A `reader` can open health. Set `role` to `operator` and restart to allow active checks as well. In production, distribute a copy of the public certificate through a trusted channel and provision the token separately. Keep the private key with the adapter.

| Variable | App | Core | Value |
| --- | --- | --- | --- |
| `VIPRO_REBAC_TENANT` | Required | Required | Organization ID matching `tenant_id` |
| `VIPRO_REBAC_PORT` | Required | Required | The loopback HTTPS port, e.g. `9149` |
| `VIPRO_REBAC_CERT_FILE` | Required | Required | Absolute path to the operator-protected public certificate |
| `VIPRO_REBAC_TOKEN_FILE` | Required | Unused | Absolute path to a private file (mode `0600`) containing the raw session token |

Restart the relevant processes after provisioning. Missing or malformed enrollment fields fail closed. Rotate the session token file atomically. Update the local digest and restart the adapter when rotating a standalone token. Rotate the certificate and both trusted copies before expiry. To return to unmanaged operation, remove all four variables from the app and core and restart both.

## Use the R22 owner

Replace the standalone configuration with the following structure. Substitute the actual owner-issued values through the deployment secret store. The two authentication modes are mutually exclusive.

```json
{
  "tenant_id": "acme",
  "port": 9149,
  "r22": {
    "issuer": "https://identity.example.org",
    "audience": "vipro-desktop",
    "jwks_url": "https://identity.example.org/keys",
    "subject": "enrolled-oidc-subject",
    "user_id": "corresponding-r22-user-id",
    "endpoint": "authzed.example.org:443",
    "token": "<owner-issued-check-credential>",
    "health_url": "https://auth.example.org/healthz"
  }
}
```

The identity broker handles sign-in, including any SAML or passkey flow. Provision its RS256 ID token in the app's token file. Each request verifies the signature, issuer, audience, expiry, `sub` and `tenant_id`. The administrator binds this identity to the R22 user ID. Clients cannot choose the subject, resource type, or permission.

The local `contracts.auth.rebac.grpc.v1` adapter uses the generated Authzed v1 `CheckPermission` client and the [R22 organization schema](https://github.com/archivv-nptel/fmgmake/blob/main/authzed/schema.zed). It stores no relationship tuples. Validate the permission mapping with the owner before rollout.

| Action | Permission on `organization:<tenant_id>` for `user:<user_id>` | Consistency |
| --- | --- | --- |
| `view_health` | `product_member` | Fully consistent by default. A supplied ZedToken requests at least that revision. |
| `run_checks` | `manage` | Always fully consistent. Only explicit permission with a checked revision can issue a ticket. |

## API and failure behavior

Send an authenticated JSON `POST` to `/api/v2/vipro_vpn/r22-authzed-rebac-tenant-isolation`. Use `Authorization: Bearer <session token>`. A read request looks like this.

```json
{"version":"contracts.auth.rebac.grpc.v1","tenant_id":"acme","action":"view_health"}
```

A remote read may include `zed_token`. An active check requires `action` set to `run_checks` and a lowercase hex `tag_sha256`. The empty proxy tag is hashed like any other tag. Only the core uses `POST` on the `/consume` suffix with the ticket as bearer and the enrolled tenant and tag digest in `X-Vipro-Tenant` and `X-Vipro-Tag-SHA256`. Only HTTP 204 authorizes a probe.

- A transient R22 outage permits a previously authorized read for at most 60 seconds after a fresh decision. An explicit denial clears it. A requested revision, active check or failed authentication cannot use cached permission.
- The sync deadline is 5 seconds with a 1.5 second connect limit. The adapter retries transient gRPC failures up to three times with jitter. Five failed checks within 30 seconds open the circuit. The next eligible request after 15 seconds probes the configured health endpoint.
- An unavailable owner returns HTTP 503 with `code` set to `OWN19_PROVIDER_UNAVAILABLE`, `retryable`, `degraded_fallback_used` and a `correlation_id`. Concurrent or over-budget requests receive HTTP 429. The per-enrollment burst is 20, with refill falling from 10 to 1 request per second as failures accumulate.
- The local `vipro_vpn_reliability_incidents_f09` history retains 1,000 incidents. Set top-level `events_url` (HTTPS) and `events_token` to queue `com.aether.r28.r22_authzed_rebac_tenant_isolation.v1` CloudEvents atomically with incidents. Replay is at least once. Deduplicate by `Idempotency-Key`. A full 1,000-event outbox rejects the incident transaction and prevents a degraded grant. The journal rejects reuse by a different tenant.
- An optional top-level `traces_url` enables OTLP/HTTP tracing to R07 with a nonblocking 1,000-span queue. Traces and incidents omit tokens, user IDs and proxy tags. Changing endpoints requires restarting the service.

## Verification

From `hiddify-core` run `go test -race -cover ./auth/rebac/...` and `go test -run '^$' -fuzz=FuzzTenantIsolation -fuzztime=30s ./auth/rebac`. With the app dependencies restored, run `dart tool/verify_tenant_access.dart hiddify-core/tenant-access` from the repository root. The smoke test uses a temporary local enrollment and sends no service probes. The R22 contract tests use a gRPC test server. Live owner interoperability and the 99.95% availability target require deployment evidence.
