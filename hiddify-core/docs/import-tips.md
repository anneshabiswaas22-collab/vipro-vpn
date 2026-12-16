# Private safety tips for profile imports

[R28-F10](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/2) adds **Ask AI for a safety tip** to the existing deep-link confirmation on enrolled Linux and macOS desktops. Tips are off by default. Opening a link, dismissing the prompt and choosing to import do not request a tip. Asking for one leaves the confirmation in place. The user still decides whether to import.

## Enable the feature

1. Follow [tenant access setup](tenant-access.md). Keep each organization and identity in a separate enrollment. Use an R22 account with `manage` permission on the enrolled organization or the standalone `operator` role. A cached health read cannot authorize inference.
2. Add an `r38` entry to the enrollment's private `config.json` and restart `tenant-access`. For a local test without model calls, use `"r38": {"offline_only": true}`.
3. Set `VIPRO_AI_TIPS=1` in the desktop app's environment and restart it. This is the local feature flag. Removing the flag hides the action. Removing `r38` and restarting the service disables the endpoint.

For owner routing, use the following configuration fragment. Replace the placeholders with deployment values. Keep provider credentials in the private service configuration, out of app links and app settings.

```json
{
  "r38": {
    "primary": {
      "origin": "https://router.example.org",
      "model": "<R38 routing policy alias>",
      "token": "<tenant-scoped R38 key>",
      "health_path": "/health"
    }
  }
}
```

Use a dedicated, stateless inference endpoint with tools, agents and memory disabled. R38 owns the cost, latency and quality tradeoff. Provision the model alias for the tenant's Pareto routing policy on R38 and verify the selected policy there. Vipro passes the alias through the [owner's OpenAI-compatible request model](https://github.com/kawaho3/jervis-world/blob/main/src/openjarvis/server/models.py) to [`POST /v1/chat/completions`](https://github.com/kawaho3/jervis-world/blob/main/src/openjarvis/server/routes.py). There is no local model selector.

Optionally configure `byok` beside `primary` with its own HTTPS origin, model and key for an approved compatible backup. Use a credential dedicated to the same tenant. Leave `byok` absent to prevent secondary dispatch. Origins cannot contain user information, paths or queries. Health probes default to `/healthz` and support `/health` for R38 deployments.

## Request and data handling

The app sends an authenticated JSON `POST` to `/api/v2/vipro_vpn/r38-unified-ai-router-dlp-guardrails` on the existing pinned HTTPS loopback service. A valid body looks like this.

```json
{
  "version": "contracts.ai.router.openai.v1",
  "tenant_id": "acme",
  "transport": "https",
  "host_kind": "name",
  "private_parts": "present"
}
```

The service requires the enrolled tenant, a fresh permission decision and exactly the five fields above. It rejects duplicate fields, arbitrary prompts, model overrides and raw URLs. Only the three classifications below enter the fixed prompt.

| Field | Accepted values |
| --- | --- |
| `transport` | `http`, `https`, `other` |
| `host_kind` | `name`, `international`, `address`, `unknown` |
| `private_parts` | `present` for user information, a non-root path, a query or a fragment, otherwise `absent` |

The owner receives a system instruction, a JSON string of these signals, its configured model alias, temperature zero, a 16-token limit and streaming disabled. It receives its own bearer and an opaque idempotency key. The subscription, hostname, tenant ID, session token and any link text are excluded. Providers can observe connection metadata. A tip cannot verify the provider or inspect the profile.

A successful answer contains a single applicable tip identifier. The app renders a local translation. Provider text, tool calls, URLs and audio are never rendered. A redirect, policy refusal, invalid output or non-retryable HTTP error ends remote routing and produces a local warning. The adapter never retries such an answer with a different provider.

## Failure behavior and operations

- Invalid requests and authorization failures return an error with no tip or model dispatch. The underlying import confirmation stays available.
- HTTP 429 and 5xx responses have up to three jittered retries with one idempotency key. Each provider has an independent circuit. Five failed operations within 30 seconds open it. The next request after 15 seconds permits a single health probe. A temporary outage can use the configured backup, then deterministic local advice.
- The connect limit is 1.5 seconds. The service reserves 250 ms of the 5-second application deadline for the reply. A missing local enrollment service leaves the tip unavailable.
- HTTP 200 returns `tip`, `route` (`r38`, `byok` or `local`), `code`, `correlation_id`, `retryable` and `degraded_fallback_used`. Degraded local results distinguish `OWN04_PROVIDER_UNAVAILABLE` from `OWN04_OUTPUT_REJECTED`. Local-only mode returns `OK` with route `local`.
- The tenant-bound journal retains the latest 1,000 records in `vipro_vpn_ai_routing_traces_f10`. It stores the event type, time, correlation ID, route, result code and duration. A nonblocking 1,000-entry queue drops excess telemetry. When the enrollment's OTLP endpoint is configured, R07 receives spans named `com.aether.r28.r38_unified_ai_router_dlp_guardrails.v1`.

## Verify locally

From `hiddify-core` run the commands below.

```sh
go test -race -cover ./ai/router ./internal/provider ./auth/rebac/...
go test -run '^$' -fuzz=FuzzTenantAndSignals -fuzztime=15s ./ai/router
go test -v -count=3 -run '^TestAdapterOverhead$' ./ai/router
go build -mod=readonly -o tenant-access ./cmd/tenant-access
```

With the app dependencies installed, run `dart tool/verify_tenant_access.dart hiddify-core/tenant-access` from the repository root. It uses temporary certificates, a synthetic subscription and a loopback model fixture. The latency test measures adapter overhead across 10,000 in-memory requests per run. Production routing and latency require live owner verification.
