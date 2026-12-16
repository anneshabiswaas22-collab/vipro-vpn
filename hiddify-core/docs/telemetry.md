# Optional desktop telemetry

[R28-F11](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/2) uses the existing [tenant access service](tenant-access.md) on Linux and macOS. It is off by default. Sentry, the legacy `traces_url` setting and the [AI import tip](import-tips.md) each have separate controls.

## Enable for one enrollment

1. Set up one private tenant access directory and one identity. Add an `r07` object to the service's `config.json`. For offline testing use `"r07": {"local_only": true}`. For delivery to your organization's project, use the form below with credentials supplied by the operator.
2. Restart `tenant-access`. Set `VIPRO_TELEMETRY=1` alongside the four enrollment variables **in the desktop launcher** and restart the app.
3. In **Settings → General**, turn on **Share usage with your organization**. This preference starts off for each tenant. Disconnecting the receiver does not change the preference. Turning the switch off stops new collection and discards pending app submissions. Requests already in flight and measurements accepted by the service may still be delivered.
4. Remove `r07` and restart the service to disable its route and worker. The service binds pending exports to the endpoint and project key. Drain the queue before rotating either value or provision a separate directory. A mismatch pauses replay and rejects new remote submissions with 503. Keep the database and project credential private.

```json
{
  "r07": {
    "endpoint": "https://collector.example.org/i/v1/traces",
    "token": "<tenant-project-token>",
    "slow_ms": 1000,
    "microusd_per_1000_tokens": 2000,
    "cost_alert_microusd": 160
  }
}
```

Use one R07 project per tenant. The [R07 receiver](https://github.com/kawakaze430/open-notion/blob/f58e94c913f51e0487d29292a3f657b418812c67/rust/capture-logs/src/main.rs) accepts `/i/v1/traces` or `/v1/traces` over HTTPS. Configure `"health_path": "/_liveness"` for its native health check. The gateway default is `/healthz`. Redirects are refused. The project bearer is used only for OTLP POSTs.

The slow threshold defaults to 1,000 ms. Pricing and the anomaly threshold are an optional pair of positive integers. The example values are illustrative. Cost is the accepted model reply's `usage.total_tokens` times the configured price per thousand, rounded up to a whole micro-US dollar. Missing, invalid or out-of-range usage contributes zero. These operational estimates are unsuitable for billing.

## Local contract

POST JSON to `/api/v2/vipro_vpn/r07-telemetry-error-usage-metering-hook` on the enrollment's pinned loopback HTTPS listener. Use the enrollment bearer. An operator or fresh fully consistent R22 `manage` decision is required for every write. Read grants and service tickets cannot authorize telemetry.

```json
{"version":"contracts.telemetry.otel.v1","tenant_id":"acme","operation":"core.start","outcome":"ok","duration_us":"42000"}
```

Accept one object or an array of 1–32 complete objects for the same tenant. Each object is limited to 1 KiB and the request to 16 KiB. Unknown, duplicate or mistyped fields, mixed tenants, extra JSON and noncanonical decimal strings are rejected before any write. An accepted batch commits together. The desktop sends the first item immediately, then groups bursts at two-second intervals.

| Operation | Fields | Measurement |
| --- | --- | --- |
| `core.start`, `core.restart` | `outcome` of `ok`, `error` or `cancelled` and `duration_us` from 0 through 86,400,000,000 | From sending the command until a terminal core status, cancellation or exception |
| `protocol.import` | Same timing fields | Parsing a deep link for confirmation, before a user decides whether to import |
| `core.traffic` | `outcome` of `ok` and `bytes` from 0 through 2^50 | Positive upload and download changes observed while the existing stats stream is active. Start with a baseline, ignore counter decreases and flush each minute or on stream teardown |

The service derives `ai.import_tip` internally only for authorized tip requests with `X-Vipro-Telemetry: 1`. The client cannot report token counts, model prices or arbitrary span attributes. The receiver gets `com.aether.r28.r07_telemetry_error_usage_metering_hook.v1` spans with random IDs, timing, fixed categories and numeric totals. No URLs, profile names, hostnames, destinations, traffic content, identity fields, prompts, responses or exception text are exported.

## Retention and outages

- The private enrollment database counts admitted measurements in `vipro_vpn_telemetry_slo_windows_f11`, one UTC minute per operation. New windows prune minutes older than the last 60. Totals include unsampled events.
- The head rate is 100% below 500 pending spans, 10% at 500 and 1% at 900. Tail rules always select errors, slow operations and cost anomalies. Positive byte and token deltas also bypass random sampling. Priority spans export first and can evict routine spans.
- The durable queue holds 1,000 spans. Local-only history rotates separately and never enters the exporter. If all pending slots hold priority spans, another priority submission gets a retryable 503 and the entire batch rolls back. An opted-in AI request reserves a slot before dispatch. If no slot is available, the service returns 503 before inference incurs cost. A separate bounded channel prevents ordinary trace traffic from displacing the reservation. The app's bounded in-memory buffer is best effort during local service outages or overload.
- A 202 response confirms local acceptance. `sampled` means every item was selected at admission. `LOCAL_ONLY` indicates offline configuration. After export failure, `OWN14_PROVIDER_UNAVAILABLE` with `degraded_fallback_used=true` and `retryable=false` means the service accepted the batch. Do not resubmit it.
- A worker exports up to 64 spans per POST with a 1.5 s connection timeout and a 5 s overall deadline. Only 429 and 5xx responses receive up to three jittered retries. Five failed batches within 30 s open the circuit. Health probes run at 15 s intervals. Failed or partially rejected batches retain their trace IDs across restarts. Delivery is at least once, so deduplicate by trace ID when aggregating.

## Verification

Run from `hiddify-core` with the repository's pinned Go toolchain.

```sh
go test -mod=readonly -race -cover ./telemetry/otel ./auth/rebac/... ./ai/router ./internal/provider
go test -mod=readonly -run '^$' -fuzz '^FuzzTelemetryTenant$' -fuzztime 10s ./auth/rebac
go test -mod=readonly -run '^$' -bench '^BenchmarkHook$' -benchtime=30x -count=3 ./telemetry/otel
go build -mod=readonly -o tenant-access ./cmd/tenant-access
```

The Linux benchmark measures CPU time in the hook and its two HTTPS test peers, comparing reuse with forced reconnects. From the app root, run `dart run tool/verify_tenant_access.dart hiddify-core/tenant-access --load` with dependencies installed and OpenSSL 3. The optional load phase emits 120 events at 10/s through the real desktop client, local authorization service and a test receiver. Profile the two reported process IDs during that phase. Divide their combined CPU seconds by 12 and multiply by 100 for the equivalent single-core percentage at that rate. This check excludes the graphical UI, production identity provider and live R07.
