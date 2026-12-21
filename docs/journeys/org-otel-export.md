# Organization-level OpenTelemetry export

Proves organization-level OpenTelemetry (OTLP/HTTP) export for Metrics, Traces, and Audit/Lifecycle Logs (`SPEC.md` §12, `#7761`).

## `org-otel-plan-gate`

Per-organization feature gate (`organizations.otel_export_enabled`, default `false`) and `$100/month+` plan eligibility enforcement (`Max` $100/mo, `Ultra` $500/mo, `unlimited` rate card, or `billing_exempt = true` versus `Free`, `Pay as you go` $0/mo, and `Pro` $40/mo; `#8418`).

- **Entry points:** Admin Organization settings (`AdminService.SetOrganizationOtelExport`), Dashboard `/{slug}/opentelemetry/` (Settings → Organization → OpenTelemetry), `OrgOtelService` Connect-RPCs (`GetOrgOtelConfig`, `UpdateOrgOtelConfig`, `DeleteOrgOtelConfig`, `TestOrgOtelConnection`).
- **States to exercise:**
  - Organization with `otel_export_enabled = false` (default on Production): `OpenTelemetry` link hidden from Settings → Organization navigation even for org admins, `/{slug}/opentelemetry/` and action routes return `404 Not Found`, and all `OrgOtelService` RPCs fail closed with `PERMISSION_DENIED` (`otel_export_disabled`).
  - `ORG_ROLE_MEMBER` on an enabled org attempting to open `/{slug}/opentelemetry/` or call `OrgOtelService` RPCs (`PERMISSION_DENIED`; nav link hidden).
  - Admin on an enabled `free`, `payg`, or `pro` (<$100/mo) org seeing the upgrade card with `Upgrade plan` CTA to `/{slug}/billing/` and receiving `FAILED_PRECONDITION` (`plan_upgrade_required`) on `UpdateOrgOtelConfig` / `TestOrgOtelConnection`.
  - Admin on an enabled `max` ($100/mo), `ultra` ($500/mo), or `unlimited` / `billing_exempt` org configuring and saving an endpoint.
  - Downgraded org pausing export (`paused_plan_ineligible`) within 30 s while still permitting disable and `DeleteOrgOtelConfig`.
- **Driving it:**
  1. Verify a freshly created organization has `otel_export_enabled = false`, hides the OpenTelemetry nav link, returns `404` on `/{slug}/opentelemetry/`, and rejects all `OrgOtelService` RPCs with `PERMISSION_DENIED` (`otel_export_disabled`).
  2. Enable OpenTelemetry export for the organization via Admin → Organizations → Organization settings (`SetOrganizationOtelExport`).
  3. Sign in as a member, a `payg`/`pro` (<$100/mo) admin, and a `max`/`ultra`/`unlimited` ($100+/mo) admin on Dev.
  4. Visit `/{slug}/opentelemetry/` and invoke `GetOrgOtelConfig` / `UpdateOrgOtelConfig` for each role and plan.
  5. Downgrade or toggle plan eligibility and verify delivery halts and `DeleteOrgOtelConfig` succeeds.
- **Proof:** `404` + hidden nav + `PERMISSION_DENIED` (`otel_export_disabled`) when org gate is off; `PERMISSION_DENIED` for members; `FAILED_PRECONDITION` (`plan_upgrade_required`) for `<$100/mo` plans (`free`/`payg`/`pro`); successful save for `$100+/mo` (`max`/`ultra`/`unlimited`); and `paused_plan_ineligible` plus clean deletion after downgrade.
- **Gotchas:** `org_subscriptions` takes precedence over `organizations.billing_plan`, and plan prices are read from `billing_plan_definitions.monthly_price_cents >= 10000`; verify both active subscription rows and `rate_card = 'unlimited'` / `billing_exempt = true`.
- **Observed:** not yet observed.

## `org-otel-config-and-headers`

Write-only encrypted custom headers, URL/header validation, and audit logging.

- **Entry points:** Dashboard `/{slug}/opentelemetry/`, `OrgOtelService.UpdateOrgOtelConfig`, `OrgOtelService.GetOrgOtelConfig`, `OrgOtelService.DeleteOrgOtelConfig`.
- **States to exercise:**
  - Invalid URLs (`http://`, userinfo, query string, fragment, `/v1/traces` suffix) rejected with clear validation errors.
  - Invalid/forbidden headers (`Host`, `Content-Length`, `Cookie`, `X-Forwarded-For`, `traceparent`, >16 headers, >4 KiB value) rejected.
  - Saving valid custom headers (`DD-API-KEY`, `Authorization`, `x-honeycomb-team`), reloading via `GetOrgOtelConfig` and SSR page, editing signals with `KeepExisting`, rotating via `SetValue`, and removing via `Remove`.
  - Deleting configuration removes `org_otel_configs` and `org_otel_headers` rows.
- **Driving it:**
  1. Attempt invalid URL and header saves; verify rejection.
  2. Save an endpoint with two custom headers, inspect API/HTML response to verify only header names and `is_set = true` appear (no values or hints).
  3. Update signal toggles keeping existing headers, then rotate one header and remove the other.
  4. Inspect `audit_logs` for `organization.otel.updated`, `organization.otel.disabled`, and `organization.otel.deleted` entries containing header names only.
- **Proof:** Encrypted ciphertext/nonce rows in `org_otel_headers`, zero plaintext in API/HTML/audit responses, and matching `audit_logs` rows.
- **Gotchas:** Do not log or paste real vendor API keys into test screenshots or issue comments; use synthetic tokens against a test OTLP receiver.
- **Observed:** not yet observed.

## `org-otel-ssrf-and-test-connection`

SSRF-safe OTLP/HTTP transport, redirect refusal, and rate-limited connection tests.

- **Entry points:** Dashboard `Test connection` button on `/{slug}/opentelemetry/`, `OrgOtelService.TestOrgOtelConnection`.
- **States to exercise:**
  - Protected hostnames (`localhost`, `*.local`, `*.internal`, `*.svc`, `*.cluster.local`, reserved deployment domains) and private/loopback/link-local/metadata/Tailscale IP resolutions refused with `ssrf_blocked`.
  - `3xx` redirect responses refused with `http_redirect_refused` (no redirect followed, no headers leaked).
  - Rate limit enforcement after 10 `TestOrgOtelConnection` calls within 1 minute (`RESOURCE_EXHAUSTED`).
  - Successful test against a live HTTPS OTLP receiver returning per-signal `ok = true`, HTTP status, and latency.
- **Driving it:**
  1. Configure an endpoint pointing at a blocked hostname or private IP and verify refusal at save/test time.
  2. Point a test HTTPS receiver at a `302` redirect and verify `http_redirect_refused`.
  3. Point at a live HTTPS OTLP receiver, click `Test connection`, and verify per-signal pass results and `organization.otel.tested` in `audit_logs`.
  4. Exceed 10 tests/min and observe `RESOURCE_EXHAUSTED`.
- **Proof:** Per-signal `TestOrgOtelConnectionResponse` results, `last_error_code` values (`ssrf_blocked`, `http_redirect_refused`), and synthetic `codewire.otel.test` payloads observed at the live receiver.
- **Gotchas:** Customer receiver error bodies are intentionally never echoed to UI or logs; verify closed-enum error codes only.
- **Observed:** not yet observed.

## `org-otel-live-signals-and-circuit-breaker`

End-to-end delivery of Metrics, Traces, and Audit/Lifecycle Logs plus circuit-breaker recovery.

- **Entry points:** Live HTTPS OTLP/HTTP receiver receiving `POST /v1/metrics`, `POST /v1/traces`, and `POST /v1/logs` from `codewire-orchestration`.
- **States to exercise:**
  - All three signals enabled: create/start/stop a Sandbox and verify allowlisted product spans, 30 s org/sandbox metrics, and 5 s audit/lifecycle log records arrive with required `Resource` attributes and zero internal `sqlx`/`kube`/secret leakage.
  - Per-signal toggle off: disable one signal and verify it stops exporting while the other two continue.
  - Receiver outage (5 consecutive failures): circuit breaker opens (`circuit_open_until` populated, status `Circuit open`), no backpressure on Sandbox operations, and recovers on half-open probe or `Test connection` after receiver returns.
- **Driving it:**
  1. Enable export on an eligible Dev org pointing to a live HTTPS OTLP receiver.
  2. Trigger a Sandbox create/exec/stop lifecycle and inspect received `/v1/metrics`, `/v1/traces`, and `/v1/logs` batches.
  3. Return HTTP `503` from the receiver for 5 consecutive batches, confirm circuit opens while Sandbox operations stay unaffected, then restore `200 OK` and verify recovery.
- **Proof:** Received OTLP protobuf batches for all three signals with `codewire.org.id` / `codewire.org.slug`, absence of internal spans/secrets, and `consecutive_failures` / `circuit_open_until` transitions.
- **Gotchas:** Enabling `logs_enabled` initializes cursors to `now()` so historical logs are not replayed.
- **Observed:** not yet observed.
